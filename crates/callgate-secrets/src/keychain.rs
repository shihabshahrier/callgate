//! The `keychain` backend (CRD-001): the operating system's credential
//! store, through keyring-core. macOS uses the login keychain, Windows the
//! Credential Manager, and other Unix systems the Secret Service (GNOME
//! Keyring, KWallet). A secret is one entry with service `callgate` and the
//! secret's name as its account (`<name>/<user>` for a user's copy in team
//! mode).
//!
//! The platform stores cannot all list their entries, so the store keeps the
//! names it holds in an index file, `callgate/keychain-names` in the user data
//! directory, one name per line. Names are not secret: config files carry
//! them.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use keyring_core::{CredentialStore, Entry, Error};
use secrecy::zeroize::Zeroize;
use secrecy::{ExposeSecret, SecretString};

use crate::{SecretError, SecretName, SecretStore, UserId, checked};

/// The service every callgate entry is stored under.
pub const KEYCHAIN_SERVICE: &str = "callgate";

/// The largest names index read.
const MAX_INDEX_BYTES: u64 = 1024 * 1024;

/// The OS keychain, and the index of the names stored in it.
pub struct KeychainStore {
    store: Arc<CredentialStore>,
    /// Which store this is, for messages: "the macOS login keychain".
    label: &'static str,
    index: PathBuf,
}

impl fmt::Debug for KeychainStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeychainStore")
            .field("store", &self.label)
            .field("index", &self.index)
            .finish()
    }
}

impl KeychainStore {
    /// The OS keychain, with its names index in `data_dir`
    /// (`callgate/keychain-names`). `backend_unavailable` when the platform
    /// store cannot be reached, for example on a Linux machine without a
    /// Secret Service.
    pub fn open(data_dir: &Path) -> Result<Self, SecretError> {
        let (store, label) = platform_store(data_dir)?;
        Ok(Self::with_store(store, label, data_dir))
    }

    fn with_store(store: Arc<CredentialStore>, label: &'static str, data_dir: &Path) -> Self {
        Self {
            store,
            label,
            index: data_dir.join("callgate").join("keychain-names"),
        }
    }

    /// The names stored through callgate, in order, from the index.
    pub fn names(&self) -> Result<Vec<SecretName>, SecretError> {
        Ok(read_index(&self.index)?.into_iter().collect())
    }

    /// Which store this is, for messages.
    pub fn label(&self) -> &'static str {
        self.label
    }

    fn entry(&self, name: &SecretName, user: Option<&UserId>) -> Result<Entry, SecretError> {
        let account = match user {
            Some(user) => format!("{name}/{}", user.as_str()),
            None => name.to_string(),
        };
        self.store
            .build(KEYCHAIN_SERVICE, &account, None)
            .map_err(|error| failure(error, name, self.label))
    }

    fn missing(&self, name: &SecretName) -> SecretError {
        SecretError::new(
            "secret_missing",
            format!(
                "secret `{name}` is not in the `keychain` backend ({}); store it with \
                 `callgate secrets set {name}`",
                self.label
            ),
        )
    }
}

/// The store for this platform, or the mock that `CALLGATE_TEST_KEYCHAIN=mock`
/// selects in a test build.
fn platform_store(data_dir: &Path) -> Result<(Arc<CredentialStore>, &'static str), SecretError> {
    // A keychain whose open never returns (`CALLGATE_TEST_KEYCHAIN=hang`), as
    // a locked one waiting on its owner can: `serve`'s start holds it to the
    // secrets step's limit (#441).
    #[cfg(feature = "test-hooks")]
    if std::env::var_os("CALLGATE_TEST_KEYCHAIN").is_some_and(|value| value == "hang") {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }
    #[cfg(feature = "test-hooks")]
    if std::env::var_os("CALLGATE_TEST_KEYCHAIN").is_some_and(|value| value == "mock") {
        let store: Arc<CredentialStore> = mock::Store::new(data_dir.join("callgate"));
        return Ok((store, "the mock keychain"));
    }
    let _ = data_dir;
    native_store()
}

#[cfg(target_os = "macos")]
fn native_store() -> Result<(Arc<CredentialStore>, &'static str), SecretError> {
    let label = "the macOS login keychain";
    let store = apple_native_keyring_store::keychain::Store::new()
        .map_err(|error| unreachable_store(error, label))?;
    Ok((store, label))
}

#[cfg(windows)]
fn native_store() -> Result<(Arc<CredentialStore>, &'static str), SecretError> {
    let label = "the Windows Credential Manager";
    let store = windows_native_keyring_store::Store::new()
        .map_err(|error| unreachable_store(error, label))?;
    Ok((store, label))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn native_store() -> Result<(Arc<CredentialStore>, &'static str), SecretError> {
    let label = "the Secret Service";
    let store = zbus_secret_service_keyring_store::Store::new()
        .map_err(|error| unreachable_store(error, label))?;
    Ok((store, label))
}

#[cfg(not(any(unix, windows)))]
fn native_store() -> Result<(Arc<CredentialStore>, &'static str), SecretError> {
    Err(SecretError::unavailable(
        "this platform has no keychain store; use `backend = \"env\"` or `backend = \"file\"` \
         in [secrets]",
    ))
}

fn unreachable_store(error: Error, label: &str) -> SecretError {
    SecretError::unavailable(format!(
        "cannot reach {label} for the `keychain` backend: {}; on a machine without one, use \
         `backend = \"env\"` or `backend = \"file\"` in [secrets]",
        describe(&error)
    ))
}

/// A keyring-core error, in words that never include a value. Its own
/// `Display` is fine for most variants; the ones that carry stored bytes are
/// described here instead, and the bytes are overwritten.
fn describe(error: &Error) -> String {
    match error {
        Error::PlatformFailure(cause) | Error::NoStorageAccess(cause) => cause.to_string(),
        Error::NoEntry => "no such entry".into(),
        Error::BadEncoding(_) => "the stored value is not UTF-8".into(),
        Error::BadDataFormat(_, _) => "the stored value is malformed".into(),
        Error::BadStoreFormat(reason) => format!("the store is malformed: {reason}"),
        Error::TooLong(attribute, limit) => {
            format!("its {attribute} is longer than the store's limit of {limit}")
        }
        Error::Invalid(attribute, reason) => format!("its {attribute} is not valid: {reason}"),
        Error::Ambiguous(entries) => format!("{} entries match it", entries.len()),
        Error::NoDefaultStore => "no store is set up".into(),
        Error::NotSupportedByStore(reason) => format!("the store does not support it: {reason}"),
        _ => "the store failed".into(),
    }
}

/// `error` from an operation on `name`, as a [`SecretError`]. Stored bytes
/// that came with it are overwritten before they are dropped.
fn failure(mut error: Error, name: &SecretName, label: &str) -> SecretError {
    let code = match &error {
        Error::PlatformFailure(_)
        | Error::NoStorageAccess(_)
        | Error::NoDefaultStore
        | Error::NotSupportedByStore(_) => "backend_unavailable",
        _ => "invalid_entry",
    };
    let message = format!(
        "the `keychain` backend ({label}) failed for secret `{name}`: {}",
        describe(&error)
    );
    if let Error::BadEncoding(bytes) | Error::BadDataFormat(bytes, _) = &mut error {
        bytes.zeroize();
    }
    SecretError::new(code, message)
}

/// Runs a blocking keychain call on tokio's blocking pool.
async fn blocking<T: Send + 'static>(
    call: impl FnOnce() -> Result<T, SecretError> + Send + 'static,
) -> Result<T, SecretError> {
    tokio::task::spawn_blocking(call)
        .await
        .map_err(|_| SecretError::unavailable("the keychain call stopped before it finished"))?
}

#[async_trait]
impl SecretStore for KeychainStore {
    async fn get(
        &self,
        name: &SecretName,
        user: Option<&UserId>,
    ) -> Result<SecretString, SecretError> {
        let entry = self.entry(name, user)?;
        let missing = self.missing(name);
        let (name, label) = (name.clone(), self.label);
        blocking(move || match entry.get_secret() {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(value) => checked(name.as_str(), "keychain", value),
                Err(error) => Err(failure(
                    Error::BadEncoding(error.into_bytes()),
                    &name,
                    label,
                )),
            },
            Err(Error::NoEntry) => Err(missing),
            Err(error) => Err(failure(error, &name, label)),
        })
        .await
    }

    /// Stores `value`, and adds `name` to the index when it is the shared
    /// copy (`user` is `None`). A value shorter than
    /// [`crate::MIN_SECRET_CHARS`] is refused before anything is stored.
    async fn put(
        &self,
        name: &SecretName,
        user: Option<&UserId>,
        value: SecretString,
    ) -> Result<(), SecretError> {
        let value = checked(name.as_str(), "keychain", value.expose_secret().to_owned())?;
        let entry = self.entry(name, user)?;
        let shared = user.is_none();
        let (name, label, index) = (name.clone(), self.label, self.index.clone());
        blocking(move || {
            entry
                .set_secret(value.expose_secret().as_bytes())
                .map_err(|error| failure(error, &name, label))?;
            if shared {
                update_index(&index, |names| {
                    names.insert(name.clone());
                })?;
            }
            Ok(())
        })
        .await
    }

    /// Removes `name`. The shared copy's name leaves the index even when the
    /// keychain no longer had it (it was removed outside callgate).
    async fn delete(&self, name: &SecretName, user: Option<&UserId>) -> Result<(), SecretError> {
        let entry = self.entry(name, user)?;
        let missing = self.missing(name);
        let shared = user.is_none();
        let (name, label, index) = (name.clone(), self.label, self.index.clone());
        blocking(move || {
            let deleted = match entry.delete_credential() {
                Ok(()) => Ok(()),
                Err(Error::NoEntry) => Err(missing),
                Err(error) => Err(failure(error, &name, label)),
            };
            let gone = match &deleted {
                Ok(()) => true,
                Err(error) => error.code() == "secret_missing",
            };
            if shared && gone {
                update_index(&index, |names| {
                    names.remove(&name);
                })?;
            }
            deleted
        })
        .await
    }

    fn backend(&self) -> &'static str {
        "keychain"
    }
}

/// The names in the index at `path`; none when there is no index yet.
fn read_index(path: &Path) -> Result<BTreeSet<SecretName>, SecretError> {
    match File::open(path) {
        Ok(mut file) => parse_index(path, &mut file),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(error) => Err(index_error(path, &error)),
    }
}

fn parse_index(path: &Path, file: &mut File) -> Result<BTreeSet<SecretName>, SecretError> {
    let mut text = String::new();
    file.take(MAX_INDEX_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|error| index_error(path, &error))?;
    if text.len() as u64 > MAX_INDEX_BYTES {
        return Err(SecretError::new(
            "invalid_file",
            format!(
                "the keychain names index {} is larger than 1 MiB",
                path.display()
            ),
        ));
    }
    let mut names = BTreeSet::new();
    for (number, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let name = SecretName::parse(line).map_err(|error| {
            SecretError::new(
                "invalid_file",
                format!(
                    "line {} of the keychain names index {}: {error}",
                    number + 1,
                    path.display()
                ),
            )
        })?;
        names.insert(name);
    }
    Ok(names)
}

/// Changes the index at `path` under an exclusive lock, so two `secrets set`
/// at once both land, and writes it whole through a temporary file.
fn update_index(
    path: &Path,
    change: impl FnOnce(&mut BTreeSet<SecretName>),
) -> Result<(), SecretError> {
    let dir = path.parent().unwrap_or(Path::new("."));
    // callgate's own data directory, which also holds the default journal:
    // the user's alone (#299).
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(dir)
        .map_err(|error| index_error(dir, &error))?;
    let lock_path = path.with_extension("lock");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(|error| index_error(&lock_path, &error))?;
    lock.lock()
        .map_err(|error| index_error(&lock_path, &error))?;
    let mut names = read_index(path)?;
    change(&mut names);
    let mut text = String::new();
    for name in &names {
        text.push_str(name.as_str());
        text.push('\n');
    }
    let temporary = path.with_extension("new");
    let written = File::create(&temporary)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())
                .and_then(|()| file.sync_all())
        })
        .and_then(|()| std::fs::rename(&temporary, path));
    let _ = lock.unlock();
    written.map_err(|error| index_error(path, &error))
}

fn index_error(path: &Path, error: &std::io::Error) -> SecretError {
    SecretError::new(
        "unreadable_file",
        format!(
            "cannot use the keychain names index {}: {error}",
            path.display()
        ),
    )
}

/// A keychain kept in a file, for tests of whole `callgate` processes: a
/// `secrets set` and a later `secrets list` see the same entries. Selected
/// by `CALLGATE_TEST_KEYCHAIN=mock` in builds with the `test-hooks` feature
/// only (#32), and by this crate's own tests.
#[cfg(any(test, feature = "test-hooks"))]
mod mock {
    use std::any::Any;
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use keyring_core::api::{CredentialApi, CredentialStoreApi};
    use keyring_core::{Credential, CredentialPersistence, Entry, Error, Result};

    pub(super) struct Store {
        file: PathBuf,
    }

    impl Store {
        /// The mock keychain in `dir`/`test-keychain`.
        pub(super) fn new(dir: PathBuf) -> Arc<Self> {
            Arc::new(Self {
                file: dir.join("test-keychain"),
            })
        }
    }

    impl CredentialStoreApi for Store {
        fn vendor(&self) -> String {
            "callgate mock keychain (test-hooks)".into()
        }

        fn id(&self) -> String {
            self.file.display().to_string()
        }

        fn build(
            &self,
            service: &str,
            user: &str,
            _modifiers: Option<&std::collections::HashMap<&str, &str>>,
        ) -> Result<Entry> {
            let credential: Arc<Credential> = Arc::new(Cred {
                file: self.file.clone(),
                service: service.to_owned(),
                user: user.to_owned(),
            });
            Ok(Entry::new_with_credential(credential))
        }

        fn as_any(&self) -> &dyn Any {
            self
        }

        fn persistence(&self) -> CredentialPersistence {
            CredentialPersistence::UntilDelete
        }
    }

    struct Cred {
        file: PathBuf,
        service: String,
        user: String,
    }

    impl Cred {
        fn key(&self) -> String {
            format!("{}/{}", self.service, self.user)
        }
    }

    impl CredentialApi for Cred {
        fn set_secret(&self, secret: &[u8]) -> Result<()> {
            let mut entries = load(&self.file)?;
            entries.insert(self.key(), secret.to_vec());
            save(&self.file, &entries)
        }

        fn get_secret(&self) -> Result<Vec<u8>> {
            load(&self.file)?.remove(&self.key()).ok_or(Error::NoEntry)
        }

        fn delete_credential(&self) -> Result<()> {
            let mut entries = load(&self.file)?;
            entries.remove(&self.key()).ok_or(Error::NoEntry)?;
            save(&self.file, &entries)
        }

        fn get_credential(&self) -> Result<Option<Arc<Credential>>> {
            self.get_secret().map(|_| None)
        }

        fn get_specifiers(&self) -> Option<(String, String)> {
            Some((self.service.clone(), self.user.clone()))
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    /// `key<TAB>hex value` lines.
    fn load(file: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
        let text = match std::fs::read_to_string(file) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(Error::PlatformFailure(Box::new(error))),
        };
        let malformed = || Error::BadStoreFormat(format!("{} is malformed", file.display()));
        let mut entries = BTreeMap::new();
        for line in text.lines() {
            let (key, hex) = line.split_once('\t').ok_or_else(malformed)?;
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|at| {
                    hex.get(at..at + 2)
                        .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                })
                .collect::<Option<Vec<u8>>>()
                .ok_or_else(malformed)?;
            entries.insert(key.to_owned(), bytes);
        }
        Ok(entries)
    }

    fn save(file: &Path, entries: &BTreeMap<String, Vec<u8>>) -> Result<()> {
        let mut text = String::new();
        for (key, bytes) in entries {
            text.push_str(key);
            text.push('\t');
            for byte in bytes {
                text.push_str(&format!("{byte:02x}"));
            }
            text.push('\n');
        }
        let failed = |error: std::io::Error| Error::PlatformFailure(Box::new(error));
        if let Some(dir) = file.parent() {
            std::fs::create_dir_all(dir).map_err(failed)?;
        }
        std::fs::write(file, text).map_err(failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(dir: &Path) -> KeychainStore {
        KeychainStore::with_store(
            mock::Store::new(dir.join("callgate")),
            "the mock keychain",
            dir,
        )
    }

    fn name(text: &str) -> SecretName {
        SecretName::parse(text).expect("a valid name")
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime")
    }

    #[test]
    fn crd_001_keychain_round_trip_through_the_store() {
        let dir = tempfile::tempdir().expect("dir");
        let keychain = store(dir.path());
        runtime().block_on(async {
            keychain
                .put(
                    &name("github-readonly"),
                    None,
                    SecretString::from("ghp-value-1"),
                )
                .await
                .expect("put");
            let value = keychain
                .get(&name("github-readonly"), None)
                .await
                .expect("get");
            assert_eq!(value.expose_secret(), "ghp-value-1");
            assert_eq!(
                keychain.names().expect("names"),
                vec![name("github-readonly")]
            );
            keychain
                .delete(&name("github-readonly"), None)
                .await
                .expect("delete");
            let gone = keychain
                .get(&name("github-readonly"), None)
                .await
                .expect_err("gone");
            assert_eq!(gone.code(), "secret_missing");
            assert!(
                gone.to_string()
                    .contains("callgate secrets set github-readonly"),
                "{gone}"
            );
            assert!(keychain.names().expect("names").is_empty());
        });
    }

    #[test]
    fn crd_001_keychain_refuses_a_short_value_before_storing_it() {
        let dir = tempfile::tempdir().expect("dir");
        let keychain = store(dir.path());
        runtime().block_on(async {
            let error = keychain
                .put(&name("pin"), None, SecretString::from("a9z"))
                .await
                .expect_err("short");
            assert_eq!(error.code(), "value_too_short");
            assert!(!error.to_string().contains("a9z"), "{error}");
            let stored = keychain
                .get(&name("pin"), None)
                .await
                .expect_err("not stored");
            assert_eq!(stored.code(), "secret_missing");
            assert!(keychain.names().expect("names").is_empty());
        });
    }

    #[test]
    fn crd_001_keychain_keeps_a_users_copy_apart_from_the_shared_one() {
        let dir = tempfile::tempdir().expect("dir");
        let keychain = store(dir.path());
        let ada = UserId::new("ada");
        runtime().block_on(async {
            keychain
                .put(&name("linear"), Some(&ada), SecretString::from("ada-value"))
                .await
                .expect("put");
            let shared = keychain
                .get(&name("linear"), None)
                .await
                .expect_err("no shared copy");
            assert_eq!(shared.code(), "secret_missing");
            let own = keychain
                .get(&name("linear"), Some(&ada))
                .await
                .expect("get");
            assert_eq!(own.expose_secret(), "ada-value");
        });
    }

    #[test]
    fn crd_001_keychain_rm_of_a_stale_index_name_cleans_the_index() {
        let dir = tempfile::tempdir().expect("dir");
        let keychain = store(dir.path());
        update_index(&keychain.index, |names| {
            names.insert(name("removed-elsewhere"));
        })
        .expect("index");
        runtime().block_on(async {
            let error = keychain
                .delete(&name("removed-elsewhere"), None)
                .await
                .expect_err("missing");
            assert_eq!(error.code(), "secret_missing");
            assert!(error.to_string().contains("removed-elsewhere"), "{error}");
        });
        assert!(keychain.names().expect("names").is_empty());
    }

    #[test]
    fn crd_001_keychain_index_with_a_bad_line_names_the_file_and_line() {
        let dir = tempfile::tempdir().expect("dir");
        let keychain = store(dir.path());
        std::fs::create_dir_all(keychain.index.parent().expect("parent")).expect("dir");
        std::fs::write(&keychain.index, "good-name\nNot A Name\n").expect("write");
        let error = keychain.names().expect_err("bad line");
        assert_eq!(error.code(), "invalid_file");
        assert!(error.to_string().contains("line 2"), "{error}");
    }

    #[test]
    fn crd_001_keychain_errors_never_carry_the_stored_bytes() {
        let error = failure(
            Error::BadEncoding(b"\xffsecret-bytes".to_vec()),
            &name("github"),
            "the mock keychain",
        );
        assert_eq!(error.code(), "invalid_entry");
        assert!(!error.to_string().contains("secret-bytes"), "{error}");
        assert!(!format!("{error:?}").contains("secret-bytes"), "{error:?}");
    }

    #[test]
    fn crd_001_keychain_debug_names_the_store_not_its_values() {
        let dir = tempfile::tempdir().expect("dir");
        let debug = format!("{:?}", store(dir.path()));
        assert!(debug.contains("the mock keychain"), "{debug}");
    }

    /// The real OS keychain: run by hand, or in the macOS job, with
    /// `cargo nextest run -p callgate-secrets --run-ignored only -E 'test(real_keychain)'`.
    #[test]
    #[ignore = "uses the real OS keychain"]
    fn crd_001_real_keychain_round_trip() {
        let dir = tempfile::tempdir().expect("dir");
        let keychain = KeychainStore::open(dir.path()).expect("the OS keychain");
        let secret = name(&format!("callgate-test-{}", std::process::id()));
        runtime().block_on(async {
            keychain
                .put(&secret, None, SecretString::from("real-keychain-value"))
                .await
                .expect("put");
            let value = keychain.get(&secret, None).await.expect("get");
            assert_eq!(value.expose_secret(), "real-keychain-value");
            keychain.delete(&secret, None).await.expect("delete");
            assert_eq!(
                keychain.get(&secret, None).await.expect_err("gone").code(),
                "secret_missing"
            );
        });
    }
}
