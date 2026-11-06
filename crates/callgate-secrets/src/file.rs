//! The `file` backend (development only): a TOML file of `name = "value"`
//! pairs that only its owner can read. Read-only.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use secrecy::{ExposeSecret, SecretString};
use toml::de::{DeTable, DeValue};

use crate::{SecretError, SecretName, SecretStore, UserId, checked};

/// The largest secrets file read.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Secrets read from a file when the store is opened.
pub struct FileStore {
    path: PathBuf,
    secrets: BTreeMap<SecretName, SecretString>,
}

impl fmt::Debug for FileStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileStore")
            .field("path", &self.path)
            .field("secrets", &self.secrets.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl FileStore {
    /// Reads `path`. Refuses a file that group or others can read, write or
    /// run (`insecure_file`), a file that is not `name = "value"` pairs with
    /// valid names (`invalid_file`), and values shorter than 4 characters.
    /// No error quotes a value.
    pub fn open(path: &Path) -> Result<Self, SecretError> {
        let shown = path.display();
        let unreadable = |error: std::io::Error| {
            SecretError::new(
                "unreadable_file",
                format!("cannot read the secrets file {shown}: {error}"),
            )
        };
        let metadata = std::fs::metadata(path).map_err(unreadable)?;
        if !metadata.is_file() {
            return Err(SecretError::new(
                "unreadable_file",
                format!("the secrets file {shown} is not a regular file"),
            ));
        }
        refuse_shared(path, &metadata)?;
        let mut bytes = Vec::new();
        File::open(path)
            .and_then(|file| file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes))
            .map_err(unreadable)?;
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(invalid(path, "it is larger than 1 MiB"));
        }
        let text = String::from_utf8(bytes).map_err(|_| invalid(path, "it is not UTF-8"))?;
        let secrets = parse(path, &text)?;
        Ok(Self {
            path: path.to_path_buf(),
            secrets,
        })
    }

    /// The names of the secrets in the file, for `callgate secrets list`.
    pub fn names(&self) -> impl Iterator<Item = &SecretName> {
        self.secrets.keys()
    }
}

/// `name = "value"` pairs; positions and names in errors, never values.
fn parse(path: &Path, text: &str) -> Result<BTreeMap<SecretName, SecretString>, SecretError> {
    let table = DeTable::parse(text).map_err(|error| {
        let at = error
            .span()
            .map(|span| line_column(text, span.start))
            .map(|(line, column)| format!("line {line}, column {column}: "))
            .unwrap_or_default();
        // The parser's message only: its display would quote the line.
        invalid(path, &format!("{at}{}", error.message().trim()))
    })?;
    let mut secrets = BTreeMap::new();
    for (key, value) in table.get_ref() {
        let key_text = key.get_ref().as_ref();
        let (line, _) = line_column(text, key.span().start);
        let Ok(name) = SecretName::parse(key_text) else {
            return Err(invalid(
                path,
                &format!(
                    "line {line}: `{key_text}` is not a valid secret name (`a-z0-9_.-`, starting \
                     with `a-z0-9`)"
                ),
            ));
        };
        let DeValue::String(value) = value.get_ref() else {
            return Err(invalid(
                path,
                &format!("line {line}: `{key_text}` must be a string, as in `{key_text} = \"…\"`"),
            ));
        };
        let secret = checked(name.as_str(), "file", value.to_string())?;
        secrets.insert(name, secret);
    }
    Ok(secrets)
}

/// On Unix, `Err(insecure_file)` when group or others have any access.
#[cfg(unix)]
fn refuse_shared(path: &Path, metadata: &std::fs::Metadata) -> Result<(), SecretError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        let shown = path.display();
        return Err(SecretError::new(
            "insecure_file",
            format!(
                "the secrets file {shown} can be used by other users (mode {mode:04o}); run \
                 `chmod 600 {shown}`"
            ),
        ));
    }
    Ok(())
}

/// Elsewhere, the file's ACLs are the user's to set.
#[cfg(not(unix))]
fn refuse_shared(_path: &Path, _metadata: &std::fs::Metadata) -> Result<(), SecretError> {
    Ok(())
}

fn invalid(path: &Path, why: &str) -> SecretError {
    SecretError::new(
        "invalid_file",
        format!("the secrets file {} is not valid: {why}", path.display()),
    )
}

/// 1-based line and column of byte `offset` in `text`.
fn line_column(text: &str, offset: usize) -> (usize, usize) {
    let before = &text[..offset.min(text.len())];
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    (
        before.matches('\n').count() + 1,
        before[line_start..].chars().count() + 1,
    )
}

#[async_trait]
impl SecretStore for FileStore {
    async fn get(
        &self,
        name: &SecretName,
        _user: Option<&UserId>,
    ) -> Result<SecretString, SecretError> {
        self.secrets
            .get(name)
            .map(|value| SecretString::from(value.expose_secret().to_owned()))
            .ok_or_else(|| {
                SecretError::new(
                    "secret_missing",
                    format!(
                        "secret `{name}` is not in the `file` backend ({}); add a line `{}` to \
                         it",
                        self.path.display(),
                        Self::line(name)
                    ),
                )
            })
    }

    async fn put(
        &self,
        _name: &SecretName,
        _user: Option<&UserId>,
        _value: SecretString,
    ) -> Result<(), SecretError> {
        Err(self.read_only())
    }

    async fn delete(&self, _name: &SecretName, _user: Option<&UserId>) -> Result<(), SecretError> {
        Err(self.read_only())
    }

    fn backend(&self) -> &'static str {
        "file"
    }
}

impl FileStore {
    /// The line that adds `name` to a secrets file, with `…` for its value:
    /// `"<name>" = "…"`. The name is always quoted, because unquoted a name
    /// with a `.` is a TOML dotted key, a table, and the file no longer opens
    /// (#180). A name has nothing to escape (`a-z0-9_.-`).
    pub fn line(name: &SecretName) -> String {
        format!("\"{name}\" = \"…\"")
    }

    fn read_only(&self) -> SecretError {
        SecretError::new(
            "read_only",
            format!(
                "the `file` backend is read-only: edit {} instead",
                self.path.display()
            ),
        )
    }
}
