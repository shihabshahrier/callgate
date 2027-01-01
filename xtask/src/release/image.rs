//! `release image`: the container image on its registry (the design 8216190440
//! and the ruling 8216220562 on #538).
//!
//! `make` writes one OCI layout with an index of the two images the build
//! tested, and records its digests before there is a token. `publish` pushes it
//! under its version and reads it back; the workflow then signs the digest; and
//! `finish` moves `latest`. A tag can be overwritten, so what is under one is
//! looked at first. `skopeo` is the runner's own, so it only copies: every
//! digest is computed here, from what `curl` reads.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use super::registries::{get, parse};
use super::{Answer, Version, read, recorded, run_in, sha256};

/// The image's name. No other place in the source or the workflow has it.
const REGISTRY: &str = "ghcr.io";
const REPOSITORY: &str = "shihabshahrier/callgate";
const SOURCE: &str = "https://github.com/shihabshahrier/callgate";

const VERSION_NOTE: &str = "org.opencontainers.image.version";
const REF_NOTE: &str = "org.opencontainers.image.ref.name";
const INDEX: &str = "index";
/// The platforms, as the record names their manifests, and their archives.
const PLATFORMS: [(&str, &str); 2] = [
    ("linux/amd64", "callgate-linux-amd64.oci.tar"),
    ("linux/arm64", "callgate-linux-arm64.oci.tar"),
];

/// Writes the layout into `argv[1]`, of the archives in `argv[4..]`, and prints
/// each manifest's digest. An archive holds one image, for the platform its
/// name says, of plain layers that are what its config says. Each layer is
/// compressed with no name and no time in it, so one zlib always makes the same
/// bytes and another may not: the index is made once in a run, and only its
/// record says what is published. Each config is kept as it is.
const MAKE: &str = r#"
import gzip, hashlib, io, json, os, sys, tarfile
out, version, source = sys.argv[1:4]
OCI = "application/vnd.oci.image."
os.makedirs(out + "/blobs/sha256")
def put(body, kind):
    digest = hashlib.sha256(body).hexdigest()
    with open(out + "/blobs/sha256/" + digest, "wb") as file:
        file.write(body)
    return {"mediaType": OCI + kind, "digest": "sha256:" + digest, "size": len(body)}
def text(value):
    return json.dumps(value, separators=(",", ":")).encode()
def image(path):
    archive = tarfile.open(path, "r:")
    def member(name):
        try:
            return archive.extractfile(name).read()
        except (KeyError, AttributeError):
            sys.exit("it has no " + name)
    def blob(entry, kind):
        if entry["mediaType"] != OCI + kind:
            sys.exit("it holds a " + entry["mediaType"])
        algorithm, _, digest = entry["digest"].partition(":")
        body = member("blobs/sha256/" + digest)
        if algorithm != "sha256" or hashlib.sha256(body).hexdigest() != digest:
            sys.exit("a blob is not what its digest says: " + entry["digest"])
        return body
    listed = json.loads(member("index.json"))["manifests"]
    if len(listed) != 1:
        sys.exit("it lists %d manifests, not one" % len(listed))
    manifest = json.loads(blob(listed[0], "manifest.v1+json"))
    config = blob(manifest["config"], "config.v1+json")
    known = json.loads(config)
    layers = [blob(layer, "layer.v1.tar") for layer in manifest["layers"]]
    if ["sha256:" + hashlib.sha256(layer).hexdigest() for layer in layers] != known["rootfs"]["diff_ids"]:
        sys.exit("its layers are not those its config names")
    platform = {name: known[name] for name in ("os", "architecture", "variant") if known.get(name)}
    named = "callgate-%s-%s.oci.tar" % (platform.get("os"), platform.get("architecture"))
    if named != os.path.basename(path):
        sys.exit("it is an image for " + json.dumps(platform))
    packed = []
    for layer in layers:
        body = io.BytesIO()
        with gzip.GzipFile(filename="", mode="wb", compresslevel=9, fileobj=body, mtime=0) as file:
            file.write(layer)
        packed.append(put(body.getvalue(), "layer.v1.tar+gzip"))
    entry = put(text({"schemaVersion": 2, "mediaType": OCI + "manifest.v1+json",
                      "config": put(config, "config.v1+json"), "layers": packed}), "manifest.v1+json")
    return dict(entry, platform=platform)
made = []
for path in sys.argv[4:]:
    try:
        made.append(image(path))
    except (KeyError, TypeError, ValueError, tarfile.TarError) as error:
        sys.exit("%s: it is not read: %r" % (path, error))
    except SystemExit as error:
        sys.exit("%s: %s" % (path, error))
index = put(text({"schemaVersion": 2, "mediaType": OCI + "index.v1+json", "manifests": made,
    "annotations": {"org.opencontainers.image.source": source, "org.opencontainers.image.version": version}}), "index.v1+json")
with open(out + "/oci-layout", "wb") as file:
    file.write(b'{"imageLayoutVersion":"1.0.0"}')
with open(out + "/index.json", "wb") as file:
    file.write(text({"schemaVersion": 2, "mediaType": OCI + "index.v1+json",
        "manifests": [dict(index, annotations={"org.opencontainers.image.ref.name": version})]}))
print("\n".join(entry["digest"] for entry in [index] + made))
"#;

/// `release image login`: the file from which `actions/attest` reads the
/// registry's token. The workflow gives the action a home that holds only it.
pub fn login(out: &Path) -> Answer {
    let dir = out.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir).map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    private(out, &auth_file(&auth()?))?;
    Ok(String::new())
}

/// The image by the digest of its index, as `docker pull` takes it.
pub fn name(digests: &Path) -> Answer {
    let record = recorded(digests)?;
    let index = record.get(INDEX).ok_or("there is no record of the image")?;
    Ok(format!("{REGISTRY}/{REPOSITORY}@sha256:{index}"))
}

/// `release image status`: the image's line of the summary's table. It answers
/// whatever happened, as the other lines do.
pub fn status(version: &str, digests: &Path) -> Answer {
    let (what, now) = match name(digests) {
        Err(_) => (version.to_owned(), "**not known**: this run made no image"),
        Ok(name) => {
            let there = Login::none().and_then(|login| login.manifest(version));
            let now = match there {
                Err(why) => {
                    eprintln!("{why}");
                    "**not known**: it cannot be read without a token"
                }
                Ok(None) => "**not published**",
                Ok(Some(body)) if name.ends_with(&sha256(&body)) => "published",
                Ok(Some(_)) => "**another image** is there",
            };
            (name, now)
        }
    };
    Ok(format!("| container registry | `{what}` | {now} |\n"))
}

/// The digests of the index and of each platform's manifest, by those names.
type Record = BTreeMap<String, String>;

/// `release image make`: the layout of the archives in `built`, each with the
/// digest its job recorded in `digests`, and the record of it, on stdout.
pub fn make(version: &str, built: &Path, digests: &Path, out: &Path) -> Answer {
    let version = Version::parse(version)?.text;
    let recorded = recorded(digests)?;
    if out.exists() {
        return Err(format!("{} is there already", out.display()));
    }
    let mut args = vec!["-I".to_owned(), "-c".to_owned(), MAKE.to_owned()];
    args.extend([out.display().to_string(), version, SOURCE.to_owned()]);
    for (_, name) in PLATFORMS {
        let path = built.join(name);
        if recorded.get(name) != Some(&sha256(&read(&path)?)) {
            return Err(format!("{name} is not the file its job recorded"));
        }
        args.push(path.display().to_string());
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let made = run_in(Path::new("."), "python3", &args).inspect_err(|_| {
        // Half a layout is none.
        let _ = fs::remove_dir_all(out);
    })?;
    let names = [INDEX].into_iter().chain(PLATFORMS.map(|(name, _)| name));
    let mut record = String::new();
    for (name, digest) in names.zip(made.lines()) {
        let _ = writeln!(record, "{}  {name}", digest.trim_start_matches("sha256:"));
    }
    Ok(record)
}

/// What `publish`, `finish` and `dry-run` are given.
pub struct Image<'a> {
    pub version: &'a str,
    pub layout: &'a Path,
    /// What `make` recorded.
    pub digests: &'a Path,
    /// How long a push may take to show, and how often to ask.
    pub within: Duration,
    pub every: Duration,
}

impl Image<'_> {
    /// Pushes the index under its version, unless it is there. Another one
    /// there stops the release. The answer is what the workflow signs.
    pub fn publish(&self) -> Answer {
        let record = self.checked(self.layout)?;
        let login = Login::new()?;
        match login.manifest(self.version)? {
            None => self.push(&login, self.version, &record)?,
            Some(body) if sha256(&body) == record[INDEX] => {
                eprintln!(
                    "{}: the registry has it, and it is this build's",
                    self.version
                );
            }
            Some(body) => {
                return Err(format!(
                    "the registry has another {}: sha256:{}",
                    self.version,
                    sha256(&body)
                ));
            }
        }
        Ok(format!(
            "name={REGISTRY}/{REPOSITORY}\ndigest=sha256:{}\n",
            record[INDEX]
        ))
    }

    /// Once anyone can read the image, `latest` is it, when it is the highest
    /// release.
    pub fn finish(&self) -> Answer {
        let record = self.checked(self.layout)?;
        let anyone = Login::none().and_then(|login| whole(&login, &record));
        anyone.map_err(|why| {
            format!(
                "the image cannot be read without a token ({why}). If its package is private, \
                 the owner makes it public in the package's settings, and \"Re-run failed jobs\" \
                 finishes the release"
            )
        })?;
        let version = Version::parse(self.version)?;
        if !version.pre.is_empty() {
            eprintln!("{} is a pre-release: latest stays", self.version);
            return Ok(String::new());
        }
        let login = Login::new()?;
        if let Some(body) = login.manifest("latest")? {
            if sha256(&body) == record[INDEX] {
                eprintln!("latest is this one already");
                return Ok(String::new());
            }
            let theirs = parse("what latest is", &body)?["annotations"][VERSION_NOTE]
                .as_str()
                .ok_or("latest does not say its version, so it is not replaced".to_owned())
                .and_then(Version::parse)?;
            if theirs > version {
                eprintln!("latest is {}: it stays", theirs.text);
                return Ok(String::new());
            }
        }
        self.push(&login, "latest", &record)?;
        Ok(String::new())
    }

    /// The same copy into a layout here, which is then held to the record.
    pub fn dry_run(&self) -> Answer {
        self.checked(self.layout)?;
        let dir = tempfile::tempdir().map_err(|error| format!("no directory: {error}"))?;
        let copy = dir.path().join("copy");
        self.skopeo(&[], &format!("oci:{}:{}", copy.display(), self.version))?;
        self.checked(&copy)?;
        Ok(String::new())
    }

    /// The record, once `layout` holds the index it names, under this version,
    /// and every blob below it is what its digest says.
    fn checked(&self, layout: &Path) -> Result<Record, String> {
        let record = recorded(self.digests)?;
        let names = [INDEX, PLATFORMS[0].0, PLATFORMS[1].0];
        if record.len() != names.len() || !names.iter().all(|name| record.contains_key(*name)) {
            return Err("the record is not of an index and its two images".to_owned());
        }
        let blob = |entry: &Value| -> Result<Vec<u8>, String> {
            let digest = entry["digest"].as_str().unwrap_or("none");
            let name = digest.strip_prefix("sha256:").unwrap_or("none");
            let plain = name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit());
            let body = plain.then(|| read(&layout.join("blobs/sha256").join(name)));
            match body.transpose()? {
                Some(body) if sha256(&body) == name => Ok(body),
                _ => Err(format!("{digest} is not in the layout as it was made")),
            }
        };
        let top = parse("index.json", &read(&layout.join("index.json"))?)?;
        let named: Vec<&Value> = top["manifests"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|one| one["annotations"][REF_NOTE] == self.version)
            .collect();
        let [entry] = named[..] else {
            return Err(format!("the layout has no one image {}", self.version));
        };
        let is = |entry: &Value, name: &str| entry["digest"] == format!("sha256:{}", record[name]);
        if !is(entry, INDEX) {
            return Err("the layout's index is not the one recorded".to_owned());
        }
        let index = parse("the index", &blob(entry)?)?;
        let manifests = index["manifests"].as_array().map_or(&[][..], Vec::as_slice);
        if manifests.len() != PLATFORMS.len() {
            return Err("the index does not name two images".to_owned());
        }
        for (one, (platform, _)) in manifests.iter().zip(PLATFORMS) {
            if !is(one, platform) {
                return Err(format!("the index's {platform} is not the one recorded"));
            }
            let manifest = parse(platform, &blob(one)?)?;
            blob(&manifest["config"])?;
            for layer in manifest["layers"].as_array().ok_or("an image's layers")? {
                blob(layer)?;
            }
        }
        Ok(record)
    }

    /// Copies the index to `tag`, and reads it and both manifests back.
    fn push(&self, login: &Login, tag: &str, record: &Record) -> Result<(), String> {
        let auth = login.dir.path().join("auth.json");
        let auth = auth.display().to_string();
        self.skopeo(
            &["--authfile", &auth],
            &format!("docker://{REGISTRY}/{REPOSITORY}:{tag}"),
        )?;
        let start = Instant::now();
        loop {
            let why = match login.manifest(tag) {
                Ok(Some(body)) if sha256(&body) == record[INDEX] => match whole(login, record) {
                    Ok(()) => return Ok(()),
                    Err(why) => why,
                },
                Ok(Some(body)) => format!("{tag} is sha256:{}", sha256(&body)),
                Ok(None) => format!("it does not show {tag}"),
                Err(why) => why,
            };
            if start.elapsed() + self.every > self.within {
                return Err(format!(
                    "{} s after the push, the registry does not have what was built: {why}",
                    self.within.as_secs()
                ));
            }
            thread::sleep(self.every);
        }
    }

    /// It fails rather than change a digest, and copies both platforms.
    fn skopeo(&self, more: &[&str], target: &str) -> Result<(), String> {
        let source = format!("oci:{}:{}", self.layout.display(), self.version);
        let run = |args: &[&str]| -> Result<(), String> {
            let status = Command::new("skopeo")
                .args(args)
                .env_remove(TOKEN)
                .stdout(std::io::stderr())
                .status()
                .map_err(|error| format!("cannot run skopeo: {error}"))?;
            status
                .success()
                .then_some(())
                .ok_or_else(|| format!("skopeo {} failed", args[0]))
        };
        // The runner's version is not ours to pin: the log has it.
        run(&["--version"])?;
        let mut args = vec!["copy", "--all", "--preserve-digests"];
        args.extend(more);
        args.extend([source.as_str(), target]);
        run(&args)
    }
}

/// Whether the registry has the index and both manifests, by their digests.
fn whole(login: &Login, record: &Record) -> Result<(), String> {
    for (name, digest) in record {
        match login.manifest(&format!("sha256:{digest}"))? {
            Some(body) if sha256(&body) == *digest => {}
            Some(_) => return Err(format!("{name} is not what its digest says")),
            None => return Err(format!("it has no {name}, sha256:{digest}")),
        }
    }
    Ok(())
}

/// The environment variable that has the registry's token.
const TOKEN: &str = "REGISTRY_TOKEN";

/// The job's user and the token, in base64.
fn auth() -> Answer {
    let var = |name: &str| {
        std::env::var(name)
            .ok()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("{name} is not set"))
    };
    Ok(STANDARD.encode(format!("{}:{}", var("GITHUB_ACTOR")?, var(TOKEN)?)))
}

/// What `skopeo` and `actions/attest` read it from.
fn auth_file(auth: &str) -> String {
    json!({"auths": {REGISTRY: {"auth": auth}}}).to_string()
}

/// Writes a new file that only this user can read.
fn private(path: &Path, text: &str) -> Result<(), String> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(path)
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .map_err(|error| format!("cannot write {}: {error}", path.display()))
}

/// Who asks the registry. The token is in files of a directory that goes with
/// this, readable by this user only, and never in an argument.
struct Login {
    dir: tempfile::TempDir,
    /// The headers of a question about the image.
    headers: String,
}

impl Login {
    /// As the job, which may push.
    fn new() -> Result<Self, String> {
        let auth = auth()?;
        let login = Self::with(Some(&auth), "pull,push")?;
        login.private("auth.json", &auth_file(&auth))?;
        Ok(login)
    }

    /// As anyone.
    fn none() -> Result<Self, String> {
        Self::with(None, "pull")
    }

    fn with(auth: Option<&str>, what: &str) -> Result<Self, String> {
        let dir = tempfile::tempdir().map_err(|error| format!("no directory: {error}"))?;
        let mut login = Self {
            dir,
            headers: String::new(),
        };
        let mut headers = "Accept: application/json\n".to_owned();
        if let Some(auth) = auth {
            let _ = writeln!(headers, "Authorization: Basic {auth}");
        }
        let headers = login.private("token.headers", &headers)?;
        let url = format!(
            "https://{REGISTRY}/token?service={REGISTRY}&scope=repository:{REPOSITORY}:{what}"
        );
        let body = get(&url, &headers)?.ok_or("the registry has no such place to ask")?;
        let token = parse("the registry's token", &body)?;
        let token = token["token"]
            .as_str()
            .ok_or("the registry gives no token")?;
        login.headers = login.private(
            "headers",
            &format!(
                "Accept: application/vnd.oci.image.index.v1+json\n\
                 Accept: application/vnd.oci.image.manifest.v1+json\n\
                 Authorization: Bearer {token}\n"
            ),
        )?;
        Ok(login)
    }

    /// Writes a file only this user can read; `@<path>`, as curl takes one.
    fn private(&self, name: &str, text: &str) -> Answer {
        let path: PathBuf = self.dir.path().join(name);
        private(&path, text)?;
        Ok(format!("@{}", path.display()))
    }

    /// The manifest under a tag or a digest. `None` is the registry's own 404:
    /// any other answer is an error.
    fn manifest(&self, reference: &str) -> Result<Option<Vec<u8>>, String> {
        let url = format!("https://{REGISTRY}/v2/{REPOSITORY}/manifests/{reference}");
        get(&url, &self.headers)
    }
}
