//! TRU-004 (#538), the container image: the design 8216190440 and the ruling
//! 8216220562. One index of the two images the build tested, its digest known
//! before there is a token; pushed once, read back, and `latest` last. One
//! script plays `curl` and `skopeo` and keeps what the registry holds.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};

const VERSION: &str = "0.2.0";
const NAME: &str = "ghcr.io/shihabshahrier/callgate";
/// What must be in no argument, no log and no file that is left.
const TOKEN: &str = "a-registry-token";
/// The user and that token in base64, without the padding.
const ENCODED: &str = "YWN0b3I6YS1yZWdpc3RyeS10b2tlbg";
/// What the registry gives for it, and what it gives to anyone.
const BEARER: &str = "a-bearer-token";
const ANYONE: &str = "an-open-token";

/// Writes what `docker save` writes: `argv[2]` is the architecture, `argv[3]`
/// what is wrong with it.
const SAVE: &str = r#"
import hashlib, io, json, sys, tarfile
path, arch, fault = sys.argv[1], sys.argv[2], sys.argv[3]
blobs, OCI = {}, "application/vnd.oci.image."
def put(body, kind):
    digest = hashlib.sha256(body).hexdigest(); blobs[digest] = body
    return {"mediaType": OCI + kind, "digest": "sha256:" + digest, "size": len(body)}
def image(arch):
    layers = [("%s layer %d " % (arch, n)).encode() * 500 for n in range(3)]
    ids = ["sha256:" + hashlib.sha256(l).hexdigest() for l in layers]
    if fault == "another layer": ids[1] = "sha256:" + "0" * 64
    more = {"variant": "v8"} if fault == "variant" else {}
    config = json.dumps({"architecture": arch, **more, "os": "linux", "rootfs": {"type": "layers", "diff_ids": ids}}, indent=1).encode()
    kind = "layer.v1.tar" + ("+zstd" if fault == "another form" else "")
    return put(json.dumps({"schemaVersion": 2, "mediaType": OCI + "manifest.v1+json", "config": put(config, "config.v1+json"),
        "layers": [put(l, kind) for l in layers]}).encode(), "manifest.v1+json")
listed = [image("arm64" if fault == "another platform" else arch)]
if fault == "two images": listed.append(image("riscv64"))
if fault == "changed blob":
    key = next(k for k, b in blobs.items() if b" layer 1 " in b); blobs[key] += b"!"
# Still JSON that says the same: only the digest tells.
for what, mark in (("changed config", b'"rootfs"'), ("changed manifest", b'"layers": [')):
    if fault == what:
        key = next(k for k, b in blobs.items() if mark in b); blobs[key] += b" "
if fault == "no blob": del blobs[next(k for k, b in blobs.items() if b" layer 1 " in b)]
with tarfile.open(path, "w") as archive:
    def add(name, body):
        info = tarfile.TarInfo(name); info.size = len(body); archive.addfile(info, io.BytesIO(body))
    for digest, body in blobs.items(): add("blobs/sha256/" + digest, body)
    add("index.json", json.dumps({"schemaVersion": 2, "mediaType": OCI + "index.v1+json", "manifests": listed}).encode())
    add("manifest.json", b"[]")
    add("oci-layout", b'{"imageLayoutVersion": "1.0.0"}')
"#;

/// `tags` is `{tag: digest}` and `blobs` `{digest: body}` of the registry,
/// `public` whether it answers without a token, `status` what a path answers
/// instead, `lie` what `skopeo` does wrong.
const WORLD: &str = r##"#!/usr/bin/env python3
import base64, hashlib, json, os, stat, sys
home, tool, args = os.environ["WORLD"], os.path.basename(sys.argv[0]), sys.argv[1:]
TOKEN, NAME = "a-registry-token", "shihabshahrier/callgate"
state = json.load(open(home + "/state.json"))
open(home + "/arguments", "a").write(tool + " " + " ".join(args) + "\n")
assert TOKEN not in os.environ.values(), "it is given the token"
def private(path):
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600, path
    open(home + "/private", "a").write(path + "\n")
    return open(path).read()
def sha(body): return "sha256:" + hashlib.sha256(body.encode()).hexdigest()
if tool == "curl":
    url = args[-1]
    after = lambda name: args[args.index(name) + 1]
    assert args[0] == "-q" and after("--proto") == "=https" and "-L" not in args, args
    given = [args[i + 1] for i, a in enumerate(args) if a == "-H"]
    held = "".join(private(h[1:]) if h[0] == "@" else h + "\n" for h in given)
    basic = "Basic " + base64.b64encode(("actor:" + TOKEN).encode()).decode()
    assert url.startswith("https://ghcr.io/"), url
    path, code, body = url[len("https://ghcr.io"):], "200", ""
    if path.startswith("/token?"):
        assert f"scope=repository:{NAME}:pull" in path and "service=ghcr.io" in path, path
        if basic in held: body = '{"token": "a-bearer-token"}'
        elif "Authorization" not in held and state["public"]: body = '{"token": "an-open-token"}'
        else: code, body = "403", '{"errors": [{"code": "DENIED"}]}'
    else:
        what = path[len(f"/v2/{NAME}/manifests/"):]
        assert "Bearer a-bearer-token" in held or "Bearer an-open-token" in held, held
        for kind in ("index", "manifest"): assert f"application/vnd.oci.image.{kind}.v1+json" in held, held
        log = "read " if "Bearer an-open-token" in held else "ask "
        open(home + "/log", "a").write(log + what + "\n")
        body = state["blobs"].get(state["tags"].get(what, what))
        if state.pop("late", None):
            body = None
            json.dump(state, open(home + "/state.json", "w"))
        if body is None: code, body = "404", '{"errors": [{"code": "MANIFEST_UNKNOWN"}]}'
    code = state["status"].get(path.split("?")[0], code)
    open(after("-o"), "w").write(body)
    print(code, end="")
elif args == ["--version"]:
    print("skopeo version 1.13.3")
else:
    assert tool == "skopeo" and args[0] == "copy", args
    assert "--all" in args and "--preserve-digests" in args, args
    source, target = args[-2:]
    _, layout, ref = source.split(":")
    blob = lambda digest: open(f"{layout}/blobs/sha256/{digest[7:]}", "rb").read()
    entry = next(m for m in json.load(open(layout + "/index.json"))["manifests"]
                 if m["annotations"]["org.opencontainers.image.ref.name"] == ref)
    index = blob(entry["digest"]).decode()
    lie = state["lie"]
    if lie == "another index": index += " "
    manifests = {m["digest"]: blob(m["digest"]).decode() for m in json.loads(index)["manifests"]}
    if lie == "lacks a manifest": manifests.popitem()
    if lie == "another manifest": manifests[list(manifests)[0]] += " "
    if target.startswith("docker://"):
        auth = json.loads(private(args[args.index("--authfile") + 1]))
        assert base64.b64decode(auth["auths"]["ghcr.io"]["auth"]).decode() == "actor:" + TOKEN
        name, tag = target[len("docker://ghcr.io/"):].split(":")
        assert name == NAME
        open(home + "/log", "a").write("push " + tag + "\n")
        if lie == "refused": sys.exit("denied: permission_denied: write_package")
        if lie != "nothing":
            state["tags"][tag] = sha(index); state["blobs"][sha(index)] = index
            state["blobs"].update(manifests)
            if lie == "late": state["late"] = True
        json.dump(state, open(home + "/state.json", "w"))
    else:
        import shutil
        kind, out, ref = target.split(":")
        assert kind == "oci" and "--authfile" not in args, args
        open(home + "/log", "a").write("copy\n")
        shutil.copytree(layout, out, dirs_exist_ok=True)
        if lie == "another index":
            name = sha(index)
            open(f"{out}/blobs/sha256/{name[7:]}", "w").write(index)
            listed = json.load(open(out + "/index.json"))
            listed["manifests"][0].update(digest=name, size=len(index))
            json.dump(listed, open(out + "/index.json", "w"))
        if lie == "lacks a manifest":
            os.remove(f"{out}/blobs/sha256/" + json.loads(index)["manifests"][1]["digest"][7:])
"##;

fn text(path: &Path) -> &str {
    path.to_str().expect("text")
}

fn said(output: &Output) -> String {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    text(&output.stdout) + &text(&output.stderr)
}

fn python(script: &str, args: &[&str]) -> String {
    let output = Command::new("python3")
        .args(["-I", "-c", script])
        .args(args)
        .output()
        .expect("python3");
    assert!(output.status.success(), "{}", said(&output));
    String::from_utf8(output.stdout).expect("text")
}

struct World {
    dir: tempfile::TempDir,
    version: &'static str,
}

impl World {
    /// The two archives of a build, and a registry that holds nothing.
    fn new() -> Self {
        Self::of(VERSION)
    }

    fn of(version: &'static str) -> Self {
        let dir = tempfile::tempdir().expect("a directory");
        let world = Self { dir, version };
        for name in ["commands", "built", "tmp"] {
            fs::create_dir(world.at(name)).expect("create");
        }
        for tool in ["curl", "skopeo"] {
            let path = world.at("commands").join(tool);
            fs::write(&path, WORLD).expect("write");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        world.set(&json!({"tags": {}, "blobs": {}, "public": true, "status": {}, "lie": ""}));
        for arch in ["amd64", "arm64"] {
            world.save(arch, "");
        }
        world
    }

    /// With the index made of them.
    fn made(version: &'static str) -> Self {
        let world = Self::of(version);
        let output = world.make();
        assert_eq!(output.status.code(), Some(0), "{}", said(&output));
        fs::write(world.at("record"), &output.stdout).expect("write");
        world
    }

    fn at(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// An archive of the build, and its job's record of both.
    fn save(&self, arch: &str, fault: &str) {
        let path = self
            .at("built")
            .join(format!("callgate-linux-{arch}.oci.tar"));
        python(SAVE, &[text(&path), arch, fault]);
        let mut all: Vec<PathBuf> = fs::read_dir(self.at("built"))
            .expect("read")
            .map(|entry| entry.expect("an entry").path())
            .collect();
        all.sort();
        let mut args = vec!["digests"];
        args.extend(all.iter().map(|path| text(path)));
        let output = self.run(&args);
        assert_eq!(output.status.code(), Some(0), "{}", said(&output));
        fs::write(self.at("recorded"), output.stdout).expect("write");
    }

    fn run(&self, args: &[&str]) -> Output {
        let path = std::env::var("PATH").expect("PATH");
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .arg("release")
            .args(args)
            .env("PATH", format!("{}:{path}", self.at("commands").display()))
            .env("WORLD", self.dir.path())
            .env("TMPDIR", self.at("tmp"))
            .env("GITHUB_ACTOR", "actor")
            .env("REGISTRY_TOKEN", TOKEN)
            .output()
            .expect("run xtask")
    }

    fn make(&self) -> Output {
        let _ = fs::remove_dir_all(self.at("layout"));
        self.make_there()
    }

    /// With the output as it is.
    fn make_there(&self) -> Output {
        let (built, recorded, out) = (self.at("built"), self.at("recorded"), self.at("layout"));
        let mut args = vec!["image", "make", "--version", self.version];
        args.extend(["--built", text(&built), "--digests", text(&recorded)]);
        args.extend(["--out", text(&out)]);
        self.run(&args)
    }

    /// `publish`, `finish` or `dry-run` of the index that was made.
    fn image(&self, verb: &str) -> Output {
        let (layout, record) = (self.at("layout"), self.at("record"));
        let mut args = vec!["image", verb, "--version", self.version];
        args.extend(["--layout", text(&layout), "--digests", text(&record)]);
        if verb != "dry-run" {
            args.extend(["--seconds", "2", "--every", "1"]);
        }
        let output = self.run(&args);
        // Whatever happened, the token is nowhere.
        for form in [TOKEN, ENCODED, BEARER, ANYONE] {
            assert!(!said(&output).contains(form), "{}", said(&output));
        }
        for line in self.lines("arguments") {
            assert!(!line.contains(TOKEN), "{line}");
            assert!(!line.contains(ENCODED), "{line}");
            assert!(
                !line.contains("creds") && !line.contains("Bearer"),
                "{line}"
            );
        }
        for path in self.lines("private") {
            assert!(!Path::new(&path).exists(), "{path} is left");
        }
        assert_eq!(fs::read_dir(self.at("tmp")).expect("read").count(), 0);
        output
    }

    fn state(&self) -> Value {
        serde_json::from_slice(&fs::read(self.at("state.json")).expect("read")).expect("JSON")
    }

    fn set(&self, state: &Value) {
        fs::write(self.at("state.json"), state.to_string()).expect("write");
    }

    fn with(&self, key: &str, value: Value) {
        let mut state = self.state();
        state[key] = value;
        self.set(&state);
    }

    fn lines(&self, name: &str) -> Vec<String> {
        fs::read_to_string(self.at(name))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn pushed(&self) -> Vec<String> {
        let mut all = self.lines("log");
        all.retain(|line| line.starts_with("push "));
        all
    }

    /// The recorded digest of `index`, `linux/amd64` or `linux/arm64`.
    fn digest(&self, name: &str) -> String {
        let end = format!("  {name}");
        let lines = self.lines("record");
        let line = lines.iter().find(|line| line.ends_with(&end));
        let digest = line.unwrap_or_else(|| panic!("{name} in {lines:?}"));
        format!("sha256:{}", &digest[..64])
    }

    fn blob(&self, digest: &str) -> Vec<u8> {
        let name = digest.strip_prefix("sha256:").expect("sha256");
        fs::read(self.at("layout/blobs/sha256").join(name)).expect("a blob")
    }
}

// ---- the index ------------------------------------------------------------------------------

/// The configs stay byte for byte, so the image ID and the layers' own digests
/// are those of the images that were smoke-tested.
#[test]
fn tru_004_the_index_is_of_the_two_images_that_were_tested() {
    let world = World::made(VERSION);
    let index: Value = serde_json::from_slice(&world.blob(&world.digest("index"))).expect("JSON");
    assert_eq!(
        index["mediaType"],
        "application/vnd.oci.image.index.v1+json"
    );
    let note = |name: &str| &index["annotations"][format!("org.opencontainers.image.{name}")];
    assert_eq!(note("version"), VERSION);
    assert_eq!(note("source"), "https://github.com/shihabshahrier/callgate");
    let manifests = index["manifests"].as_array().expect("manifests");
    assert_eq!(manifests.len(), 2);
    for (one, arch) in manifests.iter().zip(["amd64", "arm64"]) {
        assert_eq!(
            one["platform"],
            json!({"os": "linux", "architecture": arch})
        );
        assert_eq!(one["digest"], world.digest(&format!("linux/{arch}")));
        let body = world.blob(one["digest"].as_str().expect("text"));
        assert_eq!(one["size"], body.len());
        // The image ID, the config and each layer, against the archive's.
        let archive = world
            .at("built")
            .join(format!("callgate-linux-{arch}.oci.tar"));
        python(
            r#"
import gzip, hashlib, json, sys, tarfile
archive = tarfile.open(sys.argv[1]); layout = sys.argv[2]
sha = lambda body: "sha256:" + hashlib.sha256(body).hexdigest()
there = lambda digest: archive.extractfile("blobs/sha256/" + digest[7:]).read()
here = lambda digest: open(layout + "/blobs/sha256/" + digest[7:], "rb").read()
was = json.loads(there(json.loads(archive.extractfile("index.json").read())["manifests"][0]["digest"]))
now = json.loads(here(sys.argv[3]))
assert now["config"] == was["config"], (now["config"], was["config"])
assert here(now["config"]["digest"]) == there(was["config"]["digest"])
assert len(now["layers"]) == len(was["layers"]) == 3
for new, old in zip(now["layers"], was["layers"]):
    assert new["mediaType"] == "application/vnd.oci.image.layer.v1.tar+gzip", new
    body = here(new["digest"])
    assert sha(body) == new["digest"] and len(body) == new["size"] < old["size"], new
    assert gzip.decompress(body) == there(old["digest"])
    assert body[4:8] == bytes(4), "it says when it was made"
"#,
            &[
                text(&archive),
                text(&world.at("layout")),
                one["digest"].as_str().expect("text"),
            ],
        );
    }
    // Nothing else is in the layout, and the same images make the same index.
    let blobs = fs::read_dir(world.at("layout/blobs/sha256")).expect("read");
    assert_eq!(blobs.count(), 1 + 2 * (1 + 1 + 3));
    let again = world.make();
    assert_eq!(again.stdout, fs::read(world.at("record")).expect("read"));
}

/// A layout that is there is somebody's, and stays as it is.
#[test]
fn tru_004_an_index_is_not_made_over_another() {
    let world = World::made(VERSION);
    let index = fs::read(world.at("layout/index.json")).expect("read");
    let output = world.make_there();
    assert_eq!(output.status.code(), Some(1), "{}", said(&output));
    assert_eq!(
        fs::read(world.at("layout/index.json")).expect("read"),
        index
    );
}

/// A reader picks an image by its platform, so the index says all of it.
#[test]
fn tru_004_the_index_says_the_variant_a_config_has() {
    let world = World::new();
    world.save("arm64", "variant");
    let output = world.make();
    assert_eq!(output.status.code(), Some(0), "{}", said(&output));
    fs::write(world.at("record"), &output.stdout).expect("write");
    let index: Value = serde_json::from_slice(&world.blob(&world.digest("index"))).expect("JSON");
    let platform = |at: usize| index["manifests"][at]["platform"].clone();
    assert_eq!(platform(0), json!({"os": "linux", "architecture": "amd64"}));
    let expected = json!({"os": "linux", "architecture": "arm64", "variant": "v8"});
    assert_eq!(platform(1), expected);
}

#[test]
fn tru_004_no_index_is_made_of_images_that_are_not_the_builds() {
    let refused = |world: &World, what: &str| {
        let output = world.make();
        assert_eq!(output.status.code(), Some(1), "{what}: {}", said(&output));
        assert!(output.stdout.is_empty(), "{what}");
        assert!(!world.at("layout").exists(), "{what}: a layout is left");
    };
    for fault in [
        "another layer",
        "another form",
        "another platform",
        "two images",
        "changed blob",
        "changed config",
        "changed manifest",
        "no blob",
    ] {
        let world = World::new();
        world.save("amd64", fault);
        refused(&world, fault);
    }
    let world = World::new();
    let name = "callgate-linux-arm64.oci.tar";
    let recorded = fs::read_to_string(world.at("recorded")).expect("read");
    let archive = world.at("built").join(name);
    let whole = fs::read(&archive).expect("read");
    fs::write(&archive, [&whole[..], &[0; 512]].concat()).expect("write");
    refused(&world, "it is not what its job recorded");
    fs::write(&archive, &whole).expect("write");
    let without: String = recorded
        .lines()
        .filter(|line| !line.ends_with(name))
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(world.at("recorded"), without).expect("write");
    refused(&world, "no job recorded it");
    fs::write(world.at("recorded"), &recorded).expect("write");
    fs::remove_file(&archive).expect("remove");
    refused(&world, "one platform");
}

// ---- the push -------------------------------------------------------------------------------

#[test]
fn tru_004_the_image_is_pushed_once_and_a_second_run_skips_it() {
    let world = World::made(VERSION);
    let output = world.image("publish");
    assert_eq!(output.status.code(), Some(0), "{}", said(&output));
    // What the next step signs: the digest, and never a tag.
    let expected = format!("name={NAME}\ndigest={}\n", world.digest("index"));
    assert_eq!(String::from_utf8_lossy(&output.stdout), expected);
    assert_eq!(world.pushed(), [format!("push {VERSION}")]);
    assert_eq!(
        world.state()["tags"],
        json!({ VERSION: world.digest("index") })
    );
    assert!(said(&output).contains("skopeo version 1.13.3"));
    // Each of the three was read back.
    let log = world.lines("log");
    let after = log.iter().skip_while(|line| !line.starts_with("push "));
    let after: Vec<&String> = after.collect();
    assert!(after.contains(&&format!("ask {VERSION}")), "{log:?}");
    for arch in ["amd64", "arm64"] {
        let digest = world.digest(&format!("linux/{arch}"));
        assert!(after.contains(&&format!("ask {digest}")), "{log:?}");
    }
    let output = world.image("publish");
    assert_eq!(output.status.code(), Some(0), "{}", said(&output));
    assert_eq!(String::from_utf8_lossy(&output.stdout), expected);
    assert_eq!(world.pushed().len(), 1, "it was pushed again");
}

/// A tag can be overwritten, so this look is what keeps "never overwrite".
#[test]
fn tru_004_another_image_under_the_versions_tag_stops_the_release() {
    let world = World::made(VERSION);
    let other = format!("sha256:{}", "0".repeat(64));
    world.with("tags", json!({ VERSION: other }));
    world.with("blobs", json!({ other.as_str(): "{}" }));
    let before = world.state();
    let output = world.image("publish");
    assert_eq!(output.status.code(), Some(1), "{}", said(&output));
    assert_eq!(world.pushed(), Vec::<String>::new());
    assert_eq!(world.state(), before);
}

/// Only a 404 is "nothing there": GitHub answers 403 for a package that is not
/// there to who may not see it.
#[test]
fn tru_004_a_registry_that_does_not_answer_gets_no_image() {
    let tag = format!("/v2/shihabshahrier/callgate/manifests/{VERSION}");
    for path in ["/token", &tag] {
        for status in ["500", "403", "401", "301", "000"] {
            let world = World::made(VERSION);
            world.with("status", json!({ path: status }));
            let output = world.image("publish");
            assert_eq!(output.status.code(), Some(1), "{path} {status}");
            assert_eq!(world.pushed(), Vec::<String>::new(), "{path} {status}");
        }
    }
    let world = World::made(VERSION);
    world.with("status", json!({ "/token": "404" }));
    assert_eq!(world.image("publish").status.code(), Some(1));
    assert_eq!(world.pushed(), Vec::<String>::new());
}

/// Addition 2: `skopeo` is the runner's, so what it says is not believed.
#[test]
fn tru_004_what_the_push_left_is_read_back_and_compared() {
    for lie in [
        "another index",
        "lacks a manifest",
        "another manifest",
        "nothing",
        "refused",
    ] {
        let world = World::made(VERSION);
        world.with("lie", json!(lie));
        let output = world.image("publish");
        assert_eq!(output.status.code(), Some(1), "{lie}: {}", said(&output));
        assert!(output.stdout.is_empty(), "{lie}: it says what to sign");
        assert_eq!(world.pushed(), [format!("push {VERSION}")], "{lie}");
    }
}

/// A registry may take a while to show a push: it is asked again.
#[test]
fn tru_004_a_push_that_shows_late_is_waited_for() {
    let world = World::made(VERSION);
    world.with("lie", json!("late"));
    let output = world.image("publish");
    assert_eq!(output.status.code(), Some(0), "{}", said(&output));
    assert_eq!(world.pushed(), [format!("push {VERSION}")]);
    let log = world.lines("log");
    let asked = log.iter().filter(|line| **line == format!("ask {VERSION}"));
    assert_eq!(
        asked.count(),
        3,
        "before the push, and twice after: {log:?}"
    );
}

/// The layout goes from one job to another: each blob is held to the record.
#[test]
fn tru_004_a_layout_that_is_not_the_recorded_one_is_not_pushed() {
    for verb in ["publish", "finish", "dry-run"] {
        let count = 1 + 2 * (1 + 1 + 3);
        for at in 0..count {
            let world = World::made(VERSION);
            let mut blobs: Vec<PathBuf> = fs::read_dir(world.at("layout/blobs/sha256"))
                .expect("read")
                .map(|entry| entry.expect("an entry").path())
                .collect();
            blobs.sort();
            let mut body = fs::read(&blobs[at]).expect("read");
            body.push(b' ');
            fs::write(&blobs[at], body).expect("write");
            let output = world.image(verb);
            assert_eq!(output.status.code(), Some(1), "{verb}: blob {at}");
            assert_eq!(world.lines("log"), Vec::<String>::new(), "{verb}: {at}");
        }
        // A whole layout, of another build.
        let world = World::made(VERSION);
        let record = fs::read_to_string(world.at("record")).expect("read");
        for name in ["index", "linux/amd64", "linux/arm64"] {
            let old = world.digest(name);
            let changed = record.replace(&old[7..], &"0".repeat(64));
            fs::write(world.at("record"), changed).expect("write");
            assert_eq!(world.image(verb).status.code(), Some(1), "{verb}: {name}");
            fs::write(world.at("record"), &record).expect("write");
        }
        assert_eq!(world.lines("log"), Vec::<String>::new(), "{verb}");
    }
}

// ---- after the signature --------------------------------------------------------------------

/// Addition 3: a release never names an image that nobody can pull.
#[test]
fn tru_004_latest_moves_once_the_image_can_be_read_without_a_token() {
    let world = World::made(VERSION);
    assert_eq!(world.image("publish").status.code(), Some(0));
    world.with("public", json!(false));
    let output = world.image("finish");
    assert_eq!(output.status.code(), Some(1), "{}", said(&output));
    let what = said(&output);
    assert!(
        what.contains("public") && what.contains("Re-run failed jobs"),
        "{what}"
    );
    assert_eq!(world.pushed().len(), 1, "latest moved");

    world.with("public", json!(true));
    let output = world.image("finish");
    assert_eq!(output.status.code(), Some(0), "{}", said(&output));
    assert_eq!(world.pushed()[1..], ["push latest"]);
    assert_eq!(world.state()["tags"]["latest"], world.digest("index"));
    let log = world.lines("log");
    let place = |line: String| log.iter().position(|one| *one == line);
    for name in ["index", "linux/amd64", "linux/arm64"] {
        let read = place(format!("read {}", world.digest(name)));
        assert!(
            read.is_some() && read < place("push latest".to_owned()),
            "{log:?}"
        );
    }
    // Again: it is there.
    let output = world.image("finish");
    assert_eq!(output.status.code(), Some(0), "{}", said(&output));
    assert_eq!(world.pushed().len(), 2);
}

/// The first release may be a candidate, and its package new and private.
#[test]
fn tru_004_a_pre_release_that_nobody_can_pull_stops_too() {
    let world = World::made("0.2.0-rc.1");
    assert_eq!(world.image("publish").status.code(), Some(0));
    world.with("public", json!(false));
    let output = world.image("finish");
    assert_eq!(output.status.code(), Some(1), "{}", said(&output));
    assert!(
        said(&output).contains("makes it public"),
        "{}",
        said(&output)
    );
}

/// What `latest` is cannot be known, so nothing is pushed over it.
#[test]
fn tru_004_a_latest_that_cannot_be_read_is_not_replaced() {
    let world = World::made(VERSION);
    assert_eq!(world.image("publish").status.code(), Some(0));
    for status in ["500", "403"] {
        let path = "/v2/shihabshahrier/callgate/manifests/latest";
        world.with("status", json!({ path: status }));
        let output = world.image("finish");
        assert_eq!(output.status.code(), Some(1), "{status}: {}", said(&output));
        assert_eq!(world.pushed().len(), 1, "{status}");
    }
}

/// `latest` is never a pre-release, and never goes back: a release that stopped
/// may be finished after a later one.
#[test]
fn tru_004_latest_is_the_highest_release() {
    let world = World::made("0.2.0-rc.1");
    assert_eq!(world.image("publish").status.code(), Some(0));
    assert_eq!(world.image("finish").status.code(), Some(0));
    assert_eq!(world.pushed(), ["push 0.2.0-rc.1"]);

    let latest = |body: String, moves: bool, code: i32| {
        let world = World::made(VERSION);
        assert_eq!(world.image("publish").status.code(), Some(0));
        let mut state = world.state();
        state["tags"]["latest"] = json!("x");
        state["blobs"]["x"] = json!(body);
        world.set(&state);
        let output = world.image("finish");
        assert_eq!(
            output.status.code(),
            Some(code),
            "{body}: {}",
            said(&output)
        );
        assert_eq!(world.pushed().len(), if moves { 2 } else { 1 }, "{body}");
    };
    let of = |version: &str| {
        json!({"annotations": {"org.opencontainers.image.version": version}}).to_string()
    };
    latest(of("0.1.9"), true, 0);
    latest(of("0.10.0"), false, 0);
    // Another image that says this version: the version's own tag was read
    // back as this one, so `latest` is put right.
    latest(of(VERSION), true, 0);
    // What it is cannot be known, so it is not replaced.
    for body in [of("x"), "{}".to_owned(), "{".to_owned()] {
        latest(body, false, 1);
    }
}

#[test]
fn tru_004_latest_is_read_back_too() {
    for lie in ["another index", "nothing", "refused"] {
        let world = World::made(VERSION);
        assert_eq!(world.image("publish").status.code(), Some(0));
        world.with("lie", json!(lie));
        assert_eq!(world.image("finish").status.code(), Some(1), "{lie}");
    }
}

/// `actions/attest` reads the token from `.docker/config.json` in its home. It
/// gets a home of its own, and the file is there for that step only.
#[test]
fn tru_004_the_signing_actions_login_is_a_file_only_its_user_reads() {
    let world = World::new();
    let file = world.at("signing/.docker/config.json");
    let output = world.run(&["image", "login", "--out", text(&file)]);
    assert_eq!(output.status.code(), Some(0), "{}", said(&output));
    assert_eq!(said(&output), "");
    let mode = fs::metadata(&file).expect("the file").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let held: Value = serde_json::from_slice(&fs::read(&file).expect("read")).expect("JSON");
    // `actor:` and the token, in base64.
    let auth = "YWN0b3I6YS1yZWdpc3RyeS10b2tlbg==";
    assert_eq!(held, json!({"auths": {"ghcr.io": {"auth": auth}}}));
    // One that is there is somebody else's.
    let output = world.run(&["image", "login", "--out", text(&file)]);
    assert_eq!(output.status.code(), Some(1));
}

/// The summary's line answers whatever happened, as its other lines do.
#[test]
fn tru_004_the_summary_says_whether_the_image_is_there() {
    let world = World::made(VERSION);
    let says = |now: &str| {
        let record = world.at("record");
        let args = ["image", "status", "--version", VERSION, "--digests"];
        let output = world.run(&[&args[..], &[text(&record)]].concat());
        assert_eq!(output.status.code(), Some(0), "{}", said(&output));
        let line = String::from_utf8(output.stdout).expect("text");
        assert!(line.starts_with("| container registry | `"), "{line}");
        assert!(line.trim_end().ends_with(&format!("| {now} |")), "{line}");
        assert_eq!(line.lines().count(), 1, "{line}");
        line
    };
    says("**not published**");
    assert_eq!(world.image("publish").status.code(), Some(0));
    let line = says("published");
    assert!(line.contains(&format!("`{NAME}@{}`", world.digest("index"))));
    world.with("public", json!(false));
    says("**not known**: it cannot be read without a token");
    world.with("public", json!(true));
    let mut state = world.state();
    state["tags"][VERSION] = json!("x");
    state["blobs"]["x"] = json!("{}");
    world.set(&state);
    says("**another image** is there");
    fs::write(world.at("record"), "").expect("write");
    says("**not known**: this run made no image");
}

// ---- the dry run ----------------------------------------------------------------------------

#[test]
fn tru_004_the_images_dry_run_copies_it_here_and_reaches_no_registry() {
    let world = World::made(VERSION);
    let output = world.image("dry-run");
    assert_eq!(output.status.code(), Some(0), "{}", said(&output));
    assert_eq!(world.lines("log"), ["copy"]);
    for line in world.lines("arguments") {
        assert!(
            !line.contains("docker://") && !line.contains("https:"),
            "{line}"
        );
    }
    assert_eq!(world.lines("private"), Vec::<String>::new());
    for lie in ["another index", "lacks a manifest"] {
        let world = World::made(VERSION);
        world.with("lie", json!(lie));
        assert_eq!(world.image("dry-run").status.code(), Some(1), "{lie}");
    }
}
