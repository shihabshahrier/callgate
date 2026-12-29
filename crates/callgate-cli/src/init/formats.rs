//! A client file read in its format, and the edits of its servers (CON-002,
//! #17): the imported entries out and one callgate entry in, and for
//! `--undo` the reverse. Each edit is a splice by span
//! ([`callgate::client_files`]), so every byte outside the entries stays.
//! Before anything is written, the edited text is parsed again and must
//! read as exactly what the edit means: the servers part holds what `init`
//! means to leave, and everything else reads equal to what it was
//! (8109468138, point 1; 8151063400, point 1).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

use callgate::client_files::yaml::{self, MAX_DEPTH, YAML_SERVERS, YamlFile, YamlShape};
use callgate::client_files::{self, JsonSection, TOML_SERVERS, TomlEntry, TomlShape};
use serde_json::{Map, Value};
use toml::de::{DeTable, DeValue};

use super::paths::Format;
use super::{
    Failure, hex_sha256, parse_json_as, refuse_byte_order_mark, section_hash, toml_string, value_at,
};

/// The key of the entry `init` puts in a client file.
pub(super) const ENTRY: &str = "callgate";

/// A client file, read and parsed.
pub(super) struct Loaded {
    pub(super) text: String,
    /// The text as JSON: JSONC's comments and trailing commas blanked to
    /// spaces, so offsets are the text's. The text itself otherwise.
    pub(super) blanked: String,
    /// Its values as JSON, for reading entries (TOML's converted).
    pub(super) json: Value,
    /// TOML only: where its server entries are.
    pub(super) entries: Vec<TomlEntry>,
    /// goose's YAML only: its entries, and the hash of the rest.
    pub(super) yaml: Option<YamlFile>,
}

/// `bytes`, the file at `path`, read as `format`. A file that is not
/// strictly that format, or whose servers are written in a shape the
/// scanner does not cover, is `invalid_client_file`; the message names a
/// line and column, never a value.
pub(super) fn load(path: &Path, format: Format, bytes: &[u8]) -> Result<Loaded, Failure> {
    let shown = path.display();
    let utf8 = || {
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| Failure::client_file(format!("{shown} is not UTF-8")))
    };
    match format {
        Format::Json => {
            let json = parse_json_as(path, bytes, "JSON")?;
            let text = utf8()?;
            Ok(Loaded {
                blanked: text.clone(),
                text,
                json,
                entries: Vec::new(),
                yaml: None,
            })
        }
        Format::Jsonc => {
            let text = utf8()?;
            let blanked = client_files::blank_jsonc(&text).ok_or_else(|| {
                Failure::client_file(format!(
                    "{shown} is not valid JSONC: a `/*` comment does not end"
                ))
            })?;
            let json = parse_json_as(path, blanked.as_bytes(), "JSONC")?;
            Ok(Loaded {
                text,
                blanked,
                json,
                entries: Vec::new(),
                yaml: None,
            })
        }
        Format::Toml => {
            refuse_byte_order_mark(path, bytes, "TOML")?;
            let text = utf8()?;
            let root = DeTable::parse(&text).map_err(|error| {
                let (line, column) = error
                    .span()
                    .map_or((1, 1), |span| line_and_column(&text, span.start));
                Failure::client_file(format!(
                    "{shown} is not valid TOML (line {line}, column {column})"
                ))
            })?;
            let json = table_json(root.get_ref());
            let entries = client_files::toml_entries(&text).map_err(|shape| {
                Failure::client_file(match shape {
                    TomlShape::NotToml => format!("{shown} is not valid TOML"),
                    TomlShape::NotTables => format!(
                        "{shown} writes `{TOML_SERVERS}` or a server in it as an inline table or \
                         as dotted keys; callgate init reads servers only as \
                         `[{TOML_SERVERS}.<name>]` tables, so write them so and run it again"
                    ),
                    TomlShape::ArrayOfTables => format!(
                        "{shown} writes `{TOML_SERVERS}` or a server in it as an array of tables \
                         (`[[…]]`), which is not a server entry callgate init can read"
                    ),
                })
            })?;
            drop(root);
            Ok(Loaded {
                blanked: text.clone(),
                text,
                json,
                entries,
                yaml: None,
            })
        }
        Format::Yaml => {
            refuse_byte_order_mark(path, bytes, "YAML")?;
            let text = utf8()?;
            let file = yaml::yaml_file(&text)
                .map_err(|shape| Failure::client_file(yaml_shape(path, &shape)))?;
            // The servers, as JSON, for reading them by the shared rules.
            let servers: Map<String, Value> = file
                .entries
                .iter()
                .map(|entry| (entry.name.clone(), entry.value.clone()))
                .collect();
            let json = serde_json::json!({ YAML_SERVERS: servers });
            Ok(Loaded {
                blanked: text.clone(),
                text,
                json,
                entries: Vec::new(),
                yaml: Some(file),
            })
        }
    }
}

/// Why goose's file at `path` cannot be read, or edited by its spans, in
/// words that name a line or a server, never a value.
pub(super) fn yaml_shape(path: &Path, shape: &YamlShape) -> String {
    let shown = path.display();
    match shape {
        YamlShape::NotYaml { line, column } => {
            format!("{shown} is not valid YAML (line {line}, column {column})")
        }
        YamlShape::Documents => format!(
            "{shown} holds more than one YAML document (`---`); goose reads one, and callgate \
             init does not edit such a file"
        ),
        YamlShape::RootNotMapping => {
            format!("{shown} is not a YAML mapping of settings at its top level")
        }
        YamlShape::ServersNotMapping => format!(
            "{shown}: `{YAML_SERVERS}` is not a mapping of servers, so callgate init cannot read \
             its servers; fix it or remove it"
        ),
        YamlShape::FlowServers => format!(
            "{shown} writes `{YAML_SERVERS}` in flow style (`{{…}}`); callgate init edits \
             servers only written as a block mapping, one entry under each id, so write them so \
             and run it again"
        ),
        YamlShape::Anchor => format!(
            "{shown} puts a YAML anchor (`&`) on or inside `{YAML_SERVERS}`, which callgate init \
             does not edit; remove it and run it again"
        ),
        YamlShape::Alias { line } => format!(
            "{shown} uses a YAML alias (`*`, line {line}), and callgate init does not edit a file \
             that uses YAML aliases; its servers can be moved into callgate.toml by hand"
        ),
        YamlShape::Tag => format!(
            "{shown} puts a YAML tag (`!`) on or inside `{YAML_SERVERS}`, which callgate init \
             does not edit; remove it and run it again"
        ),
        YamlShape::NotBlockEntry(name) => format!(
            "{shown}: server `{name}` is not written as a block mapping (one field on each \
             line); callgate init edits only those, so write it so and run it again"
        ),
        YamlShape::ComplexKey => format!(
            "{shown} has a key that is a list or a mapping, which callgate init does not read"
        ),
        YamlShape::KeyNotText => format!(
            "{shown} has a key under `{YAML_SERVERS}` that is not text (null, a boolean or a \
             number), which goose does not read as a server's or a field's name; quote it or \
             remove it"
        ),
        YamlShape::RepeatedKey { line } => format!(
            "{shown} gives a key twice in one mapping (line {line}); a YAML reader may keep \
             either one, so callgate init does not read the file"
        ),
        YamlShape::TooDeep => format!(
            "{shown} nests lists and mappings deeper than {MAX_DEPTH} levels, which callgate \
             init does not read"
        ),
        YamlShape::Lines(name) => format!(
            "{shown}: the lines of server `{name}` cannot be told apart from what is around it \
             (each entry's key starts its line, all at one indentation; each line of an entry \
             is indented deeper than its key; and each line ends with a line feed or CR LF, \
             never a carriage return alone, which YAML reads as a line break), so callgate init \
             left the file as it is; fix the indentation or the line endings and run it again"
        ),
        YamlShape::LineBreak { line, mark } => format!(
            "{shown} holds U+{:04X} on line {line}, which goose's YAML reader takes as a line \
             break and callgate init's does not, so the two would not agree where a line, a \
             comment or a server ends; callgate init left the file as it is; replace it with a \
             line feed or a space and run it again",
            u32::from(*mark)
        ),
    }
}

/// The line and column of byte `at` of `text`, from 1.
fn line_and_column(text: &str, at: usize) -> (usize, usize) {
    let before = &text[..text.floor_char_boundary(at.min(text.len()))];
    let line = before.matches('\n').count() + 1;
    let column = before
        .rsplit('\n')
        .next()
        .map_or(0, |last| last.chars().count())
        + 1;
    (line, column)
}

/// A TOML table as JSON, to read entries with the shared rules: strings,
/// booleans, arrays and tables as they are; numbers where JSON has them;
/// dates and times, and numbers JSON cannot hold, as their text.
fn table_json(table: &DeTable<'_>) -> Value {
    Value::Object(
        table
            .iter()
            .map(|(key, value)| (key.get_ref().to_string(), toml_json(value.get_ref())))
            .collect(),
    )
}

fn toml_json(value: &DeValue<'_>) -> Value {
    match value {
        DeValue::String(text) => Value::String(text.to_string()),
        DeValue::Boolean(flag) => Value::Bool(*flag),
        DeValue::Integer(integer) => i64::from_str_radix(integer.as_str(), integer.radix())
            .map_or_else(|_| Value::String(integer.to_string()), Value::from),
        DeValue::Float(float) => float
            .as_str()
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map_or_else(|| Value::String(float.to_string()), Value::Number),
        DeValue::Datetime(datetime) => Value::String(datetime.to_string()),
        DeValue::Array(items) => {
            Value::Array(items.iter().map(|item| toml_json(item.get_ref())).collect())
        }
        DeValue::Table(table) => table_json(table),
    }
}

/// The canonical text of a TOML value: tables with their keys in order,
/// every scalar as its kind and its written form. Two values read equal
/// exactly when their canonical texts are equal.
fn canonical(value: &DeValue<'_>, out: &mut String) {
    match value {
        DeValue::String(text) => {
            out.push('s');
            out.push_str(&Value::String(text.to_string()).to_string());
        }
        // An integer by its value, whatever its base (`0x10` is `16`).
        DeValue::Integer(integer) => {
            match i128::from_str_radix(integer.as_str(), integer.radix()) {
                Ok(value) => {
                    let _ = write!(out, "i{value}");
                }
                Err(_) => {
                    let _ = write!(out, "i{}:{}", integer.radix(), integer.as_str());
                }
            }
        }
        DeValue::Float(float) => {
            let _ = write!(out, "f{}", float.as_str());
        }
        DeValue::Boolean(flag) => out.push(if *flag { 'T' } else { 'F' }),
        DeValue::Datetime(datetime) => {
            let _ = write!(out, "d{datetime}");
        }
        DeValue::Array(items) => {
            out.push('[');
            for (n, item) in items.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                canonical(item.get_ref(), out);
            }
            out.push(']');
        }
        DeValue::Table(table) => {
            let entries = table
                .iter()
                .map(|(key, value)| {
                    let mut text = String::new();
                    canonical(value.get_ref(), &mut text);
                    (key.get_ref().to_string(), text)
                })
                .collect();
            write_table(out, entries);
        }
    }
}

fn write_table(out: &mut String, mut entries: Vec<(String, String)>) {
    entries.sort();
    out.push('{');
    for (n, (key, value)) in entries.into_iter().enumerate() {
        if n > 0 {
            out.push(',');
        }
        out.push_str(&Value::String(key).to_string());
        out.push(':');
        out.push_str(&value);
    }
    out.push('}');
}

fn canonical_of(value: &DeValue<'_>) -> String {
    let mut text = String::new();
    canonical(value, &mut text);
    text
}

/// The canonical text of the TOML document `root`, with the servers whose
/// names are in `drop` taken out of its servers table and each of `add`
/// (a name and a canonical text) put in.
fn canonical_root(root: &DeTable<'_>, drop: &BTreeSet<String>, add: &[(String, String)]) -> String {
    let mut entries = Vec::new();
    let mut servers: Option<Vec<(String, String)>> = None;
    for (key, value) in root.iter() {
        let key = key.get_ref().to_string();
        match value.get_ref() {
            DeValue::Table(table) if key == TOML_SERVERS => {
                servers = Some(
                    table
                        .iter()
                        .map(|(name, entry)| {
                            (name.get_ref().to_string(), canonical_of(entry.get_ref()))
                        })
                        .filter(|(name, _)| !drop.contains(name))
                        .collect(),
                );
            }
            other => entries.push((key, canonical_of(other))),
        }
    }
    if servers.is_some() || !add.is_empty() {
        let mut servers = servers.unwrap_or_default();
        servers.retain(|(name, _)| !add.iter().any(|(added, _)| added == name));
        servers.extend(add.iter().cloned());
        let mut text = String::new();
        write_table(&mut text, servers);
        entries.push((TOML_SERVERS.to_owned(), text));
    }
    let mut text = String::new();
    write_table(&mut text, entries);
    text
}

/// The hash of the servers object at `keys` of `loaded`, by its values, or
/// `None` when it is not there. For goose's YAML, only the entries named in
/// `removed` and callgate's own, by their exact lines in file order: a kept
/// entry is outside the servers, and may change (8113532998, ruling 2).
pub(super) fn section_hash_of(
    loaded: &Loaded,
    format: Format,
    keys: &[String],
    removed: &BTreeSet<String>,
) -> Option<String> {
    match format {
        Format::Yaml => {
            let file = loaded.yaml.as_ref()?;
            let mut text = String::new();
            for entry in &file.entries {
                if entry.name == ENTRY || removed.contains(&entry.name) {
                    let _ = writeln!(
                        text,
                        "{}:{}",
                        Value::String(entry.name.clone()),
                        Value::String(loaded.text.get(entry.span.clone())?.to_owned())
                    );
                }
            }
            Some(hex_sha256(&text))
        }
        Format::Json | Format::Jsonc => value_at(&loaded.json, keys).map(section_hash),
        Format::Toml => {
            let root = DeTable::parse(&loaded.text).ok()?;
            let key = keys.first()?;
            let value = root.get_ref().get(key.as_str())?;
            Some(hex_sha256(&canonical_of(value.get_ref())))
        }
    }
}

/// The servers of one place of a file, its scope as the client calls it,
/// and the entries that leave it.
pub(super) struct Cut {
    pub(super) keys: Vec<String>,
    pub(super) scope: &'static str,
    pub(super) removed: BTreeSet<String>,
}

/// A warning for the file at `path` (in `format`) when it holds servers at
/// `keys` that no client of `init` reads from there, so they are not
/// imported: naming the file and the count, and `why`. A file that cannot
/// be read is one warning too, never a failure; one without servers there
/// gives none.
pub(super) fn unread_servers(
    path: &Path,
    format: Format,
    keys: &[&str],
    why: &str,
) -> Option<String> {
    let shown = path.display();
    let loaded = match super::read_bytes(path) {
        Ok(None) => return None,
        Ok(Some(bytes)) => load_values(path, format, &bytes),
        Err(failure) => Err(failure),
    };
    let json = match loaded {
        Ok(json) => json,
        Err(failure) => {
            return Some(format!(
                "{}; servers in it, if any, are not imported",
                failure.message
            ));
        }
    };
    let keys: Vec<String> = keys.iter().map(|key| (*key).to_owned()).collect();
    let count = value_at(&json, &keys)
        .and_then(Value::as_object)
        .map_or(0, Map::len);
    (count > 0).then(|| format!("{shown} holds {count} server(s), which are not imported: {why}"))
}

/// The values of a file, without the spans [`load`] also finds: for a file
/// only counted, whose servers may be written in any shape.
fn load_values(path: &Path, format: Format, bytes: &[u8]) -> Result<Value, Failure> {
    match format {
        Format::Toml => {
            let text = std::str::from_utf8(bytes)
                .map_err(|_| Failure::client_file(format!("{} is not UTF-8", path.display())))?;
            let root = DeTable::parse(text).map_err(|_| {
                Failure::client_file(format!("{} is not valid TOML", path.display()))
            })?;
            Ok(table_json(root.get_ref()))
        }
        Format::Yaml => {
            let text = std::str::from_utf8(bytes)
                .map_err(|_| Failure::client_file(format!("{} is not UTF-8", path.display())))?;
            let names = yaml::yaml_servers(text)
                .map_err(|shape| Failure::client_file(yaml_shape(path, &shape)))?;
            let servers: Map<String, Value> =
                names.into_iter().map(|name| (name, Value::Null)).collect();
            Ok(serde_json::json!({ YAML_SERVERS: servers }))
        }
        _ => load(path, format, bytes).map(|loaded| loaded.json),
    }
}

/// The ids of the extensions in one of goose's other layers at `path`
/// (8113532998, ruling 4), written in any shape: `Ok(None)` when the file
/// does not exist, and the reason, as the warning's words, when it cannot
/// be read or is past the bounds.
pub(super) fn goose_layer_ids(path: &Path) -> Result<Option<Vec<String>>, String> {
    let bytes = match super::read_bytes(path) {
        Ok(None) => return Ok(None),
        Ok(Some(bytes)) => bytes,
        Err(failure) => return Err(failure.message),
    };
    let shown = path.display();
    if bytes.starts_with("\u{feff}".as_bytes()) {
        return Err(format!(
            "{shown} starts with a byte order mark, which callgate init does not read"
        ));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| format!("{shown} is not UTF-8"))?;
    let names = yaml::yaml_servers(text).map_err(|shape| match shape {
        // A layer is not edited, so its reason names the character and its
        // line, without a fix to run again (8174381135, point 1).
        YamlShape::LineBreak { line, mark } => format!(
            "{shown} holds U+{:04X} on line {line}, which goose's YAML reader takes as a line \
             break and callgate init's does not, so the two would not agree on its servers",
            u32::from(mark)
        ),
        shape => yaml_shape(path, &shape),
    })?;
    if names.len() > super::MAX_SERVERS {
        return Err(format!(
            "{shown} holds more than {} servers, past what callgate init reads",
            super::MAX_SERVERS
        ));
    }
    Ok(Some(names))
}

/// The callgate entry as TOML: `[mcp_servers.callgate]` with its command
/// and arguments, its strings written by [`toml_string`] (8114147416).
pub(super) fn toml_entry(entry: &Value) -> String {
    let command = entry["command"].as_str().unwrap_or_default();
    let args: Vec<String> = entry["args"]
        .as_array()
        .map(|args| {
            args.iter()
                .filter_map(Value::as_str)
                .map(toml_string)
                .collect()
        })
        .unwrap_or_default();
    format!(
        "[{TOML_SERVERS}.{ENTRY}]\ncommand = {}\nargs = [{}]\n",
        toml_string(command),
        args.join(", ")
    )
}

/// The edited text could not be shown to read as the edit means: a shape
/// of file the splice does not cover. Nothing is written.
fn not_exact(path: &Path) -> Failure {
    Failure::client_file(format!(
        "{}: callgate init could not change its servers without changing something else in \
         the file, so it left the file as it is; move the servers into a plain layout, or \
         rewire it by hand",
        path.display()
    ))
}

/// `loaded` (the file at `path`) with each cut's entries taken out and
/// `entry` put in at the place of the first, checked before it is returned.
pub(super) fn rewired(
    path: &Path,
    format: Format,
    loaded: &Loaded,
    cuts: &[Cut],
    entry: &Value,
) -> Result<String, Failure> {
    match format {
        Format::Json | Format::Jsonc => {
            let sections: Vec<JsonSection> = cuts
                .iter()
                .map(|cut| JsonSection {
                    keys: cut.keys.clone(),
                    removed: cut.removed.clone(),
                })
                .collect();
            let spliced =
                client_files::splice_json(&loaded.text, &loaded.blanked, &sections, ENTRY, entry)
                    .ok_or_else(|| not_exact(path))?;
            let mut expected = loaded.json.clone();
            for cut in cuts {
                let servers =
                    object_at_mut(&mut expected, &cut.keys).ok_or_else(|| not_exact(path))?;
                servers.retain(|name, _| !cut.removed.contains(name));
                servers.insert(ENTRY.to_owned(), entry.clone());
            }
            check_json(path, format, &spliced.text, &expected)?;
            Ok(spliced.text)
        }
        Format::Toml => {
            let removed: BTreeSet<String> = cuts
                .iter()
                .flat_map(|cut| cut.removed.iter().cloned())
                .collect();
            let text = toml_entry(entry);
            let spliced = client_files::splice_toml(&loaded.text, &loaded.entries, &removed, &text)
                .ok_or_else(|| not_exact(path))?;
            let parsed = DeTable::parse(&text).map_err(|_| not_exact(path))?;
            let added = parsed
                .get_ref()
                .get(TOML_SERVERS)
                .and_then(|servers| match servers.get_ref() {
                    DeValue::Table(table) => table.get(ENTRY),
                    _ => None,
                })
                .ok_or_else(|| not_exact(path))?;
            let added = vec![(ENTRY.to_owned(), canonical_of(added.get_ref()))];
            let original = DeTable::parse(&loaded.text).map_err(|_| not_exact(path))?;
            let expected = canonical_root(original.get_ref(), &removed, &added);
            check_toml(path, &spliced.text, &expected)?;
            Ok(spliced.text)
        }
        Format::Yaml => {
            let file = loaded.yaml.as_ref().ok_or_else(|| not_exact(path))?;
            let removed: BTreeSet<String> = cuts
                .iter()
                .flat_map(|cut| cut.removed.iter().cloned())
                .collect();
            let text = yaml_entry_text(&loaded.text, file, &removed, entry);
            let spliced =
                client_files::yaml::splice_yaml(&loaded.text, &file.entries, &removed, &text)
                    .ok_or_else(|| not_exact(path))?;
            let mut expected: Vec<(String, Value)> = file
                .entries
                .iter()
                .filter(|kept| !removed.contains(&kept.name))
                .map(|kept| (kept.name.clone(), kept.value.clone()))
                .collect();
            expected.push((ENTRY.to_owned(), entry.clone()));
            check_yaml(path, &spliced.text, &file.outside, expected)?;
            Ok(spliced.text)
        }
    }
}

/// The text of the entry `entry` (`name`, `cmd` and `args`) in goose's file
/// `text`, at its entries' indentation, its fields as deep under it as the
/// first removed entry's.
fn yaml_entry_text(
    text: &str,
    file: &YamlFile,
    removed: &BTreeSet<String>,
    entry: &Value,
) -> String {
    let cmd = entry["cmd"].as_str().unwrap_or_default();
    let args: Vec<String> = entry["args"]
        .as_array()
        .map(|args| {
            args.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let step = yaml::yaml_step(text, file, removed);
    yaml::yaml_entry(file.indent, step, ENTRY, cmd, &args)
}

/// `text`, edited goose's file at `path`, reads as meant: the same outside
/// `extensions` (by `outside`'s hash), and exactly `expected` under it, by
/// id and value.
fn check_yaml(
    path: &Path,
    text: &str,
    outside: &[u8],
    expected: Vec<(String, Value)>,
) -> Result<(), Failure> {
    let reread = load(path, Format::Yaml, text.as_bytes()).map_err(|_| not_exact(path))?;
    let file = reread.yaml.as_ref().ok_or_else(|| not_exact(path))?;
    let found: std::collections::BTreeMap<&str, &Value> = file
        .entries
        .iter()
        .map(|entry| (entry.name.as_str(), &entry.value))
        .collect();
    let expected: std::collections::BTreeMap<&str, &Value> = expected
        .iter()
        .map(|(name, value)| (name.as_str(), value))
        .collect();
    if file.outside == outside && found.len() == file.entries.len() && found == expected {
        Ok(())
    } else {
        Err(not_exact(path))
    }
}

/// `current` (the file at `path`), in which `init` put its entry, with that
/// entry replaced by the entries `backup` held, checked before it is
/// returned. `None` when `current` does not hold the entry as `init` left
/// it (one entry, as one piece).
pub(super) fn restored(
    path: &Path,
    format: Format,
    current: &Loaded,
    backup: &Loaded,
    cuts: &[Cut],
) -> Result<Option<String>, Failure> {
    match format {
        Format::Json | Format::Jsonc => {
            let sections: Vec<JsonSection> = cuts
                .iter()
                .map(|cut| JsonSection {
                    keys: cut.keys.clone(),
                    removed: cut.removed.clone(),
                })
                .collect();
            let Some(text) = client_files::unsplice_json(
                &current.text,
                &current.blanked,
                &backup.text,
                &backup.blanked,
                &sections,
                ENTRY,
            ) else {
                return Ok(None);
            };
            let mut expected = current.json.clone();
            for cut in cuts {
                let originals = value_at(&backup.json, &cut.keys)
                    .and_then(Value::as_object)
                    .ok_or_else(|| not_exact(path))?;
                let servers =
                    object_at_mut(&mut expected, &cut.keys).ok_or_else(|| not_exact(path))?;
                servers.remove(ENTRY);
                for name in &cut.removed {
                    if let Some(original) = originals.get(name) {
                        servers.insert(name.clone(), original.clone());
                    }
                }
            }
            check_json(path, format, &text, &expected)?;
            Ok(Some(text))
        }
        Format::Toml => {
            let removed: BTreeSet<String> = cuts
                .iter()
                .flat_map(|cut| cut.removed.iter().cloned())
                .collect();
            let Some(text) = client_files::unsplice_toml(
                &current.text,
                &current.entries,
                &backup.text,
                &backup.entries,
                &removed,
                ENTRY,
            ) else {
                return Ok(None);
            };
            let original = DeTable::parse(&backup.text).map_err(|_| not_exact(path))?;
            let added: Vec<(String, String)> =
                match original.get_ref().get(TOML_SERVERS).map(|s| s.get_ref()) {
                    Some(DeValue::Table(servers)) => servers
                        .iter()
                        .map(|(name, entry)| (name.get_ref().to_string(), entry))
                        .filter(|(name, _)| removed.contains(name))
                        .map(|(name, entry)| (name, canonical_of(entry.get_ref())))
                        .collect(),
                    _ => Vec::new(),
                };
            let now = DeTable::parse(&current.text).map_err(|_| not_exact(path))?;
            let drop: BTreeSet<String> = [ENTRY.to_owned()].into();
            let expected = canonical_root(now.get_ref(), &drop, &added);
            check_toml(path, &text, &expected)?;
            Ok(Some(text))
        }
        Format::Yaml => {
            let (Some(now), Some(before)) = (current.yaml.as_ref(), backup.yaml.as_ref()) else {
                return Err(not_exact(path));
            };
            let removed: BTreeSet<String> = cuts
                .iter()
                .flat_map(|cut| cut.removed.iter().cloned())
                .collect();
            let Some(text) = client_files::yaml::unsplice_yaml(
                &current.text,
                &now.entries,
                &backup.text,
                &before.entries,
                &removed,
                ENTRY,
            ) else {
                return Ok(None);
            };
            let mut expected: Vec<(String, Value)> = now
                .entries
                .iter()
                .filter(|kept| kept.name != ENTRY)
                .map(|kept| (kept.name.clone(), kept.value.clone()))
                .collect();
            expected.extend(
                before
                    .entries
                    .iter()
                    .filter(|original| removed.contains(&original.name))
                    .map(|original| (original.name.clone(), original.value.clone())),
            );
            check_yaml(path, &text, &now.outside, expected)?;
            Ok(Some(text))
        }
    }
}

/// The object at `keys` inside `json`, to change.
fn object_at_mut<'a>(json: &'a mut Value, keys: &[String]) -> Option<&'a mut Map<String, Value>> {
    keys.iter()
        .try_fold(json, |value, key| value.get_mut(key))
        .and_then(Value::as_object_mut)
}

fn check_json(path: &Path, format: Format, text: &str, expected: &Value) -> Result<(), Failure> {
    let reread = load(path, format, text.as_bytes()).map_err(|_| not_exact(path))?;
    if reread.json == *expected {
        Ok(())
    } else {
        Err(not_exact(path))
    }
}

fn check_toml(path: &Path, text: &str, expected: &str) -> Result<(), Failure> {
    let reread = load(path, Format::Toml, text.as_bytes()).map_err(|_| not_exact(path))?;
    let root = DeTable::parse(&reread.text).map_err(|_| not_exact(path))?;
    if canonical_root(root.get_ref(), &BTreeSet::new(), &[]) == expected {
        Ok(())
    } else {
        Err(not_exact(path))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn cut(keys: &[&str], removed: &[&str]) -> Cut {
        Cut {
            keys: keys.iter().map(|key| (*key).to_owned()).collect(),
            scope: "user",
            removed: removed.iter().map(|name| (*name).to_owned()).collect(),
        }
    }

    fn entry() -> Value {
        json!({"command": "/bin/callgate", "args": ["serve", "--stdio"]})
    }

    #[test]
    fn con_002_a_toml_rewire_and_restore_read_as_they_mean() {
        let path = Path::new("/c/config.toml");
        let original = "x = 1 # kept\n\n[mcp_servers.a]\ncommand = \"a\"\n\n[mcp_servers.off]\ncommand = \"o\"\nenabled = false\n\n[mcp_servers.b]\ncommand = \"b\"\n";
        let loaded = load(path, Format::Toml, original.as_bytes()).expect("loaded");
        let cuts = [cut(&["mcp_servers"], &["a", "b"])];
        let text = rewired(path, Format::Toml, &loaded, &cuts, &entry()).expect("rewired");
        assert_eq!(
            text,
            "x = 1 # kept\n\n[mcp_servers.callgate]\ncommand = \"/bin/callgate\"\nargs = [\"serve\", \"--stdio\"]\n\n[mcp_servers.off]\ncommand = \"o\"\nenabled = false\n\n"
        );
        let edited = text.replace("x = 1", "x = 2");
        let current = load(path, Format::Toml, edited.as_bytes()).expect("loaded");
        let back = restored(path, Format::Toml, &current, &loaded, &cuts)
            .expect("checked")
            .expect("restored");
        // The runs come back in their order at the entry's place; the kept
        // entry that stood between them stays where init left it.
        assert_eq!(
            back,
            "x = 2 # kept\n\n[mcp_servers.a]\ncommand = \"a\"\n\n[mcp_servers.b]\ncommand = \"b\"\n\n[mcp_servers.off]\ncommand = \"o\"\nenabled = false\n\n"
        );
    }

    #[test]
    fn con_002_a_json_rewire_is_checked_against_what_it_means() {
        let path = Path::new("/c/mcp.json");
        let original = "{\n  // servers\n  \"servers\": {\"a\": {\"command\": \"a\"},},\n  \"inputs\": []\n}\n";
        let loaded = load(path, Format::Jsonc, original.as_bytes()).expect("loaded");
        let cuts = [cut(&["servers"], &["a"])];
        let text = rewired(path, Format::Jsonc, &loaded, &cuts, &entry()).expect("rewired");
        assert!(
            text.starts_with("{\n  // servers\n  \"servers\": {\"callgate\": "),
            "{text}"
        );
        assert!(text.ends_with(",},\n  \"inputs\": []\n}\n"), "{text}");
        let current = load(path, Format::Jsonc, text.as_bytes()).expect("loaded");
        let back = restored(path, Format::Jsonc, &current, &loaded, &cuts)
            .expect("checked")
            .expect("restored");
        assert_eq!(back, original);
        assert!(
            load(path, Format::Json, original.as_bytes()).is_err(),
            "JSON has no comments"
        );
    }

    #[test]
    fn con_002_the_toml_canonical_text_tells_kinds_apart() {
        let read = |text: &str| {
            let root = DeTable::parse(text).expect("TOML");
            canonical_root(root.get_ref(), &BTreeSet::new(), &[])
        };
        assert_ne!(read("a = 1"), read("a = \"1\""));
        assert_ne!(read("a = 1"), read("a = 1.0"));
        assert_eq!(read("a = 16"), read("a = 0x10"));
        assert_ne!(read("a = 1979-05-27"), read("a = \"1979-05-27\""));
        assert_eq!(read("b = 2\na = 1"), read("a = 1\nb = 2"));
        assert_eq!(read("[t]\nx = 1"), read("t = { x = 1 }"));
    }

    #[test]
    fn con_002_a_toml_file_with_servers_in_another_shape_is_refused_naming_it() {
        let path = Path::new("/c/config.toml");
        for text in [
            "mcp_servers = { a = { command = \"a\" } }\n",
            "[mcp_servers.a\n",
        ] {
            let Err(failure) = load(path, Format::Toml, text.as_bytes()) else {
                panic!("{text} was read");
            };
            assert_eq!(failure.code, crate::codes::INVALID_CLIENT_FILE);
            assert!(
                failure.message.contains("config.toml"),
                "{}",
                failure.message
            );
        }
    }
}
