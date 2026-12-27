//! DX-001 (#197): config.md's `Default` column matches the defaults the
//! code uses. The keys and maximums are pinned in `callgate`'s own tests;
//! this pins the defaults.
//!
//! The ruling on #197: `callgate::config::effective(&Loaded)` gives the
//! value in effect for every key that has a default in code, keyed by its
//! config.md path (`execute.limits.wall_ms`, `limits.calls_per_run`,
//! `journal.queue_capacity`, `server.<its name>.timeout`, ...), each as its
//! TOML text in config.md's notation (`30000`, `"60s"`, `"process"`, `[]`):
//! `BTreeMap<String, String>`, since the workspace builds `toml` without
//! `toml::Value`. The test parses both sides as TOML to compare. `serve`
//! builds its limits and configs from it, so each default exists once, and
//! this test reads it through the same function rather than a copy.
//!
//! The rows, as the ruling confirms them:
//! - a key in `NOT_IN_EFFECT` (for every value) has no default in effect:
//!   it is compared only if `effective` lists it; so are the keys of a
//!   table that is not in effect (`[[label]]`, `[label_kinds]`);
//! - a default given as a place (`callgate/callgate-journal.db` in the
//!   user data directory) is compared with that place on this machine;
//!   `[[rule]] tools`, "every tool", is not a value, and is skipped by name;
//! - durations are compared as durations, so `"60s"` equals `"1m"`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::Value;
use toml::de::{DeTable, DeValue};

/// A config with nothing set but one server, `svc`.
const MINIMAL: &str = "version = 1\n\n[server.svc]\ncommand = \"svc\"\n";

/// Defaults that are not values, and why they are not compared.
const NOT_VALUES: [(&str, &str); 1] = [("rule.tools", "\"every tool\" is not a value")];

/// The rows criterion 2 names, which config.md and the code must both
/// give a default.
const REQUIRED: [&str; 15] = [
    "execute.limits.wall_ms",
    "execute.limits.cpu_ms",
    "execute.limits.memory_mb",
    "execute.limits.output_kb",
    "execute.limits.recursion",
    "limits.listing_mb",
    "limits.listing_tools",
    "limits.tool_description_kb",
    "limits.tool_schema_kb",
    "limits.calls_per_run",
    "journal.queue_capacity",
    "journal.write_timeout",
    "journal.durability",
    "server.svc.timeout",
    "server.svc.concurrency",
];

/// One row of config.md with its section's table.
struct Row {
    /// The table as `[<table>]` names it, `server.<name>` for a server, and
    /// empty at the top level.
    table: String,
    key: String,
    /// The `Default` cell, as written.
    default: String,
    /// Whether the table is an array of tables (`[[label]]`, `[[rule]]`).
    array: bool,
}

/// What a `Default` cell says.
enum Documented {
    /// No default: empty, "none" or "required".
    None,
    /// A TOML value, as JSON.
    Value(Value),
    /// A path in a user directory: `(relative path, directory)`.
    Place(String, &'static str),
    /// Not a value (`NOT_VALUES`).
    Skipped,
}

fn rows() -> Vec<Row> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/config.md");
    let text = std::fs::read_to_string(&path).expect("config.md");
    let mut rows = Vec::new();
    let mut table = None;
    let mut array = false;
    for line in text.lines() {
        if let Some(heading) = line.strip_prefix("## ") {
            let heading = heading.trim();
            (table, array) = if heading == "Top level" {
                (Some(String::new()), false)
            } else if let Some(name) = heading
                .strip_prefix("`[[")
                .and_then(|h| h.strip_suffix("]]`"))
            {
                (Some(name.to_owned()), true)
            } else if let Some(name) = heading
                .strip_prefix("`[")
                .and_then(|h| h.strip_suffix("]`"))
            {
                (Some(name.to_owned()), false)
            } else {
                (None, false)
            };
            continue;
        }
        let Some(table) = &table else { continue };
        // `| `key` | type | default | values | notes |`, any cell may be empty.
        if !line.starts_with("| `") {
            continue;
        }
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        let (Some(key), Some(default)) = (
            cells
                .get(1)
                .and_then(|c| c.strip_prefix('`'))
                .and_then(|c| c.strip_suffix('`')),
            cells.get(3),
        ) else {
            continue;
        };
        rows.push(Row {
            table: table.clone(),
            key: key.to_owned(),
            default: default.trim().to_owned(),
            array,
        });
    }
    assert!(
        rows.len() > 50,
        "config.md's rows were not found: {}",
        rows.len()
    );
    rows
}

/// The config.md path of a row, as `effective` keys it.
fn path_of(row: &Row) -> String {
    let table = row.table.replace("<name>", "svc");
    if table.is_empty() {
        row.key.clone()
    } else {
        format!("{table}.{}", row.key)
    }
}

/// What `row`'s `Default` cell says, or why it cannot be read.
fn default_of(row: &Row) -> Result<Documented, String> {
    let cell = row.default.as_str();
    if cell.is_empty() || cell == "none" || cell == "required" {
        return Ok(Documented::None);
    }
    if NOT_VALUES.iter().any(|(path, _)| *path == path_of(row)) {
        return Ok(Documented::Skipped);
    }
    for (suffix, directory) in [
        (" in the user data directory", "data"),
        (" in the user config directory", "config"),
    ] {
        if let Some(place) = cell
            .strip_suffix(suffix)
            .and_then(|p| p.strip_prefix('`'))
            .and_then(|p| p.strip_suffix('`'))
        {
            return Ok(Documented::Place(place.to_owned(), directory));
        }
    }
    let code = cell
        .strip_prefix('`')
        .and_then(|c| c.strip_suffix('`'))
        .filter(|c| !c.contains('`'))
        .ok_or_else(|| format!("`{}`'s default `{cell}` is not one code span", path_of(row)))?;
    toml_value(code)
        .map(Documented::Value)
        .ok_or_else(|| format!("`{}`'s default `{code}` is not a TOML value", path_of(row)))
}

/// `text`, one TOML value, as JSON; `None` when it is not one.
fn toml_value(text: &str) -> Option<Value> {
    let document = format!("v = {text}\n");
    let table = DeTable::parse(&document).ok()?;
    let value = table.get_ref().get("v")?;
    Some(json_of(value.get_ref()))
}

fn json_of(value: &DeValue<'_>) -> Value {
    match value {
        DeValue::String(text) => Value::from(text.to_string()),
        DeValue::Integer(number) => {
            i64::from_str_radix(&number.as_str().replace('_', ""), number.radix())
                .map_or_else(|_| Value::from(number.as_str()), Value::from)
        }
        DeValue::Float(number) => number
            .as_str()
            .replace('_', "")
            .parse::<f64>()
            .map_or_else(|_| Value::from(number.as_str()), Value::from),
        DeValue::Boolean(flag) => Value::from(*flag),
        DeValue::Datetime(when) => Value::from(when.to_string()),
        DeValue::Array(items) => items.iter().map(|item| json_of(item.get_ref())).collect(),
        DeValue::Table(table) => Value::Object(
            table
                .iter()
                .map(|(key, value)| (key.get_ref().to_string(), json_of(value.get_ref())))
                .collect(),
        ),
    }
}

/// Whether config.md marks the row's key as not in effect for any value,
/// or its table is a top-level key not in effect.
fn not_in_effect(row: &Row) -> bool {
    let top = row.table.split('.').next().unwrap_or_default();
    callgate::config::NOT_IN_EFFECT.iter().any(|entry| {
        entry.values.is_empty()
            && ((entry.table == row.table && entry.key == row.key)
                || (entry.table.is_empty() && !top.is_empty() && entry.key == top))
    })
}

/// A user directory on this machine, as the platform defines it.
fn user_directory(which: &str) -> Option<PathBuf> {
    let var = |name: &str| {
        std::env::var_os(name)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let home = var("HOME")?;
    if cfg!(target_os = "macos") {
        return Some(home.join("Library").join("Application Support"));
    }
    match which {
        "data" => var("XDG_DATA_HOME").or_else(|| Some(home.join(".local").join("share"))),
        _ => var("XDG_CONFIG_HOME").or_else(|| Some(home.join(".config"))),
    }
}

/// `text` as a duration in milliseconds, if it is one (config.md,
/// "Values": a whole number and `ms`, `s`, `m`, `h` or `d`).
fn duration_ms(value: &Value) -> Option<u64> {
    let text = value.as_str()?;
    let at = text.find(|c: char| !c.is_ascii_digit())?;
    let (number, unit) = text.split_at(at);
    let number: u64 = number.parse().ok()?;
    let unit = match unit {
        "ms" => 1,
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return None,
    };
    Some(number * unit)
}

/// Whether `documented` and `effective`'s TOML text are the same value.
fn same(documented: &Value, effective: &str) -> bool {
    let Some(effective) = toml_value(effective) else {
        return false;
    };
    match (duration_ms(documented), duration_ms(&effective)) {
        (Some(a), Some(b)) => a == b,
        _ => *documented == effective,
    }
}

/// `text` loaded as `callgate.toml`, as `check` and `serve` load it.
fn loaded(text: &str) -> callgate::config::Loaded {
    callgate::config::load(Path::new("callgate.toml"), text.as_bytes())
        .unwrap_or_else(|errors| panic!("{text}\ndoes not load: {errors:?}"))
}

/// Criteria 1 to 4: every default config.md gives is the one the code
/// uses when the key is absent, and every default the code has is in
/// config.md, each failure naming the key and both values.
#[test]
fn dx_001_config_md_defaults_match_the_code() {
    let effective: BTreeMap<String, String> = callgate::config::effective(&loaded(MINIMAL));
    let rows = rows();
    let mut wrong = Vec::new();
    let mut documented: BTreeMap<String, String> = BTreeMap::new();
    for row in &rows {
        let path = path_of(row);
        let default = match default_of(row) {
            Ok(default) => default,
            Err(problem) => {
                wrong.push(problem);
                continue;
            }
        };
        if !matches!(default, Documented::None) {
            documented.insert(path.clone(), row.default.clone());
        }
        // An array of tables has no single value; its rows have no default
        // but `rule.tools`, which is not a value.
        if row.array || matches!(default, Documented::None | Documented::Skipped) {
            continue;
        }
        let Some(value) = effective.get(&path) else {
            if !not_in_effect(row) {
                wrong.push(format!(
                    "`{path}`: config.md's default is {}, but `effective` has none",
                    row.default
                ));
            }
            continue;
        };
        match default {
            Documented::Value(expected) => {
                if !same(&expected, value) {
                    wrong.push(format!(
                        "`{path}`: config.md's default is {}, the code's is {value}",
                        row.default
                    ));
                }
            }
            Documented::Place(place, directory) => {
                let Some(dir) = user_directory(directory) else {
                    continue;
                };
                let expected = dir.join(&place).display().to_string();
                let shown = toml_value(value)
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default();
                // `store` takes `"sqlite:<path>"`.
                if shown != expected && shown != format!("sqlite:{expected}") {
                    wrong.push(format!(
                        "`{path}`: config.md's default is {} ({expected}), the code's is {value}",
                        row.default
                    ));
                }
            }
            Documented::None | Documented::Skipped => {}
        }
    }
    // Criterion 3, the other way: a default in code that config.md lacks.
    for (path, value) in &effective {
        if !documented.contains_key(path) {
            let row = rows.iter().find(|row| path_of(row) == *path);
            wrong.push(match row {
                Some(row) => format!(
                    "`{path}`: the code's default is {value}, but config.md's Default is `{}`",
                    row.default
                ),
                None => format!(
                    "`{path}`: the code's default is {value}, but config.md has no row for it"
                ),
            });
        }
    }
    // Criterion 2: the rows it names are in both.
    for path in REQUIRED {
        if !documented.contains_key(path) {
            wrong.push(format!("`{path}`: config.md gives no default"));
        }
        if !effective.contains_key(path) {
            wrong.push(format!("`{path}`: `effective` gives no value"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `effective` is what is in effect, not a table of defaults: a key the
/// config sets gives the value it sets, as `serve` then uses it.
#[test]
fn dx_001_config_md_defaults_give_way_to_what_a_config_sets() {
    let config = format!(
        "{MINIMAL}timeout = \"5s\"\nconcurrency = 3\n\n\
         [execute.limits]\nwall_ms = 5000\nrecursion = 200\n\n\
         [limits]\ncalls_per_run = 7\nlisting_tools = 50\n\n\
         [journal]\nqueue_capacity = 500\ndurability = \"fsync\"\n"
    );
    let effective = callgate::config::effective(&loaded(&config));
    let mut wrong = Vec::new();
    for (path, set) in [
        ("server.svc.timeout", Value::from("5s")),
        ("server.svc.concurrency", Value::from(3)),
        ("execute.limits.wall_ms", Value::from(5000)),
        ("execute.limits.recursion", Value::from(200)),
        ("limits.calls_per_run", Value::from(7)),
        ("limits.listing_tools", Value::from(50)),
        ("journal.queue_capacity", Value::from(500)),
        ("journal.durability", Value::from("fsync")),
    ] {
        match effective.get(path) {
            Some(value) if same(&set, value) => {}
            other => wrong.push(format!(
                "`{path}`: set to {set}, `effective` gives {other:?}"
            )),
        }
    }
    // What is not set keeps its default.
    let defaults = callgate::config::effective(&loaded(MINIMAL));
    for path in [
        "execute.limits.cpu_ms",
        "journal.write_timeout",
        "limits.listing_mb",
    ] {
        if !effective.contains_key(path) || effective.get(path) != defaults.get(path) {
            wrong.push(format!(
                "`{path}`, not set: {:?}, not the default {:?}",
                effective.get(path),
                defaults.get(path)
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
