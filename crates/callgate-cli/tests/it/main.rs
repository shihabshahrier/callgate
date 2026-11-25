//! End-to-end tests for the `callgate` binary (one integration-test binary per
//! crate, see docs/engineering/testing.md).

mod approval_answers;
mod approval_channels;
mod approval_expiry;
mod approval_flows;
mod approval_key;
mod approval_mcp;
mod approval_processes;
mod approval_taint;
mod approval_wall_time;
mod budgets;
mod calling_modes;
mod check;
mod closed_output;
mod config_defaults;
mod conventions;
mod dispatch;
mod doctor;
mod downstream_revisions;
#[cfg(unix)]
mod durability;
mod headers;
mod idempotency;
mod init;
mod isolation;
mod json_errors;
mod kept_result_taint;
mod label_literals;
mod labels;
mod listing_caps;
mod message_bound;
mod meta_tools;
mod model_errors;
mod numeric_secrets;
mod output;
mod passthrough;
mod pinning;
mod progress;
#[cfg(unix)]
mod protected_paths;
mod protocol_version;
#[cfg(target_os = "linux")]
mod readme;
mod redteam;
mod run_taint;
mod runs;
mod schema;
mod secrets;
mod serve;
mod serve_logs;
mod serve_secrets;
mod server_lists;
mod server_processes;
mod size_controls;
mod smoke;
mod store_modes;
mod support;
mod telemetry;
mod time_source;
mod tool_error_cuts;
mod tools;
mod version;
mod worker_paths;
