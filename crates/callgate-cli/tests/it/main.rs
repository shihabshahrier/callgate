//! End-to-end tests for the `callgate` binary (one integration-test binary per
//! crate, see docs/engineering/testing.md).

mod approval_answers;
// APP-005, #428: `arguments_json` in the request body.
mod approval_arguments_json;
mod approval_channels;
mod approval_expiry;
mod approval_failures;
mod approval_flows;
// An approve or a deny with a form's untouched grant fields (APP-005, #676).
mod approval_form_fields;
mod approval_key;
mod approval_mcp;
mod approval_processes;
mod approval_taint;
mod approval_wall_time;
mod bench_wrapper;
mod budgets;
mod calling_modes;
mod cancelled_server;
mod catalog_cache;
mod catalog_load;
mod check;
mod check_cost;
#[cfg(unix)]
mod checkpoints;
// #629: every child the executor starts leads a process group of its
// own, so a killed `serve` hangs up no process of its client's group.
#[cfg(unix)]
mod child_groups;
mod closed_output;
mod config_defaults;
mod conventions;
mod conversation_taint;
mod corpus;
mod decision_ids;
mod denial_escalation;
mod direct_waits;
mod dispatch;
mod doctor;
mod downstream_revisions;
#[cfg(unix)]
mod durability;
mod durable_resume;
mod ended_session;
mod failure_report;
// Servers that start children all the time, at an exit with no stop (#673).
#[cfg(unix)]
mod forking_servers;
mod headers;
mod idempotency;
mod init;
mod isolation;
mod json_errors;
mod kept_output_floor;
mod kept_result_taint;
mod label_literals;
mod labels;
// The Phase 2 gate's leak scenario (#206, H5).
mod leak_scenario;
mod listing_caps;
mod message_bound;
mod meta_tools;
mod model_errors;
// A machine with no CA roots (CON-001, #475). macOS keeps its roots in the
// system, where no variable takes them away.
#[cfg(target_os = "linux")]
mod no_ca_roots;
mod numeric_secrets;
mod observed_types;
mod open_schemas;
mod open_world;
mod output;
mod parallel_calls;
mod passthrough;
mod phase2_matrix;
mod pinning;
mod plan_preview;
mod plan_wait_denials;
mod plan_wait_held;
// GAT-009 (#697): hot reload of the policy. Its held calls read FIFOs.
#[cfg(unix)]
mod policy_reload;
mod policy_test;
mod position_redaction;
mod presets;
mod progress;
#[cfg(unix)]
mod prompts;
mod protected_paths;
mod protocol_version;
#[cfg(unix)]
mod readme;
// DX-003 (#693): the recipes and client pages, run as written.
#[cfg(target_os = "linux")]
mod recipes;
mod redteam;
mod refused_sites;
mod renamed_parameters;
mod repeated_key_paths;
mod repeated_keys;
mod replay;
mod resubmission;
mod resume_key;
mod retry_past_wait;
mod run_taint;
mod runs;
mod runs_show_deciders;
mod runs_stats;
mod runtime_ask;
// Every command ends with a bounded stop of its runtime (#682).
mod runtime_stop;
mod schema;
mod schema_serve;
mod schema_worker;
mod scoped_grants;
mod site_markers;
// Workers' scratch directories (EXE-003, #422).
#[cfg(unix)]
mod scratch_dirs;
// What the script language does with each construct (EXE-004, #739).
mod script_language;
// The largest script `execute_code` takes (EXE-003, #486).
mod script_size;
mod secrets;
mod serve;
mod serve_logs;
mod serve_panics;
mod serve_secrets;
mod server_lists;
mod server_processes;
mod size_controls;
mod smoke;
mod start_bounds;
mod stopped_servers;
mod store_busy;
mod store_format;
mod store_modes;
mod stub_budget;
mod support;
mod telemetry;
mod time_source;
mod tool_error_cuts;
mod tools;
mod typecheck;
mod typecheck_bound;
mod typecheck_confined;
mod typecheck_valid;
mod unpassed_methods;
mod unreadable_requests;
// A value nested to the sandbox protocol's limit (EXE-001); it counts the
// pool's workers with `ps`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod value_nesting;
mod version;
#[cfg(unix)]
mod worker_memory;
mod worker_paths;
mod worker_stack;
