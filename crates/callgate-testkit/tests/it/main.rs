//! Integration tests for the test kit (one integration-test binary per crate).

mod balancer;
mod fake_worker;
mod home;
mod legacy;
mod mock_server;
mod model;
mod otlp;
mod outside_group;
mod property;
#[cfg(target_os = "linux")]
mod refuse_sockets;
mod scenarios;
mod snapshot;
mod stdio;
