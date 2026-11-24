//! A second crate, with a marked type and no target.

pub struct Token;

impl callgate_proto::UntrustedParser for Token {}
