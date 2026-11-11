//! A module of its own, with the trait imported and a lifetime.

use callgate_proto::UntrustedParser;

pub struct Packet<'a>(pub &'a [u8]);

impl<'a> UntrustedParser for Packet<'a> {}
