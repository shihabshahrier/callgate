//! A trait whose supertrait is the marker: a name the marker hides behind.
//! check-fuzz must refuse the bound. `Frame` is marked and fuzzed as usual.

pub struct Frame;

impl callgate_proto::UntrustedParser for Frame {}

pub trait Alias: callgate_proto::UntrustedParser {}
