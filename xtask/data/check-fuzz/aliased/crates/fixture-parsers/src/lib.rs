//! A mark through a renamed import of the trait: check-fuzz cannot see it
//! by the trait's name, so it must refuse the rename. `Frame` is marked and
//! fuzzed as usual; `Hidden` has no target.

use callgate_proto::UntrustedParser as Untrusted;

pub struct Frame;

impl callgate_proto::UntrustedParser for Frame {}

pub struct Hidden;

impl Untrusted for Hidden {}
