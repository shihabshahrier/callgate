//! A mark that a macro expands to: check-fuzz does not expand macros, so it
//! must refuse the trait's name inside a macro body. `Frame` is marked and
//! fuzzed as usual; `Hidden` has no target.

pub struct Frame;

impl callgate_proto::UntrustedParser for Frame {}

macro_rules! mark {
    ($ty:ty) => {
        impl callgate_proto::UntrustedParser for $ty {}
    };
}

pub struct Hidden;

mark!(Hidden);
