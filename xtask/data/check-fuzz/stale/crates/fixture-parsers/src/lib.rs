//! A crate whose parsers read untrusted input, for `cargo xtask check-fuzz`'s
//! tests (TRU-003). Never built: check-fuzz reads it with `syn`.

pub mod wire;

/// A marked type, by the trait's full path.
pub struct Frame;

impl callgate_proto::UntrustedParser for Frame {}

/// A foreign type, marked here: named after this crate.
impl callgate_proto::UntrustedParser for other_crate::protocol::Header {}

/// Not marked: the trait's name only in a comment and a string.
// impl UntrustedParser for Ghost {}
pub struct Ghost;

pub const NOTE: &str = "impl UntrustedParser for Ghost {}";

/// Not marked: another trait of the same shape.
pub trait TrustedParser {}

impl TrustedParser for Ghost {}
