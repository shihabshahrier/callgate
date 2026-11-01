//! Property layer placeholder (proptest). Replace it with the first real
//! property test, for example a protocol round trip.

use proptest::prelude::*;

proptest! {
    /// Any string survives a UTF-8 encode and decode unchanged.
    #[test]
    fn layer_property_placeholder(text in any::<String>()) {
        let decoded = String::from_utf8(text.clone().into_bytes()).expect("valid UTF-8");
        prop_assert_eq!(decoded, text);
    }
}
