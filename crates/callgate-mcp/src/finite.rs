//! Numbers a parsed protocol message holds that are not finite (TRU-003,
//! #742). rmcp reads a 32-bit float field (`annotations.priority` in a
//! content block; `temperature` and the model priorities of a sampling
//! request) by narrowing the 64-bit number it read, so a number beyond what
//! 32 bits hold, such as `1e39`, becomes infinity. serde_json writes
//! infinity as `null`, so the message callgate would act on, and write on,
//! is not the one it read. Such a message is refused where it is read, as
//! one that does not parse is.
//!
//! [`parsed_refusal`] finds one with no list of field names, so a float field
//! rmcp adds later is covered with no change here, in two steps:
//!
//! 1. It walks the parsed message with a serializer that writes nothing and
//!    stops at the first float that is not finite. This finds one wherever
//!    rmcp hands its own types to the serializer: an answer's content
//!    blocks, in a list, inside a tool result.
//! 2. rmcp writes a request's and a notification's params through a JSON
//!    value first (`WithMeta`, to merge `_meta`), where an infinite float is
//!    already `null`, so the walk sees `null` there: a server's sampling
//!    request, and such a request in an answer's `inputRequests` (the
//!    reviewer's second read of 8acf6ece on #746). So a request or a
//!    notification, and an answer that holds a request (the walk saw a
//!    struct field named `params`, JSON-RPC's own key), is also written,
//!    read back and written again, and refused when the two writings
//!    differ: the `null` reads back as no value and is then left out. Any
//!    other answer is not: its own types are walked, so a large one is not
//!    written twice more. The writings are compared as text: a round trip
//!    through `serde_json::Value` changes a number that does not fit 64 bits
//!    (a `ttlMs` past `u64`, as `catalog_cache`'s rows send), and refused
//!    such answers wrongly before (07a8992b).

use std::cell::Cell;
use std::fmt;

use rmcp::model::JsonRpcMessage;
use serde_json::Value;

use crate::keys::Refusal;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde::ser;

/// Why `message`, as rmcp parsed it, is refused where it is read, as a
/// message callgate's scan refuses is:
///
/// - it holds a map key that starts with serde_json's private prefix
///   ([`Refusal::PrivateKey`], #588). The scan refused every such key in the
///   text, so one in the parsed message was made by the parse: serde_json,
///   with `arbitrary_precision`, hands a number that does not fit 64 bits as
///   a map with the key `$serde_json::private::Number`, and rmcp keeps that
///   map where it reads an object (the architect's ruling 8207388802 on
///   #746). A real number reaches the walk as a struct of that name, and
///   passes; only a map key is the made object;
/// - or it holds a float that is not finite ([`Refusal::NotFinite`]): the
///   walk finds it, or, where rmcp wrote the float through a JSON value (a
///   request's or a notification's params, and a request held in an answer,
///   whose struct has a `params` field), the message's round trip: written,
///   read back and written again, it differs, or does not read back. An
///   answer with no such request is not written again: its own types are
///   walked, so a large answer is not written twice more.
///
/// `None` when nothing refuses it.
pub fn parsed_refusal<Req, Resp, Noti>(message: &JsonRpcMessage<Req, Resp, Noti>) -> Option<Refusal>
where
    Req: Serialize + DeserializeOwned,
    Resp: Serialize + DeserializeOwned,
    Noti: Serialize + DeserializeOwned,
{
    parsed_refusal_step(message).map(|(refusal, _)| refusal)
}

/// Which step of [`parsed_refusal`] refused a message: for tests and the
/// message fuzz targets only (TRU-003, #756).
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RefusalStep {
    /// The walk of the parsed message: a float that is not finite in rmcp's
    /// own types, or a key the parse made.
    Walk,
    /// The round trip of a request, a notification, or an answer that holds
    /// a request: its two writings differ, or it does not read back.
    RoundTrip,
}

/// [`parsed_refusal`], with the step that refused the message: for tests and
/// the message fuzz targets only (#756).
#[doc(hidden)]
pub fn parsed_refusal_step<Req, Resp, Noti>(
    message: &JsonRpcMessage<Req, Resp, Noti>,
) -> Option<(Refusal, RefusalStep)>
where
    Req: Serialize + DeserializeOwned,
    Resp: Serialize + DeserializeOwned,
    Noti: Serialize + DeserializeOwned,
{
    let params = Cell::new(false);
    match message.serialize(Walk(&params)) {
        Err(Stop::NotFinite) => return Some((Refusal::NotFinite, RefusalStep::Walk)),
        Err(Stop::PrivateKey(name)) => {
            return Some((Refusal::PrivateKey(name), RefusalStep::Walk));
        }
        Ok(()) | Err(Stop::Other) => {}
    }
    let changed = match message {
        JsonRpcMessage::Request(_) | JsonRpcMessage::Notification(_) => changes(message),
        JsonRpcMessage::Response(_) if params.get() => changes(message),
        JsonRpcMessage::Response(_) | JsonRpcMessage::Error(_) => false,
    };
    changed.then_some((Refusal::NotFinite, RefusalStep::RoundTrip))
}

/// For tests and the message fuzz targets only (#756): whether `message`, as
/// rmcp parsed it from `text`, holds what `refusal` says, so that a refusal
/// is never a check that did not look. `Err` says what the message lacks,
/// as a phrase that follows "the message".
///
/// - [`Refusal::NotFinite`]: the message's first writing has a `null` where
///   the text had a number that a 32-bit float cannot hold. A float found by
///   either step is such a `null`: serde_json writes a float that is not
///   finite as `null`, in rmcp's own types and in the JSON value it writes a
///   request's params through.
/// - [`Refusal::PrivateKey`]: the first writing has an object with that key,
///   as `private_name` names it, where the text had a number.
///
/// Places are compared by the object keys and list indexes that lead to
/// them. The text is read as a `serde_json::Value`, which is
/// faithful here because callgate's scan refused every private key in it
/// before rmcp read it (#588).
#[doc(hidden)]
pub fn refusal_holds<T: Serialize>(
    text: &[u8],
    message: &T,
    refusal: &Refusal,
) -> Result<(), &'static str> {
    let Ok(read) = serde_json::from_slice::<Value>(text) else {
        return Err("has a text that does not read as JSON");
    };
    let Ok(written) = serde_json::to_value(message) else {
        return Err("does not write");
    };
    let mut numbers = Vec::new();
    places(&read, &mut Vec::new(), &mut |at, value| {
        if let Value::Number(number) = value {
            numbers.push((at.to_vec(), wider_than_f32(number)));
        }
    });
    let mut held = false;
    match refusal {
        Refusal::NotFinite => {
            places(&written, &mut Vec::new(), &mut |at, value| {
                held |= value.is_null() && numbers.iter().any(|(place, wide)| *wide && place == at);
            });
            held.then_some(()).ok_or(
                "has no null in its first writing where its text had a number a 32-bit float \
                 cannot hold",
            )
        }
        Refusal::PrivateKey(name) => {
            places(&written, &mut Vec::new(), &mut |at, value| {
                held |= value.as_object().is_some_and(|object| {
                    object
                        .keys()
                        .any(|key| callgate_proto::private_key::private_name(key) == Some(*name))
                }) && numbers.iter().any(|(place, _)| place == at);
            });
            held.then_some(()).ok_or(
                "has no object with that key in its first writing where its text had a number",
            )
        }
        Refusal::RepeatedKey { .. } | Refusal::TooDeep => {
            Err("can be refused only by callgate's scan, not after the parse")
        }
    }
}

/// One step to a value inside another: an object's key, or a list's index.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part<'v> {
    Key(&'v str),
    Item(usize),
}

/// Calls `found` with each place in `value` and what is there, by the object
/// keys and list indexes that lead to it.
fn places<'v>(
    value: &'v Value,
    at: &mut Vec<Part<'v>>,
    found: &mut dyn FnMut(&[Part<'v>], &'v Value),
) {
    found(at, value);
    match value {
        Value::Object(object) => {
            for (key, item) in object {
                at.push(Part::Key(key));
                places(item, at, found);
                at.pop();
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                at.push(Part::Item(index));
                places(item, at, found);
                at.pop();
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// Whether a 32-bit float cannot hold `number`: rmcp narrows the 64-bit
/// float it reads, so a number past `f32::MAX` reads as infinity. One past
/// what a 64-bit float holds cannot be held either.
fn wider_than_f32(number: &serde_json::Number) -> bool {
    number
        .as_f64()
        .is_none_or(|wide| (wide as f32).is_infinite())
}

/// Whether `message`, written, read back and written again, is written
/// differently, or does not read back at all.
///
/// The writings are compared as text, as a peer reads them: a round trip
/// through `serde_json::Value` is not stable for a number that does not fit
/// 64 bits, and would refuse such a real number.
fn changes<T: Serialize + DeserializeOwned>(message: &T) -> bool {
    let Ok(once) = serde_json::to_vec(message) else {
        return false;
    };
    match serde_json::from_slice::<T>(&once) {
        Ok(again) => serde_json::to_vec(&again).map_or(true, |twice| twice != once),
        Err(_) => true,
    }
}

/// Why the walk stopped.
#[derive(Debug)]
enum Stop {
    /// A float that is not finite.
    NotFinite,
    /// A map key that starts with serde_json's private prefix, as
    /// `private_name` names it.
    PrivateKey(&'static str),
    /// The value's own `Serialize` failed: not this check's to judge.
    Other,
}

impl fmt::Display for Stop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotFinite => "a float that is not finite",
            Self::PrivateKey(name) => name,
            Self::Other => "the value did not serialize",
        })
    }
}

impl std::error::Error for Stop {}

impl ser::Error for Stop {
    fn custom<T: fmt::Display>(_: T) -> Self {
        Self::Other
    }
}

/// The serializer: it writes nothing, fails on a float that is not finite,
/// and notes a struct field named `params` (a request's, written by rmcp
/// through a JSON value).
#[derive(Clone, Copy)]
struct Walk<'a>(&'a Cell<bool>);

fn float(value: f64) -> Result<(), Stop> {
    if value.is_finite() {
        Ok(())
    } else {
        Err(Stop::NotFinite)
    }
}

impl<'a> ser::Serializer for Walk<'a> {
    type Ok = ();
    type Error = Stop;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    fn serialize_bool(self, _: bool) -> Result<(), Stop> {
        Ok(())
    }
    fn serialize_i8(self, _: i8) -> Result<(), Stop> {
        Ok(())
    }
    fn serialize_i16(self, _: i16) -> Result<(), Stop> {
        Ok(())
    }
    fn serialize_i32(self, _: i32) -> Result<(), Stop> {
        Ok(())
    }
    fn serialize_i64(self, _: i64) -> Result<(), Stop> {
        Ok(())
    }
    fn serialize_i128(self, _: i128) -> Result<(), Stop> {
        Ok(())
    }
    fn serialize_u8(self, _: u8) -> Result<(), Stop> {
        Ok(())
    }
    fn serialize_u16(self, _: u16) -> Result<(), Stop> {
        Ok(())
    }
    fn serialize_u32(self, _: u32) -> Result<(), Stop> {
        Ok(())
    }
    fn serialize_u64(self, _: u64) -> Result<(), Stop> {
        Ok(())
    }
    fn serialize_u128(self, _: u128) -> Result<(), Stop> {
        Ok(())
    }
    fn serialize_f32(self, value: f32) -> Result<(), Stop> {
        float(f64::from(value))
    }
    fn serialize_f64(self, value: f64) -> Result<(), Stop> {
        float(value)
    }
    fn serialize_char(self, _: char) -> Result<(), Stop> {
        Ok(())
    }
    fn serialize_str(self, _: &str) -> Result<(), Stop> {
        Ok(())
    }
    fn serialize_bytes(self, _: &[u8]) -> Result<(), Stop> {
        Ok(())
    }
    fn serialize_none(self) -> Result<(), Stop> {
        Ok(())
    }
    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), Stop> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), Stop> {
        Ok(())
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), Stop> {
        Ok(())
    }
    fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<(), Stop> {
        Ok(())
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<(), Stop> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        value: &T,
    ) -> Result<(), Stop> {
        value.serialize(self)
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self, Stop> {
        Ok(self)
    }
    fn serialize_tuple(self, _: usize) -> Result<Self, Stop> {
        Ok(self)
    }
    fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self, Stop> {
        Ok(self)
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self, Stop> {
        Ok(self)
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self, Stop> {
        Ok(self)
    }
    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self, Stop> {
        Ok(self)
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self, Stop> {
        Ok(self)
    }
}

impl ser::SerializeSeq for Walk<'_> {
    type Ok = ();
    type Error = Stop;
    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Stop> {
        value.serialize(*self)
    }
    fn end(self) -> Result<(), Stop> {
        Ok(())
    }
}

impl ser::SerializeTuple for Walk<'_> {
    type Ok = ();
    type Error = Stop;
    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Stop> {
        value.serialize(*self)
    }
    fn end(self) -> Result<(), Stop> {
        Ok(())
    }
}

impl ser::SerializeTupleStruct for Walk<'_> {
    type Ok = ();
    type Error = Stop;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Stop> {
        value.serialize(*self)
    }
    fn end(self) -> Result<(), Stop> {
        Ok(())
    }
}

impl ser::SerializeTupleVariant for Walk<'_> {
    type Ok = ();
    type Error = Stop;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Stop> {
        value.serialize(*self)
    }
    fn end(self) -> Result<(), Stop> {
        Ok(())
    }
}

/// Names a map key that starts with serde_json's private prefix, as
/// `callgate_proto::private_key::private_name` names it; `None` for any
/// other key. A key that is not a string is no such key.
struct KeyName;

impl ser::Serializer for KeyName {
    type Ok = Option<&'static str>;
    type Error = Stop;
    type SerializeSeq = ser::Impossible<Self::Ok, Stop>;
    type SerializeTuple = ser::Impossible<Self::Ok, Stop>;
    type SerializeTupleStruct = ser::Impossible<Self::Ok, Stop>;
    type SerializeTupleVariant = ser::Impossible<Self::Ok, Stop>;
    type SerializeMap = ser::Impossible<Self::Ok, Stop>;
    type SerializeStruct = ser::Impossible<Self::Ok, Stop>;
    type SerializeStructVariant = ser::Impossible<Self::Ok, Stop>;

    fn serialize_str(self, value: &str) -> Result<Self::Ok, Stop> {
        Ok(callgate_proto::private_key::private_name(value))
    }
    fn serialize_char(self, _: char) -> Result<Self::Ok, Stop> {
        Ok(None)
    }
    fn serialize_bool(self, _: bool) -> Result<Self::Ok, Stop> {
        Ok(None)
    }
    fn serialize_i8(self, _: i8) -> Result<Self::Ok, Stop> {
        Ok(None)
    }
    fn serialize_i16(self, _: i16) -> Result<Self::Ok, Stop> {
        Ok(None)
    }
    fn serialize_i32(self, _: i32) -> Result<Self::Ok, Stop> {
        Ok(None)
    }
    fn serialize_i64(self, _: i64) -> Result<Self::Ok, Stop> {
        Ok(None)
    }
    fn serialize_u8(self, _: u8) -> Result<Self::Ok, Stop> {
        Ok(None)
    }
    fn serialize_u16(self, _: u16) -> Result<Self::Ok, Stop> {
        Ok(None)
    }
    fn serialize_u32(self, _: u32) -> Result<Self::Ok, Stop> {
        Ok(None)
    }
    fn serialize_u64(self, _: u64) -> Result<Self::Ok, Stop> {
        Ok(None)
    }
    fn serialize_f32(self, _: f32) -> Result<Self::Ok, Stop> {
        Ok(None)
    }
    fn serialize_f64(self, _: f64) -> Result<Self::Ok, Stop> {
        Ok(None)
    }
    fn serialize_bytes(self, _: &[u8]) -> Result<Self::Ok, Stop> {
        Ok(None)
    }
    fn serialize_none(self) -> Result<Self::Ok, Stop> {
        Ok(None)
    }
    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<Self::Ok, Stop> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<Self::Ok, Stop> {
        Ok(None)
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<Self::Ok, Stop> {
        Ok(None)
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
    ) -> Result<Self::Ok, Stop> {
        Ok(None)
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Stop> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<Self::Ok, Stop> {
        Ok(None)
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Stop> {
        Err(Stop::Other)
    }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Stop> {
        Err(Stop::Other)
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, Stop> {
        Err(Stop::Other)
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, Stop> {
        Err(Stop::Other)
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Stop> {
        Err(Stop::Other)
    }
    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct, Stop> {
        Err(Stop::Other)
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, Stop> {
        Err(Stop::Other)
    }
}

impl ser::SerializeMap for Walk<'_> {
    type Ok = ();
    type Error = Stop;
    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), Stop> {
        // A key serde_json keeps for itself, made by the parse (#588).
        if let Ok(Some(name)) = key.serialize(KeyName) {
            return Err(Stop::PrivateKey(name));
        }
        key.serialize(*self)
    }
    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Stop> {
        value.serialize(*self)
    }
    fn end(self) -> Result<(), Stop> {
        Ok(())
    }
}

impl ser::SerializeStruct for Walk<'_> {
    type Ok = ();
    type Error = Stop;
    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Stop> {
        if key == "params" {
            self.0.set(true);
        }
        value.serialize(*self)
    }
    fn end(self) -> Result<(), Stop> {
        Ok(())
    }
}

impl ser::SerializeStructVariant for Walk<'_> {
    type Ok = ();
    type Error = Stop;
    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Stop> {
        if key == "params" {
            self.0.set(true);
        }
        value.serialize(*self)
    }
    fn end(self) -> Result<(), Stop> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmcp::model::{ClientJsonRpcMessage, ServerJsonRpcMessage};

    fn client(text: &str) -> ClientJsonRpcMessage {
        serde_json::from_str(text).expect("a client message")
    }

    /// TRU-003 (#742): the walk finds a float that is not finite wherever
    /// the message holds it, and passes one that narrowed to a finite value.
    #[test]
    fn tru_003_a_float_that_is_not_finite_is_found_wherever_it_is() {
        let block =
            |p: &str| format!(r#"{{"type":"text","text":"t","annotations":{{"priority":{p}}}}}"#);
        for p in ["1e39", "-1e39", "3.5e38"] {
            let b = block(p);
            for result in [
                format!(r#"{{"model":"m","role":"assistant","content":{b}}}"#),
                format!(
                    r#"{{"model":"m","role":"assistant","content":[{{"type":"text","text":"a"}},{b}]}}"#
                ),
                format!(
                    r#"{{"model":"m","role":"user","content":{{"type":"tool_result","toolUseId":"u","content":[{b}]}}}}"#
                ),
            ] {
                let message = client(&format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#));
                assert_eq!(
                    parsed_refusal(&message),
                    Some(Refusal::NotFinite),
                    "{p}: {result}"
                );
            }
            let server: ServerJsonRpcMessage = serde_json::from_str(&format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"content":[{b}]}}}}"#
            ))
            .expect("a server message");
            assert_eq!(
                parsed_refusal(&server),
                Some(Refusal::NotFinite),
                "{p}: a tool result"
            );
        }
        for p in ["0", "0.5", "1e38", "-3.4e38"] {
            let message = client(&format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"model":"m","role":"assistant","content":{}}}}}"#,
                block(p)
            ));
            assert_eq!(parsed_refusal(&message), None, "{p}");
        }
        assert_eq!(
            parsed_refusal(&client(
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a","arguments":{"n":1e300}}}"#
            )),
            None
        );
    }

    /// TRU-003 (#742; the reviewer's second read of 8acf6ece, 8187235865):
    /// rmcp writes a request's params through a JSON value, where an infinite
    /// float is already `null`, so a float in a server's sampling request,
    /// in its model preferences, in a content block of its messages, and in
    /// such a request inside an answer's `inputRequests` is found too.
    #[test]
    fn tru_003_a_float_in_a_requests_params_is_found() {
        let server = |text: &str| -> ServerJsonRpcMessage {
            serde_json::from_str(text).unwrap_or_else(|e| panic!("{text}: {e}"))
        };
        let request = |params: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{params}}}"#
            )
        };
        let block = r#"{"type":"text","text":"t","annotations":{"priority":1e39}}"#;
        let cases = [
            (
                "temperature",
                request(r#"{"messages":[],"maxTokens":1,"temperature":1e39}"#),
            ),
            (
                "a model priority",
                request(
                    r#"{"messages":[],"maxTokens":1,"modelPreferences":{"costPriority":1e39}}"#,
                ),
            ),
            (
                "a content block of its messages",
                request(&format!(
                    r#"{{"messages":[{{"role":"user","content":{block}}}],"maxTokens":1}}"#
                )),
            ),
            (
                "a request in an answer's inputRequests",
                r#"{"jsonrpc":"2.0","id":2,"result":{"resultType":"input_required","inputRequests":{"a":{"method":"sampling/createMessage","params":{"messages":[],"maxTokens":1,"temperature":1e39}}}}}"#
                    .to_owned(),
            ),
        ];
        for (what, text) in &cases {
            assert_eq!(
                parsed_refusal(&server(text)),
                Some(Refusal::NotFinite),
                "{what}: {text}"
            );
        }
        let finite = server(&request(
            r#"{"messages":[],"maxTokens":1,"temperature":0.7,"modelPreferences":{"costPriority":0.5}}"#,
        ));
        assert_eq!(parsed_refusal(&finite), None, "finite numbers");
    }

    /// TRU-003 (#742; the architect's ruling 8207388802 on #746): a number
    /// where rmcp reads an object is handed over by serde_json as a map with
    /// the key `$serde_json::private::Number`, which rmcp keeps as the
    /// object: the parse made a key serde_json keeps for itself, and the
    /// message is refused as one written with it is (#588). Found in a
    /// request, a notification, an answer, and a request held in an
    /// answer's `inputRequests`. Real numbers that do not fit 64 bits, as
    /// values, are not refused.
    #[test]
    fn tru_003_a_key_the_parse_made_is_found_and_a_real_number_passes() {
        let made = Some(Refusal::PrivateKey("$serde_json::private::Number"));
        let request = client(
            r#"{"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"svc__send","arguments":1.5}}"#,
        );
        assert_eq!(parsed_refusal(&request), made, "a request's arguments");
        let server = |text: &str| -> ServerJsonRpcMessage {
            serde_json::from_str(text).unwrap_or_else(|e| panic!("{text}: {e}"))
        };
        let cases = [
            (
                "a notification's _meta",
                r#"{"jsonrpc":"2.0","method":"gress","params":{"e":2,"_meta":37777777777777777777777777777777777777777777777777777777777777,"ssje":"ep"}}"#,
            ),
            (
                "an answer's _meta",
                r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"t"}],"_meta":3777777777777777777777777777777777777777}}"#,
            ),
            (
                "a request's _meta in an answer's inputRequests",
                r#"{"jsonrpc":"2.0","id":2,"result":{"resultType":"input_required","inputRequests":{"a":{"method":"sampling/createMessage","params":{"messages":[],"maxTokens":1,"_meta":3777777777777777777777777777777777777777}}}}}"#,
            ),
        ];
        for (what, text) in cases {
            assert_eq!(parsed_refusal(&server(text)), made, "{what}: {text}");
        }
        let numbers = r#"{"f":1.5,"e":1e5,"w":18446744073709551616}"#;
        let call = client(&format!(
            r#"{{"jsonrpc":"2.0","id":50,"method":"tools/call","params":{{"name":"svc__big","arguments":{numbers}}}}}"#
        ));
        assert_eq!(parsed_refusal(&call), None, "real numbers in arguments");
        let result = server(&format!(
            r#"{{"jsonrpc":"2.0","id":50,"result":{{"content":[{{"type":"text","text":"pong"}}],"structuredContent":{numbers}}}}}"#
        ));
        assert_eq!(
            parsed_refusal(&result),
            None,
            "real numbers in structuredContent"
        );
    }

    /// TRU-003 (#742; the architect's delta read 8208045308 on #746): the
    /// round trip compares two writings of a request, and rmcp keeps a
    /// completion request's `context.arguments` in a `HashMap`, whose order
    /// is its own on each reading. A request with eight such entries, read
    /// 64 times, is never refused.
    #[test]
    fn tru_003_a_completion_request_is_never_refused_for_its_order() {
        let entries: Vec<String> = (1..=8).map(|n| format!(r#""k{n}":"v{n}""#)).collect();
        let text = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"completion/complete","params":{{"ref":{{"type":"ref/prompt","name":"p"}},"argument":{{"name":"a","value":"x"}},"context":{{"arguments":{{{}}}}}}}}}"#,
            entries.join(",")
        );
        for reading in 1..=64 {
            assert_eq!(
                parsed_refusal(&client(&text)),
                None,
                "reading {reading}: {text}"
            );
        }
    }

    const NUMBER: &str = "$serde_json::private::Number";

    fn server(text: &str) -> ServerJsonRpcMessage {
        serde_json::from_str(text).unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    /// A message each step refuses, of each kind, with its refusal and step.
    fn refused() -> Vec<(&'static str, String, Refusal, RefusalStep, bool)> {
        let block = r#"{"type":"text","text":"t","annotations":{"priority":1e39}}"#;
        let sampling = r#"{"messages":[],"maxTokens":1,"temperature":1e39}"#;
        vec![
            (
                "a float in a client's sampling answer",
                format!(
                    r#"{{"jsonrpc":"2.0","id":1,"result":{{"model":"m","role":"assistant","content":{block}}}}}"#
                ),
                Refusal::NotFinite,
                RefusalStep::Walk,
                true,
            ),
            (
                "a float in a server's tool result",
                format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"content":[{block}]}}}}"#),
                Refusal::NotFinite,
                RefusalStep::Walk,
                false,
            ),
            (
                "a float in a server's sampling request",
                format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{sampling}}}"#
                ),
                Refusal::NotFinite,
                RefusalStep::RoundTrip,
                false,
            ),
            (
                "a float in a request held in an answer",
                format!(
                    r#"{{"jsonrpc":"2.0","id":2,"result":{{"resultType":"input_required","inputRequests":{{"a":{{"method":"sampling/createMessage","params":{sampling}}}}}}}}}"#
                ),
                Refusal::NotFinite,
                RefusalStep::RoundTrip,
                false,
            ),
            (
                "a key made in a client's call",
                r#"{"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"svc__send","arguments":1.5}}"#
                    .to_owned(),
                Refusal::PrivateKey(NUMBER),
                RefusalStep::Walk,
                true,
            ),
            (
                "a key made in a server's notification",
                r#"{"jsonrpc":"2.0","method":"gress","params":{"e":2,"_meta":37777777777777777777777777777777777777777777777777777777777777,"ssje":"ep"}}"#
                    .to_owned(),
                Refusal::PrivateKey(NUMBER),
                RefusalStep::Walk,
                false,
            ),
        ]
    }

    /// TRU-003 (#756, criterion 3): the step that refused a message is
    /// named: the walk for a float in rmcp's own types and for a key the
    /// parse made, the round trip for a float rmcp wrote through a JSON
    /// value (a request's params, and a request held in an answer).
    /// `parsed_refusal` gives the same refusal, and nothing for a message
    /// with neither.
    #[test]
    fn tru_003_each_refusal_names_the_step_that_made_it() {
        for (what, text, refusal, step, from_client) in refused() {
            let (stepped, plain) = if from_client {
                let message = client(&text);
                (parsed_refusal_step(&message), parsed_refusal(&message))
            } else {
                let message = server(&text);
                (parsed_refusal_step(&message), parsed_refusal(&message))
            };
            assert_eq!(stepped, Some((refusal.clone(), step)), "{what}: {text}");
            assert_eq!(plain, Some(refusal), "{what}: {text}");
        }
        let finite = server(
            r#"{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{"messages":[],"maxTokens":1,"temperature":0.7}}"#,
        );
        assert_eq!(parsed_refusal_step(&finite), None);
        let numbers = client(
            r#"{"jsonrpc":"2.0","id":50,"method":"tools/call","params":{"name":"svc__big","arguments":{"w":18446744073709551616,"n":1e300}}}"#,
        );
        assert_eq!(parsed_refusal_step(&numbers), None);
    }

    /// TRU-003 (#756, criteria 1 and 2): each refusal holds what it says. A
    /// float that is not finite, found by either step, is a `null` in the
    /// first writing where the text had a number a 32-bit float cannot hold;
    /// a key the parse made is an object with that key in the first writing
    /// where the text had a number.
    #[test]
    fn tru_003_each_refusal_holds_what_it_says() {
        for (what, text, refusal, _, from_client) in refused() {
            let held = if from_client {
                refusal_holds(text.as_bytes(), &client(&text), &refusal)
            } else {
                refusal_holds(text.as_bytes(), &server(&text), &refusal)
            };
            assert_eq!(held, Ok(()), "{what}: {text}");
        }
    }

    /// The refusals a stand-in for `parsed_refusal` gives with no cause:
    /// each reason, and a private key of another name.
    const STAND_INS: [Refusal; 3] = [
        Refusal::NotFinite,
        Refusal::PrivateKey(NUMBER),
        Refusal::PrivateKey("$serde_json::private::RawValue"),
    ];

    /// TRU-003 (#756, criterion 4): `client_messages`' check fails a refusal
    /// with no such cause. A stand-in refuses messages that hold no float
    /// their field cannot hold and no key the parse made: numbers a 32-bit
    /// float cannot hold in arguments rmcp keeps as JSON, a `null` that was
    /// in the text, a finite priority, and a number past 64 bits. Each
    /// refused message is also refused for the other reason, which it does
    /// not hold, and for a private key of another name. A key under
    /// serde_json's private prefix that the text held itself, where it had
    /// no number, is refused by the walk, but the parse did not make it, so
    /// the check fails it too (callgate's scan refuses such a text first,
    /// #588).
    #[test]
    fn tru_003_a_refusal_with_no_cause_fails_the_client_messages_check() {
        let clean = [
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a","arguments":{"n":1e39,"m":null}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{"model":"m","role":"assistant","content":{"type":"text","text":"t","annotations":{"priority":0.5}}}}"#,
            r#"{"jsonrpc":"2.0","id":50,"method":"tools/call","params":{"name":"svc__big","arguments":{"w":18446744073709551616}}}"#,
        ];
        for text in clean {
            let message = client(text);
            assert_eq!(parsed_refusal(&message), None, "{text}");
            for refusal in STAND_INS {
                assert!(
                    refusal_holds(text.as_bytes(), &message, &refusal).is_err(),
                    "{refusal:?}: {text}"
                );
            }
        }
        for (what, text, refusal, _, from_client) in refused() {
            if !from_client {
                continue;
            }
            for other in STAND_INS.into_iter().filter(|other| *other != refusal) {
                assert!(
                    refusal_holds(text.as_bytes(), &client(&text), &other).is_err(),
                    "{what} as {other:?}: {text}"
                );
            }
        }
        let held = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a","arguments":{"k":{"$serde_json::private::x":"s"},"n":1}}}"#;
        let message = client(held);
        let refusal = Refusal::PrivateKey("$serde_json::private::…");
        assert_eq!(
            parsed_refusal_step(&message),
            Some((refusal.clone(), RefusalStep::Walk)),
            "{held}"
        );
        assert!(
            refusal_holds(held.as_bytes(), &message, &refusal).is_err(),
            "{held}"
        );
    }

    /// TRU-003 (#756, criterion 4): `server_messages`' check fails a refusal
    /// with no such cause, as the client's does: a finite temperature, a
    /// `null` and a number a 32-bit float cannot hold at different places of
    /// a tool's structured content, also in two items of one list, and a
    /// number past 64 bits there. Each
    /// refused message is also refused for the other reason, and for a
    /// private key of another name.
    #[test]
    fn tru_003_a_refusal_with_no_cause_fails_the_server_messages_check() {
        let clean = [
            r#"{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{"messages":[],"maxTokens":1,"temperature":0.7}}"#,
            r#"{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"t"}],"structuredContent":{"a":null,"b":1e39}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"t"}],"structuredContent":{"a":[null,1e39]}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"t"}],"structuredContent":{"w":18446744073709551616}}}"#,
        ];
        for text in clean {
            let message = server(text);
            assert_eq!(parsed_refusal(&message), None, "{text}");
            for refusal in STAND_INS {
                assert!(
                    refusal_holds(text.as_bytes(), &message, &refusal).is_err(),
                    "{refusal:?}: {text}"
                );
            }
        }
        for (what, text, refusal, _, from_client) in refused() {
            if from_client {
                continue;
            }
            for other in STAND_INS.into_iter().filter(|other| *other != refusal) {
                assert!(
                    refusal_holds(text.as_bytes(), &server(&text), &other).is_err(),
                    "{what} as {other:?}: {text}"
                );
            }
        }
    }
}
