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
use std::collections::BTreeSet;
use std::fmt;
use std::mem::{Discriminant, discriminant};

use rmcp::model::JsonRpcMessage;
use serde_json::Value;

use callgate_proto::private_key::{NUMBER_KEY, private_name};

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

/// A message [`refusal_holds`] can read again, with the kind it was read as.
/// For tests and the message fuzz targets only (#756).
#[doc(hidden)]
pub trait ParsedMessage: Serialize + DeserializeOwned {
    /// What a kind is compared as.
    type Kind: PartialEq;
    /// The kind of message this was read as.
    fn kind(&self) -> Self::Kind;
}

/// rmcp's JSON-RPC message of either side: its kind is the JSON-RPC kind
/// and the variant of rmcp's request, answer or notification it was read as.
impl<Req, Resp, Noti> ParsedMessage for JsonRpcMessage<Req, Resp, Noti>
where
    Req: Serialize + DeserializeOwned,
    Resp: Serialize + DeserializeOwned,
    Noti: Serialize + DeserializeOwned,
{
    type Kind = (
        Discriminant<Self>,
        Option<Discriminant<Req>>,
        Option<Discriminant<Resp>>,
        Option<Discriminant<Noti>>,
    );

    fn kind(&self) -> Self::Kind {
        let (request, answer, notification) = match self {
            JsonRpcMessage::Request(request) => (Some(discriminant(&request.request)), None, None),
            JsonRpcMessage::Response(answer) => (None, Some(discriminant(&answer.result)), None),
            JsonRpcMessage::Notification(notification) => {
                (None, None, Some(discriminant(&notification.notification)))
            }
            JsonRpcMessage::Error(_) => (None, None, None),
        };
        (discriminant(self), request, answer, notification)
    }
}

// What [`refusal_holds`] says a message lacks, each a phrase that follows
// "the message".
const NOT_PARSED: &str = "has a text that does not parse as such a message";
const NOT_REFUSED_SO: &str = "is not refused for that reason by the function given";
const NO_WIDE_NUMBER: &str = "has no number in its text that a 32-bit float cannot hold";
const CHANGED_NOT_PARSED: &str =
    "does not parse with each number a 32-bit float cannot hold made 1.5";
const CHANGED_KIND: &str =
    "is read as another kind of message with each number a 32-bit float cannot hold made 1.5";
const STILL_REFUSED: &str =
    "is still refused for that reason with each number a 32-bit float cannot hold made 1.5";
const OTHER_PRIVATE_KEY: &str = "names a private key the parse does not make";
const NOT_WRITTEN: &str = "does not write";
const NO_MADE_KEY: &str = "has no object with that key in its first writing whose value is a \
                           number of its text, as serde_json reads it";
const SCAN_ONLY: &str = "can be refused only by callgate's scan, not after the parse";

/// For tests and the message fuzz targets only (#756): whether the message
/// rmcp parses from `text` holds what `refusal` says, as `refuses` (the
/// targets pass [`parsed_refusal`]) gives it, so that a refusal is never a
/// check that did not look. `Err` says what is missing, as a phrase that
/// follows "the message".
///
/// The cause is shown without comparing places, since rmcp writes some
/// fields at another place than the text had them (a struct read from a
/// list, `oneOf` written as `anyOf`; 8216934366 on #767):
///
/// - [`Refusal::NotFinite`], from either step: by taking the cause away. The
///   text has a number a 32-bit float cannot hold; with each such number
///   made `1.5` (a float stays a float) and no other byte changed, the text
///   parses again, as the same kind of message, and `refuses` no longer
///   refuses it as `NotFinite`.
/// - [`Refusal::PrivateKey`]: the name is serde_json's number key, the only
///   one the parse makes, and the first writing has an object with that key
///   whose value is a string that is a number of the text, as
///   `serde_json::Value` reads the text: both come from the same parser,
///   which writes `1e39` as `1e+39` (8216993053 on #767).
///
/// The message must also be refused as `refusal` by `refuses`. A refusal
/// only callgate's scan gives is never held.
#[doc(hidden)]
pub fn refusal_holds<T: ParsedMessage>(
    text: &[u8],
    refusal: &Refusal,
    refuses: impl Fn(&T) -> Option<Refusal>,
) -> Result<(), &'static str> {
    let message = serde_json::from_slice::<T>(text).map_err(|_| NOT_PARSED)?;
    if refuses(&message).as_ref() != Some(refusal) {
        return Err(NOT_REFUSED_SO);
    }
    match refusal {
        Refusal::NotFinite => {
            let (fitting, made) = with_fitting_numbers(text);
            if made == 0 {
                return Err(NO_WIDE_NUMBER);
            }
            let fitting = serde_json::from_slice::<T>(&fitting).map_err(|_| CHANGED_NOT_PARSED)?;
            if fitting.kind() != message.kind() {
                return Err(CHANGED_KIND);
            }
            if refuses(&fitting) == Some(Refusal::NotFinite) {
                return Err(STILL_REFUSED);
            }
            Ok(())
        }
        Refusal::PrivateKey(name) => {
            if *name != NUMBER_KEY {
                return Err(OTHER_PRIVATE_KEY);
            }
            let read = serde_json::from_slice::<Value>(text).map_err(|_| NOT_PARSED)?;
            let written = serde_json::to_value(&message).map_err(|_| NOT_WRITTEN)?;
            let mut numbers = BTreeSet::new();
            each_value(&read, &mut |value| {
                if let Value::Number(number) = value {
                    numbers.insert(number.to_string());
                }
            });
            let mut held = false;
            each_value(&written, &mut |value| {
                held |= value.as_object().is_some_and(|object| {
                    object.iter().any(|(key, value)| {
                        private_name(key) == Some(*name)
                            && value
                                .as_str()
                                .is_some_and(|number| numbers.contains(number))
                    })
                });
            });
            held.then_some(()).ok_or(NO_MADE_KEY)
        }
        Refusal::RepeatedKey { .. } | Refusal::TooDeep => Err(SCAN_ONLY),
    }
}

/// Calls `found` with `value` and each value inside it.
fn each_value(value: &Value, found: &mut dyn FnMut(&Value)) {
    found(value);
    match value {
        Value::Object(object) => object.values().for_each(|item| each_value(item, found)),
        Value::Array(items) => items.iter().for_each(|item| each_value(item, found)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// `text`, a JSON text, with each number a 32-bit float cannot hold made
/// `1.5` and no other byte changed, and how many were made so. A number is
/// what starts with `-` or a digit outside a string, up to the first byte
/// that cannot be in one.
fn with_fitting_numbers(text: &[u8]) -> (Vec<u8>, usize) {
    let mut fitting = Vec::with_capacity(text.len());
    let mut made = 0;
    let mut at = 0;
    let mut in_string = false;
    while let Some(&byte) = text.get(at) {
        if in_string {
            let end = if byte == b'\\' { at + 2 } else { at + 1 };
            in_string = byte != b'"';
            fitting.extend_from_slice(text.get(at..end).unwrap_or(&text[at..]));
            at = end;
        } else if byte == b'-' || byte.is_ascii_digit() {
            let end = text[at..]
                .iter()
                .position(|byte| !matches!(byte, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'))
                .map_or(text.len(), |length| at + length);
            let number = &text[at..end];
            if std::str::from_utf8(number).is_ok_and(wider_than_f32) {
                fitting.extend_from_slice(b"1.5");
                made += 1;
            } else {
                fitting.extend_from_slice(number);
            }
            at = end;
        } else {
            in_string = byte == b'"';
            fitting.push(byte);
            at += 1;
        }
    }
    (fitting, made)
}

/// Whether a 32-bit float cannot hold `number`: rmcp narrows the 64-bit
/// float it reads, so a number past `f32::MAX` reads as infinity. One past
/// what a 64-bit float holds cannot be held either.
fn wider_than_f32(number: &str) -> bool {
    number
        .parse::<f64>()
        .map_or(true, |wide| (wide as f32).is_infinite())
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
        let preferences =
            r#"{"messages":[],"maxTokens":1,"modelPreferences":[null,1e39,null,null]}"#;
        let made = |number: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","id":40,"method":"tools/call","params":{{"name":"svc__send","arguments":{number}}}}}"#
            )
        };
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
                made("1.5"),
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
            // A struct rmcp reads from a list, field by field, and writes as
            // an object (8216860315 on #767): the number is at an index in
            // the text and at a key in the first writing.
            (
                "annotations read from a list, in a server's tool result",
                r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"t","annotations":[null,1e39,null]}]}}"#
                    .to_owned(),
                Refusal::NotFinite,
                RefusalStep::Walk,
                false,
            ),
            (
                "annotations read from a list, in a client's sampling answer",
                r#"{"jsonrpc":"2.0","id":1,"result":{"model":"m","role":"assistant","content":{"type":"text","text":"t","annotations":[null,1e39,null]}}}"#
                    .to_owned(),
                Refusal::NotFinite,
                RefusalStep::Walk,
                true,
            ),
            (
                "annotations read from a list, in a server's resource list",
                r#"{"jsonrpc":"2.0","id":1,"result":{"resources":[{"uri":"u","name":"n","annotations":[null,1e39,null]}]}}"#
                    .to_owned(),
                Refusal::NotFinite,
                RefusalStep::Walk,
                false,
            ),
            (
                "model preferences read from a list, in a server's sampling request",
                format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{preferences}}}"#
                ),
                Refusal::NotFinite,
                RefusalStep::RoundTrip,
                false,
            ),
            (
                "model preferences read from a list, in a request held in an answer",
                format!(
                    r#"{{"jsonrpc":"2.0","id":2,"result":{{"resultType":"input_required","inputRequests":{{"a":{{"method":"sampling/createMessage","params":{preferences}}}}}}}}}"#
                ),
                Refusal::NotFinite,
                RefusalStep::RoundTrip,
                false,
            ),
            (
                "a tool read from a list, in a server's tool list",
                r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[["n",null,null,1.5,null,null,null,null]]}}"#
                    .to_owned(),
                Refusal::PrivateKey(NUMBER),
                RefusalStep::Walk,
                false,
            ),
            (
                "capabilities read from a list, in a client's initialize",
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{"sampling":[1.5,null]},"clientInfo":{"name":"a","version":"1"}}}"#
                    .to_owned(),
                Refusal::PrivateKey(NUMBER),
                RefusalStep::Walk,
                true,
            ),
            // rmcp reads `oneOf` and writes `anyOf` (8216934366 on #767). No
            // number can stand below it (its items are two strings), so the
            // refusal is beside it, in the same request.
            (
                "a key made beside a `oneOf` written as `anyOf`, in a server's elicitation",
                r#"{"jsonrpc":"2.0","id":7,"method":"elicitation/create","params":{"message":"m","requestedSchema":{"type":"object","properties":{"c":{"type":"array","items":{"oneOf":[{"const":"a","title":"A"}]}}}},"_meta":1e39}}"#
                    .to_owned(),
                Refusal::PrivateKey(NUMBER),
                RefusalStep::Walk,
                false,
            ),
            // serde_json writes a number its own way (`1e39` as `1e+39`), on
            // both sides of the check (8216993053 on #767).
            (
                "a key made from a number with an exponent",
                made("1e39"),
                Refusal::PrivateKey(NUMBER),
                RefusalStep::Walk,
                true,
            ),
            (
                "a key made from a number with a capital E and a signed exponent",
                made("1E+5"),
                Refusal::PrivateKey(NUMBER),
                RefusalStep::Walk,
                true,
            ),
            (
                "a key made from a number with a negative exponent",
                made("1e-5"),
                Refusal::PrivateKey(NUMBER),
                RefusalStep::Walk,
                true,
            ),
            (
                "a key made from a negative number",
                made("-2.5"),
                Refusal::PrivateKey(NUMBER),
                RefusalStep::Walk,
                true,
            ),
            (
                "a key made from a fraction that ends in zeros",
                made("1.50"),
                Refusal::PrivateKey(NUMBER),
                RefusalStep::Walk,
                true,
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

    /// Whether `text`, as a message of the side `from_client` says, holds
    /// `refusal` as `refuses` gives it.
    fn holds(
        text: &str,
        from_client: bool,
        refusal: &Refusal,
        refuses: &dyn Fn(&Value) -> Option<Refusal>,
    ) -> Result<(), &'static str> {
        if from_client {
            refusal_holds(
                text.as_bytes(),
                refusal,
                |message: &ClientJsonRpcMessage| {
                    refuses(&serde_json::to_value(message).expect("writes"))
                },
            )
        } else {
            refusal_holds(
                text.as_bytes(),
                refusal,
                |message: &ServerJsonRpcMessage| {
                    refuses(&serde_json::to_value(message).expect("writes"))
                },
            )
        }
    }

    /// Whether `text` holds `refusal` as callgate refuses it after the parse.
    fn holds_for_callgate(
        text: &str,
        from_client: bool,
        refusal: &Refusal,
    ) -> Result<(), &'static str> {
        if from_client {
            refusal_holds::<ClientJsonRpcMessage>(text.as_bytes(), refusal, parsed_refusal)
        } else {
            refusal_holds::<ServerJsonRpcMessage>(text.as_bytes(), refusal, parsed_refusal)
        }
    }

    /// TRU-003 (#756, criteria 1 and 2, as 8216934366 and 8216993053 on #767
    /// amend them): each refusal holds what it says. A float that is not
    /// finite, found by either step, is no longer refused so when each number
    /// of the text a 32-bit float cannot hold is made `1.5`; a key the parse
    /// made has as its value a number of the text as serde_json reads it.
    /// Among them, structs rmcp reads from a list and writes as an object,
    /// a `oneOf` it writes as `anyOf`, and numbers serde_json writes its own
    /// way.
    #[test]
    fn tru_003_each_refusal_holds_what_it_says() {
        for (what, text, refusal, _, from_client) in refused() {
            assert_eq!(
                holds_for_callgate(&text, from_client, &refusal),
                Ok(()),
                "{what}: {text}"
            );
        }
    }

    /// TRU-003 (#756, finding 2 of 8216860315 on #767): a 32-bit float holds
    /// a number up to `f32::MAX` either side of zero, as rmcp narrows the
    /// 64-bit float it reads, and nothing past that, or past what a 64-bit
    /// float holds.
    #[test]
    fn tru_003_a_32_bit_float_holds_a_number_up_to_its_largest() {
        for fits in ["0.5", "-0.5", "0", "3.4028235e38", "-3.4028235e38", "1e-50"] {
            assert!(!wider_than_f32(fits), "{fits}");
        }
        for wide in [
            "3.40282357e38",
            "-3.40282357e38",
            "1e39",
            "-1e39",
            "1e400",
            "-1e400",
            "340282357000000000000000000000000000000",
        ] {
            assert!(wider_than_f32(wide), "{wide}");
        }
    }

    /// A stand-in for the function that refuses, given the message's writing.
    type Refuses = Box<dyn Fn(&Value) -> Option<Refusal>>;

    /// Stand-ins for the function that refuses, as 8216934366 on #767 names
    /// them: every message as `NotFinite`; `NotFinite` when the writing has
    /// a `null`; `PrivateKey` whatever the message holds.
    fn stand_ins() -> [(&'static str, Refuses); 3] {
        fn has_null(value: &Value) -> bool {
            match value {
                Value::Null => true,
                Value::Array(items) => items.iter().any(has_null),
                Value::Object(object) => object.values().any(has_null),
                Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
            }
        }
        [
            ("every message", Box::new(|_| Some(Refusal::NotFinite))),
            (
                "a writing with a null",
                Box::new(|written| has_null(written).then_some(Refusal::NotFinite)),
            ),
            (
                "a made key whatever it holds",
                Box::new(|_| Some(Refusal::PrivateKey(NUMBER))),
            ),
        ]
    }

    /// Checks that each stand-in fails on each of `clean`, which callgate
    /// does not refuse, and refuses at least `floor` of them.
    fn stand_ins_fail(clean: &[&str], from_client: bool, floor: usize) {
        for (name, refuses) in stand_ins() {
            let mut refused = 0;
            for text in clean {
                let Some(refusal) = (if from_client {
                    refuses(&serde_json::to_value(client(text)).expect("writes"))
                } else {
                    refuses(&serde_json::to_value(server(text)).expect("writes"))
                }) else {
                    continue;
                };
                refused += 1;
                assert!(
                    holds(text, from_client, &refusal, refuses.as_ref()).is_err(),
                    "{name}, {refusal:?}: {text}"
                );
            }
            assert!(
                refused >= floor,
                "{name} refused {refused} of {}",
                clean.len()
            );
        }
    }

    /// TRU-003 (#756, criterion 4): `client_messages`' check fails a refusal
    /// with no such cause. Each stand-in refuses messages that hold no float
    /// their field cannot hold and no key the parse made: a number a 32-bit
    /// float cannot hold and a `null` in arguments rmcp keeps as JSON, a
    /// finite priority, and a number past 64 bits. Each message callgate
    /// refuses is also not held for the other reason, which callgate does not
    /// give.
    #[test]
    fn tru_003_a_refusal_with_no_cause_fails_the_client_messages_check() {
        let clean = [
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a","arguments":{"n":1e39,"m":null}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{"model":"m","role":"assistant","content":{"type":"text","text":"t","annotations":{"priority":0.5}}}}"#,
            r#"{"jsonrpc":"2.0","id":50,"method":"tools/call","params":{"name":"svc__big","arguments":{"w":18446744073709551616}}}"#,
        ];
        for text in clean {
            assert_eq!(parsed_refusal(&client(text)), None, "{text}");
        }
        stand_ins_fail(&clean, true, 1);
        for (what, text, refusal, _, from_client) in refused() {
            if !from_client {
                continue;
            }
            for other in [Refusal::NotFinite, Refusal::PrivateKey(NUMBER)] {
                if other != refusal {
                    assert_eq!(
                        holds_for_callgate(&text, true, &other),
                        Err(NOT_REFUSED_SO),
                        "{what} as {other:?}: {text}"
                    );
                }
            }
        }
    }

    /// TRU-003 (#756, criterion 4): `server_messages`' check fails a refusal
    /// with no such cause, as the client's does: a finite temperature, a
    /// `null` and a number a 32-bit float cannot hold in a tool's structured
    /// content, and a number past 64 bits there.
    #[test]
    fn tru_003_a_refusal_with_no_cause_fails_the_server_messages_check() {
        let clean = [
            r#"{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{"messages":[],"maxTokens":1,"temperature":0.7}}"#,
            r#"{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"t"}],"structuredContent":{"a":null,"b":1e39}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"t"}],"structuredContent":{"w":18446744073709551616}}}"#,
        ];
        for text in clean {
            assert_eq!(parsed_refusal(&server(text)), None, "{text}");
        }
        stand_ins_fail(&clean, false, 1);
        for (what, text, refusal, _, from_client) in refused() {
            if from_client {
                continue;
            }
            for other in [Refusal::NotFinite, Refusal::PrivateKey(NUMBER)] {
                if other != refusal {
                    assert_eq!(
                        holds_for_callgate(&text, false, &other),
                        Err(NOT_REFUSED_SO),
                        "{what} as {other:?}: {text}"
                    );
                }
            }
        }
    }

    /// TRU-003 (#756): what the check answers when the cause is missing, each
    /// way, with exact words: a text with no number a 32-bit float cannot
    /// hold (one in a string is not a number, after an escaped quote too),
    /// one still refused with those numbers made `1.5`, and a refusal only
    /// callgate's scan gives.
    #[test]
    fn tru_003_the_check_says_which_part_of_the_cause_is_missing() {
        let finite = r#"{"jsonrpc":"2.0","id":1,"result":{"model":"m","role":"assistant","content":{"type":"text","text":"t","annotations":{"priority":0.5}}}}"#;
        let every = |_: &Value| Some(Refusal::NotFinite);
        assert_eq!(
            holds(finite, true, &Refusal::NotFinite, &every),
            Err(NO_WIDE_NUMBER)
        );
        let strings = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a","arguments":{"s":"1e39","t":"a\"1e39 \\","u":"\\\"-1e39"}}}"#;
        assert_eq!(
            holds(strings, true, &Refusal::NotFinite, &every),
            Err(NO_WIDE_NUMBER)
        );
        let wide = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a","arguments":{"n":1e39}}}"#;
        assert_eq!(
            holds(wide, true, &Refusal::NotFinite, &every),
            Err(STILL_REFUSED)
        );
        for scan in [
            Refusal::TooDeep,
            Refusal::RepeatedKey {
                key: "a".to_owned(),
                cut: false,
            },
        ] {
            let only = |_: &Value| Some(scan.clone());
            assert_eq!(holds(wide, true, &scan, &only), Err(SCAN_ONLY), "{scan:?}");
        }
    }

    /// TRU-003 (#756): a key under serde_json's private prefix that is not
    /// the number key is never held: the parse makes no other (8216934366 on
    /// #767). The walk refuses one the text held itself, whose value is a
    /// number of the text; callgate's scan refuses such a text first (#588).
    #[test]
    fn tru_003_a_private_key_the_parse_does_not_make_is_not_held() {
        let held = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a","arguments":{"k":{"$serde_json::private::x":"1"},"n":1}}}"#;
        let refusal = Refusal::PrivateKey("$serde_json::private::…");
        assert_eq!(
            parsed_refusal_step(&client(held)),
            Some((refusal.clone(), RefusalStep::Walk)),
            "{held}"
        );
        assert_eq!(
            holds_for_callgate(held, true, &refusal),
            Err(OTHER_PRIVATE_KEY),
            "{held}"
        );
    }

    /// A stand-in for a parsed message: the text as a JSON value, written as
    /// an object with the number key whose value is the text's `write`, of
    /// the kind its `big` says, and that does not parse with a `1.5` when
    /// its `strict` is true.
    struct StandIn(Value);

    impl<'de> serde::Deserialize<'de> for StandIn {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let value = Value::deserialize(deserializer)?;
            if value.get("strict") == Some(&Value::Bool(true)) && value.to_string().contains("1.5")
            {
                return Err(serde::de::Error::custom("a 1.5"));
            }
            Ok(StandIn(value))
        }
    }

    impl Serialize for StandIn {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut object = serde_json::Map::new();
            object.insert(
                NUMBER.to_owned(),
                self.0.get("write").cloned().unwrap_or(Value::Null),
            );
            object.serialize(serializer)
        }
    }

    impl ParsedMessage for StandIn {
        type Kind = Option<bool>;
        fn kind(&self) -> Option<bool> {
            self.0
                .get("big")
                .and_then(Value::as_f64)
                .map(|big| big > 1e30)
        }
    }

    /// TRU-003 (#756, 8216934366 on #767): a made key holds only when its
    /// value is a number of the text, as serde_json reads it. A stand-in
    /// parse that writes the key with another number is not held.
    #[test]
    fn tru_003_a_made_key_holds_only_a_number_of_its_text() {
        let made = |_: &StandIn| Some(Refusal::PrivateKey(NUMBER));
        let refusal = Refusal::PrivateKey(NUMBER);
        assert_eq!(
            refusal_holds(br#"{"a":1e39,"write":"1e+39"}"#, &refusal, made),
            Ok(())
        );
        assert_eq!(
            refusal_holds(br#"{"a":1.5,"write":"9.5"}"#, &refusal, made),
            Err(NO_MADE_KEY)
        );
        assert_eq!(
            refusal_holds(br#"{"a":1.5,"write":1.5}"#, &refusal, made),
            Err(NO_MADE_KEY)
        );
    }

    /// TRU-003 (#756, 8216934366 on #767): with each number a 32-bit float
    /// cannot hold made `1.5`, the text must parse again, as the same kind of
    /// message; one that does not parse, or is read as another kind, is not
    /// held, whatever the function then says. One that stays its kind and is
    /// no longer refused is held.
    #[test]
    fn tru_003_a_float_holds_only_when_the_message_parses_again_as_its_kind() {
        let wide = |message: &StandIn| {
            message
                .0
                .get("n")
                .and_then(Value::as_f64)
                .is_some_and(|n| n > 1e30)
                .then_some(Refusal::NotFinite)
        };
        assert_eq!(
            refusal_holds(br#"{"n":1e39}"#, &Refusal::NotFinite, wide),
            Ok(())
        );
        assert_eq!(
            refusal_holds(br#"{"n":1e39,"strict":true}"#, &Refusal::NotFinite, wide),
            Err(CHANGED_NOT_PARSED)
        );
        let big = |message: &StandIn| (message.kind() == Some(true)).then_some(Refusal::NotFinite);
        assert_eq!(
            refusal_holds(br#"{"big":1e39}"#, &Refusal::NotFinite, big),
            Err(CHANGED_KIND)
        );
    }

    /// TRU-003 (#756, finding 1 of 8219602789 on #767, as 8219876430 rules):
    /// a refusal for a key the parse made holds only under serde_json's
    /// number key. The text holds a number and the same number as a string,
    /// and a stand-in refuses it for a made key whatever it holds: no key of
    /// its writing is the number key, so it is not held.
    #[test]
    fn tru_003_a_made_key_is_held_only_under_the_number_key() {
        let text = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a","arguments":{"n":7.5,"s":"7.5"}}}"#;
        let made = |_: &Value| Some(Refusal::PrivateKey(NUMBER));
        assert_eq!(parsed_refusal(&client(text)), None);
        assert_eq!(
            holds(text, true, &Refusal::PrivateKey(NUMBER), &made),
            Err(NO_MADE_KEY)
        );
    }

    /// TRU-003 (#756, finding 2 of 8219602789 on #767, as 8219876430 rules):
    /// every number a 32-bit float cannot hold is made 1.5, not only the
    /// first. A tool result with two of them is refused for a float that is
    /// not finite, and holds.
    #[test]
    fn tru_003_every_wide_number_is_made_1_5() {
        let text = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"t","annotations":{"priority":1e39}},{"type":"text","text":"t","annotations":{"priority":-1e40}}]}}"#;
        assert_eq!(parsed_refusal(&server(text)), Some(Refusal::NotFinite));
        assert_eq!(holds_for_callgate(text, false, &Refusal::NotFinite), Ok(()));
    }

    /// TRU-003 (#756, finding 3 of 8219602789 on #767, as 8219876430 rules):
    /// a wide number is made 1.5 whole, with its `+`, its capital `E` and
    /// its point. A tool result with each spelling is refused for a float
    /// that is not finite, and holds.
    #[test]
    fn tru_003_a_wide_number_is_made_1_5_whole_in_each_spelling() {
        for number in ["1e+39", "1E39", "1E+39", "1.0e39", "-1.5E+40"] {
            let text = format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"content":[{{"type":"text","text":"t","annotations":{{"priority":{number}}}}}]}}}}"#
            );
            assert_eq!(
                parsed_refusal(&server(&text)),
                Some(Refusal::NotFinite),
                "{number}"
            );
            assert_eq!(
                holds_for_callgate(&text, false, &Refusal::NotFinite),
                Ok(()),
                "{number}"
            );
        }
    }

    /// TRU-003 (#756, finding 4 of 8219602789 on #767, as 8219876430 rules):
    /// the kind of one of rmcp's messages is its JSON-RPC kind and the
    /// variant of rmcp's request, answer or notification it was read as.
    /// Two requests, two answers and two notifications, each pair of one
    /// JSON-RPC kind, are of different kinds.
    #[test]
    fn tru_003_rmcp_messages_of_one_json_rpc_kind_differ_by_variant() {
        let sampling = server(
            r#"{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{"messages":[],"maxTokens":1}}"#,
        );
        let ping = server(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
        assert!(sampling.kind().0 == ping.kind().0, "both are requests");
        assert!(
            sampling.kind() != ping.kind(),
            "a sampling request and a ping"
        );
        let sampled = client(
            r#"{"jsonrpc":"2.0","id":1,"result":{"model":"m","role":"assistant","content":{"type":"text","text":"t"}}}"#,
        );
        let roots = client(r#"{"jsonrpc":"2.0","id":2,"result":{"roots":[]}}"#);
        assert!(sampled.kind().0 == roots.kind().0, "both are answers");
        assert!(
            sampled.kind() != roots.kind(),
            "a sampling answer and a roots list"
        );
        let initialized = client(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        let roots_changed =
            client(r#"{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}"#);
        assert!(
            initialized.kind().0 == roots_changed.kind().0,
            "both are notifications"
        );
        assert!(
            initialized.kind() != roots_changed.kind(),
            "initialized and the roots list changed"
        );
    }
}
