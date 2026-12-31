//! Compact, schema-guided Part 1 (`fval::wire`) records for mesh transports.
//!
//! A record has a compact `TAGGED` (`0xF4`) envelope and a nested payload container.
//! JSON-RPC's `jsonrpc`, `params`, and `result` wrappers are not part of this wire format.

use std::collections::BTreeMap;

use anyhow::{Context, Result, anyhow, bail};
use fval::flat::{Builder as FlatBuilder, Flat, Kind as FlatKind, Val as FlatVal};
use fval::wire::{Decoder, Encoder, Token};
use serde_json::{Map, Number, Value};

use crate::tagged::{NameOrTag, TaggedRecord};

pub const MAX_RECORD_LEN: usize = 64 * 1024;
/// Firmware UART/BLE control records are deliberately bounded below 4 KiB.
pub const ESP_RECORD_MAX: usize = 4_000;
pub const METHOD: u16 = 0;
pub const ID: u16 = 1;
pub const FROM: u16 = 2;
pub const TO: u16 = 3;
pub const STATUS: u16 = 4;
pub const ERROR: u16 = 5;
pub const PAYLOAD: u16 = 6;
pub const TYPE: u16 = 7;
pub const SEQ: u16 = 8;
pub const TS_MS: u16 = 9;
pub const NAME: u16 = 10;
pub const FLAGS: u16 = 11;
pub const COUNT: u16 = 12;
pub const TOTAL: u16 = 13;
pub const MORE: u16 = 14;
pub const CODE: u16 = 15;
pub const SEGMENT_ID: u16 = 32;
pub const SEGMENT_OFFSET: u16 = 33;
pub const SEGMENT_TOTAL: u16 = 34;
pub const SEGMENT_HASH: u16 = 35;
pub const SEGMENT_INDEX: u16 = 36;
pub const SEGMENT_COUNT: u16 = 37;
pub const SEGMENT_METHOD: u16 = 0;

const COMMON: &[(u16, &str)] = &[
    (METHOD, "method"),
    (ID, "id"),
    (FROM, "from"),
    (TO, "to"),
    (STATUS, "status"),
    (ERROR, "error"),
    (PAYLOAD, "payload"),
    (TYPE, "type"),
    (SEQ, "seq"),
    (TS_MS, "ts_ms"),
    (NAME, "name"),
    (FLAGS, "flags"),
    (COUNT, "count"),
    (TOTAL, "total"),
    (MORE, "more"),
    (SEGMENT_ID, "segment_id"),
    (SEGMENT_OFFSET, "segment_offset"),
    (SEGMENT_TOTAL, "segment_total"),
    (SEGMENT_HASH, "segment_hash"),
    (SEGMENT_INDEX, "segment_index"),
    (SEGMENT_COUNT, "segment_count"),
    (CODE, "code"),
];

fn map_wire_err(e: fval::Error) -> anyhow::Error {
    anyhow!("wire error: {e}")
}

/// Encode the format-neutral gateway record as a Part 1 `TAGGED` (`0xF4`) container.
/// Root keys are strictly ascending (`1..=14`, with key 11 reserved for `frpc` extensions)
/// so the same schema IDs are valid protobuf field numbers.
pub fn encode_record(record: &TaggedRecord) -> Result<Vec<u8>> {
    let kind = record.kind()?;
    let is_reply = matches!(
        kind,
        crate::tagged::RecordKind::Response | crate::tagged::RecordKind::Error
    );
    let mut encoder = Encoder::to_vec();
    encoder.begin_tagged().map_err(map_wire_err)?;
    if !is_reply {
        if let NameOrTag::Name(name) = &record.component
            && !name.is_empty()
        {
            encoder.u64(1).map_err(map_wire_err)?;
            encoder.bytes(name.as_bytes()).map_err(map_wire_err)?;
        }
        encoder.u64(2).map_err(map_wire_err)?;
        encode_name_or_tag(&mut encoder, &record.method)?;
    }
    if let Some(id) = &record.id {
        encoder.u64(3).map_err(map_wire_err)?;
        encode_value(&mut encoder, id)?;
    }
    if !record.params.is_empty() {
        encoder.u64(4).map_err(map_wire_err)?;
        encoder.begin_list().map_err(map_wire_err)?;
        for value in &record.params {
            encode_value(&mut encoder, value)?;
        }
        encoder.end().map_err(map_wire_err)?;
    }
    if !record.env.is_empty() {
        encoder.u64(5).map_err(map_wire_err)?;
        encode_env_map(&mut encoder, &record.env)?;
    }
    if let Some(result) = &record.result {
        encoder.u64(6).map_err(map_wire_err)?;
        encode_value(&mut encoder, result)?;
    }
    if let Some(error) = &record.error {
        encoder.u64(7).map_err(map_wire_err)?;
        encode_value(&mut encoder, error)?;
    }
    if let Some(timeout) = record.timeout {
        encoder.u64(8).map_err(map_wire_err)?;
        encoder.u64(timeout).map_err(map_wire_err)?;
    }
    if let Some(to) = &record.to {
        encoder.u64(9).map_err(map_wire_err)?;
        encode_value(&mut encoder, to)?;
    }
    if let Some(data) = &record.data {
        encoder.u64(10).map_err(map_wire_err)?;
        encoder.bytes(data).map_err(map_wire_err)?;
    }
    if let Some(from) = &record.from {
        encoder.u64(12).map_err(map_wire_err)?;
        encode_peer_identity_wire(&mut encoder, from)?;
    }
    if !is_reply
        && let NameOrTag::Tag(cid) = record.component
        && cid != 0
    {
        encoder.u64(13).map_err(map_wire_err)?;
        encoder.u64(u64::from(cid)).map_err(map_wire_err)?;
    }
    encoder.end().map_err(map_wire_err)?;
    Ok(encoder.finish_vec())
}

fn encode_env_map(
    encoder: &mut Encoder<Vec<u8>>,
    env: &BTreeMap<NameOrTag, Value>,
) -> Result<()> {
    enum EnvEntry<'a> {
        Tag(u32, &'a Value, Option<Vec<u8>>),
        Name(&'a str, &'a Value, Option<Vec<u8>>),
    }
    let mut entries = Vec::with_capacity(env.len());
    let mut all_valid_tags = true;
    for (key, value) in env {
        if let NameOrTag::Name(name) = key
            && let Some((stripped, bytes)) = encoded_byte_field(name, value)?
        {
            if let Ok(tag) = stripped.parse::<u32>()
                && tag >= 1
                && tag <= fval::MAX_TAG
            {
                entries.push(EnvEntry::Tag(tag, value, Some(bytes)));
            } else {
                all_valid_tags = false;
                entries.push(EnvEntry::Name(stripped, value, Some(bytes)));
            }
            continue;
        }
        match key {
            NameOrTag::Tag(tag) if *tag >= 1 && *tag <= fval::MAX_TAG => {
                entries.push(EnvEntry::Tag(*tag, value, None));
            }
            NameOrTag::Tag(tag) => {
                all_valid_tags = false;
                entries.push(EnvEntry::Tag(*tag, value, None));
            }
            NameOrTag::Name(name) => {
                all_valid_tags = false;
                entries.push(EnvEntry::Name(name.as_str(), value, None));
            }
        }
    }

    if all_valid_tags {
        entries.sort_by_key(|e| match e {
            EnvEntry::Tag(t, _, _) => *t,
            EnvEntry::Name(_, _, _) => 0,
        });
        // Verify strictly ascending (no duplicate tags after stripping `_hex`/`_b64`).
        let strictly_ascending = entries.windows(2).all(|w| {
            let EnvEntry::Tag(a, _, _) = w[0] else {
                return false;
            };
            let EnvEntry::Tag(b, _, _) = w[1] else {
                return false;
            };
            a < b
        });
        if strictly_ascending {
            encoder.begin_tagged().map_err(map_wire_err)?;
            for entry in entries {
                if let EnvEntry::Tag(tag, value, raw_bytes) = entry {
                    encoder.u64(u64::from(tag)).map_err(map_wire_err)?;
                    if let Some(bytes) = raw_bytes {
                        encoder.bytes(&bytes).map_err(map_wire_err)?;
                    } else {
                        encode_value(encoder, value)?;
                    }
                }
            }
            encoder.end().map_err(map_wire_err)?;
            return Ok(());
        }
    }

    encoder.begin_map().map_err(map_wire_err)?;
    for entry in entries {
        match entry {
            EnvEntry::Tag(tag, value, raw_bytes) => {
                encoder.u64(u64::from(tag)).map_err(map_wire_err)?;
                if let Some(bytes) = raw_bytes {
                    encoder.bytes(&bytes).map_err(map_wire_err)?;
                } else {
                    encode_value(encoder, value)?;
                }
            }
            EnvEntry::Name(name, value, raw_bytes) => {
                encoder.bytes(name.as_bytes()).map_err(map_wire_err)?;
                if let Some(bytes) = raw_bytes {
                    encoder.bytes(&bytes).map_err(map_wire_err)?;
                } else {
                    encode_value(encoder, value)?;
                }
            }
        }
    }
    encoder.end().map_err(map_wire_err)?;
    Ok(())
}

/// Decode a gateway record without requiring a schema. Unknown numeric names
/// remain numeric and become `@N` only in text/JSON adapters.
pub fn decode_record(bytes: &[u8]) -> Result<TaggedRecord> {
    let mut decoder = Decoder::new(bytes);
    match decoder.next().map_err(map_wire_err)? {
        Token::BeginTagged | Token::BeginMap => {}
        other => bail!("record root must be TAGGED or MAP, got {other:?}"),
    }
    let mut component = None;
    let mut method = None;
    let mut id = None;
    let mut params = Vec::new();
    let mut env = BTreeMap::new();
    let mut result = None;
    let mut error = None;
    let mut to = None;
    let mut timeout = None;
    let mut data = None;
    let mut from = None;

    while !decoder.consume_break() {
        let key = decoder.u64().map_err(map_wire_err)?;
        match key {
            1 => component = Some(decode_name_or_tag(&decode_value(&mut decoder)?)?),
            2 => method = Some(decode_name_or_tag(&decode_value(&mut decoder)?)?),
            3 => id = Some(decode_value(&mut decoder)?),
            4 => {
                params = decode_value(&mut decoder)?
                    .as_array()
                    .cloned()
                    .ok_or_else(|| anyhow!("tagged record params must be an array"))?;
            }
            5 => {
                let values = decode_value(&mut decoder)?;
                let values = values
                    .as_object()
                    .ok_or_else(|| anyhow!("tagged record fields must be a map"))?;
                for (key, value) in values {
                    let key = key
                        .parse::<u32>()
                        .map(NameOrTag::Tag)
                        .unwrap_or_else(|_| NameOrTag::parse(key));
                    env.insert(key, value.clone());
                }
            }
            6 => result = Some(decode_value(&mut decoder)?),
            7 => error = Some(decode_value(&mut decoder)?),
            8 => timeout = Some(decoder.u64().map_err(map_wire_err)?),
            9 => to = Some(decode_value(&mut decoder)?),
            10 => data = Some(decoder.bytes().map_err(map_wire_err)?.to_vec()),
            12 => from = Some(decode_peer_identity(decode_value(&mut decoder)?)?),
            13 => {
                let cid = u32::try_from(decoder.u64().map_err(map_wire_err)?)
                    .context("envelope cid exceeds u32")?;
                if cid != 0 {
                    component = Some(NameOrTag::Tag(cid));
                }
            }
            14 => {
                let event = u32::try_from(decoder.u64().map_err(map_wire_err)?)
                    .context("envelope event exceeds u32")?;
                if event != 0 && method.is_none() {
                    method = Some(NameOrTag::Tag(event));
                }
            }
            _ => decoder.skip().map_err(map_wire_err)?,
        }
    }
    if !decoder.is_finished() {
        bail!("trailing wire data");
    }
    let is_reply = result.is_some() || error.is_some();
    let mut record = TaggedRecord {
        component: match component {
            Some(c) => c,
            None if is_reply => NameOrTag::default(),
            None => bail!("record lacks component"),
        },
        method: match method {
            Some(m) => m,
            None if is_reply => NameOrTag::default(),
            None => bail!("record lacks method"),
        },
        id,
        params,
        env,
        result,
        error,
        to,
        timeout,
        data,
        from,
    };
    if is_reply {
        record.component = NameOrTag::default();
        record.method = NameOrTag::default();
    }
    record.kind()?;
    Ok(record)
}

fn encode_name_or_tag(encoder: &mut Encoder<Vec<u8>>, value: &NameOrTag) -> Result<()> {
    match value {
        NameOrTag::Name(value) => encoder.bytes(value.as_bytes()).map_err(map_wire_err)?,
        NameOrTag::Tag(value) => encoder.u64(u64::from(*value)).map_err(map_wire_err)?,
    };
    Ok(())
}

/// Encode only a record's tagged field map as Part 1 wire bytes.
pub fn encode_record_fields(record: &TaggedRecord) -> Result<Vec<u8>> {
    let mut encoder = Encoder::to_vec();
    encode_env_map(&mut encoder, &record.env)?;
    Ok(encoder.finish_vec())
}

/// Encode one JSON value as a Part 1 wire item: the inverse of [`decode_value_bytes`],
/// with the same conventions (numeric string keys become integer keys, and a
/// `_hex` or `_b64` key suffix marks a byte string).
pub fn encode_value_bytes(value: &Value) -> Result<Vec<u8>> {
    let mut encoder = Encoder::to_vec();
    encode_value(&mut encoder, value)?;
    Ok(encoder.finish_vec())
}

/// Encode a JSON value as Part 1 wire keeping all JSON object keys as byte/text strings
/// (no numeric-key or `_hex`/`_b64` translation), matching `mesh-api-gen`'s `api.cbor` encoding.
pub fn encode_plain_value_bytes(value: &Value) -> Result<Vec<u8>> {
    let mut encoder = Encoder::to_vec();
    encode_plain_value(&mut encoder, value)?;
    Ok(encoder.finish_vec())
}

pub(crate) fn encode_plain_value(encoder: &mut Encoder<Vec<u8>>, value: &Value) -> Result<()> {
    match value {
        Value::Null => encoder.none().map_err(map_wire_err)?,
        Value::Bool(value) => encoder.bool(*value).map_err(map_wire_err)?,
        Value::Number(value) => {
            if let Some(value) = value.as_u64() {
                encoder.u64(value).map_err(map_wire_err)?;
            } else if let Some(value) = value.as_i64() {
                encoder.i64(value).map_err(map_wire_err)?;
            } else {
                encoder.f64(value.as_f64().unwrap()).map_err(map_wire_err)?;
            }
        }
        Value::String(value) => encoder.bytes(value.as_bytes()).map_err(map_wire_err)?,
        Value::Array(values) => {
            encoder.begin_list().map_err(map_wire_err)?;
            for value in values {
                encode_plain_value(encoder, value)?;
            }
            encoder.end().map_err(map_wire_err)?;
        }
        Value::Object(values) => {
            encoder.begin_map().map_err(map_wire_err)?;
            for (key, value) in values {
                encoder.bytes(key.as_bytes()).map_err(map_wire_err)?;
                encode_plain_value(encoder, value)?;
            }
            encoder.end().map_err(map_wire_err)?;
        }
    }
    Ok(())
}

pub fn decode_value_bytes(bytes: &[u8]) -> Result<Value> {
    let mut decoder = Decoder::new(bytes);
    let value = decode_value(&mut decoder)?;
    if !decoder.is_finished() {
        bail!("trailing wire value data");
    }
    Ok(value)
}

fn decode_name_or_tag(value: &Value) -> Result<NameOrTag> {
    match value {
        Value::String(value) => Ok(NameOrTag::parse(value)),
        Value::Number(value) => value
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .map(NameOrTag::Tag)
            .ok_or_else(|| anyhow!("invalid numeric tag")),
        _ => bail!("name/tag must be text or integer"),
    }
}

/// Numeric tags loaded from a curated `tools.json` catalog.
#[derive(Clone, Debug, Default)]
pub struct Catalog {
    methods: BTreeMap<String, u16>,
    method_names: BTreeMap<u16, String>,
    fields: BTreeMap<String, BTreeMap<String, u16>>,
}

impl Catalog {
    /// Build a catalog from either the legacy array or `{ "tools": [...] }` form.
    pub fn from_tools_json(value: &Value) -> Result<Self> {
        let tools = value
            .get("tools")
            .and_then(Value::as_array)
            .or_else(|| value.as_array())
            .ok_or_else(|| anyhow!("tools catalog must be an array or object with tools"))?;
        let mut catalog = Self::default();
        for tool in tools {
            let Some(name) = tool.get("name").and_then(Value::as_str) else {
                continue;
            };
            let annotation = tool.get("x-mesh-cbor").or_else(|| tool.get("x-cbor"));
            let method_id = annotation
                .and_then(|a| a.get("id"))
                .and_then(Value::as_u64)
                .or_else(|| tool.get("x-method-index").and_then(Value::as_u64));
            if annotation.is_none() && method_id.is_none() {
                continue;
            }
            if let Some(id) = method_id {
                let id = u16::try_from(id).context("method id exceeds u16")?;
                catalog.methods.insert(name.to_owned(), id);
                catalog.method_names.insert(id, name.to_owned());
            }
            if let Some(properties) = tool
                .pointer("/inputSchema/properties")
                .and_then(Value::as_object)
            {
                let fields = catalog.fields.entry(name.to_owned()).or_default();
                for (field, schema) in properties {
                    if let Some(id) = schema
                        .get("x-mesh-cbor")
                        .and_then(|x| x.get("id"))
                        .and_then(Value::as_u64)
                        .or_else(|| schema.get("x-protobuf-index").and_then(Value::as_u64))
                    {
                        fields.insert(
                            field.clone(),
                            u16::try_from(id).context("field id exceeds u16")?,
                        );
                    }
                }
            }
        }
        Ok(catalog)
    }
}

#[derive(Clone, Debug)]
enum Key {
    Num(u32),
    Text(String),
}

/// Convert JSON or JSON-RPC to a compact envelope and nested payload record.
pub fn encode_json(value: &Value, catalog: &Catalog) -> Result<Vec<u8>> {
    let object = flatten(value)?;
    let method = object
        .get("method")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let mut encoder = Encoder::to_vec();
    encoder.begin_map().map_err(map_wire_err)?;
    for (id, name) in COMMON {
        if *id == PAYLOAD {
            continue;
        }
        if let Some(value) = object.get(*name) {
            encoder.u64(u64::from(*id)).map_err(map_wire_err)?;
            if *id == METHOD
                && let Some(name) = value.as_str()
                && let Some(id) = catalog.methods.get(name)
            {
                encoder.u64(u64::from(*id)).map_err(map_wire_err)?;
                continue;
            }
            encode_value(&mut encoder, value)?;
        }
    }
    encoder.u64(u64::from(PAYLOAD)).map_err(map_wire_err)?;
    encoder.begin_map().map_err(map_wire_err)?;
    for (name, value) in &object {
        if COMMON.iter().any(|(_, common)| *common == name) {
            continue;
        }
        match catalog
            .fields
            .get(method.as_deref().unwrap_or_default())
            .and_then(|fields| fields.get(name))
        {
            Some(id) => encoder.u64(u64::from(*id)).map_err(map_wire_err)?,
            None => encoder.bytes(name.as_bytes()).map_err(map_wire_err)?,
        };
        encode_value(&mut encoder, value)?;
    }
    if let Some(value) = object.get("payload") {
        encoder.bytes(b"data").map_err(map_wire_err)?;
        encode_value(&mut encoder, value)?;
    }
    encoder.end().map_err(map_wire_err)?;
    encoder.end().map_err(map_wire_err)?;
    let encoded = encoder.finish_vec();
    if encoded.len() > MAX_RECORD_LEN {
        bail!("wire record exceeds {MAX_RECORD_LEN} bytes");
    }
    Ok(encoded)
}

/// Decode a compact wire envelope to a JSON object with a nested `payload`.
pub fn decode_json(bytes: &[u8], catalog: &Catalog) -> Result<Value> {
    if bytes.len() > MAX_RECORD_LEN {
        bail!("wire record exceeds {MAX_RECORD_LEN} bytes");
    }
    let mut decoder = Decoder::new(bytes);
    let root = decode_value(&mut decoder)?;
    if !decoder.is_finished() {
        bail!("trailing wire data");
    }
    let root = root
        .as_object()
        .ok_or_else(|| anyhow!("wire record must be a map"))?;
    let mut object = Map::new();
    let method = root.get(&METHOD.to_string()).and_then(|value| match value {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => value
            .as_u64()
            .and_then(|id| catalog.method_names.get(&(id as u16)).cloned()),
        _ => None,
    });
    for (id, name) in COMMON {
        if *id == PAYLOAD {
            continue;
        }
        if let Some(value) = root.get(&id.to_string()) {
            object.insert((*name).to_owned(), value.clone());
        }
    }
    if let Some(ref method) = method {
        object.insert("method".to_owned(), Value::String(method.clone()));
    }
    let payload = root
        .get(&PAYLOAD.to_string())
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    let payload = rename_payload(payload, method.as_deref(), catalog)?;
    object.insert("payload".to_owned(), payload);
    Ok(Value::Object(object))
}

fn rename_payload(value: Value, method: Option<&str>, catalog: &Catalog) -> Result<Value> {
    let Value::Object(values) = value else {
        bail!("wire payload must be a map");
    };
    let mut payload = Map::new();
    for (key, value) in values {
        let name = key
            .parse::<u16>()
            .ok()
            .and_then(|id| {
                method
                    .and_then(|method| catalog.fields.get(method))
                    .and_then(|fields| {
                        fields
                            .iter()
                            .find(|(_, value)| **value == id)
                            .map(|(name, _)| name.clone())
                    })
            })
            .unwrap_or(key);
        payload.insert(name, value);
    }
    Ok(Value::Object(payload))
}

fn flatten(value: &Value) -> Result<Map<String, Value>> {
    let source = value
        .as_object()
        .ok_or_else(|| anyhow!("wire input must be a JSON object"))?;
    let mut flat = Map::new();
    for (key, value) in source {
        if key == "jsonrpc" {
            continue;
        }
        if (key == "params" || key == "result") && value.is_object() {
            for (name, item) in value.as_object().unwrap() {
                flat.insert(name.clone(), item.clone());
            }
        } else {
            flat.insert(key.clone(), value.clone());
        }
    }
    Ok(flat)
}

fn encode_value(encoder: &mut Encoder<Vec<u8>>, value: &Value) -> Result<()> {
    match value {
        Value::Null => encoder.none().map_err(map_wire_err)?,
        Value::Bool(value) => encoder.bool(*value).map_err(map_wire_err)?,
        Value::Number(value) => {
            if let Some(value) = value.as_u64() {
                encoder.u64(value).map_err(map_wire_err)?;
            } else if let Some(value) = value.as_i64() {
                encoder.i64(value).map_err(map_wire_err)?;
            } else {
                encoder.f64(value.as_f64().unwrap()).map_err(map_wire_err)?;
            }
        }
        Value::String(value) => encoder.bytes(value.as_bytes()).map_err(map_wire_err)?,
        Value::Array(values) => {
            encoder.begin_list().map_err(map_wire_err)?;
            for value in values {
                encode_value(encoder, value)?;
            }
            encoder.end().map_err(map_wire_err)?;
        }
        Value::Object(values) => {
            encoder.begin_map().map_err(map_wire_err)?;
            for (key, value) in values {
                if let Some((name, bytes)) = encoded_byte_field(key, value)? {
                    if let Ok(tag) = name.parse::<u32>() {
                        encoder.u64(u64::from(tag)).map_err(map_wire_err)?;
                    } else {
                        encoder.bytes(name.as_bytes()).map_err(map_wire_err)?;
                    }
                    encoder.bytes(&bytes).map_err(map_wire_err)?;
                } else if let Ok(key) = key.parse::<u32>() {
                    encoder.u64(u64::from(key)).map_err(map_wire_err)?;
                    encode_value(encoder, value)?;
                } else {
                    encoder.bytes(key.as_bytes()).map_err(map_wire_err)?;
                    encode_value(encoder, value)?;
                }
            }
            encoder.end().map_err(map_wire_err)?;
        }
    }
    Ok(())
}

/// Recognize the `_hex`/`_b64` byte-string key convention and return the
/// stripped key with the decoded bytes. Returns `None` for ordinary keys.
fn encoded_byte_field<'a>(key: &'a str, value: &Value) -> Result<Option<(&'a str, Vec<u8>)>> {
    type Decode = fn(&str) -> Result<Vec<u8>>;
    let (name, decode): (&str, Decode) = match key.strip_suffix("_hex") {
        Some(name) => (name, decode_hex),
        None => match key.strip_suffix("_b64") {
            Some(name) => (name, decode_base64),
            None => return Ok(None),
        },
    };
    let text = value
        .as_str()
        .ok_or_else(|| anyhow!("byte field `{key}` requires a text value"))?;
    Ok(Some((name, decode(text)?)))
}

fn decode_hex(value: &str) -> Result<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        bail!("hex byte string length must be even");
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digit = |byte| match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                b'A'..=b'F' => Some(byte - b'A' + 10),
                _ => None,
            };
            Ok((digit(pair[0]).context("invalid hex byte string")? << 4)
                | digit(pair[1]).context("invalid hex byte string")?)
        })
        .collect()
}

fn decode_base64(value: &str) -> Result<Vec<u8>> {
    fval_convert::b64_decode(value).map_err(|_| anyhow!("invalid base64 byte string"))
}

fn decode_key(decoder: &mut Decoder<'_>) -> Result<Key> {
    match decoder.next().map_err(map_wire_err)? {
        Token::Uint(v) => Ok(Key::Num(u32::try_from(v).context("map key exceeds u32")?)),
        Token::Bytes(b) => {
            let s = std::str::from_utf8(b).context("map key is not valid UTF-8")?;
            Ok(Key::Text(s.to_owned()))
        }
        other => bail!("unsupported map key {other:?}"),
    }
}

fn bytes_to_json(b: &[u8]) -> Value {
    let is_printable_text = !b
        .iter()
        .any(|&c| c < 0x20 && !matches!(c, b'\t' | b'\n' | b'\r'));
    if is_printable_text && let Ok(s) = std::str::from_utf8(b) {
        Value::String(s.to_owned())
    } else {
        Value::String(format!("base64:{}", base64(b)))
    }
}

pub(crate) fn decode_value(decoder: &mut Decoder<'_>) -> Result<Value> {
    Ok(match decoder.next().map_err(map_wire_err)? {
        Token::None => Value::Null,
        Token::Bool(b) => Value::Bool(b),
        Token::Uint(v) => Value::Number(Number::from(v)),
        Token::Neg(v) => Value::Number(Number::from(v)),
        Token::F32(v) => Number::from_f64(f64::from(v))
            .map(Value::Number)
            .ok_or_else(|| anyhow!("non-finite float"))?,
        Token::F64(v) => Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| anyhow!("non-finite float"))?,
        Token::Bytes(b) => bytes_to_json(b),
        Token::BeginChunkedBytes => {
            let mut raw = Vec::new();
            while let Some(chunk) = decoder.next_chunk().map_err(map_wire_err)? {
                raw.extend_from_slice(chunk);
            }
            bytes_to_json(&raw)
        }
        Token::BeginList | Token::BeginSet => {
            let mut out = Vec::new();
            while !decoder.consume_break() {
                out.push(decode_value(decoder)?);
            }
            Value::Array(out)
        }
        Token::BeginMap | Token::BeginTagged => {
            let mut out = Map::new();
            while !decoder.consume_break() {
                let key = match decode_key(decoder)? {
                    Key::Num(id) => id.to_string(),
                    Key::Text(key) => key,
                };
                out.insert(key, decode_value(decoder)?);
            }
            Value::Object(out)
        }
        Token::Vec { stride, count, data } => {
            let mut arr = Vec::with_capacity(count as usize);
            for i in 0..count as usize {
                let off = i * stride as usize;
                let elem = &data[off..off + stride as usize];
                arr.push(match stride {
                    1 => Value::Number(Number::from(elem[0])),
                    2 => Value::Number(Number::from(u16::from_le_bytes([elem[0], elem[1]]))),
                    4 => Value::Number(Number::from(u32::from_le_bytes([
                        elem[0], elem[1], elem[2], elem[3],
                    ]))),
                    8 => Value::Number(Number::from(u64::from_le_bytes([
                        elem[0], elem[1], elem[2], elem[3], elem[4], elem[5], elem[6], elem[7],
                    ]))),
                    _ => Value::String(format!("base64:{}", base64(elem))),
                });
            }
            Value::Array(arr)
        }
        other => bail!("unsupported wire token {other:?}"),
    })
}

/// Encode the format-neutral gateway record as an FVal4 (`fval::flat`, 4-byte aligned)
/// `TAGGED` buffer for local IPC (`SOCK_SEQPACKET`).
pub fn encode_flat_record(record: &TaggedRecord) -> Result<Vec<u8>> {
    let kind = record.kind()?;
    let is_reply = matches!(
        kind,
        crate::tagged::RecordKind::Response | crate::tagged::RecordKind::Error
    );
    let mut b = FlatBuilder::new_vec();
    b.begin_tagged().map_err(map_wire_err)?;
    if !is_reply {
        if let NameOrTag::Name(name) = &record.component
            && !name.is_empty()
        {
            b.u64(1).map_err(map_wire_err)?;
            b.bytes(name.as_bytes()).map_err(map_wire_err)?;
        }
        b.u64(2).map_err(map_wire_err)?;
        encode_flat_name_or_tag(&mut b, &record.method)?;
    }
    if let Some(id) = &record.id {
        b.u64(3).map_err(map_wire_err)?;
        encode_flat_value(&mut b, id)?;
    }
    if !record.params.is_empty() {
        b.u64(4).map_err(map_wire_err)?;
        b.begin_list().map_err(map_wire_err)?;
        for value in &record.params {
            encode_flat_value(&mut b, value)?;
        }
        b.end().map_err(map_wire_err)?;
    }
    if !record.env.is_empty() {
        b.u64(5).map_err(map_wire_err)?;
        encode_flat_env_map(&mut b, &record.env)?;
    }
    if let Some(result) = &record.result {
        b.u64(6).map_err(map_wire_err)?;
        encode_flat_value(&mut b, result)?;
    }
    if let Some(error) = &record.error {
        b.u64(7).map_err(map_wire_err)?;
        encode_flat_value(&mut b, error)?;
    }
    if let Some(timeout) = record.timeout {
        b.u64(8).map_err(map_wire_err)?;
        b.u64(timeout).map_err(map_wire_err)?;
    }
    if let Some(to) = &record.to {
        b.u64(9).map_err(map_wire_err)?;
        encode_flat_value(&mut b, to)?;
    }
    if let Some(data) = &record.data {
        b.u64(10).map_err(map_wire_err)?;
        b.bytes(data).map_err(map_wire_err)?;
    }
    if let Some(from) = &record.from {
        b.u64(12).map_err(map_wire_err)?;
        encode_peer_identity_flat(&mut b, from)?;
    }
    if !is_reply
        && let NameOrTag::Tag(cid) = record.component
        && cid != 0
    {
        b.u64(13).map_err(map_wire_err)?;
        b.u64(u64::from(cid)).map_err(map_wire_err)?;
    }
    b.end().map_err(map_wire_err)?;
    b.finish_vec().map_err(map_wire_err)
}

/// Decode an FVal4 (`fval::flat`, 4-byte aligned) gateway record directly without
/// converting through FVal2 wire bytes.
pub fn decode_flat_record(bytes: &[u8]) -> Result<TaggedRecord> {
    let flat = Flat::from_bytes(bytes).map_err(map_wire_err)?;
    flat.validate_all().map_err(map_wire_err)?;
    let root = flat.root();
    let kind = root.kind().map_err(map_wire_err)?;
    if !matches!(kind, FlatKind::Tagged | FlatKind::Map) {
        bail!("flat record root must be TAGGED or MAP, got {kind:?}");
    }
    let count = root.len().map_err(map_wire_err)?;
    let mut component = None;
    let mut method = None;
    let mut id = None;
    let mut params = Vec::new();
    let mut env = BTreeMap::new();
    let mut result = None;
    let mut error = None;
    let mut to = None;
    let mut timeout = None;
    let mut data = None;
    let mut from = None;

    for i in 0..count {
        let (k, v) = root.pair_at(i).map_err(map_wire_err)?;
        let key = k.as_u64().map_err(map_wire_err)?;
        match key {
            1 => component = Some(decode_name_or_tag(&decode_flat_val(v)?)?),
            2 => method = Some(decode_name_or_tag(&decode_flat_val(v)?)?),
            3 => id = Some(decode_flat_val(v)?),
            4 => {
                params = decode_flat_val(v)?
                    .as_array()
                    .cloned()
                    .ok_or_else(|| anyhow!("tagged record params must be an array"))?;
            }
            5 => {
                let values = decode_flat_val(v)?;
                let values = values
                    .as_object()
                    .ok_or_else(|| anyhow!("tagged record fields must be a map"))?;
                for (key, value) in values {
                    let key = key
                        .parse::<u32>()
                        .map(NameOrTag::Tag)
                        .unwrap_or_else(|_| NameOrTag::parse(key));
                    env.insert(key, value.clone());
                }
            }
            6 => result = Some(decode_flat_val(v)?),
            7 => error = Some(decode_flat_val(v)?),
            8 => timeout = Some(v.as_u64().map_err(map_wire_err)?),
            9 => to = Some(decode_flat_val(v)?),
            10 => data = Some(v.as_bytes().map_err(map_wire_err)?.to_vec()),
            12 => from = Some(decode_peer_identity(decode_flat_val(v)?)?),
            13 => {
                let cid = u32::try_from(v.as_u64().map_err(map_wire_err)?)
                    .context("envelope cid exceeds u32")?;
                if cid != 0 {
                    component = Some(NameOrTag::Tag(cid));
                }
            }
            14 => {
                let event = u32::try_from(v.as_u64().map_err(map_wire_err)?)
                    .context("envelope event exceeds u32")?;
                if event != 0 && method.is_none() {
                    method = Some(NameOrTag::Tag(event));
                }
            }
            _ => {}
        }
    }

    let is_reply = result.is_some() || error.is_some();
    let mut record = TaggedRecord {
        component: match component {
            Some(c) => c,
            None if is_reply => NameOrTag::default(),
            None => bail!("record lacks component"),
        },
        method: match method {
            Some(m) => m,
            None if is_reply => NameOrTag::default(),
            None => bail!("record lacks method"),
        },
        id,
        params,
        env,
        result,
        error,
        to,
        timeout,
        data,
        from,
    };
    if is_reply {
        record.component = NameOrTag::default();
        record.method = NameOrTag::default();
    }
    record.kind()?;
    Ok(record)
}

/// Encode one JSON value as an FVal4 (`fval::flat`) buffer with the same numeric-key
/// and `_hex`/`_b64` conventions as [`encode_value_bytes`].
pub fn encode_flat_value_bytes(value: &Value) -> Result<Vec<u8>> {
    let mut b = FlatBuilder::new_vec();
    encode_flat_value(&mut b, value)?;
    b.finish_vec().map_err(map_wire_err)
}

/// Encode a JSON value as an FVal4 (`fval::flat`) buffer keeping all JSON object keys
/// as byte/text strings (no numeric-key or `_hex`/`_b64` translation).
pub fn encode_flat_plain_value_bytes(value: &Value) -> Result<Vec<u8>> {
    let wire = encode_plain_value_bytes(value)?;
    fval::flat::from_wire_value(&wire).map_err(map_wire_err)
}

/// Decode one FVal4 (`fval::flat`) buffer directly into a JSON [`Value`].
pub fn decode_flat_value_bytes(bytes: &[u8]) -> Result<Value> {
    let flat = Flat::from_bytes(bytes).map_err(map_wire_err)?;
    flat.validate_all().map_err(map_wire_err)?;
    decode_flat_val(flat.root())
}

fn encode_peer_identity_wire(
    encoder: &mut Encoder<Vec<u8>>,
    from: &crate::auth::PeerIdentity,
) -> Result<()> {
    encoder.begin_tagged().map_err(map_wire_err)?;
    if let Some(id) = &from.id {
        encoder.u64(1).map_err(map_wire_err)?;
        encoder.bytes(id.as_bytes()).map_err(map_wire_err)?;
    }
    if let Some(email) = &from.email {
        encoder.u64(2).map_err(map_wire_err)?;
        encoder.bytes(email.as_bytes()).map_err(map_wire_err)?;
    }
    if let Some(ip) = &from.ip {
        encoder.u64(3).map_err(map_wire_err)?;
        encoder.bytes(ip.as_bytes()).map_err(map_wire_err)?;
    }
    if let Some(uid) = from.uid {
        encoder.u64(4).map_err(map_wire_err)?;
        encoder.u64(u64::from(uid)).map_err(map_wire_err)?;
    }
    encoder.end().map_err(map_wire_err)?;
    Ok(())
}

fn encode_peer_identity_flat(
    b: &mut FlatBuilder<fval::flat::VecStorage, Vec<fval::flat::StagedSlot>>,
    from: &crate::auth::PeerIdentity,
) -> Result<()> {
    b.begin_tagged().map_err(map_wire_err)?;
    if let Some(id) = &from.id {
        b.u64(1).map_err(map_wire_err)?;
        b.bytes(id.as_bytes()).map_err(map_wire_err)?;
    }
    if let Some(email) = &from.email {
        b.u64(2).map_err(map_wire_err)?;
        b.bytes(email.as_bytes()).map_err(map_wire_err)?;
    }
    if let Some(ip) = &from.ip {
        b.u64(3).map_err(map_wire_err)?;
        b.bytes(ip.as_bytes()).map_err(map_wire_err)?;
    }
    if let Some(uid) = from.uid {
        b.u64(4).map_err(map_wire_err)?;
        b.u64(u64::from(uid)).map_err(map_wire_err)?;
    }
    b.end().map_err(map_wire_err)?;
    Ok(())
}

fn decode_peer_identity(value: Value) -> Result<crate::auth::PeerIdentity> {
    match value {
        Value::String(name) => Ok(crate::auth::PeerIdentity::from_name(name)),
        Value::Object(ref map)
            if map
                .keys()
                .all(|k| matches!(k.as_str(), "1" | "2" | "3" | "4")) =>
        {
            let mut peer = crate::auth::PeerIdentity::default();
            if let Some(v) = map.get("1") {
                peer.id = Some(
                    v.as_str()
                        .ok_or_else(|| anyhow!("invalid `from.id` (tag 1)"))?
                        .to_owned(),
                );
            }
            if let Some(v) = map.get("2") {
                peer.email = Some(
                    v.as_str()
                        .ok_or_else(|| anyhow!("invalid `from.email` (tag 2)"))?
                        .to_owned(),
                );
            }
            if let Some(v) = map.get("3") {
                peer.ip = Some(
                    v.as_str()
                        .ok_or_else(|| anyhow!("invalid `from.ip` (tag 3)"))?
                        .to_owned(),
                );
            }
            if let Some(v) = map.get("4") {
                let uid = v
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| anyhow!("invalid `from.uid` (tag 4)"))?;
                peer.uid = Some(uid);
            }
            Ok(peer)
        }
        other => serde_json::from_value(other)
            .map_err(|e| anyhow!("invalid tagged record `from` identity: {e}")),
    }
}

fn encode_flat_name_or_tag(
    b: &mut FlatBuilder<fval::flat::VecStorage, Vec<fval::flat::StagedSlot>>,
    value: &NameOrTag,
) -> Result<()> {
    match value {
        NameOrTag::Name(value) => b.bytes(value.as_bytes()).map_err(map_wire_err)?,
        NameOrTag::Tag(value) => b.u64(u64::from(*value)).map_err(map_wire_err)?,
    }
    Ok(())
}

fn encode_flat_env_map(
    b: &mut FlatBuilder<fval::flat::VecStorage, Vec<fval::flat::StagedSlot>>,
    env: &BTreeMap<NameOrTag, Value>,
) -> Result<()> {
    enum EnvEntry<'a> {
        Tag(u32, &'a Value, Option<Vec<u8>>),
        Name(&'a str, &'a Value, Option<Vec<u8>>),
    }
    let mut entries = Vec::with_capacity(env.len());
    let mut all_valid_tags = true;
    for (key, value) in env {
        if let NameOrTag::Name(name) = key
            && let Some((stripped, bytes)) = encoded_byte_field(name, value)?
        {
            if let Ok(tag) = stripped.parse::<u32>()
                && tag >= 1
                && tag <= fval::MAX_TAG
            {
                entries.push(EnvEntry::Tag(tag, value, Some(bytes)));
            } else {
                all_valid_tags = false;
                entries.push(EnvEntry::Name(stripped, value, Some(bytes)));
            }
            continue;
        }
        match key {
            NameOrTag::Tag(tag) if *tag >= 1 && *tag <= fval::MAX_TAG => {
                entries.push(EnvEntry::Tag(*tag, value, None));
            }
            NameOrTag::Tag(tag) => {
                all_valid_tags = false;
                entries.push(EnvEntry::Tag(*tag, value, None));
            }
            NameOrTag::Name(name) => {
                all_valid_tags = false;
                entries.push(EnvEntry::Name(name.as_str(), value, None));
            }
        }
    }

    if all_valid_tags {
        entries.sort_by_key(|e| match e {
            EnvEntry::Tag(t, _, _) => *t,
            EnvEntry::Name(_, _, _) => 0,
        });
        let strictly_ascending = entries.windows(2).all(|w| {
            let EnvEntry::Tag(a, _, _) = w[0] else {
                return false;
            };
            let EnvEntry::Tag(b, _, _) = w[1] else {
                return false;
            };
            a < b
        });
        if strictly_ascending {
            b.begin_tagged().map_err(map_wire_err)?;
            for entry in entries {
                if let EnvEntry::Tag(tag, value, raw_bytes) = entry {
                    b.u64(u64::from(tag)).map_err(map_wire_err)?;
                    if let Some(bytes) = raw_bytes {
                        b.bytes(&bytes).map_err(map_wire_err)?;
                    } else {
                        encode_flat_value(b, value)?;
                    }
                }
            }
            b.end().map_err(map_wire_err)?;
            return Ok(());
        }
    }

    b.begin_map().map_err(map_wire_err)?;
    for entry in entries {
        match entry {
            EnvEntry::Tag(tag, value, raw_bytes) => {
                b.u64(u64::from(tag)).map_err(map_wire_err)?;
                if let Some(bytes) = raw_bytes {
                    b.bytes(&bytes).map_err(map_wire_err)?;
                } else {
                    encode_flat_value(b, value)?;
                }
            }
            EnvEntry::Name(name, value, raw_bytes) => {
                b.bytes(name.as_bytes()).map_err(map_wire_err)?;
                if let Some(bytes) = raw_bytes {
                    b.bytes(&bytes).map_err(map_wire_err)?;
                } else {
                    encode_flat_value(b, value)?;
                }
            }
        }
    }
    b.end().map_err(map_wire_err)?;
    Ok(())
}

pub(crate) fn encode_flat_value(
    b: &mut FlatBuilder<fval::flat::VecStorage, Vec<fval::flat::StagedSlot>>,
    value: &Value,
) -> Result<()> {
    match value {
        Value::Null => b.none().map_err(map_wire_err)?,
        Value::Bool(value) => b.bool(*value).map_err(map_wire_err)?,
        Value::Number(value) => {
            if let Some(value) = value.as_u64() {
                b.u64(value).map_err(map_wire_err)?;
            } else if let Some(value) = value.as_i64() {
                b.i64(value).map_err(map_wire_err)?;
            } else {
                b.f64(value.as_f64().unwrap()).map_err(map_wire_err)?;
            }
        }
        Value::String(value) => b.bytes(value.as_bytes()).map_err(map_wire_err)?,
        Value::Array(values) => {
            b.begin_list().map_err(map_wire_err)?;
            for value in values {
                encode_flat_value(b, value)?;
            }
            b.end().map_err(map_wire_err)?;
        }
        Value::Object(values) => {
            b.begin_map().map_err(map_wire_err)?;
            for (key, value) in values {
                if let Some((name, bytes)) = encoded_byte_field(key, value)? {
                    if let Ok(tag) = name.parse::<u32>() {
                        b.u64(u64::from(tag)).map_err(map_wire_err)?;
                    } else {
                        b.bytes(name.as_bytes()).map_err(map_wire_err)?;
                    }
                    b.bytes(&bytes).map_err(map_wire_err)?;
                } else if let Ok(key) = key.parse::<u32>() {
                    b.u64(u64::from(key)).map_err(map_wire_err)?;
                    encode_flat_value(b, value)?;
                } else {
                    b.bytes(key.as_bytes()).map_err(map_wire_err)?;
                    encode_flat_value(b, value)?;
                }
            }
            b.end().map_err(map_wire_err)?;
        }
    }
    Ok(())
}

pub(crate) fn decode_flat_val(val: FlatVal<'_>) -> Result<Value> {
    Ok(match val.kind().map_err(map_wire_err)? {
        FlatKind::None => Value::Null,
        FlatKind::Bool => Value::Bool(val.as_bool().map_err(map_wire_err)?),
        FlatKind::Uint => Value::Number(Number::from(val.as_u64().map_err(map_wire_err)?)),
        FlatKind::Neg => Value::Number(Number::from(val.as_i64().map_err(map_wire_err)?)),
        FlatKind::F32 => Number::from_f64(f64::from(val.as_f32().map_err(map_wire_err)?))
            .map(Value::Number)
            .ok_or_else(|| anyhow!("non-finite float"))?,
        FlatKind::F64 => Number::from_f64(val.as_f64().map_err(map_wire_err)?)
            .map(Value::Number)
            .ok_or_else(|| anyhow!("non-finite float"))?,
        FlatKind::Bytes => bytes_to_json(val.as_bytes().map_err(map_wire_err)?),
        FlatKind::List | FlatKind::Set => {
            let count = val.len().map_err(map_wire_err)?;
            let mut out = Vec::with_capacity(count);
            for i in 0..count {
                out.push(decode_flat_val(val.at(i).map_err(map_wire_err)?)?);
            }
            Value::Array(out)
        }
        FlatKind::Map | FlatKind::Tagged => {
            let count = val.len().map_err(map_wire_err)?;
            let mut out = Map::with_capacity(count);
            for i in 0..count {
                let (k, v) = val.pair_at(i).map_err(map_wire_err)?;
                let key = match k.kind().map_err(map_wire_err)? {
                    FlatKind::Uint => u32::try_from(k.as_u64().map_err(map_wire_err)?)
                        .context("map key exceeds u32")?
                        .to_string(),
                    FlatKind::Bytes => std::str::from_utf8(k.as_bytes().map_err(map_wire_err)?)
                        .context("map key is not valid UTF-8")?
                        .to_owned(),
                    other => bail!("unsupported map key {other:?}"),
                };
                out.insert(key, decode_flat_val(v)?);
            }
            Value::Object(out)
        }
        FlatKind::Vec => {
            let (stride, count, data) = val.as_vec().map_err(map_wire_err)?;
            let mut arr = Vec::with_capacity(count as usize);
            for i in 0..count as usize {
                let off = i * stride as usize;
                let elem = &data[off..off + stride as usize];
                arr.push(match stride {
                    1 => Value::Number(Number::from(elem[0])),
                    2 => Value::Number(Number::from(u16::from_le_bytes([elem[0], elem[1]]))),
                    4 => Value::Number(Number::from(u32::from_le_bytes([
                        elem[0], elem[1], elem[2], elem[3],
                    ]))),
                    8 => Value::Number(Number::from(u64::from_le_bytes([
                        elem[0], elem[1], elem[2], elem[3], elem[4], elem[5], elem[6], elem[7],
                    ]))),
                    _ => Value::String(format!("base64:{}", base64(elem))),
                });
            }
            Value::Array(arr)
        }
    })
}

pub(crate) fn base64(bytes: &[u8]) -> String {
    fval_convert::b64_encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fval::wire::op;
    use serde_json::json;

    #[test]
    fn tagged_record_envelope_bytes_are_stable() {
        let record = TaggedRecord {
            component: crate::tagged::NameOrTag::Tag(3),
            method: crate::tagged::NameOrTag::Tag(2),
            id: Some(json!(7)),
            env: [(crate::tagged::NameOrTag::Tag(1), json!("hi"))]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        assert_eq!(
            encode_record(&record).unwrap(),
            vec![
                op::TAGGED,
                0x02,
                0x02,
                0x03,
                0x07,
                0x05,
                op::TAGGED,
                0x01,
                0x82,
                b'h',
                b'i',
                op::BREAK,
                0x0d,
                0x03,
                op::BREAK
            ]
        );
    }

    #[test]
    fn jsonrpc_is_flattened() {
        let input =
            json!({"jsonrpc":"2.0","id":7,"method":"wifi.status","params":{"iface":"wlan0"}});
        let wire = encode_json(&input, &Catalog::default()).unwrap();
        assert_eq!(
            decode_json(&wire, &Catalog::default()).unwrap(),
            json!({"id":7,"method":"wifi.status","payload":{"iface":"wlan0"}})
        );
    }

    #[test]
    fn tagged_record_preserves_response_envelope_fields() {
        let record = TaggedRecord {
            id: Some(json!(17)),
            result: Some(json!({"ok": true})),
            ..Default::default()
        };
        assert_eq!(
            decode_record(&encode_record(&record).unwrap()).unwrap(),
            record
        );

        let error = TaggedRecord {
            id: Some(json!(17)),
            error: Some(json!({"code": "sample"})),
            ..Default::default()
        };
        assert_eq!(
            decode_record(&encode_record(&error).unwrap()).unwrap(),
            error
        );
    }

    #[test]
    fn retained_dmesh_handler_tags_normalize_to_a_gateway_response() {
        // {1: 6, 2: 9, 3: 201, 6: {}}.
        let wire = [
            op::TAGGED,
            1,
            6,
            2,
            9,
            3,
            0xe0,
            201,
            6,
            op::TAGGED,
            op::BREAK,
            op::BREAK,
        ];
        assert_eq!(
            decode_record(&wire).unwrap(),
            TaggedRecord {
                id: Some(json!(201)),
                result: Some(json!({})),
                ..Default::default()
            }
        );
    }

    #[test]
    fn tagged_record_preserves_mesh_destination_and_binary_data() {
        let record = TaggedRecord {
            component: NameOrTag::Tag(4),
            method: NameOrTag::Tag(8),
            id: Some(json!(19)),
            to: Some(json!("e7")),
            data: Some(vec![0, 0xff, 0x7e, 0x42]),
            ..Default::default()
        };
        let encoded = encode_record(&record).unwrap();
        // Key 10 is a Part 1 byte string (0x84 = major 2, len 4).
        assert!(encoded.windows(2).any(|window| window == [10, 0x84]));
        assert_eq!(decode_record(&encoded).unwrap(), record);
    }

    #[test]
    fn hex_and_b64_key_suffixes_encode_as_wire_bytes() {
        let record = TaggedRecord {
            component: NameOrTag::Tag(104),
            method: NameOrTag::Tag(86),
            env: [(
                NameOrTag::Tag(2),
                json!({"payload_hex": "deadbeef", "frame_b64": base64(&[0, 1, 2, 3])}),
            )]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        let encoded = encode_record(&record).unwrap();
        let decoded = decode_record(&encoded).unwrap();
        assert_eq!(
            decoded.env.get(&NameOrTag::Tag(2)),
            Some(&json!({
                "payload": format!("base64:{}", base64(&[0xde, 0xad, 0xbe, 0xef])),
                "frame": format!("base64:{}", base64(&[0, 1, 2, 3])),
            }))
        );
    }

    #[test]
    fn byte_field_suffixes_apply_recursively_and_reject_invalid_values() {
        let record = TaggedRecord {
            component: NameOrTag::Tag(1),
            method: NameOrTag::Tag(1),
            env: [(NameOrTag::Tag(1), json!({"outer": {"inner_hex": "00ff"}}))]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let decoded = decode_record(&encode_record(&record).unwrap()).unwrap();
        assert_eq!(
            decoded.env.get(&NameOrTag::Tag(1)),
            Some(&json!({
                "outer": {"inner": format!("base64:{}", base64(&[0x00, 0xff]))},
            }))
        );

        for bad in [
            json!({"payload_hex": "not-hex"}),
            json!({"payload_hex": 5}),
            json!({"payload_b64": "!!"}),
        ] {
            assert!(
                encode_record(&TaggedRecord {
                    component: NameOrTag::Tag(1),
                    method: NameOrTag::Tag(1),
                    env: [(NameOrTag::Tag(1), bad)].into_iter().collect(),
                    ..Default::default()
                })
                .is_err()
            );
        }
    }

    #[test]
    fn text_values_starting_with_hex_stay_text() {
        let record = TaggedRecord {
            component: NameOrTag::Tag(1),
            method: NameOrTag::Tag(1),
            env: [(NameOrTag::Tag(1), json!("hex:deadbeef"))]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let decoded = decode_record(&encode_record(&record).unwrap()).unwrap();
        assert_eq!(
            decoded.env.get(&NameOrTag::Tag(1)),
            Some(&json!("hex:deadbeef"))
        );
    }

    #[test]
    fn nested_numeric_json_keys_encode_as_integer_keys() {
        let record = TaggedRecord {
            component: NameOrTag::Tag(4),
            method: NameOrTag::Tag(7),
            id: Some(json!(1)),
            env: [(NameOrTag::Tag(1), json!({"2": {"3": 4}}))]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let decoded = decode_record(&encode_record(&record).unwrap()).unwrap();
        assert_eq!(decoded, record);
    }

    #[test]
    fn record_from_round_trips_fval2_and_fval4() {
        let record = TaggedRecord {
            component: NameOrTag::Name("transport".into()),
            method: NameOrTag::Name("set".into()),
            id: Some(json!(7)),
            from: Some(crate::auth::PeerIdentity {
                email: Some("alice@example.com".into()),
                id: Some("web".into()),
                ip: Some("10.0.0.2".into()),
                uid: Some(1000),
            }),
            ..Default::default()
        };
        let wire = encode_record(&record).unwrap();
        assert_eq!(decode_record(&wire).unwrap(), record);

        let flat = encode_flat_record(&record).unwrap();
        assert_eq!(decode_flat_record(&flat).unwrap(), record);

        let anon_record = TaggedRecord {
            from: Some(crate::auth::PeerIdentity::anon()),
            ..record
        };
        assert_eq!(
            decode_record(&encode_record(&anon_record).unwrap()).unwrap(),
            anon_record
        );
        assert_eq!(
            decode_flat_record(&encode_flat_record(&anon_record).unwrap()).unwrap(),
            anon_record
        );
    }
}
