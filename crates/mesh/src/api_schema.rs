//! Integer-tagged `mesh-api/2` schema model and CBOR/JSON/tools codecs.
//!
//! `SchemaDoc` is the self-describing canonical schema format (`api.cbor`)
//! defined in `crates/mesh-api/SCHEMA.API.md` and `docs/schemas.md`.
//!
//! - CBOR encoding (`api.cbor`) uses integer map keys (`1..=15`) matching the
//!   normative schema tables, while remaining backward-compatible on read with
//!   legacy string-keyed `mesh-api/1` CBOR/JSON and `tools.json`.
//! - All format/domain metadata lives under `options` (tag `15`), projecting to
//!   `x-*` keys only when exported to `tools.json` or OpenAPI.
//! - `oneof` fields remain flat optional fields in the enclosing `map[int, any]`
//!   on the CBOR wire; translators do not wrap or validate them.

use std::collections::{BTreeMap, HashSet};

use anyhow::{Context, Result, anyhow, bail};
use minicbor::{Decoder, Encoder, data::Type};
use serde_json::{Map, Value, json};

pub const SCHEMA_FORMAT_V2: &str = "mesh-api/2";
pub const SCHEMA_FORMAT_V1: &str = "mesh-api/1";

const MAX_SCHEMA_DEPTH: usize = 32;
const MAX_EXPAND_DEPTH: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum TypeKind {
    Record = 1,
    Row = 2,
    Enum = 3,
}

impl TypeKind {
    fn from_u64(v: u64) -> Result<Self> {
        match v {
            1 => Ok(Self::Record),
            2 => Ok(Self::Row),
            3 => Ok(Self::Enum),
            _ => bail!("invalid schema TypeKind {v}"),
        }
    }

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "record" => Ok(Self::Record),
            "row" => Ok(Self::Row),
            "enum" => Ok(Self::Enum),
            _ => bail!("invalid schema TypeKind {s:?}"),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Record => "record",
            Self::Row => "row",
            Self::Enum => "enum",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum MapKeyKind {
    String = 1,
    Int = 2,
}

impl MapKeyKind {
    fn from_u64(v: u64) -> Result<Self> {
        match v {
            1 => Ok(Self::String),
            2 => Ok(Self::Int),
            _ => bail!("invalid schema MapKeyKind {v}"),
        }
    }

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "string" => Ok(Self::String),
            "int" => Ok(Self::Int),
            _ => bail!("invalid schema MapKeyKind {s:?}"),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Int => "int",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SchemaDoc {
    pub format: String,
    pub package: Option<String>,
    pub version: Option<String>,
    pub imports: Vec<String>,
    pub components: Vec<ComponentDef>,
    pub types: Vec<TypeDef>,
    pub methods: Vec<MethodDef>,
    pub options: BTreeMap<String, Value>,
}

impl Default for SchemaDoc {
    fn default() -> Self {
        Self {
            format: SCHEMA_FORMAT_V2.to_owned(),
            package: None,
            version: None,
            imports: Vec::new(),
            components: Vec::new(),
            types: Vec::new(),
            methods: Vec::new(),
            options: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ComponentDef {
    pub name: String,
    pub index: Option<u32>,
    pub doc: Option<String>,
    pub deprecated: bool,
    pub options: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TypeDef {
    pub kind: TypeKind,
    pub name: String,
    pub doc: Option<String>,
    pub fields: Vec<FieldDef>,
    pub values: Vec<EnumValueDef>,
    pub reserved_tags: Vec<(u32, u32)>,
    pub reserved_names: Vec<String>,
    pub deprecated: bool,
    pub allow_alias: bool,
    pub options: BTreeMap<String, Value>,
}

impl Default for TypeDef {
    fn default() -> Self {
        Self {
            kind: TypeKind::Record,
            name: String::new(),
            doc: None,
            fields: Vec::new(),
            values: Vec::new(),
            reserved_tags: Vec::new(),
            reserved_names: Vec::new(),
            deprecated: false,
            allow_alias: false,
            options: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct FieldDef {
    pub tag: u32,
    pub name: String,
    pub field_type: String,
    pub repeated: bool,
    pub map_key: Option<MapKeyKind>,
    pub required: bool,
    pub default: Option<Value>,
    pub oneof: Option<String>,
    pub description: Option<String>,
    pub max: Option<String>,
    pub deprecated: bool,
    pub options: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct EnumValueDef {
    pub value: i64,
    pub name: String,
    pub description: Option<String>,
    pub deprecated: bool,
    pub options: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MethodDef {
    pub name: String,
    pub component: String,
    pub method: String,
    pub index: Option<u32>,
    pub component_index: Option<u32>,
    pub summary: String,
    pub doc: Option<String>,
    pub visibility: String,
    pub request: ShapeDef,
    pub response: ShapeDef,
    pub errors: Vec<ErrorDef>,
    pub deprecated: bool,
    pub options: BTreeMap<String, Value>,
}

impl Default for MethodDef {
    fn default() -> Self {
        Self {
            name: String::new(),
            component: String::new(),
            method: String::new(),
            index: None,
            component_index: None,
            summary: String::new(),
            doc: None,
            visibility: "public".to_owned(),
            request: ShapeDef::default(),
            response: ShapeDef::default(),
            errors: Vec::new(),
            deprecated: false,
            options: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ShapeDef {
    pub type_ref: Option<String>,
    pub fields: Vec<FieldDef>,
    pub max_encoded_size: Option<String>,
}

impl ShapeDef {
    pub fn is_empty(&self) -> bool {
        self.type_ref.is_none() && self.fields.is_empty() && self.max_encoded_size.is_none()
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ErrorDef {
    pub name: String,
    pub description: String,
}

// ============================================================================
// Integer-Tagged CBOR Encoding & Decoding
// ============================================================================

impl SchemaDoc {
    /// Encode as canonical integer-tagged `mesh-api/2` binary CBOR.
    pub fn encode_cbor(&self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        let mut encoder = Encoder::new(&mut bytes);
        encode_schema_doc(&mut encoder, self)?;
        Ok(bytes)
    }

    /// Decode canonical integer-tagged `mesh-api/2` CBOR, or fall back when the
    /// root map uses string keys (legacy `mesh-api/1` or string-keyed `mesh-api/2`).
    pub fn decode_cbor(bytes: &[u8]) -> Result<Self> {
        let mut decoder = Decoder::new(bytes);
        let dtype = decoder.datatype().context("empty schema CBOR")?;
        if !matches!(dtype, Type::Map | Type::MapIndef) {
            bail!("schema CBOR root must be a map, got {dtype:?}");
        }
        let count = decoder.map()?;
        if count == Some(0) {
            bail!("schema CBOR root map is empty");
        }
        let first_key_type = decoder.datatype().context("empty schema CBOR root map")?;
        match first_key_type {
            Type::String => {
                let value = crate::cbor::decode_value_bytes(bytes)?;
                Self::from_json_value(&value)
            }
            Type::U8 | Type::U16 | Type::U32 | Type::U64 => {
                let mut decoder = Decoder::new(bytes);
                let doc = decode_schema_doc(&mut decoder, 0)?;
                if decoder.position() != bytes.len() {
                    bail!("trailing bytes in schema CBOR");
                }
                if doc.format != SCHEMA_FORMAT_V2 {
                    bail!("unsupported integer-tagged schema format {:?}", doc.format);
                }
                Ok(doc)
            }
            other => bail!("unsupported schema CBOR root key type {other:?}"),
        }
    }
}

fn encode_options(
    encoder: &mut Encoder<&mut Vec<u8>>,
    options: &BTreeMap<String, Value>,
) -> Result<()> {
    encoder.map(options.len() as u64)?;
    for (k, v) in options {
        encoder.str(k)?;
        crate::cbor::encode_plain_value(encoder, v)?;
    }
    Ok(())
}

fn encode_schema_doc(encoder: &mut Encoder<&mut Vec<u8>>, doc: &SchemaDoc) -> Result<()> {
    let fields = 1
        + usize::from(doc.package.as_deref().is_some_and(|s| !s.is_empty()))
        + usize::from(doc.version.as_deref().is_some_and(|s| !s.is_empty()))
        + usize::from(!doc.imports.is_empty())
        + usize::from(!doc.components.is_empty())
        + usize::from(!doc.types.is_empty())
        + usize::from(!doc.methods.is_empty())
        + usize::from(!doc.options.is_empty());
    encoder.map(fields as u64)?;
    encoder.u8(1)?.str(SCHEMA_FORMAT_V2)?;
    if let Some(pkg) = doc.package.as_deref().filter(|s| !s.is_empty()) {
        encoder.u8(2)?.str(pkg)?;
    }
    if let Some(ver) = doc.version.as_deref().filter(|s| !s.is_empty()) {
        encoder.u8(3)?.str(ver)?;
    }
    if !doc.imports.is_empty() {
        encoder.u8(4)?.array(doc.imports.len() as u64)?;
        for imp in &doc.imports {
            encoder.str(imp)?;
        }
    }
    if !doc.components.is_empty() {
        encoder.u8(5)?.array(doc.components.len() as u64)?;
        for c in &doc.components {
            encode_component(encoder, c)?;
        }
    }
    if !doc.types.is_empty() {
        encoder.u8(6)?.array(doc.types.len() as u64)?;
        for ty in &doc.types {
            encode_typedef(encoder, ty)?;
        }
    }
    if !doc.methods.is_empty() {
        encoder.u8(7)?.array(doc.methods.len() as u64)?;
        for m in &doc.methods {
            encode_method(encoder, m)?;
        }
    }
    if !doc.options.is_empty() {
        encoder.u8(15)?;
        encode_options(encoder, &doc.options)?;
    }
    Ok(())
}

fn encode_component(encoder: &mut Encoder<&mut Vec<u8>>, c: &ComponentDef) -> Result<()> {
    let fields = 1
        + usize::from(c.index.is_some())
        + usize::from(c.doc.as_deref().is_some_and(|s| !s.is_empty()))
        + usize::from(c.deprecated)
        + usize::from(!c.options.is_empty());
    encoder.map(fields as u64)?;
    encoder.u8(1)?.str(&c.name)?;
    if let Some(idx) = c.index {
        encoder.u8(2)?.u32(idx)?;
    }
    if let Some(doc) = c.doc.as_deref().filter(|s| !s.is_empty()) {
        encoder.u8(3)?.str(doc)?;
    }
    if c.deprecated {
        encoder.u8(4)?.bool(true)?;
    }
    if !c.options.is_empty() {
        encoder.u8(15)?;
        encode_options(encoder, &c.options)?;
    }
    Ok(())
}

fn encode_typedef(encoder: &mut Encoder<&mut Vec<u8>>, ty: &TypeDef) -> Result<()> {
    let fields = 2
        + usize::from(ty.doc.as_deref().is_some_and(|s| !s.is_empty()))
        + usize::from(!ty.fields.is_empty())
        + usize::from(!ty.values.is_empty())
        + usize::from(!ty.reserved_tags.is_empty())
        + usize::from(!ty.reserved_names.is_empty())
        + usize::from(ty.deprecated)
        + usize::from(ty.allow_alias)
        + usize::from(!ty.options.is_empty());
    encoder.map(fields as u64)?;
    encoder.u8(1)?.u8(ty.kind as u8)?;
    encoder.u8(2)?.str(&ty.name)?;
    if let Some(doc) = ty.doc.as_deref().filter(|s| !s.is_empty()) {
        encoder.u8(3)?.str(doc)?;
    }
    if !ty.fields.is_empty() {
        encoder.u8(4)?.array(ty.fields.len() as u64)?;
        for f in &ty.fields {
            encode_field(encoder, f)?;
        }
    }
    if !ty.values.is_empty() {
        encoder.u8(5)?.array(ty.values.len() as u64)?;
        for v in &ty.values {
            encode_enum_value(encoder, v)?;
        }
    }
    if !ty.reserved_tags.is_empty() {
        encoder.u8(6)?.array(ty.reserved_tags.len() as u64)?;
        for (start, end) in &ty.reserved_tags {
            encoder.array(2)?.u32(*start)?.u32(*end)?;
        }
    }
    if !ty.reserved_names.is_empty() {
        encoder.u8(7)?.array(ty.reserved_names.len() as u64)?;
        for name in &ty.reserved_names {
            encoder.str(name)?;
        }
    }
    if ty.deprecated {
        encoder.u8(8)?.bool(true)?;
    }
    if ty.allow_alias {
        encoder.u8(9)?.bool(true)?;
    }
    if !ty.options.is_empty() {
        encoder.u8(15)?;
        encode_options(encoder, &ty.options)?;
    }
    Ok(())
}

fn encode_field(encoder: &mut Encoder<&mut Vec<u8>>, f: &FieldDef) -> Result<()> {
    let fields = 2
        + usize::from(!f.field_type.is_empty())
        + usize::from(f.repeated)
        + usize::from(f.map_key.is_some())
        + usize::from(f.required)
        + usize::from(f.default.is_some())
        + usize::from(f.oneof.as_deref().is_some_and(|s| !s.is_empty()))
        + usize::from(f.description.as_deref().is_some_and(|s| !s.is_empty()))
        + usize::from(f.max.as_deref().is_some_and(|s| !s.is_empty()))
        + usize::from(f.deprecated)
        + usize::from(!f.options.is_empty());
    encoder.map(fields as u64)?;
    encoder.u8(1)?.u32(f.tag)?;
    encoder.u8(2)?.str(&f.name)?;
    if !f.field_type.is_empty() {
        encoder.u8(3)?.str(&f.field_type)?;
    }
    if f.repeated {
        encoder.u8(4)?.bool(true)?;
    }
    if let Some(mk) = f.map_key {
        encoder.u8(5)?.u8(mk as u8)?;
    }
    if f.required {
        encoder.u8(6)?.bool(true)?;
    }
    if let Some(def) = &f.default {
        encoder.u8(7)?;
        crate::cbor::encode_plain_value(encoder, def)?;
    }
    if let Some(oneof) = f.oneof.as_deref().filter(|s| !s.is_empty()) {
        encoder.u8(8)?.str(oneof)?;
    }
    if let Some(desc) = f.description.as_deref().filter(|s| !s.is_empty()) {
        encoder.u8(9)?.str(desc)?;
    }
    if let Some(max) = f.max.as_deref().filter(|s| !s.is_empty()) {
        encoder.u8(10)?.str(max)?;
    }
    if f.deprecated {
        encoder.u8(11)?.bool(true)?;
    }
    if !f.options.is_empty() {
        encoder.u8(15)?;
        encode_options(encoder, &f.options)?;
    }
    Ok(())
}

fn encode_enum_value(encoder: &mut Encoder<&mut Vec<u8>>, v: &EnumValueDef) -> Result<()> {
    let fields = 2
        + usize::from(v.description.as_deref().is_some_and(|s| !s.is_empty()))
        + usize::from(v.deprecated)
        + usize::from(!v.options.is_empty());
    encoder.map(fields as u64)?;
    encoder.u8(1)?.i64(v.value)?;
    encoder.u8(2)?.str(&v.name)?;
    if let Some(desc) = v.description.as_deref().filter(|s| !s.is_empty()) {
        encoder.u8(3)?.str(desc)?;
    }
    if v.deprecated {
        encoder.u8(4)?.bool(true)?;
    }
    if !v.options.is_empty() {
        encoder.u8(15)?;
        encode_options(encoder, &v.options)?;
    }
    Ok(())
}

fn encode_method(encoder: &mut Encoder<&mut Vec<u8>>, m: &MethodDef) -> Result<()> {
    let fields = 4
        + usize::from(m.index.is_some())
        + usize::from(m.component_index.is_some())
        + usize::from(!m.summary.is_empty())
        + usize::from(m.doc.as_deref().is_some_and(|s| !s.is_empty()))
        + usize::from(!m.request.is_empty())
        + usize::from(!m.response.is_empty())
        + usize::from(!m.errors.is_empty())
        + usize::from(m.deprecated)
        + usize::from(!m.options.is_empty());
    encoder.map(fields as u64)?;
    encoder.u8(1)?.str(&m.name)?;
    encoder.u8(2)?.str(&m.component)?;
    encoder.u8(3)?.str(&m.method)?;
    if let Some(idx) = m.index {
        encoder.u8(4)?.u32(idx)?;
    }
    if let Some(cidx) = m.component_index {
        encoder.u8(5)?.u32(cidx)?;
    }
    if !m.summary.is_empty() {
        encoder.u8(6)?.str(&m.summary)?;
    }
    if let Some(doc) = m.doc.as_deref().filter(|s| !s.is_empty()) {
        encoder.u8(7)?.str(doc)?;
    }
    encoder.u8(8)?.str(&m.visibility)?;
    if !m.request.is_empty() {
        encoder.u8(9)?;
        encode_shape(encoder, &m.request)?;
    }
    if !m.response.is_empty() {
        encoder.u8(10)?;
        encode_shape(encoder, &m.response)?;
    }
    if !m.errors.is_empty() {
        encoder.u8(11)?.array(m.errors.len() as u64)?;
        for err in &m.errors {
            encode_error(encoder, err)?;
        }
    }
    if m.deprecated {
        encoder.u8(12)?.bool(true)?;
    }
    if !m.options.is_empty() {
        encoder.u8(15)?;
        encode_options(encoder, &m.options)?;
    }
    Ok(())
}

fn encode_shape(encoder: &mut Encoder<&mut Vec<u8>>, s: &ShapeDef) -> Result<()> {
    let fields = usize::from(s.type_ref.as_deref().is_some_and(|v| !v.is_empty()))
        + usize::from(!s.fields.is_empty())
        + usize::from(s.max_encoded_size.as_deref().is_some_and(|v| !v.is_empty()));
    encoder.map(fields as u64)?;
    if let Some(ty) = s.type_ref.as_deref().filter(|v| !v.is_empty()) {
        encoder.u8(1)?.str(ty)?;
    }
    if !s.fields.is_empty() {
        encoder.u8(2)?.array(s.fields.len() as u64)?;
        for f in &s.fields {
            encode_field(encoder, f)?;
        }
    }
    if let Some(max) = s.max_encoded_size.as_deref().filter(|v| !v.is_empty()) {
        encoder.u8(3)?.str(max)?;
    }
    Ok(())
}

fn encode_error(encoder: &mut Encoder<&mut Vec<u8>>, e: &ErrorDef) -> Result<()> {
    let fields = 1 + usize::from(!e.description.is_empty());
    encoder.map(fields as u64)?;
    encoder.u8(1)?.str(&e.name)?;
    if !e.description.is_empty() {
        encoder.u8(2)?.str(&e.description)?;
    }
    Ok(())
}

fn check_depth(depth: usize) -> Result<()> {
    if depth > MAX_SCHEMA_DEPTH {
        bail!("schema CBOR nesting exceeds {MAX_SCHEMA_DEPTH}");
    }
    Ok(())
}

fn decode_map_len(decoder: &mut Decoder<'_>) -> Result<Option<u64>> {
    Ok(decoder.map()?)
}

fn decode_array_items<T, F>(decoder: &mut Decoder<'_>, depth: usize, mut f: F) -> Result<Vec<T>>
where
    F: FnMut(&mut Decoder<'_>, usize) -> Result<T>,
{
    check_depth(depth)?;
    let count = decoder.array()?;
    let mut out = Vec::new();
    while count
        .map(|n| out.len() < n as usize)
        .unwrap_or_else(|| decoder.datatype().ok() != Some(Type::Break))
    {
        out.push(f(decoder, depth + 1)?);
    }
    if count.is_none() {
        decoder.skip()?;
    }
    Ok(out)
}

fn decode_options(decoder: &mut Decoder<'_>, depth: usize) -> Result<BTreeMap<String, Value>> {
    check_depth(depth)?;
    let count = decode_map_len(decoder)?;
    let mut out = BTreeMap::new();
    let mut idx = 0u64;
    while count
        .map(|n| idx < n)
        .unwrap_or_else(|| decoder.datatype().ok() != Some(Type::Break))
    {
        idx += 1;
        let key = decoder.str()?.to_owned();
        let val = crate::cbor::decode_value(decoder)?;
        out.insert(key, val);
    }
    if count.is_none() {
        decoder.skip()?;
    }
    Ok(out)
}

fn decode_schema_doc(decoder: &mut Decoder<'_>, depth: usize) -> Result<SchemaDoc> {
    check_depth(depth)?;
    let count = decode_map_len(decoder)?;
    let mut doc = SchemaDoc {
        format: String::new(),
        ..Default::default()
    };
    let mut idx = 0u64;
    while count
        .map(|n| idx < n)
        .unwrap_or_else(|| decoder.datatype().ok() != Some(Type::Break))
    {
        idx += 1;
        match decoder.u64()? {
            1 => doc.format = decoder.str()?.to_owned(),
            2 => doc.package = Some(decoder.str()?.to_owned()),
            3 => doc.version = Some(decoder.str()?.to_owned()),
            4 => {
                doc.imports =
                    decode_array_items(decoder, depth + 1, |d, _| Ok(d.str()?.to_owned()))?;
            }
            5 => {
                doc.components = decode_array_items(decoder, depth + 1, decode_component)?;
            }
            6 => {
                doc.types = decode_array_items(decoder, depth + 1, decode_typedef)?;
            }
            7 => {
                doc.methods = decode_array_items(decoder, depth + 1, decode_method)?;
            }
            15 => {
                doc.options = decode_options(decoder, depth + 1)?;
            }
            _ => decoder.skip()?,
        }
    }
    if count.is_none() {
        decoder.skip()?;
    }
    Ok(doc)
}

fn decode_component(decoder: &mut Decoder<'_>, depth: usize) -> Result<ComponentDef> {
    check_depth(depth)?;
    let count = decode_map_len(decoder)?;
    let mut out = ComponentDef::default();
    let mut idx = 0u64;
    while count
        .map(|n| idx < n)
        .unwrap_or_else(|| decoder.datatype().ok() != Some(Type::Break))
    {
        idx += 1;
        match decoder.u64()? {
            1 => out.name = decoder.str()?.to_owned(),
            2 => out.index = Some(u32::try_from(decoder.u64()?)?),
            3 => out.doc = Some(decoder.str()?.to_owned()),
            4 => out.deprecated = decoder.bool()?,
            15 => out.options = decode_options(decoder, depth + 1)?,
            _ => decoder.skip()?,
        }
    }
    if count.is_none() {
        decoder.skip()?;
    }
    Ok(out)
}

fn decode_typedef(decoder: &mut Decoder<'_>, depth: usize) -> Result<TypeDef> {
    check_depth(depth)?;
    let count = decode_map_len(decoder)?;
    let mut out = TypeDef::default();
    let mut idx = 0u64;
    while count
        .map(|n| idx < n)
        .unwrap_or_else(|| decoder.datatype().ok() != Some(Type::Break))
    {
        idx += 1;
        match decoder.u64()? {
            1 => {
                out.kind = match decoder.datatype()? {
                    Type::String => TypeKind::from_str(decoder.str()?)?,
                    _ => TypeKind::from_u64(decoder.u64()?)?,
                };
            }
            2 => out.name = decoder.str()?.to_owned(),
            3 => out.doc = Some(decoder.str()?.to_owned()),
            4 => out.fields = decode_array_items(decoder, depth + 1, decode_field)?,
            5 => out.values = decode_array_items(decoder, depth + 1, decode_enum_value)?,
            6 => {
                out.reserved_tags = decode_array_items(decoder, depth + 1, |d, _| {
                    let len = d.array()?.context("reserved_tags range must be definite")?;
                    if len != 2 {
                        bail!("reserved_tags range must have 2 elements");
                    }
                    let start = u32::try_from(d.u64()?)?;
                    let end = u32::try_from(d.u64()?)?;
                    Ok((start, end))
                })?;
            }
            7 => {
                out.reserved_names =
                    decode_array_items(decoder, depth + 1, |d, _| Ok(d.str()?.to_owned()))?;
            }
            8 => out.deprecated = decoder.bool()?,
            9 => out.allow_alias = decoder.bool()?,
            15 => out.options = decode_options(decoder, depth + 1)?,
            _ => decoder.skip()?,
        }
    }
    if count.is_none() {
        decoder.skip()?;
    }
    Ok(out)
}

fn decode_field(decoder: &mut Decoder<'_>, depth: usize) -> Result<FieldDef> {
    check_depth(depth)?;
    let count = decode_map_len(decoder)?;
    let mut out = FieldDef::default();
    let mut idx = 0u64;
    while count
        .map(|n| idx < n)
        .unwrap_or_else(|| decoder.datatype().ok() != Some(Type::Break))
    {
        idx += 1;
        match decoder.u64()? {
            1 => out.tag = u32::try_from(decoder.u64()?)?,
            2 => out.name = decoder.str()?.to_owned(),
            3 => out.field_type = decoder.str()?.to_owned(),
            4 => out.repeated = decoder.bool()?,
            5 => {
                out.map_key = Some(match decoder.datatype()? {
                    Type::String => MapKeyKind::from_str(decoder.str()?)?,
                    _ => MapKeyKind::from_u64(decoder.u64()?)?,
                });
            }
            6 => out.required = decoder.bool()?,
            7 => out.default = Some(crate::cbor::decode_value(decoder)?),
            8 => out.oneof = Some(decoder.str()?.to_owned()),
            9 => out.description = Some(decoder.str()?.to_owned()),
            10 => out.max = Some(decoder.str()?.to_owned()),
            11 => out.deprecated = decoder.bool()?,
            15 => out.options = decode_options(decoder, depth + 1)?,
            _ => decoder.skip()?,
        }
    }
    if count.is_none() {
        decoder.skip()?;
    }
    Ok(out)
}

fn decode_enum_value(decoder: &mut Decoder<'_>, depth: usize) -> Result<EnumValueDef> {
    check_depth(depth)?;
    let count = decode_map_len(decoder)?;
    let mut out = EnumValueDef::default();
    let mut idx = 0u64;
    while count
        .map(|n| idx < n)
        .unwrap_or_else(|| decoder.datatype().ok() != Some(Type::Break))
    {
        idx += 1;
        match decoder.u64()? {
            1 => {
                out.value = match decoder.datatype()? {
                    Type::U8 | Type::U16 | Type::U32 | Type::U64 => {
                        i64::try_from(decoder.u64()?).context("enum value exceeds i64")?
                    }
                    _ => decoder.i64()?,
                };
            }
            2 => out.name = decoder.str()?.to_owned(),
            3 => out.description = Some(decoder.str()?.to_owned()),
            4 => out.deprecated = decoder.bool()?,
            15 => out.options = decode_options(decoder, depth + 1)?,
            _ => decoder.skip()?,
        }
    }
    if count.is_none() {
        decoder.skip()?;
    }
    Ok(out)
}

fn decode_method(decoder: &mut Decoder<'_>, depth: usize) -> Result<MethodDef> {
    check_depth(depth)?;
    let count = decode_map_len(decoder)?;
    let mut out = MethodDef::default();
    let mut saw_component = false;
    let mut saw_method = false;
    let mut idx = 0u64;
    while count
        .map(|n| idx < n)
        .unwrap_or_else(|| decoder.datatype().ok() != Some(Type::Break))
    {
        idx += 1;
        match decoder.u64()? {
            1 => out.name = decoder.str()?.to_owned(),
            2 => {
                out.component = decoder.str()?.to_owned();
                saw_component = true;
            }
            3 => {
                out.method = decoder.str()?.to_owned();
                saw_method = true;
            }
            4 => out.index = Some(u32::try_from(decoder.u64()?)?),
            5 => out.component_index = Some(u32::try_from(decoder.u64()?)?),
            6 => out.summary = decoder.str()?.to_owned(),
            7 => out.doc = Some(decoder.str()?.to_owned()),
            8 => out.visibility = decoder.str()?.to_owned(),
            9 => out.request = decode_shape(decoder, depth + 1)?,
            10 => out.response = decode_shape(decoder, depth + 1)?,
            11 => out.errors = decode_array_items(decoder, depth + 1, decode_error)?,
            12 => out.deprecated = decoder.bool()?,
            15 => out.options = decode_options(decoder, depth + 1)?,
            _ => decoder.skip()?,
        }
    }
    if count.is_none() {
        decoder.skip()?;
    }
    if !saw_component || !saw_method {
        let (comp, meth) = out.name.split_once('.').unwrap_or(("", out.name.as_str()));
        if !saw_component {
            out.component = comp.to_owned();
        }
        if !saw_method {
            out.method = meth.to_owned();
        }
    }
    Ok(out)
}

fn decode_shape(decoder: &mut Decoder<'_>, depth: usize) -> Result<ShapeDef> {
    check_depth(depth)?;
    let count = decode_map_len(decoder)?;
    let mut out = ShapeDef::default();
    let mut idx = 0u64;
    while count
        .map(|n| idx < n)
        .unwrap_or_else(|| decoder.datatype().ok() != Some(Type::Break))
    {
        idx += 1;
        match decoder.u64()? {
            1 => out.type_ref = Some(decoder.str()?.to_owned()),
            2 => out.fields = decode_array_items(decoder, depth + 1, decode_field)?,
            3 => out.max_encoded_size = Some(decoder.str()?.to_owned()),
            _ => decoder.skip()?,
        }
    }
    if count.is_none() {
        decoder.skip()?;
    }
    Ok(out)
}

fn decode_error(decoder: &mut Decoder<'_>, depth: usize) -> Result<ErrorDef> {
    check_depth(depth)?;
    let count = decode_map_len(decoder)?;
    let mut out = ErrorDef::default();
    let mut idx = 0u64;
    while count
        .map(|n| idx < n)
        .unwrap_or_else(|| decoder.datatype().ok() != Some(Type::Break))
    {
        idx += 1;
        match decoder.u64()? {
            1 => out.name = decoder.str()?.to_owned(),
            2 => out.description = decoder.str()?.to_owned(),
            _ => decoder.skip()?,
        }
    }
    if count.is_none() {
        decoder.skip()?;
    }
    Ok(out)
}

// ============================================================================
// JSON Conversion (mesh-api/2 and legacy mesh-api/1)
// ============================================================================

impl SchemaDoc {
    /// Serialize as canonical `mesh-api/2` JSON.
    pub fn to_json_value(&self) -> Value {
        let mut root = Map::new();
        root.insert("format".to_owned(), Value::String(SCHEMA_FORMAT_V2.to_owned()));
        if let Some(pkg) = self.package.as_deref().filter(|s| !s.is_empty()) {
            root.insert("package".to_owned(), Value::String(pkg.to_owned()));
        }
        if let Some(ver) = self.version.as_deref().filter(|s| !s.is_empty()) {
            root.insert("version".to_owned(), Value::String(ver.to_owned()));
        }
        if !self.imports.is_empty() {
            root.insert(
                "imports".to_owned(),
                Value::Array(self.imports.iter().cloned().map(Value::String).collect()),
            );
        }
        root.insert(
            "components".to_owned(),
            Value::Array(self.components.iter().map(component_to_json).collect()),
        );
        root.insert(
            "types".to_owned(),
            Value::Array(self.types.iter().map(typedef_to_json).collect()),
        );
        root.insert(
            "methods".to_owned(),
            Value::Array(self.methods.iter().map(method_to_json).collect()),
        );
        if !self.options.is_empty() {
            root.insert("options".to_owned(), options_to_json(&self.options));
        }
        Value::Object(root)
    }

    /// Parse either `mesh-api/2` or legacy `mesh-api/1` JSON.
    pub fn from_json_value(value: &Value) -> Result<Self> {
        let obj = value
            .as_object()
            .ok_or_else(|| anyhow!("schema document must be a JSON object"))?;
        let format = obj
            .get("format")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("api catalog missing format"))?;
        if format != SCHEMA_FORMAT_V2 && format != SCHEMA_FORMAT_V1 {
            bail!("unsupported api catalog format {format:?}");
        }

        let mut options = parse_options_map(obj.get("options"));
        lift_x_options(obj, &[], &mut options);

        let package = obj
            .get("package")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let version = obj
            .get("version")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let imports = obj
            .get("imports")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let components = obj
            .get("components")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(component_from_json).collect())
            .unwrap_or_default();

        let mut types = Vec::new();
        if let Some(arr) = obj.get("types").and_then(Value::as_array) {
            for ty in arr {
                if let Some(parsed) = typedef_from_json(ty)? {
                    types.push(parsed);
                }
            }
        }

        let methods_arr = obj
            .get("methods")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("api catalog missing methods array"))?;
        let mut methods = Vec::with_capacity(methods_arr.len());
        for m in methods_arr {
            if let Some(parsed) = method_from_json(m)? {
                methods.push(parsed);
            }
        }

        Ok(Self {
            format: SCHEMA_FORMAT_V2.to_owned(),
            package,
            version,
            imports,
            components,
            types,
            methods,
            options,
        })
    }
}

fn options_to_json(options: &BTreeMap<String, Value>) -> Value {
    Value::Object(
        options
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    )
}

fn parse_options_map(value: Option<&Value>) -> BTreeMap<String, Value> {
    value
        .and_then(Value::as_object)
        .map(|obj| obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default()
}

fn lift_x_options(
    obj: &Map<String, Value>,
    known_mappings: &[(&str, &str)],
    options: &mut BTreeMap<String, Value>,
) {
    for &(src, dst) in known_mappings {
        if let Some(v) = obj.get(src)
            && !v.is_null()
        {
            options.entry(dst.to_owned()).or_insert_with(|| v.clone());
        }
    }
    for (k, v) in obj {
        if let Some(stripped) = k.strip_prefix("x-")
            && !v.is_null()
            && !known_mappings.iter().any(|&(src, _)| src == k)
        {
            options
                .entry(stripped.to_owned())
                .or_insert_with(|| v.clone());
        }
    }
}

fn component_to_json(c: &ComponentDef) -> Value {
    let mut obj = Map::new();
    obj.insert("name".to_owned(), Value::String(c.name.clone()));
    if let Some(idx) = c.index {
        obj.insert("index".to_owned(), Value::from(idx));
    }
    if let Some(doc) = c.doc.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("doc".to_owned(), Value::String(doc.to_owned()));
    }
    if c.deprecated {
        obj.insert("deprecated".to_owned(), Value::Bool(true));
    }
    if !c.options.is_empty() {
        obj.insert("options".to_owned(), options_to_json(&c.options));
    }
    Value::Object(obj)
}

fn component_from_json(v: &Value) -> Option<ComponentDef> {
    let obj = v.as_object()?;
    let name = obj.get("name")?.as_str()?.to_owned();
    let index = obj
        .get("index")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());
    let doc = obj
        .get("doc")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let deprecated = obj
        .get("deprecated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut options = parse_options_map(obj.get("options"));
    lift_x_options(obj, &[("x-c", "c")], &mut options);
    Some(ComponentDef {
        name,
        index,
        doc,
        deprecated,
        options,
    })
}

fn typedef_to_json(ty: &TypeDef) -> Value {
    let mut obj = Map::new();
    obj.insert("kind".to_owned(), Value::String(ty.kind.as_str().to_owned()));
    obj.insert("name".to_owned(), Value::String(ty.name.clone()));
    if let Some(doc) = ty.doc.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("doc".to_owned(), Value::String(doc.to_owned()));
    }
    if !ty.fields.is_empty() || ty.kind != TypeKind::Enum {
        obj.insert(
            "fields".to_owned(),
            Value::Array(ty.fields.iter().map(field_to_json).collect()),
        );
    }
    if !ty.values.is_empty() || ty.kind == TypeKind::Enum {
        obj.insert(
            "values".to_owned(),
            Value::Array(ty.values.iter().map(enum_value_to_json).collect()),
        );
    }
    if !ty.reserved_tags.is_empty() {
        obj.insert(
            "reserved_tags".to_owned(),
            Value::Array(
                ty.reserved_tags
                    .iter()
                    .map(|(s, e)| json!([s, e]))
                    .collect(),
            ),
        );
    }
    if !ty.reserved_names.is_empty() {
        obj.insert(
            "reserved_names".to_owned(),
            Value::Array(
                ty.reserved_names
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
    }
    if ty.deprecated {
        obj.insert("deprecated".to_owned(), Value::Bool(true));
    }
    if ty.allow_alias {
        obj.insert("allow_alias".to_owned(), Value::Bool(true));
    }
    if !ty.options.is_empty() {
        obj.insert("options".to_owned(), options_to_json(&ty.options));
    }
    Value::Object(obj)
}

fn typedef_from_json(v: &Value) -> Result<Option<TypeDef>> {
    let Some(obj) = v.as_object() else {
        return Ok(None);
    };
    let Some(kind_val) = obj.get("kind") else {
        return Ok(None);
    };
    let kind = match kind_val {
        Value::String(s) => TypeKind::from_str(s)?,
        Value::Number(n) => TypeKind::from_u64(n.as_u64().context("invalid TypeKind")?)?,
        _ => return Ok(None),
    };
    let Some(name) = obj.get("name").and_then(Value::as_str) else {
        return Ok(None);
    };
    let doc = obj
        .get("doc")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let fields = obj
        .get("fields")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(field_from_json).collect())
        .unwrap_or_default();
    let values = obj
        .get("values")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(enum_value_from_json).collect())
        .unwrap_or_default();
    let reserved_tags = obj
        .get("reserved_tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let pair = item.as_array()?;
                    let start = u32::try_from(pair.first()?.as_u64()?).ok()?;
                    let end = u32::try_from(pair.get(1)?.as_u64()?).ok()?;
                    Some((start, end))
                })
                .collect()
        })
        .unwrap_or_default();
    let reserved_names = obj
        .get("reserved_names")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let deprecated = obj
        .get("deprecated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let allow_alias = obj
        .get("allow_alias")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut options = parse_options_map(obj.get("options"));
    lift_x_options(obj, &[("x-c", "c")], &mut options);

    Ok(Some(TypeDef {
        kind,
        name: name.to_owned(),
        doc,
        fields,
        values,
        reserved_tags,
        reserved_names,
        deprecated,
        allow_alias,
        options,
    }))
}

fn field_to_json(f: &FieldDef) -> Value {
    let mut obj = Map::new();
    obj.insert("tag".to_owned(), Value::from(f.tag));
    obj.insert("name".to_owned(), Value::String(f.name.clone()));
    if !f.field_type.is_empty() {
        obj.insert("type".to_owned(), Value::String(f.field_type.clone()));
    }
    if f.repeated {
        obj.insert("repeated".to_owned(), Value::Bool(true));
    }
    if let Some(mk) = f.map_key {
        obj.insert("map_key".to_owned(), Value::String(mk.as_str().to_owned()));
    }
    if f.required {
        obj.insert("required".to_owned(), Value::Bool(true));
    }
    if let Some(def) = &f.default {
        obj.insert("default".to_owned(), def.clone());
    }
    if let Some(oneof) = f.oneof.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("oneof".to_owned(), Value::String(oneof.to_owned()));
    }
    if let Some(desc) = f.description.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("description".to_owned(), Value::String(desc.to_owned()));
    }
    if let Some(max) = f.max.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("max".to_owned(), Value::String(max.to_owned()));
    }
    if f.deprecated {
        obj.insert("deprecated".to_owned(), Value::Bool(true));
    }
    if !f.options.is_empty() {
        obj.insert("options".to_owned(), options_to_json(&f.options));
    }
    Value::Object(obj)
}

fn parse_legacy_field_type(
    raw_type: &str,
    explicit_repeated: Option<bool>,
    explicit_map_key: Option<MapKeyKind>,
) -> (String, bool, Option<MapKeyKind>) {
    if explicit_repeated.is_some() || explicit_map_key.is_some() {
        return (
            raw_type.to_owned(),
            explicit_repeated.unwrap_or(false),
            explicit_map_key,
        );
    }
    if let Some(elem) = raw_type.strip_suffix("[]") {
        let elem = if elem.is_empty() { "string" } else { elem };
        return (elem.to_owned(), true, None);
    }
    if let Some(inner) = raw_type
        .strip_prefix("map<")
        .and_then(|s| s.strip_suffix('>'))
        && let Some((k, v)) = inner.split_once(',')
    {
        let k = k.trim();
        let v = v.trim();
        let mk = match k {
            "string" => Some(MapKeyKind::String),
            "int" | "i8" | "i16" | "i32" | "i64" | "u8" | "u16" | "u32" | "u64" | "sint32"
            | "sint64" | "fixed32" | "fixed64" | "sfixed32" | "sfixed64" => Some(MapKeyKind::Int),
            _ => None,
        };
        if let Some(mk) = mk {
            let val_type = if v.is_empty() { "string" } else { v };
            return (val_type.to_owned(), false, Some(mk));
        }
    }
    (raw_type.to_owned(), false, None)
}

fn field_from_json(v: &Value) -> Option<FieldDef> {
    let obj = v.as_object()?;
    let name = obj.get("name")?.as_str()?.to_owned();
    let tag = obj
        .get("tag")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())?;
    let raw_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
    let explicit_repeated = obj.get("repeated").and_then(Value::as_bool);
    let explicit_map_key = obj.get("map_key").and_then(|mk| match mk {
        Value::String(s) => MapKeyKind::from_str(s).ok(),
        Value::Number(n) => n.as_u64().and_then(|u| MapKeyKind::from_u64(u).ok()),
        _ => None,
    });
    let (field_type, repeated, map_key) =
        parse_legacy_field_type(raw_type, explicit_repeated, explicit_map_key);
    let required = obj
        .get("required")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let default = obj.get("default").cloned();
    let oneof = obj
        .get("oneof")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let description = obj
        .get("description")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let max = obj
        .get("max")
        .and_then(|m| match m {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .filter(|s| !s.is_empty());
    let deprecated = obj
        .get("deprecated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut options = parse_options_map(obj.get("options"));
    lift_x_options(
        obj,
        &[
            ("x-c", "c"),
            ("x-proto", "proto"),
            ("cbor_type", "cbor"),
            ("format", "format"),
            ("title", "title"),
        ],
        &mut options,
    );

    Some(FieldDef {
        tag,
        name,
        field_type,
        repeated,
        map_key,
        required,
        default,
        oneof,
        description,
        max,
        deprecated,
        options,
    })
}

fn enum_value_to_json(ev: &EnumValueDef) -> Value {
    let mut obj = Map::new();
    obj.insert("value".to_owned(), Value::from(ev.value));
    obj.insert("name".to_owned(), Value::String(ev.name.clone()));
    if let Some(desc) = ev.description.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("description".to_owned(), Value::String(desc.to_owned()));
    }
    if ev.deprecated {
        obj.insert("deprecated".to_owned(), Value::Bool(true));
    }
    if !ev.options.is_empty() {
        obj.insert("options".to_owned(), options_to_json(&ev.options));
    }
    Value::Object(obj)
}

fn enum_value_from_json(v: &Value) -> Option<EnumValueDef> {
    let obj = v.as_object()?;
    let name = obj.get("name")?.as_str()?.to_owned();
    let value = obj
        .get("value")
        .and_then(|val| val.as_i64().or_else(|| val.as_u64().and_then(|u| i64::try_from(u).ok())))?;
    let description = obj
        .get("description")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let deprecated = obj
        .get("deprecated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut options = parse_options_map(obj.get("options"));
    lift_x_options(obj, &[], &mut options);
    Some(EnumValueDef {
        value,
        name,
        description,
        deprecated,
        options,
    })
}

fn method_to_json(m: &MethodDef) -> Value {
    let mut obj = Map::new();
    obj.insert("name".to_owned(), Value::String(m.name.clone()));
    obj.insert("component".to_owned(), Value::String(m.component.clone()));
    obj.insert("method".to_owned(), Value::String(m.method.clone()));
    if let Some(idx) = m.index {
        obj.insert("index".to_owned(), Value::from(idx));
    }
    if let Some(cidx) = m.component_index {
        obj.insert("component_index".to_owned(), Value::from(cidx));
    }
    obj.insert("summary".to_owned(), Value::String(m.summary.clone()));
    if let Some(doc) = m.doc.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("doc".to_owned(), Value::String(doc.to_owned()));
    }
    obj.insert("visibility".to_owned(), Value::String(m.visibility.clone()));
    obj.insert("request".to_owned(), shape_to_json(&m.request));
    obj.insert("response".to_owned(), shape_to_json(&m.response));
    if !m.errors.is_empty() {
        obj.insert(
            "errors".to_owned(),
            Value::Array(
                m.errors
                    .iter()
                    .map(|e| json!({"name": e.name, "description": e.description}))
                    .collect(),
            ),
        );
    }
    if m.deprecated {
        obj.insert("deprecated".to_owned(), Value::Bool(true));
    }
    if !m.options.is_empty() {
        obj.insert("options".to_owned(), options_to_json(&m.options));
    }
    Value::Object(obj)
}

fn method_from_json(v: &Value) -> Result<Option<MethodDef>> {
    let Some(obj) = v.as_object() else {
        return Ok(None);
    };
    let Some(name) = obj.get("name").and_then(Value::as_str) else {
        return Ok(None);
    };
    let (default_comp, default_meth) = name.split_once('.').unwrap_or(("", name));
    let component = obj
        .get("component")
        .and_then(Value::as_str)
        .unwrap_or(default_comp)
        .to_owned();
    let method = obj
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or(default_meth)
        .to_owned();
    let index = obj
        .get("index")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());
    let component_index = obj
        .get("component_index")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());
    let summary = obj
        .get("summary")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let doc = obj
        .get("doc")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let visibility = obj
        .get("visibility")
        .and_then(Value::as_str)
        .unwrap_or("public")
        .to_owned();
    let request = shape_from_json(obj.get("request"));
    let response = shape_from_json(obj.get("response"));
    let errors = obj
        .get("errors")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|e| {
                    let eobj = e.as_object()?;
                    Some(ErrorDef {
                        name: eobj.get("name")?.as_str()?.to_owned(),
                        description: eobj
                            .get("description")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let deprecated = obj
        .get("deprecated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut options = parse_options_map(obj.get("options"));
    lift_x_options(
        obj,
        &[
            ("ui", "ui"),
            ("execution", "execution"),
            ("recommended_timeout", "timeout"),
            ("access", "access"),
            ("tier", "tier"),
            ("standard_errors", "standard_errors"),
            ("title", "title"),
            ("x-c", "c"),
            ("x-proto", "proto"),
            ("x-dmesh-device", "dmesh-device"),
            ("x-check-all", "check-all"),
            ("x-check-all-platforms", "check-all-platforms"),
        ],
        &mut options,
    );

    Ok(Some(MethodDef {
        name: name.to_owned(),
        component,
        method,
        index,
        component_index,
        summary,
        doc,
        visibility,
        request,
        response,
        errors,
        deprecated,
        options,
    }))
}

fn shape_to_json(s: &ShapeDef) -> Value {
    let mut obj = Map::new();
    if let Some(ty) = s.type_ref.as_deref().filter(|v| !v.is_empty()) {
        obj.insert("type".to_owned(), Value::String(ty.to_owned()));
    } else {
        obj.insert(
            "fields".to_owned(),
            Value::Array(s.fields.iter().map(field_to_json).collect()),
        );
    }
    if let Some(max) = s.max_encoded_size.as_deref().filter(|v| !v.is_empty()) {
        obj.insert(
            "max_encoded_size".to_owned(),
            Value::String(max.to_owned()),
        );
    }
    Value::Object(obj)
}

fn shape_from_json(v: Option<&Value>) -> ShapeDef {
    let Some(obj) = v.and_then(Value::as_object) else {
        return ShapeDef::default();
    };
    let type_ref = obj
        .get("type")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let fields = obj
        .get("fields")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(field_from_json).collect())
        .unwrap_or_default();
    let max_encoded_size = obj
        .get("max_encoded_size")
        .and_then(|m| match m {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .filter(|s| !s.is_empty());
    ShapeDef {
        type_ref,
        fields,
        max_encoded_size,
    }
}

// ============================================================================
// MCP / UI `tools.json` Conversion
// ============================================================================

impl SchemaDoc {
    /// Project this schema into the MCP/UI `tools.json` descriptor array.
    pub fn to_tools_json(&self) -> Vec<Value> {
        let mut comp_ids: BTreeMap<&str, u32> = BTreeMap::new();
        for c in &self.components {
            if let Some(idx) = c.index {
                comp_ids.insert(c.name.as_str(), idx);
            }
        }
        let mut types_by_name: BTreeMap<&str, &TypeDef> = BTreeMap::new();
        for ty in &self.types {
            types_by_name.insert(ty.name.as_str(), ty);
        }

        let mut tools = Vec::new();
        for m in &self.methods {
            if m.visibility != "public" {
                continue;
            }
            let (default_comp, default_meth) = m.name.split_once('.').unwrap_or(("", m.name.as_str()));
            let comp = m.component.as_str();
            let meth = m.method.as_str();

            let mut tool = Map::new();
            tool.insert("name".to_owned(), Value::String(m.name.clone()));
            tool.insert("description".to_owned(), Value::String(m.summary.clone()));
            if let Some(cidx) = m.component_index.or_else(|| comp_ids.get(comp).copied()) {
                tool.insert("x-component-index".to_owned(), Value::from(cidx));
            } else if comp != default_comp {
                tool.insert(
                    "x-component-index".to_owned(),
                    Value::String(comp.to_owned()),
                );
            }
            if let Some(midx) = m.index {
                tool.insert("x-method-index".to_owned(), Value::from(midx));
            } else if meth != default_meth {
                tool.insert("x-method-index".to_owned(), Value::String(meth.to_owned()));
            }
            if m.deprecated {
                tool.insert("deprecated".to_owned(), Value::Bool(true));
            }
            if !m.errors.is_empty() {
                tool.insert(
                    "x-errors".to_owned(),
                    Value::Array(
                        m.errors
                            .iter()
                            .map(|e| json!({"name": e.name, "description": e.description}))
                            .collect(),
                    ),
                );
            }
            project_method_options(&m.options, &mut tool);

            let mut visited = HashSet::new();
            tool.insert(
                "inputSchema".to_owned(),
                shape_to_tools_schema(&m.request, &types_by_name, &mut visited),
            );
            visited.clear();
            tool.insert(
                "outputSchema".to_owned(),
                shape_to_tools_schema(&m.response, &types_by_name, &mut visited),
            );
            tools.push(Value::Object(tool));
        }
        tools
    }

    /// Convert a legacy `tools.json` tool array into a `SchemaDoc` (`mesh-api/2`).
    pub fn from_tools_json(component: &str, tools: &[Value]) -> Self {
        let parse_wire_override = |value: Option<&Value>, fallback: &str| -> (String, Option<u32>) {
            match value {
                Some(Value::Number(num)) => num
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .map(|idx| (fallback.to_owned(), Some(idx)))
                    .unwrap_or_else(|| (fallback.to_owned(), None)),
                Some(Value::String(s)) => {
                    if let Some(idx) = s
                        .strip_prefix('@')
                        .and_then(|rest| rest.parse::<u32>().ok())
                    {
                        (fallback.to_owned(), Some(idx))
                    } else {
                        (s.clone(), None)
                    }
                }
                _ => (fallback.to_owned(), None),
            }
        };

        let mut comp_ids: BTreeMap<String, u32> = BTreeMap::new();
        let mut comp_conflicts: HashSet<String> = HashSet::new();
        for tool in tools {
            let Some(name) = tool.get("name").and_then(Value::as_str) else {
                continue;
            };
            let (default_comp, _) = name.split_once('.').unwrap_or(("", name));
            let wire = tool.get("x-mesh-wire");
            let (wire_comp, cidx) = parse_wire_override(
                tool.get("x-component-index")
                    .or_else(|| wire.and_then(|w| w.get("component"))),
                default_comp,
            );
            if wire_comp.is_empty() || comp_conflicts.contains(&wire_comp) {
                continue;
            }
            match (comp_ids.get(&wire_comp).copied(), cidx) {
                (None, Some(idx)) => {
                    comp_ids.insert(wire_comp, idx);
                }
                (Some(prev), Some(idx)) if prev == idx => {}
                (Some(_), _) => {
                    comp_ids.remove(&wire_comp);
                    comp_conflicts.insert(wire_comp);
                }
                (None, None) => {
                    comp_conflicts.insert(wire_comp);
                }
            }
        }

        let mut types: Vec<TypeDef> = Vec::new();
        let mut type_names: HashSet<String> = HashSet::new();
        let mut methods: Vec<MethodDef> = Vec::with_capacity(tools.len());

        for tool in tools {
            let Some(name) = tool.get("name").and_then(Value::as_str) else {
                continue;
            };
            let (default_comp, default_meth) = name.split_once('.').unwrap_or(("", name));
            let wire = tool.get("x-mesh-wire");
            let (comp, cidx) = parse_wire_override(
                tool.get("x-component-index")
                    .or_else(|| wire.and_then(|w| w.get("component"))),
                default_comp,
            );
            let component_index = cidx.filter(|&id| {
                comp.is_empty() || comp_ids.get(&comp).copied() != Some(id)
            });
            let (meth, index) = parse_wire_override(
                tool.get("x-method-index").or_else(|| {
                    wire.and_then(|w| w.get("method").or_else(|| w.get("method_id")))
                }),
                default_meth,
            );
            let summary = tool
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let deprecated = tool
                .get("deprecated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let errors = tool
                .get("x-errors")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|e| {
                            let obj = e.as_object()?;
                            Some(ErrorDef {
                                name: obj.get("name")?.as_str()?.to_owned(),
                                description: obj
                                    .get("description")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned(),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();

            let mut options = BTreeMap::new();
            if let Some(obj) = tool.as_object() {
                lift_x_options(
                    obj,
                    &[
                        ("x-ui-visibility", "ui"),
                        ("x-execution", "execution"),
                        ("x-recommended-timeout", "timeout"),
                        ("x-access", "access"),
                        ("x-tier", "tier"),
                        ("x-standard-errors", "standard_errors"),
                        ("title", "title"),
                        ("x-c", "c"),
                        ("x-proto", "proto"),
                        ("x-dmesh-device", "dmesh-device"),
                        ("x-check-all", "check-all"),
                        ("x-check-all-platforms", "check-all-platforms"),
                    ],
                    &mut options,
                );
                options.remove("component-index");
                options.remove("method-index");
                options.remove("errors");
                options.remove("mesh-wire");
            }

            let request = shape_from_tools_schema(
                name,
                tool.get("inputSchema"),
                &mut types,
                &mut type_names,
            );
            let response = shape_from_tools_schema(
                &format!("{name}_response"),
                tool.get("outputSchema"),
                &mut types,
                &mut type_names,
            );

            methods.push(MethodDef {
                name: name.to_owned(),
                component: comp.to_owned(),
                method: meth.to_owned(),
                index,
                component_index,
                summary,
                doc: None,
                visibility: "public".to_owned(),
                request,
                response,
                errors,
                deprecated,
                options,
            });
        }

        let components = if comp_ids.is_empty() {
            vec![ComponentDef {
                name: component.to_owned(),
                ..Default::default()
            }]
        } else {
            comp_ids
                .into_iter()
                .map(|(name, index)| ComponentDef {
                    name,
                    index: Some(index),
                    ..Default::default()
                })
                .collect()
        };

        Self {
            format: SCHEMA_FORMAT_V2.to_owned(),
            package: None,
            version: None,
            imports: Vec::new(),
            components,
            types,
            methods,
            options: BTreeMap::new(),
        }
    }
}

fn project_method_options(options: &BTreeMap<String, Value>, dst: &mut Map<String, Value>) {
    for (k, v) in options {
        let key = match k.as_str() {
            "ui" => "x-ui-visibility".to_owned(),
            "timeout" => "x-recommended-timeout".to_owned(),
            "tier" => "x-tier".to_owned(),
            "access" => "x-access".to_owned(),
            "execution" => "x-execution".to_owned(),
            "standard_errors" => "x-standard-errors".to_owned(),
            "title" => "title".to_owned(),
            other if other.starts_with("x-") => other.to_owned(),
            other => format!("x-{other}"),
        };
        dst.insert(key, v.clone());
    }
}

fn project_field_options(options: &BTreeMap<String, Value>, dst: &mut Map<String, Value>) {
    for (k, v) in options {
        let key = match k.as_str() {
            "cbor" => "x-mesh-cbor-type".to_owned(),
            "title" => "title".to_owned(),
            "format" => "format".to_owned(),
            other if other.starts_with("x-") => other.to_owned(),
            other => format!("x-{other}"),
        };
        dst.entry(key).or_insert_with(|| v.clone());
    }
}

fn shape_to_tools_schema(
    shape: &ShapeDef,
    types: &BTreeMap<&str, &TypeDef>,
    visited: &mut HashSet<String>,
) -> Value {
    let fields = if let Some(tname) = shape.type_ref.as_deref().filter(|s| !s.is_empty()) {
        types
            .get(tname)
            .filter(|ty| ty.kind != TypeKind::Enum)
            .map(|ty| ty.fields.as_slice())
            .unwrap_or(&[])
    } else {
        shape.fields.as_slice()
    };
    let mut out = fields_to_tools_object(fields, types, visited);
    if let Some(max) = &shape.max_encoded_size {
        out["x-max-encoded-size"] = Value::String(max.clone());
    }
    out
}

fn fields_to_tools_object(
    fields: &[FieldDef],
    types: &BTreeMap<&str, &TypeDef>,
    visited: &mut HashSet<String>,
) -> Value {
    let mut properties = Map::new();
    let mut required = Vec::new();
    for f in fields {
        if f.required {
            required.push(Value::String(f.name.clone()));
        }
        properties.insert(
            f.name.clone(),
            field_to_tools_property(f, types, visited),
        );
    }
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
    })
}

fn scalar_or_type_schema(
    ftype: &str,
    types: &BTreeMap<&str, &TypeDef>,
    visited: &mut HashSet<String>,
) -> Map<String, Value> {
    let mut obj = Map::new();
    if let Some(ty) = types.get(ftype) {
        match ty.kind {
            TypeKind::Enum => {
                obj.insert("type".to_owned(), Value::String("string".to_owned()));
                obj.insert(
                    "enum".to_owned(),
                    Value::Array(ty.values.iter().map(|ev| Value::String(ev.name.clone())).collect()),
                );
                let mut val_map = Map::new();
                for ev in &ty.values {
                    val_map.insert(ev.name.clone(), Value::from(ev.value));
                }
                obj.insert(
                    "x-mesh-cbor-type".to_owned(),
                    Value::String("enum".to_owned()),
                );
                obj.insert("x-mesh-values".to_owned(), Value::Object(val_map));
            }
            TypeKind::Record | TypeKind::Row => {
                obj.insert("type".to_owned(), Value::String("object".to_owned()));
                if visited.len() < MAX_EXPAND_DEPTH && visited.insert(ty.name.clone()) {
                    let sub = fields_to_tools_object(&ty.fields, types, visited);
                    if let Some(props) = sub.get("properties") {
                        obj.insert("properties".to_owned(), props.clone());
                    }
                    if let Some(req) = sub.get("required") {
                        obj.insert("required".to_owned(), req.clone());
                    }
                    visited.remove(&ty.name);
                }
            }
        }
    } else {
        obj.insert(
            "type".to_owned(),
            Value::String(api_json_type(ftype).to_owned()),
        );
    }
    obj
}

fn field_to_tools_property(
    f: &FieldDef,
    types: &BTreeMap<&str, &TypeDef>,
    visited: &mut HashSet<String>,
) -> Value {
    let ftype = if f.field_type.is_empty() {
        "string"
    } else {
        f.field_type.as_str()
    };
    let mut prop = Map::new();
    let proto_type = if let Some(mk) = f.map_key {
        let items = Value::Object(scalar_or_type_schema(ftype, types, visited));
        prop.insert("type".to_owned(), Value::String("object".to_owned()));
        prop.insert(
            "x-map-key".to_owned(),
            Value::String(mk.as_str().to_owned()),
        );
        prop.insert("additionalProperties".to_owned(), items);
        format!("map<{},{}>", mk.as_str(), ftype)
    } else if f.repeated {
        let items = Value::Object(scalar_or_type_schema(ftype, types, visited));
        prop.insert("type".to_owned(), Value::String("array".to_owned()));
        prop.insert("items".to_owned(), items);
        format!("{ftype}[]")
    } else {
        prop = scalar_or_type_schema(ftype, types, visited);
        ftype.to_owned()
    };

    prop.insert("x-protobuf-index".to_owned(), Value::from(f.tag));
    if !f.field_type.is_empty() || f.repeated || f.map_key.is_some() {
        prop.insert("x-protobuf-type".to_owned(), Value::String(proto_type));
    }
    if let Some(oneof) = f.oneof.as_deref().filter(|s| !s.is_empty()) {
        prop.insert("x-oneof".to_owned(), Value::String(oneof.to_owned()));
    }
    if f.deprecated {
        prop.insert("deprecated".to_owned(), Value::Bool(true));
    }
    if let Some(desc) = f.description.as_deref().filter(|s| !s.is_empty()) {
        prop.insert("description".to_owned(), Value::String(desc.to_owned()));
    }
    if let Some(def) = &f.default {
        prop.insert("default".to_owned(), def.clone());
    }
    if let Some(max) = f.max.as_deref().filter(|s| !s.is_empty()) {
        prop.insert("x-max".to_owned(), Value::String(max.to_owned()));
    }
    project_field_options(&f.options, &mut prop);
    Value::Object(prop)
}

fn shape_from_tools_schema(
    scope: &str,
    schema: Option<&Value>,
    types: &mut Vec<TypeDef>,
    type_names: &mut HashSet<String>,
) -> ShapeDef {
    let Some(shape) = schema.and_then(Value::as_object) else {
        return ShapeDef::default();
    };
    let fields = fields_from_tools_object(scope, shape, types, type_names);
    let max_encoded_size = shape
        .get("x-max-encoded-size")
        .and_then(|m| match m {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .filter(|s| !s.is_empty());
    ShapeDef {
        type_ref: None,
        fields,
        max_encoded_size,
    }
}

fn unique_type_name(base: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_owned()) {
        return base.to_owned();
    }
    let mut suffix = 2u32;
    loop {
        let candidate = format!("{base}_{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

fn fields_from_tools_object(
    scope: &str,
    shape: &Map<String, Value>,
    types: &mut Vec<TypeDef>,
    type_names: &mut HashSet<String>,
) -> Vec<FieldDef> {
    let required_set: HashSet<&str> = shape
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let Some(props) = shape.get("properties").and_then(Value::as_object) else {
        return Vec::new();
    };

    let mut fields = Vec::new();
    for (fname, prop_val) in props {
        let Some(prop) = prop_val.as_object() else {
            continue;
        };
        let wire = prop.get("x-mesh-wire");
        let Some(tag) = prop
            .get("x-protobuf-index")
            .and_then(Value::as_u64)
            .or_else(|| {
                prop.get("x-mesh-cbor")
                    .and_then(|c| c.get("id"))
                    .and_then(Value::as_u64)
            })
            .or_else(|| wire.and_then(|w| w.get("tag")).and_then(Value::as_u64))
            .and_then(|n| u32::try_from(n).ok())
        else {
            continue;
        };

        let mut repeated = false;
        let mut map_key = None;
        let mut options = BTreeMap::new();
        lift_x_options(
            prop,
            &[
                ("x-c", "c"),
                ("x-proto", "proto"),
                ("x-mesh-cbor-type", "cbor"),
                ("x-dmesh-kind", "cbor"),
                ("format", "format"),
                ("title", "title"),
            ],
            &mut options,
        );
        for remove_key in [
            "protobuf-index",
            "protobuf-type",
            "mesh-values",
            "dmesh-values",
            "mesh-cbor",
            "mesh-wire",
            "max",
            "oneof",
            "map-key",
        ] {
            options.remove(remove_key);
        }

        let clean_scope = format!(
            "{}_{}",
            scope.replace(['.', '/'], "_"),
            fname.replace(['.', '/'], "_")
        );
        let field_type = if let Some(vals) = prop
            .get("x-mesh-values")
            .or_else(|| prop.get("x-dmesh-values"))
            .and_then(Value::as_object)
        {
            options.remove("cbor");
            let enum_name = unique_type_name(&clean_scope, type_names);
            let mut entries: Vec<EnumValueDef> = vals
                .iter()
                .filter_map(|(k, v)| {
                    v.as_i64()
                        .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
                        .map(|num| EnumValueDef {
                            value: num,
                            name: k.clone(),
                            ..Default::default()
                        })
                })
                .collect();
            entries.sort_by_key(|ev| ev.value);
            types.push(TypeDef {
                kind: TypeKind::Enum,
                name: enum_name.clone(),
                values: entries,
                ..Default::default()
            });
            enum_name
        } else if prop
            .get("additionalProperties")
            .and_then(Value::as_object)
            .is_some()
        {
            let mk = match prop.get("x-map-key").and_then(Value::as_str) {
                Some("int") => MapKeyKind::Int,
                _ => MapKeyKind::String,
            };
            map_key = Some(mk);
            let add_obj = prop
                .get("additionalProperties")
                .and_then(Value::as_object)
                .expect("checked above");
            tools_subschema_type(&clean_scope, add_obj, types, type_names)
        } else if let Some(items_obj) = prop.get("items").and_then(Value::as_object) {
            repeated = true;
            tools_subschema_type(&clean_scope, items_obj, types, type_names)
        } else if prop
            .get("properties")
            .and_then(Value::as_object)
            .is_some_and(|p| !p.is_empty())
        {
            let nested_name = unique_type_name(&clean_scope, type_names);
            let nested_fields = fields_from_tools_object(&nested_name, prop, types, type_names);
            types.push(TypeDef {
                kind: TypeKind::Record,
                name: nested_name.clone(),
                fields: nested_fields,
                ..Default::default()
            });
            nested_name
        } else if let Some(ptype) = prop.get("x-protobuf-type").and_then(Value::as_str) {
            let (base, rep, mk) = parse_legacy_field_type(ptype, None, None);
            repeated = rep;
            map_key = mk;
            base
        } else if let Some(hint) = prop
            .get("x-mesh-cbor-type")
            .or_else(|| prop.get("x-dmesh-kind"))
            .and_then(Value::as_str)
        {
            match hint {
                "hex" => "bytes".to_owned(),
                "text" => "string".to_owned(),
                other => other.to_owned(),
            }
        } else {
            match prop.get("type").and_then(Value::as_str) {
                Some("boolean") => "bool".to_owned(),
                Some("integer") => "i64".to_owned(),
                Some("number") => "f64".to_owned(),
                Some("array") => {
                    repeated = true;
                    "string".to_owned()
                }
                Some("object") => "object".to_owned(),
                _ => "string".to_owned(),
            }
        };

        fields.push(FieldDef {
            tag,
            name: fname.clone(),
            field_type,
            repeated,
            map_key,
            required: required_set.contains(fname.as_str()),
            default: prop.get("default").cloned(),
            oneof: prop
                .get("x-oneof")
                .and_then(Value::as_str)
                .map(str::to_owned),
            description: prop
                .get("description")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            max: prop
                .get("x-max")
                .and_then(|m| match m {
                    Value::String(s) => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                })
                .filter(|s| !s.is_empty()),
            deprecated: prop
                .get("deprecated")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            options,
        });
    }
    fields.sort_by_key(|f| f.tag);
    fields
}

fn tools_subschema_type(
    scope: &str,
    sub: &Map<String, Value>,
    types: &mut Vec<TypeDef>,
    type_names: &mut HashSet<String>,
) -> String {
    if let Some(vals) = sub
        .get("x-mesh-values")
        .or_else(|| sub.get("x-dmesh-values"))
        .and_then(Value::as_object)
    {
        let enum_name = unique_type_name(scope, type_names);
        let mut entries: Vec<EnumValueDef> = vals
            .iter()
            .filter_map(|(k, v)| {
                v.as_i64()
                    .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
                    .map(|num| EnumValueDef {
                        value: num,
                        name: k.clone(),
                        ..Default::default()
                    })
            })
            .collect();
        entries.sort_by_key(|ev| ev.value);
        types.push(TypeDef {
            kind: TypeKind::Enum,
            name: enum_name.clone(),
            values: entries,
            ..Default::default()
        });
        return enum_name;
    }
    if sub
        .get("properties")
        .and_then(Value::as_object)
        .is_some_and(|p| !p.is_empty())
    {
        let rec_name = unique_type_name(scope, type_names);
        let fields = fields_from_tools_object(&rec_name, sub, types, type_names);
        types.push(TypeDef {
            kind: TypeKind::Record,
            name: rec_name.clone(),
            fields,
            ..Default::default()
        });
        return rec_name;
    }
    match sub.get("type").and_then(Value::as_str) {
        Some("boolean") => "bool".to_owned(),
        Some("integer") => "i64".to_owned(),
        Some("number") => "f64".to_owned(),
        Some("object") => "object".to_owned(),
        _ => "string".to_owned(),
    }
}

fn api_json_type(value_type: &str) -> &'static str {
    if value_type.ends_with("[]") || value_type == "array" {
        return "array";
    }
    if value_type.starts_with("map<") || matches!(value_type, "object" | "encoded") {
        return "object";
    }
    match value_type {
        "bool" => "boolean",
        "u8" | "u16" | "u32" | "u64" | "i8" | "i16" | "i32" | "i64" => "integer",
        "f32" | "f64" => "number",
        _ => "string",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integer_tagged_cbor_round_trips_superset_fields_with_integer_keys() {
        let doc = SchemaDoc {
            format: SCHEMA_FORMAT_V2.to_owned(),
            package: Some("github.com/costinm/mesh/demo".to_owned()),
            version: Some("3".to_owned()),
            imports: vec!["google.protobuf.timestamp@1".to_owned()],
            components: vec![ComponentDef {
                name: "demo".to_owned(),
                index: Some(42),
                doc: Some("Demo service".to_owned()),
                deprecated: false,
                options: [("custom".to_owned(), json!(true))].into_iter().collect(),
            }],
            types: vec![
                TypeDef {
                    kind: TypeKind::Enum,
                    name: "Status".to_owned(),
                    allow_alias: true,
                    values: vec![
                        EnumValueDef {
                            value: -2,
                            name: "fatal".to_owned(),
                            deprecated: true,
                            ..Default::default()
                        },
                        EnumValueDef {
                            value: 0,
                            name: "ok".to_owned(),
                            ..Default::default()
                        },
                    ],
                    reserved_tags: vec![(10, 15)],
                    reserved_names: vec!["old_status".to_owned()],
                    ..Default::default()
                },
                TypeDef {
                    kind: TypeKind::Record,
                    name: "Nested".to_owned(),
                    fields: vec![
                        FieldDef {
                            tag: 1,
                            name: "label".to_owned(),
                            field_type: "string".to_owned(),
                            ..Default::default()
                        },
                        FieldDef {
                            tag: 2,
                            name: "status".to_owned(),
                            field_type: "Status".to_owned(),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
            ],
            methods: vec![MethodDef {
                name: "demo.update".to_owned(),
                component: "demo".to_owned(),
                method: "update".to_owned(),
                index: Some(7),
                summary: "Update state".to_owned(),
                visibility: "public".to_owned(),
                request: ShapeDef {
                    fields: vec![
                        FieldDef {
                            tag: 1,
                            name: "items".to_owned(),
                            field_type: "Nested".to_owned(),
                            repeated: true,
                            ..Default::default()
                        },
                        FieldDef {
                            tag: 2,
                            name: "attrs".to_owned(),
                            field_type: "Nested".to_owned(),
                            map_key: Some(MapKeyKind::String),
                            ..Default::default()
                        },
                        FieldDef {
                            tag: 3,
                            name: "ip".to_owned(),
                            field_type: "string".to_owned(),
                            oneof: Some("endpoint".to_owned()),
                            options: [(
                                "proto".to_owned(),
                                json!({"json_name": "ipAddr", "presence": "explicit"}),
                            )]
                            .into_iter()
                            .collect(),
                            ..Default::default()
                        },
                        FieldDef {
                            tag: 4,
                            name: "port".to_owned(),
                            field_type: "i32".to_owned(),
                            oneof: Some("endpoint".to_owned()),
                            options: [("proto".to_owned(), json!({"wire": "sint32"}))]
                                .into_iter()
                                .collect(),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                options: [
                    ("ui".to_owned(), json!("default")),
                    ("tier".to_owned(), json!("core")),
                ]
                .into_iter()
                .collect(),
                ..Default::default()
            }],
            options: [("proto".to_owned(), json!({"syntax": "proto3"}))]
                .into_iter()
                .collect(),
        };

        let cbor = doc.encode_cbor().unwrap();
        let json_len = serde_json::to_vec(&doc.to_json_value()).unwrap().len();
        assert!(cbor.len() < json_len);

        // Verify the CBOR root map actually uses integer keys.
        let mut raw = Decoder::new(&cbor);
        let _ = raw.map().unwrap();
        assert!(matches!(raw.datatype().unwrap(), Type::U8));
        assert_eq!(raw.u8().unwrap(), 1);
        assert_eq!(raw.str().unwrap(), SCHEMA_FORMAT_V2);

        let decoded = SchemaDoc::decode_cbor(&cbor).unwrap();
        assert_eq!(decoded, doc);
    }

    #[test]
    fn decodes_legacy_mesh_api_v1_json_and_cbor() {
        let v1 = json!({
            "format": "mesh-api/1",
            "components": [{"name": "demo", "index": 9}],
            "types": [
                {"kind": "enum", "name": "Code", "values": [{"name": "err", "value": -1}]},
                {
                    "kind": "record",
                    "name": "Item",
                    "x-c": {"size": 4},
                    "fields": [{"tag": 1, "name": "rows", "type": "Sub[]"}]
                },
                {
                    "kind": "row",
                    "name": "Sub",
                    "fields": [{"tag": 1, "name": "labels", "type": "map<string,string>"}]
                }
            ],
            "methods": [{
                "name": "demo.run",
                "component": "demo",
                "method": "run",
                "index": 1,
                "summary": "Run",
                "visibility": "public",
                "ui": "default",
                "recommended_timeout": "5s",
                "x-dmesh-device": true,
                "request": {"type": "Item"},
                "response": {"fields": [{"tag": 1, "name": "code", "type": "Code"}]}
            }]
        });
        let doc = SchemaDoc::from_json_value(&v1).unwrap();
        assert_eq!(doc.types[0].values[0].value, -1);
        assert!(doc.types[1].fields[0].repeated);
        assert_eq!(doc.types[1].fields[0].field_type, "Sub");
        assert_eq!(doc.types[2].fields[0].map_key, Some(MapKeyKind::String));
        assert_eq!(doc.types[2].fields[0].field_type, "string");
        assert_eq!(doc.methods[0].options["ui"], json!("default"));
        assert_eq!(doc.methods[0].options["timeout"], json!("5s"));
        assert_eq!(doc.methods[0].options["dmesh-device"], json!(true));

        let v1_cbor = crate::cbor::encode_plain_value_bytes(&v1).unwrap();
        let from_v1_cbor = SchemaDoc::decode_cbor(&v1_cbor).unwrap();
        assert_eq!(from_v1_cbor, doc);

        let tools = doc.to_tools_json();
        assert_eq!(tools[0]["x-ui-visibility"], json!("default"));
        assert_eq!(tools[0]["x-recommended-timeout"], json!("5s"));
        assert_eq!(tools[0]["x-dmesh-device"], json!(true));
        assert_eq!(
            tools[0]["inputSchema"]["properties"]["rows"]["type"],
            json!("array")
        );
        assert_eq!(
            tools[0]["inputSchema"]["properties"]["rows"]["items"]["properties"]["labels"]
                ["x-map-key"],
            json!("string")
        );
        assert_eq!(
            tools[0]["outputSchema"]["properties"]["code"]["x-mesh-values"]["err"],
            json!(-1)
        );
    }

    #[test]
    fn from_tools_json_preserves_string_tag_empty_and_mixed_wire_overrides() {
        use crate::tagged::{NameOrTag, TaggedSchema};

        let tools = json!([
            {
                "name": "demo.str_override",
                "x-component-index": "alt_comp",
                "x-method-index": "alt_meth"
            },
            {
                "name": "demo.wire_strings",
                "x-mesh-wire": {"component": "wire_comp", "method_id": "wire_meth"}
            },
            {
                "name": "demo.at_tags",
                "x-component-index": "@19",
                "x-method-index": "@8"
            },
            {
                "name": "demo.empty_comp",
                "x-component-index": "",
                "x-method-index": "bare_op"
            },
            {
                "name": "mix.num_one",
                "x-component-index": 7,
                "x-method-index": 1
            },
            {
                "name": "mix.str_two",
                "x-component-index": "mix_txt",
                "x-method-index": "str_two"
            },
            {
                "name": "mix.default_three",
                "x-method-index": 3
            }
        ]);

        let direct = TaggedSchema::from_tools_json(&tools).unwrap();
        let doc = SchemaDoc::from_tools_json("demo", tools.as_array().unwrap());
        let cbor = doc.encode_cbor().unwrap();
        let via_cbor = TaggedSchema::from_api_cbor(&cbor).unwrap();
        let re_tools = Value::Array(doc.to_tools_json());
        let via_retools = TaggedSchema::from_tools_json(&re_tools).unwrap();

        for (method, exp_comp, exp_meth) in [
            ("demo.str_override", NameOrTag::Name("alt_comp".into()), NameOrTag::Name("alt_meth".into())),
            ("demo.wire_strings", NameOrTag::Name("wire_comp".into()), NameOrTag::Name("wire_meth".into())),
            ("demo.at_tags", NameOrTag::Tag(19), NameOrTag::Tag(8)),
            ("demo.empty_comp", NameOrTag::Name(String::new()), NameOrTag::Name("bare_op".into())),
            ("mix.num_one", NameOrTag::Tag(7), NameOrTag::Tag(1)),
            ("mix.str_two", NameOrTag::Name("mix_txt".into()), NameOrTag::Name("str_two".into())),
            ("mix.default_three", NameOrTag::Name("mix".into()), NameOrTag::Tag(3)),
        ] {
            for (label, schema) in [("direct", &direct), ("cbor", &via_cbor), ("tools", &via_retools)] {
                let m = schema.method(method).unwrap();
                assert_eq!(m.component, exp_comp, "{label} {method} component");
                assert_eq!(m.method, exp_meth, "{label} {method} method");
            }
        }
    }
}
