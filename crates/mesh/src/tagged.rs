//! Schema-optional records shared by text, JSON, CBOR, and future binary codecs.
//!
//! Numeric tags are an encoding-independent identity. A catalog is optional:
//! unknown numeric tags are represented in text/JSON as `@<decimal>`.

use std::collections::BTreeMap;

use anyhow::{Result, anyhow, bail};
use serde_json::{Map, Value};

/// A name which may have a compact numeric representation.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum NameOrTag {
    Name(String),
    Tag(u32),
}

impl NameOrTag {
    /// Parse `@<decimal>` as a tag; all other names remain text.
    pub fn parse(value: &str) -> Self {
        value
            .strip_prefix('@')
            .and_then(|id| id.parse().ok())
            .map(Self::Tag)
            .unwrap_or_else(|| Self::Name(value.to_owned()))
    }

    /// Render a schema-independent, shell-safe spelling.
    pub fn text(&self) -> String {
        match self {
            Self::Name(value) => value.clone(),
            Self::Tag(id) => format!("@{id}"),
        }
    }
}

/// The common representation used by generic gateways.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TaggedRecord {
    pub component: NameOrTag,
    pub method: NameOrTag,
    pub id: Option<Value>,
    pub params: Vec<Value>,
    pub env: BTreeMap<NameOrTag, Value>,
    /// Present only on a successful response; requests leave it unset.
    pub result: Option<Value>,
    /// Present only on a failed response. Keeping it in the common envelope
    /// lets JSON-RPC gateways translate failures mechanically.
    pub error: Option<Value>,
    /// Optional mesh destination. When present, a mesh-capable dispatcher
    /// forwards the request to this destination instead of executing the
    /// method locally. It is envelope routing metadata, not a handler field.
    pub to: Option<Value>,
    /// Time the caller allows for the whole request, in milliseconds,
    /// counted from when the receiver reads it (a duration, not a deadline:
    /// devices share no clock). A forwarder sends on what remains. Absent
    /// means the handler's default. Envelope key 8; request only.
    pub timeout: Option<u64>,
    /// Opaque binary payload outside `env`. Keeping this borrowed/owned byte
    /// lane distinct from normal typed fields lets proxy stubs forward large
    /// records without base64 or an intermediate JSON value.
    pub data: Option<Vec<u8>>,
    /// Authenticated caller identity asserted by a trusted delegate.
    /// Envelope key 12 (key 11 is reserved for `frpc::envelope` `extensions`).
    /// Untrusted peers may not supply this field; receivers validate delegation
    /// or overwrite it from transport credentials.
    pub from: Option<crate::auth::PeerIdentity>,
}

/// The envelope kind is derived from field presence; there is intentionally no
/// extra discriminator on the wire. This keeps requests small while making a
/// malformed response impossible to mistake for a command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordKind {
    Request,
    Message,
    Response,
    Error,
}

impl TaggedRecord {
    /// Validate and classify the common command envelope.
    ///
    /// * `method` + `id` is a request expecting a reply.
    /// * `method` without `id` is a one-way message or event.
    /// * `id` + `result` or `id` + `error` is a reply.
    pub fn kind(&self) -> Result<RecordKind> {
        let has_method = !matches!(&self.method, NameOrTag::Name(value) if value.is_empty());
        match (
            has_method,
            self.id.is_some(),
            self.result.is_some(),
            self.error.is_some(),
        ) {
            (true, true, false, false) => Ok(RecordKind::Request),
            (true, false, false, false) => Ok(RecordKind::Message),
            (false, true, true, false) => Ok(RecordKind::Response),
            (false, true, false, true) => Ok(RecordKind::Error),
            _ => bail!("invalid tagged record envelope"),
        }
    }
}

impl Default for NameOrTag {
    fn default() -> Self {
        Self::Name(String::new())
    }
}

/// Per-method dictionary data extracted from the API catalog.
#[derive(Clone, Debug, Default)]
pub struct MethodSchema {
    pub component: NameOrTag,
    pub method: NameOrTag,
    pub fields: BTreeMap<String, FieldSchema>,
    pub response_fields: BTreeMap<String, FieldSchema>,
    pub positional: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct FieldSchema {
    pub tag: u32,
    pub kind: Option<String>,
    pub values: BTreeMap<String, i64>,
    pub repeated: bool,
    pub map_key: Option<crate::api_schema::MapKeyKind>,
    pub nested: Option<BTreeMap<String, FieldSchema>>,
    pub oneof: Option<String>,
}

/// Catalog used for format translation. It intentionally permits unknown values.
#[derive(Clone, Debug, Default)]
pub struct TaggedSchema {
    methods: BTreeMap<String, MethodSchema>,
}

/// Previous name for the format-neutral tagged schema.
pub type TaggedCatalog = TaggedSchema;

impl TaggedSchema {
    /// Reject a command outside the catalog or fields without reviewed tags.
    /// Clients using a strictly schema-driven API can call this before a
    /// format-specific encoder, including CBOR or a future protobuf codec.
    pub fn validate_fields(
        &self,
        method: &str,
        fields: &Map<String, Value>,
    ) -> Result<&MethodSchema> {
        let schema = self
            .methods
            .get(method)
            .ok_or_else(|| anyhow!("unknown schema method {method}"))?;
        for name in fields.keys() {
            if field_schema(Some(schema), name).is_none() {
                bail!("unknown schema field {method}.{name}");
            }
        }
        Ok(schema)
    }
    /// Read the generated numeric metadata from `tools.json`.
    ///
    /// New API.md-derived artifacts use `x-component-index`,
    /// `x-method-index`, and `x-protobuf-index`. The older mesh/DMesh
    /// annotations remain accepted here so every host adapter can migrate to
    /// the one catalog without a wire-format flag day.
    pub fn from_tools_json(value: &Value) -> Result<Self> {
        let tools = value
            .as_array()
            .or_else(|| value.get("tools").and_then(Value::as_array))
            .ok_or_else(|| anyhow!("tools catalog must be an array"))?;
        let mut catalog = Self::default();
        for tool in tools {
            let Some(name) = tool.get("name").and_then(Value::as_str) else {
                continue;
            };
            let wire = tool.get("x-mesh-wire");
            let (default_component, default_method) = name.split_once('.').unwrap_or(("", name));
            let component = name_or_index(
                tool.get("x-component-index")
                    .or_else(|| wire.and_then(|wire| wire.get("component"))),
                default_component,
            );
            let method = name_or_index(
                tool.get("x-method-index")
                    .or_else(|| wire.and_then(|wire| wire.get("method")))
                    .or_else(|| wire.and_then(|wire| wire.get("method_id"))),
                default_method,
            );
            let positional = extract_positional_names(
                tool.get("x-positional")
                    .or_else(|| tool.get("x-cli").and_then(|cli| cli.get("positional"))),
            );
            let mut schema = MethodSchema {
                component,
                method,
                fields: BTreeMap::new(),
                response_fields: BTreeMap::new(),
                positional,
            };
            for (pointer, dest) in [
                ("/inputSchema/properties", &mut schema.fields),
                ("/outputSchema/properties", &mut schema.response_fields),
            ] {
                if let Some(properties) = tool.pointer(pointer).and_then(Value::as_object) {
                    *dest = fields_from_properties(properties, 0);
                }
            }
            catalog.methods.insert(name.to_owned(), schema);
        }
        Ok(catalog)
    }

    /// Read an `fval-schema/1` or legacy `mesh-api/1`/`mesh-api/2` catalog (`api.json` or decoded `api.cbor`).
    pub fn from_api_json(value: &Value) -> Result<Self> {
        if let Ok(doc) = crate::catalog::parse_schema_doc_json(value) {
            return Ok(Self::from_schema_doc(&doc));
        }
        let tools = crate::catalog::tools_from_api_json(value)?;
        Self::from_tools_json(&Value::Array(tools))
    }

    /// Read a binary `api.cbor` catalog (`fval-schema/1` or legacy `mesh-api/2`/`mesh-api/1`).
    pub fn from_api_cbor(bytes: &[u8]) -> Result<Self> {
        if let Ok(doc) = crate::catalog::decode_schema_doc_binary(bytes) {
            return Ok(Self::from_schema_doc(&doc));
        }
        let value = crate::cbor::decode_flat_value_bytes(bytes)?;
        Self::from_api_json(&value)
    }

    /// Build the public translation schema from a canonical `fval-schema/1` [`SchemaDoc`].
    ///
    /// Non-public methods (`visibility != "public"`) are omitted to match
    /// `SchemaDoc::to_tools_json`.
    pub fn from_schema_doc(doc: &crate::api_schema::SchemaDoc) -> Self {
        let components_by_name: BTreeMap<&str, u32> = doc
            .components
            .iter()
            .filter_map(|component| component.index.map(|idx| (component.name.as_str(), idx)))
            .collect();
        let types_by_name: BTreeMap<&str, &crate::api_schema::TypeDef> = doc
            .types
            .iter()
            .map(|ty| (ty.name.as_str(), ty))
            .collect();

        let mut catalog = Self::default();
        for method in &doc.methods {
            if method.visibility != "public" {
                continue;
            }
            let component_idx = method
                .component_index
                .or_else(|| components_by_name.get(method.component.as_str()).copied());
            let component = component_idx
                .map(NameOrTag::Tag)
                .unwrap_or_else(|| NameOrTag::Name(method.component.clone()));
            let method_id = method
                .index
                .map(NameOrTag::Tag)
                .unwrap_or_else(|| NameOrTag::Name(method.method.clone()));

            let fields = fields_from_shape(&method.request, &types_by_name);
            let response_fields = fields_from_shape(&method.response, &types_by_name);
            let key = if !method.name.is_empty() {
                method.name.clone()
            } else if !method.component.is_empty() {
                format!("{}.{}", method.component, method.method)
            } else {
                method.method.clone()
            };

            let positional = extract_positional_names(
                method
                    .options
                    .get("cli")
                    .and_then(|cli| cli.get("positional"))
                    .or_else(|| method.options.get("positional")),
            );
            catalog.methods.insert(
                key,
                MethodSchema {
                    component,
                    method: method_id,
                    fields,
                    response_fields,
                    positional,
                },
            );
        }
        catalog
    }

    /// Return all method names in this schema, in sorted order.
    pub fn method_names(&self) -> impl Iterator<Item = &str> {
        self.methods.keys().map(String::as_str)
    }

    /// Merge methods from `other` that are not already present in `self`.
    pub fn extend_missing(&mut self, other: Self) {
        for (name, method) in other.methods {
            self.methods.entry(name).or_insert(method);
        }
    }

    pub fn method(&self, name: &str) -> Option<&MethodSchema> {
        self.methods.get(name)
    }

    fn resolve_method_schema(&self, method_name: &str) -> Option<&MethodSchema> {
        if let Some(schema) = self.methods.get(method_name) {
            return Some(schema);
        }
        let (component, method) = method_name.split_once('.')?;
        if !method.contains('-') {
            return None;
        }
        let normalized = format!("{component}.{}", method.replace('-', "_"));
        self.methods.get(&normalized)
    }

    /// Resolve a numeric or textual record identity to its documented method
    /// name. A catalog's compact numeric IDs and its public names are
    /// interchangeable identities at this boundary: host callers may retain
    /// self-describing names while constrained links use tags.
    ///
    /// Service dispatchers use this when an inbound tagged-CBOR request needs
    /// to enter an existing typed serde handler.
    pub fn method_name(&self, record: &TaggedRecord) -> Option<&str> {
        self.methods
            .iter()
            .find(|(name, schema)| {
                let (component_name, method_name) =
                    name.split_once('.').unwrap_or(("", name.as_str()));
                identity_matches(&record.component, &schema.component, component_name)
                    && identity_matches(&record.method, &schema.method, method_name)
            })
            .map(|(name, _)| name.as_str())
    }

    /// Translate a documented request to the JSON object expected by a typed
    /// service handler. Unlike [`Self::to_jsonl`], this rejects unknown
    /// methods, so a service can use its generated catalog as its public API
    /// boundary without duplicating identity checks.
    pub fn documented_request(&self, record: &TaggedRecord) -> Result<Value> {
        if self.method_name(record).is_none() {
            bail!("tagged-CBOR method is outside the public catalog");
        }
        Ok(self.to_jsonl(record))
    }

    /// Parse `component.method name=value ...` into a tagged record.
    pub fn parse_text(&self, line: &str) -> Result<TaggedRecord> {
        let tokens = text_tokens(line)?;
        self.parse_tokens(&tokens, false)
    }

    /// Parse a method name and already shell-split arguments into a tagged record.
    ///
    /// Command-line clients must use this rather than joining argv back into a
    /// text line: a field value such as `command=ble stats=true` is one argv
    /// token and must remain one value when a generated tools catalog supplies
    /// its wire tags.
    pub fn parse_argv(&self, method_name: &str, arguments: &[String]) -> Result<TaggedRecord> {
        let mut tokens = Vec::with_capacity(arguments.len() + 1);
        tokens.push(method_name);
        tokens.extend(arguments.iter().map(String::as_str));
        self.parse_tokens(&tokens, true)
    }

    /// Build a record from a structured Rust/JSON request value.
    ///
    /// This is the non-text counterpart to [`Self::parse_argv`]. Rust clients
    /// serialize their typed request struct once, then this catalog applies
    /// the reviewed field tags without inventing a `key=value` intermediate.
    /// Unknown methods or fields remain named so callers can deliberately use
    /// the JSON-RPC compatibility path until they have reviewed API IDs.
    pub fn record_from_value(&self, method_name: &str, value: &Value) -> Result<TaggedRecord> {
        let schema = self.methods.get(method_name);
        let (component, method) = schema
            .map(|schema| (schema.component.clone(), schema.method.clone()))
            .unwrap_or_else(|| {
                let (component, method) = method_name.split_once('.').unwrap_or(("", method_name));
                (
                    NameOrTag::Name(component.to_owned()),
                    NameOrTag::Name(method.to_owned()),
                )
            });
        let object = value
            .as_object()
            .ok_or_else(|| anyhow!("structured request for {method_name:?} must be an object"))?;
        let mut record = TaggedRecord {
            component,
            method,
            ..Default::default()
        };
        for (name, value) in object {
            match name.as_str() {
                "id" if !schema.is_some_and(|schema| schema.fields.contains_key("id")) => {
                    record.id = Some(value.clone())
                }
                "to" if !schema.is_some_and(|schema| schema.fields.contains_key("to")) => {
                    record.to = Some(value.clone())
                }
                "timeout"
                    if !schema.is_some_and(|schema| schema.fields.contains_key("timeout")) =>
                {
                    record.timeout = Some(
                        value
                            .as_u64()
                            .ok_or_else(|| anyhow!("timeout is a number of milliseconds"))?,
                    )
                }
                // `data` is deliberately a CBOR byte field in the envelope.
                // The Rust wire adapter accepts an array of octets here so
                // binary data does not cross a base64/text conversion.
                "data" if !schema.is_some_and(|schema| schema.fields.contains_key("data")) => {
                    let bytes = value
                        .as_array()
                        .ok_or_else(|| anyhow!("structured request data must be an octet array"))?
                        .iter()
                        .map(|value| {
                            value
                                .as_u64()
                                .and_then(|value| u8::try_from(value).ok())
                                .ok_or_else(|| {
                                    anyhow!("structured request data contains a non-octet")
                                })
                        })
                        .collect::<Result<Vec<_>>>()?;
                    record.data = Some(bytes);
                }
                _ => {
                    let field = field_schema(schema, name);
                    // A declared `to` with the envelope's tag is the destination, not a field of
                    // the method: the node that runs the method (see `ENVELOPE_TO_TAG`).
                    if field.is_some_and(|field| field.tag == ENVELOPE_TO_TAG) {
                        record.to = Some(value.clone());
                        continue;
                    }
                    let key = field_key(schema, name);
                    record
                        .env
                        .insert(key, coerce_field_value(field, value, 0));
                }
            }
        }
        Ok(record)
    }

    fn parse_tokens(&self, tokens: &[&str], allow_positional: bool) -> Result<TaggedRecord> {
        let (method_name, rest) = tokens
            .split_first()
            .ok_or_else(|| anyhow!("missing method"))?;
        let schema = self.resolve_method_schema(method_name);
        let (component, method) = schema
            .map(|schema| (schema.component.clone(), schema.method.clone()))
            .unwrap_or_else(|| {
                let (component, method) = method_name.split_once('.').unwrap_or(("", method_name));
                (
                    NameOrTag::Name(component.to_owned()),
                    NameOrTag::Name(method.to_owned()),
                )
            });
        let mut record = TaggedRecord {
            component,
            method,
            ..Default::default()
        };
        let slots = if allow_positional {
            positional_slots(schema)
        } else {
            Vec::new()
        };
        let mut pos_idx = 0usize;
        let mut after_double_dash = false;
        let mut i = 0;
        while i < rest.len() {
            let token = rest[i];
            if !after_double_dash && token == "--" {
                after_double_dash = true;
                i += 1;
                continue;
            }
            if !after_double_dash && token.starts_with('-') && token != "-" {
                let option = token.trim_start_matches('-');
                if let Some((name, value)) = option.split_once('=') {
                    apply_named_field(&mut record, schema, name, value)?;
                } else {
                    let field = field_schema(schema, option);
                    if is_bool_field(field) {
                        let value = match rest.get(i + 1).copied() {
                            Some(next @ ("true" | "false")) => {
                                i += 1;
                                next
                            }
                            _ => "true",
                        };
                        apply_named_field(&mut record, schema, option, value)?;
                    } else if token.starts_with("--")
                        && field.is_none()
                        && let Some(negated) = option.strip_prefix("no-")
                        && is_bool_field(field_schema(schema, negated))
                    {
                        apply_named_field(&mut record, schema, negated, "false")?;
                    } else {
                        i += 1;
                        let next = rest
                            .get(i)
                            .copied()
                            .ok_or_else(|| anyhow!("option {token} requires a value"))?;
                        apply_named_field(&mut record, schema, option, next)?;
                    }
                }
                i += 1;
                continue;
            }
            if !after_double_dash
                && let Some((name, value)) = token.split_once('=')
                && !name.is_empty()
            {
                apply_named_field(&mut record, schema, name, value)?;
                i += 1;
                continue;
            }
            if !allow_positional || schema.is_none() {
                bail!("argument {token:?} must be name=value");
            }
            let Some(slot_name) = slots.get(pos_idx) else {
                bail!(
                    "unexpected positional argument {token:?} for {method_name}; use name=value"
                );
            };
            let slot_field = field_schema(schema, slot_name);
            let key = field_key(schema, slot_name);
            if let Some(field) = slot_field
                && field.repeated
                && field.nested.is_none()
            {
                let item =
                    if slot_name == "args" && matches!(field.kind.as_deref(), None | Some("array"))
                    {
                        Value::String(token.to_owned())
                    } else {
                        scalar_text_value(field, token)?
                    };
                match record.env.get_mut(&key) {
                    Some(Value::Array(items)) => items.push(item),
                    Some(_) => bail!(
                        "positional argument {token:?} conflicts with already-set field {slot_name:?}"
                    ),
                    None => {
                        record.env.insert(key, Value::Array(vec![item]));
                    }
                }
            } else {
                if record.env.contains_key(&key) {
                    bail!(
                        "positional argument {token:?} conflicts with already-set field {slot_name:?}"
                    );
                }
                record
                    .env
                    .insert(key, field_text_value(schema, slot_name, token)?);
                pos_idx += 1;
            }
            i += 1;
        }
        // A declared `to` with the envelope's tag is the destination, as in `record_from_value`.
        if schema.is_some_and(|schema| {
            schema
                .fields
                .get("to")
                .is_some_and(|field| field.tag == ENVELOPE_TO_TAG)
        }) && let Some(to) = record.env.remove(&NameOrTag::Tag(ENVELOPE_TO_TAG))
        {
            record.to = Some(to);
        }
        Ok(record)
    }

    /// Prepare a request record for tagged-CBOR serialization by marking catalog
    /// byte fields (`bytes` / `hex`, and `hex:` values on `any` fields) so
    /// [`crate::cbor::encode_record`] emits true CBOR byte strings instead of text.
    pub fn prepare_cbor_record(&self, record: &TaggedRecord) -> TaggedRecord {
        let schema = self
            .method_name(record)
            .and_then(|name| self.methods.get(name));
        let mut record = record.clone();
        if let Some(schema) = schema {
            for field in schema.fields.values() {
                if !field.repeated
                    && field.map_key.is_none()
                    && field.kind.as_deref() == Some("hex")
                {
                    if let Some(Value::String(text)) = record.env.remove(&NameOrTag::Tag(field.tag))
                    {
                        let digits = text.trim_start_matches("hex:").to_owned();
                        record.env.insert(
                            NameOrTag::Name(format!("{}_hex", field.tag)),
                            Value::String(digits),
                        );
                    }
                } else if !field.repeated
                    && field.map_key.is_none()
                    && field.kind.as_deref() == Some("any")
                {
                    let is_hex_bytes = matches!(
                        record.env.get(&NameOrTag::Tag(field.tag)),
                        Some(Value::String(text)) if text.starts_with("hex:")
                    );
                    if is_hex_bytes
                        && let Some(Value::String(text)) =
                            record.env.remove(&NameOrTag::Tag(field.tag))
                    {
                        let digits = text.trim_start_matches("hex:").to_owned();
                        record.env.insert(
                            NameOrTag::Name(format!("{}_hex", field.tag)),
                            Value::String(digits),
                        );
                    }
                } else if field.nested.is_some()
                    && let Some(value) = record.env.get_mut(&NameOrTag::Tag(field.tag))
                {
                    rewrite_hex_for_cbor(value, field, 0);
                }
            }
        }
        record
    }

    /// Encode a request record as tagged CBOR, applying the catalog's field kinds that JSON and
    /// text cannot carry: a `hex` field becomes a CBOR byte string (it stays `hex:` text in every
    /// text and JSON form, and `hex:` text in an unrelated field stays text).
    pub fn encode_request(&self, record: &TaggedRecord) -> Result<Vec<u8>> {
        let prepared = self.prepare_cbor_record(record);
        crate::cbor::encode_record(&prepared)
    }

    /// Produce the method-and-fields JSON object used for local dispatch.
    pub fn to_jsonl(&self, record: &TaggedRecord) -> Value {
        self.to_jsonl_with_schema(record, record)
    }

    /// Project a tagged-CBOR response using the request's schema so integer
    /// result keys resolve to documented response field names.
    pub fn to_jsonl_response(&self, request: &TaggedRecord, response: &TaggedRecord) -> Value {
        self.to_jsonl_with_schema(response, request)
    }

    fn to_jsonl_with_schema(&self, record: &TaggedRecord, schema_source: &TaggedRecord) -> Value {
        let mut value = Map::new();
        let documented_name = self.method_name(schema_source);
        let component = record.component.text();
        let method = record.method.text();
        value.insert(
            "method".to_owned(),
            Value::String(documented_name.map(str::to_owned).unwrap_or_else(|| {
                if component.is_empty() {
                    method.clone()
                } else {
                    format!("{component}.{method}")
                }
            })),
        );
        if let Some(id) = &record.id {
            value.insert("id".to_owned(), id.clone());
        }
        let schema = documented_name.and_then(|name| self.methods.get(name));
        for (key, item) in &record.env {
            let (name, matched_field) = match key {
                NameOrTag::Name(name) => (
                    name.clone(),
                    schema.and_then(|schema| schema.fields.get(name)),
                ),
                NameOrTag::Tag(tag) => schema
                    .and_then(|schema| {
                        schema
                            .fields
                            .iter()
                            .find(|(_, field)| field.tag == *tag)
                            .map(|(name, field)| (name.clone(), Some(field)))
                    })
                    .unwrap_or_else(|| (format!("@{tag}"), None)),
            };
            let projected = matched_field
                .map(|field| project_field_value(item, field, 0))
                .unwrap_or_else(|| item.clone());
            value.insert(name, projected);
        }
        if !record.params.is_empty() {
            value.insert("params".to_owned(), Value::Array(record.params.clone()));
        }
        if let Some(result) = &record.result {
            value.insert("result".to_owned(), project_fields(result, schema));
        }
        if let Some(error) = &record.error {
            value.insert("error".to_owned(), error.clone());
        }
        if let Some(to) = &record.to {
            value.insert("to".to_owned(), to.clone());
        }
        if let Some(timeout) = record.timeout {
            value.insert("timeout".to_owned(), timeout.into());
        }
        if let Some(data) = &record.data {
            value.insert(
                "data".to_owned(),
                Value::String(format!("base64:{}", crate::cbor::base64(data))),
            );
        }
        Value::Object(value)
    }
}

const MAX_NESTED_DEPTH: usize = 16;

fn normalize_field_kind(kind: &str) -> Option<String> {
    if kind.is_empty() {
        None
    } else if kind == "bytes" || kind.starts_with("bytes[") {
        Some("hex".to_owned())
    } else {
        Some(kind.to_owned())
    }
}

fn fields_from_shape(
    shape: &crate::api_schema::ShapeDef,
    types: &BTreeMap<&str, &crate::api_schema::TypeDef>,
) -> BTreeMap<String, FieldSchema> {
    let mut defs: Vec<&crate::api_schema::FieldDef> = Vec::new();
    if let Some(type_ref) = &shape.type_ref
        && let Some(ty) = types.get(type_ref.as_str())
        && matches!(
            ty.kind,
            crate::api_schema::TypeKind::Record | crate::api_schema::TypeKind::Row
        )
    {
        defs.extend(ty.fields.iter());
    }
    for field in &shape.fields {
        if let Some(pos) = defs
            .iter()
            .position(|existing| existing.tag == field.tag || existing.name == field.name)
        {
            defs[pos] = field;
        } else {
            defs.push(field);
        }
    }
    defs.into_iter()
        .map(|field| (field.name.clone(), field_schema_from_def(field, types, 0)))
        .collect()
}

fn field_schema_from_def(
    field: &crate::api_schema::FieldDef,
    types: &BTreeMap<&str, &crate::api_schema::TypeDef>,
    depth: usize,
) -> FieldSchema {
    let mut values = BTreeMap::new();
    let mut nested = None;
    let type_name = field
        .field_type
        .strip_prefix("enum:")
        .unwrap_or(field.field_type.as_str());
    let kind = if let Some(ty) = types
        .get(field.field_type.as_str())
        .or_else(|| types.get(type_name))
    {
        match ty.kind {
            crate::api_schema::TypeKind::Enum => {
                for ev in &ty.values {
                    values.insert(ev.name.clone(), ev.value);
                }
                Some("enum".to_owned())
            }
            crate::api_schema::TypeKind::Record | crate::api_schema::TypeKind::Row => {
                if depth < MAX_NESTED_DEPTH {
                    nested = Some(
                        ty.fields
                            .iter()
                            .map(|child| {
                                (
                                    child.name.clone(),
                                    field_schema_from_def(child, types, depth + 1),
                                )
                            })
                            .collect(),
                    );
                }
                Some("object".to_owned())
            }
        }
    } else {
        field
            .options
            .get("cbor")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| normalize_field_kind(&field.field_type))
    };

    FieldSchema {
        tag: field.tag,
        kind,
        values,
        repeated: field.repeated,
        map_key: field.map_key,
        nested,
        oneof: field.oneof.clone(),
    }
}

fn property_tag(property: &Value) -> Option<u32> {
    let annotation = property.get("x-mesh-wire");
    property
        .get("x-protobuf-index")
        .and_then(Value::as_u64)
        .or_else(|| {
            property
                .get("x-mesh-cbor")
                .and_then(|value| value.get("id"))
                .and_then(Value::as_u64)
        })
        .or_else(|| {
            annotation
                .and_then(|value| value.get("tag"))
                .and_then(Value::as_u64)
        })
        .and_then(|tag| u32::try_from(tag).ok())
}

fn property_kind(property: &Value) -> Option<String> {
    property
        .get("x-fval-type")
        .or_else(|| property.get("x-mesh-cbor-type"))
        .or_else(|| property.get("x-dmesh-kind"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            property
                .get("x-protobuf-type")
                .and_then(Value::as_str)
                .and_then(normalize_field_kind)
        })
}

fn property_enum_values(property: &Value) -> BTreeMap<String, i64> {
    property
        .get("x-enum-values")
        .or_else(|| property.get("x-mesh-values"))
        .or_else(|| property.get("x-dmesh-values"))
        .and_then(Value::as_object)
        .map(|values| {
            values
                .iter()
                .filter_map(|(name, value)| {
                    value
                        .as_i64()
                        .or_else(|| value.as_u64().and_then(|v| i64::try_from(v).ok()))
                        .map(|value| (name.clone(), value))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn fields_from_properties(
    properties: &Map<String, Value>,
    depth: usize,
) -> BTreeMap<String, FieldSchema> {
    let mut out = BTreeMap::new();
    for (field, property) in properties {
        if let Some(tag) = property_tag(property) {
            out.insert(
                field.clone(),
                field_schema_from_property(tag, property_kind(property), property, depth),
            );
        }
    }
    out
}

fn field_schema_from_property(
    tag: u32,
    mut kind: Option<String>,
    property: &Value,
    depth: usize,
) -> FieldSchema {
    let repeated = property.get("type").and_then(Value::as_str) == Some("array");
    let oneof = property
        .get("x-oneof")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let mut map_key = property
        .get("x-map-key")
        .and_then(Value::as_str)
        .and_then(|key| match key {
            "string" => Some(crate::api_schema::MapKeyKind::String),
            "int" | "i32" | "i64" | "u32" | "u64" => Some(crate::api_schema::MapKeyKind::Int),
            _ => None,
        });

    let mut values = property_enum_values(property);
    let mut nested = None;

    if repeated {
        if let Some(items) = property.get("items").filter(|v| v.is_object()) {
            if kind.is_none() || kind.as_deref() == Some("array") {
                if let Some(item_kind) = property_kind(items) {
                    kind = Some(item_kind);
                } else if items.get("type").and_then(Value::as_str) == Some("string") {
                    kind = Some("string".to_owned());
                } else if items.get("type").and_then(Value::as_str) == Some("boolean") {
                    kind = Some("bool".to_owned());
                }
            }
            if values.is_empty() {
                values = property_enum_values(items);
            }
            if depth < MAX_NESTED_DEPTH
                && let Some(props) = items.get("properties").and_then(Value::as_object)
            {
                nested = Some(fields_from_properties(props, depth + 1));
                if kind.is_none() {
                    kind = Some("object".to_owned());
                }
            }
        }
    } else if map_key.is_some()
        || (property.get("properties").is_none()
            && property
                .get("additionalProperties")
                .is_some_and(Value::is_object))
    {
        if map_key.is_none() {
            map_key = Some(crate::api_schema::MapKeyKind::String);
        }
        if let Some(ap) = property
            .get("additionalProperties")
            .filter(|v| v.is_object())
        {
            if kind.is_none() {
                kind = property_kind(ap);
            }
            if values.is_empty() {
                values = property_enum_values(ap);
            }
            if depth < MAX_NESTED_DEPTH
                && let Some(props) = ap.get("properties").and_then(Value::as_object)
            {
                nested = Some(fields_from_properties(props, depth + 1));
                if kind.is_none() {
                    kind = Some("object".to_owned());
                }
            }
        }
    } else if depth < MAX_NESTED_DEPTH
        && let Some(props) = property.get("properties").and_then(Value::as_object)
    {
        nested = Some(fields_from_properties(props, depth + 1));
        if kind.is_none() {
            kind = Some("object".to_owned());
        }
    }

    if kind.is_none() && !values.is_empty() {
        kind = Some("enum".to_owned());
    }
    if kind.is_none() && property.get("type").and_then(Value::as_str) == Some("boolean") {
        kind = Some("bool".to_owned());
    }

    FieldSchema {
        tag,
        kind,
        values,
        repeated,
        map_key,
        nested,
        oneof,
    }
}

fn rewrite_hex_for_cbor(value: &mut Value, field: &FieldSchema, depth: usize) {
    if depth >= MAX_NESTED_DEPTH {
        return;
    }
    if field.repeated {
        if let Value::Array(items) = value
            && let Some(nested) = &field.nested
        {
            for item in items {
                rewrite_hex_object(item, nested, depth + 1);
            }
        }
    } else if field.map_key.is_some() {
        if let Value::Object(map) = value
            && let Some(nested) = &field.nested
        {
            for val in map.values_mut() {
                rewrite_hex_object(val, nested, depth + 1);
            }
        }
    } else if let Some(nested) = &field.nested {
        rewrite_hex_object(value, nested, depth + 1);
    }
}

fn rewrite_hex_object(value: &mut Value, fields: &BTreeMap<String, FieldSchema>, depth: usize) {
    let Some(obj) = value.as_object_mut() else {
        return;
    };
    for field in fields.values() {
        let tag_key = field.tag.to_string();
        if !field.repeated
            && field.map_key.is_none()
            && field.kind.as_deref() == Some("hex")
        {
            if let Some(Value::String(text)) = obj.remove(&tag_key) {
                obj.insert(
                    format!("{}_hex", field.tag),
                    Value::String(text.trim_start_matches("hex:").to_owned()),
                );
            }
        } else if field.nested.is_some()
            && let Some(child_val) = obj.get_mut(&tag_key)
        {
            rewrite_hex_for_cbor(child_val, field, depth);
        }
    }
}

fn project_fields(value: &Value, schema: Option<&MethodSchema>) -> Value {
    let Some(schema) = schema else {
        return value.clone();
    };
    let fields = if schema.response_fields.is_empty() {
        &schema.fields
    } else {
        &schema.response_fields
    };
    project_object(value, fields, 0)
}

fn project_object(
    value: &Value,
    fields: &BTreeMap<String, FieldSchema>,
    depth: usize,
) -> Value {
    if depth >= MAX_NESTED_DEPTH {
        return value.clone();
    }
    let Some(object) = value.as_object() else {
        return value.clone();
    };
    let mut projected = Map::new();
    for (key, item) in object {
        let matched = key
            .parse::<u32>()
            .ok()
            .and_then(|tag| fields.iter().find(|(_, field)| field.tag == tag))
            .or_else(|| fields.get(key).map(|field| (key, field)));
        if let Some((name, field)) = matched {
            projected.insert(name.clone(), project_field_value(item, field, depth));
        } else {
            projected.insert(key.clone(), item.clone());
        }
    }
    Value::Object(projected)
}

fn project_field_value(value: &Value, field: &FieldSchema, depth: usize) -> Value {
    if depth >= MAX_NESTED_DEPTH {
        return value.clone();
    }
    if field.repeated {
        if let Value::Array(items) = value {
            return Value::Array(
                items
                    .iter()
                    .map(|item| project_single_value(item, field, depth + 1))
                    .collect(),
            );
        }
    } else if field.map_key.is_some()
        && let Value::Object(map) = value
    {
        return Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), project_single_value(v, field, depth + 1)))
                .collect(),
        );
    }
    project_single_value(value, field, depth)
}

fn project_single_value(value: &Value, field: &FieldSchema, depth: usize) -> Value {
    if let Some(nested) = &field.nested
        && depth < MAX_NESTED_DEPTH
    {
        return project_object(value, nested, depth + 1);
    }
    if !field.values.is_empty()
        && let Some(num) = value.as_i64()
        && let Some((name, _)) = field.values.iter().find(|(_, v)| **v == num)
    {
        return Value::String(name.clone());
    }
    value.clone()
}

/// Match either spelling of a catalog identity. `wire` is normally a tag for
/// an embedded-capable API, while `name` is retained by the catalog key for
/// host-native callers.
fn identity_matches(actual: &NameOrTag, wire: &NameOrTag, name: &str) -> bool {
    actual == wire || matches!(actual, NameOrTag::Name(actual_name) if actual_name == name)
}

fn extract_positional_names(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    item.as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default()
}

fn is_bool_field(field: Option<&FieldSchema>) -> bool {
    field.is_some_and(|f| {
        !f.repeated
            && f.map_key.is_none()
            && matches!(f.kind.as_deref(), Some("bool" | "boolean"))
    })
}

fn positional_slots(schema: Option<&MethodSchema>) -> Vec<String> {
    let Some(method_schema) = schema else {
        return Vec::new();
    };
    if !method_schema.positional.is_empty() {
        return method_schema.positional.clone();
    }
    let mut tag1 = method_schema.fields.iter().filter(|(_, field)| {
        field.tag == 1
            && field.map_key.is_none()
            && field.nested.is_none()
            && !is_bool_field(Some(field))
    });
    let Some((first_name, _)) = tag1.next() else {
        return Vec::new();
    };
    if tag1.next().is_some() {
        return Vec::new();
    }
    let mut slots = vec![first_name.clone()];
    if first_name != "args"
        && method_schema
            .fields
            .get("args")
            .is_some_and(|field| field.repeated && field.map_key.is_none() && field.nested.is_none())
    {
        slots.push("args".to_owned());
    }
    slots
}

fn apply_named_field(
    record: &mut TaggedRecord,
    schema: Option<&MethodSchema>,
    name: &str,
    value: &str,
) -> Result<()> {
    if name == "to" && !schema.is_some_and(|schema| schema.fields.contains_key("to")) {
        record.to = Some(text_value(value));
        return Ok(());
    }
    if name == "timeout" && !schema.is_some_and(|schema| schema.fields.contains_key("timeout")) {
        record.timeout = Some(
            value
                .parse()
                .map_err(|_| anyhow!("timeout is a number of milliseconds"))?,
        );
        return Ok(());
    }
    let key = field_key(schema, name);
    record
        .env
        .insert(key, field_text_value(schema, name, value)?);
    Ok(())
}

fn field_schema<'a>(schema: Option<&'a MethodSchema>, name: &str) -> Option<&'a FieldSchema> {
    schema.and_then(|schema| {
        schema
            .fields
            .get(name)
            .or_else(|| {
                name.contains('-')
                    .then(|| name.replace('-', "_"))
                    .and_then(|normalized| schema.fields.get(&normalized))
            })
            .or_else(|| {
                name.trim_start_matches('@')
                    .parse::<u32>()
                    .ok()
                    .and_then(|tag| schema.fields.values().find(|field| field.tag == tag))
            })
    })
}

/// Field tag that a catalog gives to a method's `to` field when it is really the envelope's
/// destination (the node that runs the method), as in `probe.start`.
pub const ENVELOPE_TO_TAG: u32 = 15;

/// A declared text field stays text whatever a JSON or shell front end parsed it as
/// (`ssid=123`, a numeric setting value): the same rule `field_text_value` applies to `key=value`.
fn coerce_field_value(field: Option<&FieldSchema>, value: &Value, depth: usize) -> Value {
    let Some(field) = field else {
        return value.clone();
    };
    if depth >= MAX_NESTED_DEPTH {
        return value.clone();
    }
    if field.repeated {
        if let Value::Array(items) = value {
            return Value::Array(
                items
                    .iter()
                    .map(|item| coerce_single_value(field, item, depth + 1))
                    .collect(),
            );
        }
        return value.clone();
    }
    if let Some(map_key_kind) = field.map_key {
        if let Value::Object(map) = value {
            let mut out = Map::new();
            for (k, v) in map {
                let norm_key = if map_key_kind == crate::api_schema::MapKeyKind::Int {
                    let trimmed = k.trim_start_matches('@');
                    if trimmed.parse::<i64>().is_ok() {
                        trimmed.to_owned()
                    } else {
                        k.clone()
                    }
                } else {
                    k.clone()
                };
                out.insert(norm_key, coerce_single_value(field, v, depth + 1));
            }
            return Value::Object(out);
        }
        return value.clone();
    }
    coerce_single_value(field, value, depth)
}

fn coerce_single_value(field: &FieldSchema, value: &Value, depth: usize) -> Value {
    if let Some(nested) = &field.nested
        && depth < MAX_NESTED_DEPTH
        && let Some(object) = value.as_object()
    {
        let mut out = Map::new();
        for (key, item) in object {
            let child = nested.get(key).or_else(|| {
                key.trim_start_matches('@')
                    .parse::<u32>()
                    .ok()
                    .and_then(|tag| nested.values().find(|f| f.tag == tag))
            });
            let out_key = child
                .map(|f| f.tag.to_string())
                .unwrap_or_else(|| key.clone());
            out.insert(out_key, coerce_field_value(child, item, depth + 1));
        }
        return Value::Object(out);
    }
    if (field.kind.as_deref() == Some("enum") || !field.values.is_empty())
        && let Value::String(text) = value
    {
        if let Some(&num) = field.values.get(text.as_str()) {
            return Value::from(num);
        }
        if let Ok(num) = text.parse::<i64>() {
            return Value::from(num);
        }
    }
    coerce_to_kind(Some(field), value)
}

fn coerce_to_kind(field: Option<&FieldSchema>, value: &Value) -> Value {
    match (field.and_then(|field| field.kind.as_deref()), value) {
        (Some("string" | "text"), Value::Number(_) | Value::Bool(_)) => {
            Value::String(value.to_string())
        }
        // Same normalized spelling as `field_text_value`: `hex:` plus the digits.
        (Some("hex"), Value::String(text)) => Value::String(format!(
            "hex:{}",
            text.trim_start_matches("hex:").replace(':', "")
        )),
        _ => value.clone(),
    }
}

fn field_key(schema: Option<&MethodSchema>, name: &str) -> NameOrTag {
    field_schema(schema, name)
        .map(|field| NameOrTag::Tag(field.tag))
        .unwrap_or_else(|| NameOrTag::parse(name))
}

fn field_text_value(schema: Option<&MethodSchema>, name: &str, value: &str) -> Result<Value> {
    let Some(field) = field_schema(schema, name) else {
        return Ok(text_value(value));
    };
    if field.repeated {
        let trimmed = value.trim();
        if trimmed.starts_with('[') {
            let parsed: Value = serde_json::from_str(trimmed)
                .map_err(|err| anyhow!("invalid array value for {name}: {err}"))?;
            return Ok(coerce_field_value(Some(field), &parsed, 0));
        }
        if field.nested.is_none() {
            if trimmed.is_empty() {
                return Ok(Value::Array(Vec::new()));
            }
            let items = value
                .split(',')
                .map(|part| scalar_text_value(field, part.trim()))
                .collect::<Result<Vec<_>>>()?;
            return Ok(Value::Array(items));
        }
        bail!("repeated message field {name} requires a JSON array");
    }
    if field.map_key.is_some() || field.nested.is_some() {
        let parsed: Value = serde_json::from_str(value.trim())
            .map_err(|err| anyhow!("structured field {name} requires JSON object: {err}"))?;
        return Ok(coerce_field_value(Some(field), &parsed, 0));
    }
    scalar_text_value(field, value)
}

fn scalar_text_value(field: &FieldSchema, value: &str) -> Result<Value> {
    match field.kind.as_deref() {
        Some("bool") => Ok(Value::Bool(value.parse()?)),
        Some("u8" | "u16" | "u32" | "u64" | "usize" | "uint" | "fixed32" | "fixed64") => {
            Ok(Value::from(value.parse::<u64>()?))
        }
        Some(
            "i8" | "i16" | "i32" | "i64" | "isize" | "int" | "integer" | "sint32" | "sint64"
            | "sfixed32" | "sfixed64",
        ) => Ok(Value::from(value.parse::<i64>()?)),
        Some("f32" | "f64" | "float" | "double") => {
            let num = value.parse::<f64>()?;
            serde_json::Number::from_f64(num)
                .map(Value::Number)
                .ok_or_else(|| anyhow!("invalid float {value}"))
        }
        Some("enum") => Ok(Value::from(
            field
                .values
                .get(value)
                .copied()
                .map(Ok)
                .unwrap_or_else(|| value.parse::<i64>())?,
        )),
        // A declared string stays text, whatever it looks like (`ssid=123`).
        Some("string" | "text" | "string[]") => Ok(Value::String(value.to_owned())),
        Some("mac") => Ok(Value::String(value.to_ascii_lowercase())),
        Some("hex") => Ok(Value::String(format!(
            "hex:{}",
            value.trim_start_matches("hex:").replace(':', "")
        ))),
        Some("any") => parse_any_text_value(value),
        _ => {
            if !field.values.is_empty() {
                if let Some(&num) = field.values.get(value) {
                    return Ok(Value::from(num));
                }
                if let Ok(num) = value.parse::<i64>() {
                    return Ok(Value::from(num));
                }
            }
            Ok(text_value(value))
        }
    }
}

fn name_or_index(value: Option<&Value>, fallback: &str) -> NameOrTag {
    match value {
        Some(Value::Number(value)) => value
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .map(NameOrTag::Tag)
            .unwrap_or_else(|| NameOrTag::Name(fallback.to_owned())),
        Some(Value::String(value)) => NameOrTag::parse(value),
        _ => NameOrTag::Name(fallback.to_owned()),
    }
}

/// Compatibility wrapper around the shared lazy schema resolver.
///
/// New callers that also need documentation or source provenance should use
/// [`crate::catalog::CatalogResolver`] directly. Successful parses are retained
/// by the process-wide resolver.
pub fn load_service_catalog(component: &str) -> Option<Result<TaggedCatalog>> {
    crate::catalog::service_catalog_resolver()
        .resolve(component)
        .map(|result| result.map(|resolved| (*resolved.catalog).clone()))
}

/// Build a [`TaggedRecord`] from one typed request value, preferring the
/// generated catalog's numeric encoding but keeping the self-describing
/// textual encoding when no catalog is discoverable.
///
/// Client-owned translation helper (`mesh-init.start_terminal` style callers in
/// ssh-mesh bridges, JSONL/seqpacket callers): the client owns the wire for its
/// single encoding, loading the component's `tools.json` on demand and never
/// embedding or manufacturing a schema. With a catalog the record carries
/// numeric identity from `x-component-index` / `x-method-index` plus field
/// keys; without one `component`/`method` stay textual per the documented
/// name-based fallback. A service can still reject either representation;
/// the catalog simply makes the compact form available when installed.
pub fn record_from_value_translated(
    component: &str,
    method: &str,
    value: &Value,
    catalog: Option<&TaggedCatalog>,
) -> Result<TaggedRecord> {
    let Some(catalog) = catalog else {
        let record = TaggedRecord {
            component: NameOrTag::Name(component.to_string()),
            method: NameOrTag::Name(method.to_string()),
            ..Default::default()
        };
        let mut env = BTreeMap::new();
        let object = value
            .as_object()
            .ok_or_else(|| anyhow!("request must be a JSON object"))?;
        for (key, field) in object {
            if key == "method" {
                continue;
            }
            env.insert(NameOrTag::Name(key.clone()), field.clone());
        }
        return Ok(TaggedRecord { env, ..record });
    };
    let qualified = format!("{component}.{method}");
    catalog.record_from_value(&qualified, value)
}

/// Convert CLI `COMPONENT METHOD key=value` arguments into a common record.
/// With a catalog this produces numeric identifiers; without one the record is
/// still self-describing and can be forwarded as tagged CBOR.
pub fn record_from_argv(
    arguments: &[String],
    catalog: Option<&TaggedCatalog>,
) -> Result<TaggedRecord> {
    let component = arguments
        .first()
        .ok_or_else(|| anyhow!("RPC endpoints require COMPONENT METHOD [options/parameters]"))?;
    let (method_name, invocation_args) = if component.contains('.') {
        (component.clone(), arguments[1..].to_vec())
    } else if let Some(method) = arguments.get(1) {
        (format!("{component}.{method}"), arguments[2..].to_vec())
    } else {
        // A single bare token is a component-less documented method such as
        // `status`; the installed catalog decides whether it is real. The
        // no-catalog fallback below keeps the previous requirement.
        (component.clone(), Vec::new())
    };
    if let Some(catalog) = catalog {
        return catalog.parse_argv(&method_name, &invocation_args);
    }
    let (component, method) = if component.contains('.') {
        component
            .split_once('.')
            .ok_or_else(|| anyhow!("dotted RPC method must contain a component and method"))?
    } else {
        (
            component.as_str(),
            arguments
                .get(1)
                .ok_or_else(|| {
                    anyhow!("RPC endpoints require COMPONENT METHOD [options/parameters]")
                })?
                .as_str(),
        )
    };
    let mut record = TaggedRecord {
        component: NameOrTag::parse(component),
        method: NameOrTag::parse(method),
        ..Default::default()
    };
    let mut i = 0;
    while i < invocation_args.len() {
        let value = &invocation_args[i];
        if value.starts_with('-') {
            let option = value.trim_start_matches('-');
            let (key, val) = if let Some(pair) = option.split_once('=') {
                pair
            } else {
                i += 1;
                let next = invocation_args
                    .get(i)
                    .map(String::as_str)
                    .ok_or_else(|| anyhow!("option {value} requires a value"))?;
                (option, next)
            };
            record.env.insert(NameOrTag::parse(key), text_value(val));
        } else if let Some((key, val)) = value.split_once('=')
            && !key.is_empty()
        {
            record.env.insert(NameOrTag::parse(key), text_value(val));
        } else {
            bail!("argument {value:?} must be name=value");
        }
        i += 1;
    }
    Ok(record)
}

fn parse_any_text_value(value: &str) -> Result<Value> {
    if let Ok(token) = value.parse::<u64>() {
        return Ok(Value::from(token));
    }
    if let Some(udp_rest) = value.strip_prefix("udp://") {
        let compact = encode_compact_udp_addr(udp_rest)?;
        let hex: String = compact.iter().map(|b| format!("{b:02x}")).collect();
        return Ok(Value::String(format!("hex:{hex}")));
    }
    if let Some(mac_hex) = parse_colon_mac_hex(value) {
        return Ok(Value::String(format!("hex:{mac_hex}")));
    }
    if let Some(raw_hex) = value.strip_prefix("hex:") {
        let clean = raw_hex.replace(':', "");
        if clean.is_empty()
            || !clean.len().is_multiple_of(2)
            || !clean.bytes().all(|b| b.is_ascii_hexdigit())
        {
            bail!("invalid hex bytes {value:?}");
        }
        return Ok(Value::String(format!("hex:{}", clean.to_ascii_lowercase())));
    }
    Ok(text_value(value))
}

fn parse_colon_mac_hex(value: &str) -> Option<String> {
    let parts: Vec<&str> = value.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = String::with_capacity(12);
    for part in parts {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        out.push_str(&part.to_ascii_lowercase());
    }
    Some(out)
}

fn encode_compact_udp_addr(raw: &str) -> Result<[u8; 22]> {
    let (ip, port, scope) = parse_udp_socket_parts(raw)?;
    if port == 0 {
        bail!("UDP destination port must be nonzero");
    }
    let mut out = [0u8; 22];
    out[..16].copy_from_slice(&ip.octets());
    out[16..18].copy_from_slice(&port.to_be_bytes());
    out[18..22].copy_from_slice(&scope.to_be_bytes());
    Ok(out)
}

fn parse_udp_socket_parts(raw: &str) -> Result<(std::net::Ipv6Addr, u16, u32)> {
    if let Ok(sock) = raw.parse::<std::net::SocketAddr>() {
        return Ok(match sock {
            std::net::SocketAddr::V4(v4) => (v4.ip().to_ipv6_mapped(), v4.port(), 0),
            std::net::SocketAddr::V6(v6) => (*v6.ip(), v6.port(), v6.scope_id()),
        });
    }
    if let Some(rest) = raw.strip_prefix('[')
        && let Some((host_and_scope, port_str)) = rest.split_once("]:")
    {
        let port: u16 = port_str
            .parse()
            .map_err(|_| anyhow!("invalid UDP port in udp://{raw}"))?;
        let (addr_str, scope_str) = match host_and_scope.split_once('%') {
            Some((a, s)) => (a, Some(s)),
            None => (host_and_scope, None),
        };
        let ip: std::net::Ipv6Addr = addr_str
            .parse()
            .map_err(|_| anyhow!("invalid IPv6 address in udp://{raw}"))?;
        let scope = match scope_str {
            None => 0,
            Some(s) => resolve_scope_id(s)?,
        };
        return Ok((ip, port, scope));
    }
    bail!("invalid UDP destination udp://{raw}; expected host:port")
}

fn resolve_scope_id(scope: &str) -> Result<u32> {
    if let Ok(id) = scope.parse::<u32>() {
        return Ok(id);
    }
    #[cfg(unix)]
    {
        let cstr = std::ffi::CString::new(scope)
            .map_err(|_| anyhow!("invalid interface scope {scope:?}"))?;
        // SAFETY: cstr is a valid NUL-terminated C string.
        let idx = unsafe { libc::if_nametoindex(cstr.as_ptr()) };
        if idx != 0 {
            return Ok(idx);
        }
    }
    bail!("unknown network interface scope {scope:?}")
}

/// Convert a tagged record to a method-and-fields JSON object without
/// duplicating client-specific translation logic. Catalog names are preferred;
/// unknown numeric keys use the stable `@N` spelling.
pub fn to_json(record: &TaggedRecord, catalog: Option<&TaggedCatalog>) -> Value {
    if let Some(catalog) = catalog {
        return catalog.to_jsonl(record);
    }
    let mut value = Map::new();
    let component = record.component.text();
    let method = record.method.text();
    value.insert(
        "method".to_owned(),
        Value::String(if component.is_empty() {
            method
        } else {
            format!("{component}.{method}")
        }),
    );
    if let Some(id) = &record.id {
        value.insert("id".to_owned(), id.clone());
    }
    for (key, item) in &record.env {
        value.insert(key.text(), item.clone());
    }
    if !record.params.is_empty() {
        value.insert("params".to_owned(), Value::Array(record.params.clone()));
    }
    if let Some(result) = &record.result {
        value.insert("result".to_owned(), result.clone());
    }
    if let Some(error) = &record.error {
        value.insert("error".to_owned(), error.clone());
    }
    if let Some(to) = &record.to {
        value.insert("to".to_owned(), to.clone());
    }
    if let Some(timeout) = record.timeout {
        value.insert("timeout".to_owned(), timeout.into());
    }
    if let Some(data) = &record.data {
        value.insert(
            "data".to_owned(),
            Value::Array(data.iter().copied().map(Value::from).collect()),
        );
    }
    Value::Object(value)
}

/// Decode the schema-free JSON projection used by generic HTTP gateways.
///
/// `component`, `method`, and `env` keys accept either names or decimal numeric
/// strings/numbers.  Numeric object keys are retained as [`NameOrTag::Tag`],
/// allowing a gateway to convert `{ "1": 4 }` to CBOR integer map key `1`
/// without loading a catalog.
pub fn record_from_json(value: &Value) -> Result<TaggedRecord> {
    let object = value
        .as_object()
        .ok_or_else(|| anyhow!("tagged JSON record must be an object"))?;
    let component = object
        .get("component")
        .ok_or_else(|| anyhow!("tagged JSON record lacks component"))
        .and_then(json_name_or_tag)?;
    let method = object
        .get("method")
        .ok_or_else(|| anyhow!("tagged JSON record lacks method"))
        .and_then(json_name_or_tag)?;
    let params = object
        .get("params")
        .map(|value| {
            value
                .as_array()
                .cloned()
                .ok_or_else(|| anyhow!("tagged JSON params must be an array"))
        })
        .transpose()?
        .unwrap_or_default();
    let mut env = BTreeMap::new();
    if let Some(values) = object.get("env") {
        for (key, value) in values
            .as_object()
            .ok_or_else(|| anyhow!("tagged JSON env must be an object"))?
        {
            let key = key
                .parse::<u32>()
                .map(NameOrTag::Tag)
                .unwrap_or_else(|_| NameOrTag::Name(key.clone()));
            env.insert(key, value.clone());
        }
    }
    let data = object
        .get("data")
        .map(|value| {
            value
                .as_array()
                .ok_or_else(|| anyhow!("tagged JSON data must be an octet array"))?
                .iter()
                .map(|value| {
                    value
                        .as_u64()
                        .and_then(|value| u8::try_from(value).ok())
                        .ok_or_else(|| anyhow!("tagged JSON data contains a non-octet"))
                })
                .collect::<Result<Vec<_>>>()
        })
        .transpose()?;
    let record = TaggedRecord {
        component,
        method,
        id: object.get("id").cloned(),
        params,
        env,
        result: object.get("result").cloned(),
        error: object.get("error").cloned(),
        to: object.get("to").cloned(),
        timeout: object.get("timeout").and_then(Value::as_u64),
        data,
        from: None,
    };
    record.kind()?;
    Ok(record)
}

fn json_name_or_tag(value: &Value) -> Result<NameOrTag> {
    match value {
        Value::String(value) => Ok(NameOrTag::parse(value)),
        Value::Number(value) => value
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .map(NameOrTag::Tag)
            .ok_or_else(|| anyhow!("numeric tag must fit u32")),
        _ => bail!("name/tag must be a string or unsigned integer"),
    }
}

/// Render a tagged record as a structured-text command for operator and
/// gateway compatibility. Rust callers should select the CBOR codec.
pub fn to_text(record: &TaggedRecord) -> String {
    let mut values = vec![format!(
        "{}.{}",
        record.component.text(),
        record.method.text()
    )];
    values.extend(
        record
            .env
            .iter()
            .map(|(key, value)| format!("{}={}", key.text(), render_text_value(value))),
    );
    values.extend(record.params.iter().map(render_text_value));
    format!("{}\n", values.join(" "))
}

fn text_value(value: &str) -> Value {
    if let Ok(value) = value.parse::<i64>() {
        Value::from(value)
    } else if let Some(value) = value.parse::<f64>().ok().filter(|value| value.is_finite()) {
        // `nan` and `inf` parse as floats but have no JSON form (they would
        // become null); they are ordinary words here.
        Value::from(value)
    } else if matches!(value, "true" | "false") {
        Value::Bool(value == "true")
    } else {
        Value::String(value.to_owned())
    }
}

fn render_text_value(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        _ => value.to_string(),
    }
}

fn text_tokens(line: &str) -> Result<Vec<&str>> {
    // Shell quoting is intentionally delegated to the invoking shell. This is
    // a record grammar, not a shell interpreter.
    let tokens: Vec<_> = line.split_whitespace().collect();
    if tokens
        .iter()
        .any(|token| token.contains('"') || token.contains('\''))
    {
        bail!("quote values in the shell before passing a mesh invocation");
    }
    Ok(tokens)
}

/// A request or response type whose serde fields carry the numeric tags of
/// its `API.md`. `mesh-api-gen --rust-tags` implements this for every
/// generated struct, so the same serde type serves JSON/HTML callers and the
/// tag-keyed CBOR that crosses a socket, JNI or Binder boundary; no catalog is
/// consulted at runtime.
pub trait TaggedFields: serde::Serialize + serde::de::DeserializeOwned {
    /// `(serde field name, API.md tag)`.
    const FIELDS: &'static [(&'static str, u32)];
}

/// The in-memory form of a tag-keyed map: an object whose keys are decimal
/// tags. The CBOR encoder writes such a key as an unsigned integer.
pub fn to_tagged_value<T: TaggedFields>(value: &T) -> Result<Value> {
    let Value::Object(fields) = serde_json::to_value(value)? else {
        // A unit struct (no fields) is an empty map.
        return Ok(Value::Object(Map::new()));
    };
    let mut tagged = Map::with_capacity(fields.len());
    for (name, value) in fields {
        let tag = T::FIELDS
            .iter()
            .find(|(field, _)| *field == name)
            .map(|(_, tag)| *tag)
            .ok_or_else(|| anyhow!("field {name} has no API tag"))?;
        tagged.insert(tag.to_string(), value);
    }
    Ok(Value::Object(tagged))
}

/// Decode a tag-keyed map (keys are decimal tags or field names) into `T`.
/// Unknown tags are ignored, so a newer peer's extra fields do not break an
/// older one.
pub fn from_tagged_value<T: TaggedFields>(value: &Value) -> Result<T> {
    let Value::Object(fields) = value else {
        bail!("tagged fields must be a map");
    };
    // A type with no fields is a unit struct, which serde reads from null.
    if T::FIELDS.is_empty() {
        return Ok(serde_json::from_value(Value::Null)?);
    }
    let mut named = Map::with_capacity(fields.len());
    for (key, value) in fields {
        let name = key
            .parse::<u32>()
            .ok()
            .and_then(|tag| T::FIELDS.iter().find(|(_, t)| *t == tag).map(|(n, _)| *n))
            .map(str::to_owned)
            .unwrap_or_else(|| key.clone());
        if T::FIELDS.iter().any(|(field, _)| *field == name) {
            named.insert(name, value.clone());
        }
    }
    Ok(serde_json::from_value(Value::Object(named))?)
}

/// Decode a request record's fields (`env`, tag or name keyed) into `T`.
pub fn request_fields<T: TaggedFields>(record: &TaggedRecord) -> Result<T> {
    let mut fields = Map::new();
    for (key, value) in &record.env {
        let key = match key {
            NameOrTag::Tag(tag) => tag.to_string(),
            NameOrTag::Name(name) => name.clone(),
        };
        fields.insert(key, value.clone());
    }
    from_tagged_value(&Value::Object(fields))
}

/// A correlated success response carrying `value` as its tag-keyed result.
pub fn response_record<T: TaggedFields>(id: Value, value: &T) -> Result<TaggedRecord> {
    Ok(TaggedRecord {
        id: Some(id),
        result: Some(to_tagged_value(value)?),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_fields_accept_names_and_numeric_keys_with_declared_types() {
        let catalog = TaggedCatalog::from_tools_json(&serde_json::json!([{
            "name": "nan.wakeup", "x-component-index": 2, "x-method-index": 3,
            "inputSchema": {"properties": {
                "to": {"x-protobuf-index": 1, "x-mesh-cbor-type": "mac"},
                "mode": {
                    "x-protobuf-index": 2,
                    "x-mesh-cbor-type": "enum",
                    "x-mesh-values": {"sta": 5}
                }
            }}
        }]))
        .unwrap();
        let record = catalog
            .parse_argv("nan.wakeup", &["--1=AA:BB".into(), "--mode=sta".into()])
            .unwrap();
        assert_eq!(
            record.env.get(&NameOrTag::Tag(1)),
            Some(&Value::String("aa:bb".into()))
        );
        assert_eq!(record.env.get(&NameOrTag::Tag(2)), Some(&Value::from(5)));
        assert!(record.to.is_none());
        let structured = catalog
            .record_from_value("nan.wakeup", &serde_json::json!({"to":"AA:BB"}))
            .unwrap();
        assert!(
            catalog
                .validate_fields(
                    "nan.wakeup",
                    serde_json::json!({"1":"aa:bb"}).as_object().unwrap()
                )
                .is_ok()
        );
        assert!(
            catalog
                .validate_fields(
                    "nan.wakeup",
                    serde_json::json!({"99":"bad"}).as_object().unwrap()
                )
                .is_err()
        );
        assert_eq!(
            structured.env.get(&NameOrTag::Tag(1)),
            Some(&Value::String("AA:BB".into()))
        );
        let result = TaggedRecord {
            component: NameOrTag::Tag(2),
            method: NameOrTag::Tag(3),
            id: Some(Value::from(9)),
            result: Some(serde_json::json!({"1":"aa:bb", "99":true})),
            ..Default::default()
        };
        let rendered = catalog.to_jsonl(&result);
        assert_eq!(rendered["method"], "nan.wakeup");
        assert_eq!(rendered["result"]["to"], "aa:bb");
        assert_eq!(rendered["result"]["99"], true);
    }
    use serde_json::json;

    #[test]
    fn text_arguments_require_named_fields() {
        let catalog = TaggedCatalog::from_tools_json(&json!([{
            "name":"wifi.listen", "x-mesh-wire":{"component":"wifi","method":"listen"},
            "inputSchema":{"properties":{
                "iface":{"x-mesh-wire":{"tag":1}},
                "listen_sec":{"x-mesh-wire":{"tag":2}}
            }}
        }]))
        .unwrap();
        let record = catalog
            .parse_text("wifi.listen -listen_sec=1 iface=wlan0")
            .unwrap();
        assert!(record.params.is_empty());
        assert_eq!(record.env.get(&NameOrTag::Tag(1)), Some(&json!("wlan0")));
        assert_eq!(record.env.get(&NameOrTag::Tag(2)), Some(&json!(1)));
        assert!(catalog.parse_text("wifi.listen wlan0").is_err());
    }

    #[test]
    fn text_bare_named_values_are_fields() {
        let catalog = TaggedCatalog::default();
        let record = catalog.parse_text("service.stop name=lmesh").unwrap();
        assert!(record.params.is_empty());
        assert_eq!(
            record.env.get(&NameOrTag::Name("name".to_owned())),
            Some(&json!("lmesh"))
        );
    }

    #[test]
    fn argv_preserves_space_containing_field_value() {
        let catalog = TaggedCatalog::from_tools_json(&json!([{
            "name":"esp.serial.command",
            "x-mesh-wire":{"component":"esp","method":"serial.command"},
            "inputSchema":{"properties":{"command":{"x-mesh-wire":{"tag":1}}}}
        }]))
        .unwrap();
        let record = catalog
            .parse_argv("esp.serial.command", &["command=ble stats=true".to_owned()])
            .unwrap();
        assert_eq!(
            record.env.get(&NameOrTag::Tag(1)),
            Some(&json!("ble stats=true"))
        );
    }

    #[test]
    fn structured_request_uses_catalog_tags_without_text_round_trip() {
        let catalog = TaggedCatalog::from_tools_json(&json!([{
            "name":"wifi.status",
            "x-component-index":5,
            "x-method-index":1,
            "inputSchema":{"properties":{"iface":{"x-protobuf-index":1}}}
        }]))
        .unwrap();
        let record = catalog
            .record_from_value("wifi.status", &json!({"iface": "wlan0"}))
            .unwrap();
        assert_eq!(record.component, NameOrTag::Tag(5));
        assert_eq!(record.method, NameOrTag::Tag(1));
        assert_eq!(record.env.get(&NameOrTag::Tag(1)), Some(&json!("wlan0")));
    }

    #[test]
    fn catalog_accepts_names_for_numeric_method_identity() {
        let catalog = TaggedCatalog::from_tools_json(&json!([{
            "name":"mesh-init.start_terminal",
            "x-component-index":3,
            "x-method-index":16,
            "inputSchema":{"properties":{"name":{"x-protobuf-index":1}}}
        }]))
        .unwrap();
        let record = TaggedRecord {
            component: NameOrTag::Name("mesh-init".to_owned()),
            method: NameOrTag::Name("start_terminal".to_owned()),
            env: [(NameOrTag::Name("name".to_owned()), json!("alice"))]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        assert_eq!(
            catalog.method_name(&record),
            Some("mesh-init.start_terminal")
        );
        assert_eq!(
            catalog.documented_request(&record).unwrap(),
            json!({"method":"mesh-init.start_terminal", "name":"alice"})
        );
    }

    #[test]
    fn common_helpers_keep_schema_less_calls_and_responses_structured() {
        let arguments = vec!["core.status".to_owned(), "verbose=true".to_owned()];
        let mut record = record_from_argv(&arguments, None).unwrap();
        record.id = Some(json!(9));
        assert_eq!(record.component.text(), "core");
        assert_eq!(record.method.text(), "status");
        assert_eq!(
            to_json(&record, None),
            json!({"method":"core.status", "id":9, "verbose":true})
        );
    }

    #[test]
    fn envelope_kind_is_unambiguous() {
        let request = TaggedRecord {
            component: NameOrTag::Name("core".to_owned()),
            method: NameOrTag::Name("status".to_owned()),
            id: Some(json!(1)),
            ..Default::default()
        };
        assert_eq!(request.kind().unwrap(), RecordKind::Request);

        let response = TaggedRecord {
            id: Some(json!(1)),
            result: Some(json!({"ready": true})),
            ..Default::default()
        };
        assert_eq!(response.kind().unwrap(), RecordKind::Response);

        let malformed = TaggedRecord {
            id: Some(json!(1)),
            result: Some(json!(true)),
            error: Some(json!("no")),
            ..Default::default()
        };
        assert!(malformed.kind().is_err());
    }

    #[test]
    fn schema_free_json_envelope_keeps_numeric_fields_and_destination() {
        let record = record_from_json(&json!({
            "component": 4,
            "method": 7,
            "id": 9,
            "to": "peer-a",
            "env": {"1": 4, "label": "ok"}
        }))
        .unwrap();
        assert_eq!(record.component, NameOrTag::Tag(4));
        assert_eq!(record.method, NameOrTag::Tag(7));
        assert_eq!(record.env.get(&NameOrTag::Tag(1)), Some(&json!(4)));
        assert_eq!(
            record.env.get(&NameOrTag::Name("label".to_owned())),
            Some(&json!("ok"))
        );
        assert_eq!(record.to, Some(json!("peer-a")));
    }

    #[test]
    fn generated_protobuf_indices_produce_compact_tagged_records() {
        let catalog = TaggedCatalog::from_tools_json(&json!([{
            "name": "radio.control",
            "x-component-index": 0,
            "x-method-index": 72,
            "inputSchema": {"properties": {
                "channel": {"x-protobuf-index": 2},
                "promiscuous": {"x-protobuf-index": 10}
            }}
        }]))
        .unwrap();
        let record = catalog
            .parse_argv(
                "radio.control",
                &["channel=6".to_owned(), "promiscuous=true".to_owned()],
            )
            .unwrap();
        assert_eq!(record.component, NameOrTag::Tag(0));
        assert_eq!(record.method, NameOrTag::Tag(72));
        assert_eq!(record.env.get(&NameOrTag::Tag(2)), Some(&json!(6)));
        assert_eq!(record.env.get(&NameOrTag::Tag(10)), Some(&json!(true)));
        assert_eq!(
            catalog.to_jsonl(&record),
            json!({
                "method": "radio.control",
                "channel": 6,
                "promiscuous": true
            })
        );
        assert!(
            catalog
                .parse_argv("radio.control", &["true".to_owned()])
                .is_err()
        );
    }
    #[derive(Debug, PartialEq, serde::Deserialize, serde::Serialize)]
    struct Sample {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u64>,
        label: String,
        r#type: Option<String>,
    }

    impl TaggedFields for Sample {
        const FIELDS: &'static [(&'static str, u32)] = &[("limit", 1), ("label", 2), ("type", 3)];
    }

    #[test]
    fn serde_structs_round_trip_as_tag_keyed_cbor() {
        let value = Sample {
            limit: Some(5),
            label: "x".to_owned(),
            r#type: None,
        };
        let record = response_record(json!(7), &value).unwrap();
        // Keys are tags, not names, on the wire.
        let bytes = crate::cbor::encode_record(&record).unwrap();
        let decoded = crate::cbor::decode_record(&bytes).unwrap();
        let result = decoded.result.unwrap();
        assert_eq!(result["1"], 5);
        assert_eq!(result["2"], "x");
        assert!(result.get("limit").is_none());
        assert_eq!(from_tagged_value::<Sample>(&result).unwrap(), value);
    }

    #[test]
    fn request_fields_accept_tags_and_names_and_ignore_unknown_tags() {
        let record = TaggedRecord {
            env: [
                (NameOrTag::Tag(1), json!(3)),
                (NameOrTag::Name("label".to_owned()), json!("y")),
                (NameOrTag::Tag(99), json!("future")),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        let sample = request_fields::<Sample>(&record).unwrap();
        assert_eq!(sample.limit, Some(3));
        assert_eq!(sample.label, "y");
    }

    #[derive(Debug, PartialEq, serde::Deserialize, serde::Serialize)]
    struct Nothing;

    impl TaggedFields for Nothing {
        const FIELDS: &'static [(&'static str, u32)] = &[];
    }

    #[test]
    fn words_that_parse_as_non_finite_floats_stay_text() {
        assert_eq!(text_value("nan"), Value::String("nan".into()));
        assert_eq!(text_value("inf"), Value::String("inf".into()));
        assert_eq!(text_value("1.5"), Value::from(1.5));
        assert_eq!(text_value("42"), Value::from(42));
    }

    #[test]
    fn a_unit_struct_is_an_empty_map() {
        let value = to_tagged_value(&Nothing).unwrap();
        assert_eq!(value, json!({}));
        assert_eq!(from_tagged_value::<Nothing>(&value).unwrap(), Nothing);
        assert_eq!(
            request_fields::<Nothing>(&TaggedRecord::default()).unwrap(),
            Nothing
        );
    }

    #[test]
    fn a_structured_request_applies_the_same_field_rules_as_key_value_arguments() {
        let tools = serde_json::json!({"tools": [{
            "name": "demo.set",
            "x-component-index": 9, "x-method-index": 1,
            "inputSchema": {"properties": {
                "value": {"type": "string", "x-protobuf-index": 2, "x-dmesh-kind": "text"},
                "count": {"type": "integer", "x-protobuf-index": 3, "x-dmesh-kind": "u32"},
                "to": {"type": "string", "x-protobuf-index": 15, "x-dmesh-kind": "text"}
            }}
        }]});
        let schema = TaggedSchema::from_tools_json(&tools).unwrap();
        // The JSON path (HTTP) and the argv path agree: text stays text, numbers stay numbers.
        let req = serde_json::json!({"value": 123, "count": 4, "to": "e8"});
        let from_json = schema.record_from_value("demo.set", &req).unwrap();
        let from_argv = schema
            .parse_argv(
                "demo.set",
                &["value=123".into(), "count=4".into(), "to=e8".into()],
            )
            .unwrap();
        assert_eq!(from_argv.to, Some(Value::String("e8".into())));
        assert_eq!(
            from_json.env.get(&NameOrTag::Tag(2)),
            Some(&Value::String("123".into()))
        );
        assert_eq!(from_json.env.get(&NameOrTag::Tag(3)), Some(&Value::from(4)));
        assert_eq!(from_json.env, from_argv.env);
        // A declared field with the envelope tag is the destination in the JSON path.
        assert_eq!(from_json.to, Some(Value::String("e8".into())));
        assert!(!from_json.env.contains_key(&NameOrTag::Tag(ENVELOPE_TO_TAG)));
    }

    #[test]
    fn a_hex_field_is_a_byte_string_on_the_wire_and_text_elsewhere() {
        let tools = serde_json::json!({"tools": [{
            "name": "demo.tx",
            "x-component-index": 9, "x-method-index": 2,
            "inputSchema": {"properties": {
                "frame": {"type": "string", "x-protobuf-index": 1, "x-dmesh-kind": "hex"},
                "note": {"type": "string", "x-protobuf-index": 2, "x-dmesh-kind": "text"}
            }}
        }]});
        let schema = TaggedSchema::from_tools_json(&tools).unwrap();
        let json_req = serde_json::json!({"frame": "hex:D001FF", "note": "hex:ab"});
        for record in [
            schema
                .parse_argv("demo.tx", &["frame=d0:01ff".into(), "note=hex:ab".into()])
                .unwrap(),
            schema.record_from_value("demo.tx", &json_req).unwrap(),
        ] {
            let wire = schema.encode_request(&record).unwrap();
            let decoded = crate::cbor::decode_record(&wire).unwrap();
            // CBOR bytes decode to `base64:` text in the generic view; the note stays text.
            assert_eq!(
                decoded.env.get(&NameOrTag::Tag(1)),
                Some(&Value::String("base64:0AH/".into()))
            );
            assert_eq!(
                decoded.env.get(&NameOrTag::Tag(2)),
                Some(&Value::String("hex:ab".into()))
            );
        }
    }

    #[test]
    fn to_jsonl_response_projects_integer_result_tags_from_request_schema() {
        let tools = serde_json::json!({"tools": [{
            "name": "demo.status",
            "x-component-index": 9,
            "x-method-index": 3,
            "outputSchema": {"properties": {
                "uptime_ms": {"type": "integer", "x-protobuf-index": 1},
                "mode": {"type": "string", "x-protobuf-index": 2}
            }}
        }]});
        let schema = TaggedSchema::from_tools_json(&tools).unwrap();
        let request = schema.parse_argv("demo.status", &[]).unwrap();
        let response = TaggedRecord {
            id: Some(serde_json::json!(1)),
            result: Some(serde_json::json!({"1": 4200, "2": "ready"})),
            ..Default::default()
        };
        assert_eq!(
            schema.to_jsonl_response(&request, &response),
            serde_json::json!({
                "method": "demo.status",
                "id": 1,
                "result": {
                    "uptime_ms": 4200,
                    "mode": "ready"
                }
            })
        );
    }

    #[test]
    fn schema_doc_signed_enums_recursive_collections_and_flat_oneof_round_trip() {
        use crate::api_schema::{
            ComponentDef, EnumValueDef, FieldDef, MapKeyKind, MethodDef, SCHEMA_FORMAT, SchemaDoc,
            ShapeDef, TypeDef, TypeKind,
        };

        let doc = SchemaDoc {
            format: SCHEMA_FORMAT.into(),
            package: Some("mesh.test.v1".into()),
            version: Some("1.0.0".into()),
            components: vec![ComponentDef {
                name: "demo".into(),
                index: Some(12),
                ..Default::default()
            }],
            types: vec![
                TypeDef {
                    kind: TypeKind::Enum,
                    name: "StatusCode".into(),
                    values: vec![
                        EnumValueDef {
                            value: 0,
                            name: "OK".into(),
                            ..Default::default()
                        },
                        EnumValueDef {
                            value: -1,
                            name: "ERR_FAIL".into(),
                            ..Default::default()
                        },
                        EnumValueDef {
                            value: -20,
                            name: "ERR_FATAL".into(),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                TypeDef {
                    kind: TypeKind::Record,
                    name: "PeerInfo".into(),
                    fields: vec![
                        FieldDef {
                            tag: 1,
                            name: "label".into(),
                            field_type: "text".into(),
                            ..Default::default()
                        },
                        FieldDef {
                            tag: 2,
                            name: "key".into(),
                            field_type: "bytes".into(),
                            ..Default::default()
                        },
                        FieldDef {
                            tag: 3,
                            name: "status".into(),
                            field_type: "StatusCode".into(),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
            ],
            methods: vec![MethodDef {
                name: "demo.sync".into(),
                component: "demo".into(),
                method: "sync".into(),
                index: Some(4),
                component_index: Some(12),
                request: ShapeDef {
                    fields: vec![
                        FieldDef {
                            tag: 1,
                            name: "status".into(),
                            field_type: "StatusCode".into(),
                            ..Default::default()
                        },
                        FieldDef {
                            tag: 2,
                            name: "primary".into(),
                            field_type: "PeerInfo".into(),
                            ..Default::default()
                        },
                        FieldDef {
                            tag: 3,
                            name: "peers".into(),
                            field_type: "PeerInfo".into(),
                            repeated: true,
                            ..Default::default()
                        },
                        FieldDef {
                            tag: 4,
                            name: "by_name".into(),
                            field_type: "PeerInfo".into(),
                            map_key: Some(MapKeyKind::String),
                            ..Default::default()
                        },
                        FieldDef {
                            tag: 5,
                            name: "ports".into(),
                            field_type: "u32".into(),
                            map_key: Some(MapKeyKind::Int),
                            ..Default::default()
                        },
                        FieldDef {
                            tag: 6,
                            name: "node_id".into(),
                            field_type: "text".into(),
                            oneof: Some("target".into()),
                            ..Default::default()
                        },
                        FieldDef {
                            tag: 7,
                            name: "mac".into(),
                            field_type: "text".into(),
                            oneof: Some("target".into()),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                response: ShapeDef {
                    fields: vec![
                        FieldDef {
                            tag: 1,
                            name: "status".into(),
                            field_type: "StatusCode".into(),
                            ..Default::default()
                        },
                        FieldDef {
                            tag: 2,
                            name: "peers".into(),
                            field_type: "PeerInfo".into(),
                            repeated: true,
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                ..Default::default()
            }],
            ..Default::default()
        };

        let cbor = doc.encode_cbor().unwrap();
        let schema = TaggedSchema::from_api_cbor(&cbor).unwrap();

        let method_schema = schema.method("demo.sync").unwrap();
        assert_eq!(method_schema.fields["node_id"].oneof.as_deref(), Some("target"));
        assert_eq!(method_schema.fields["mac"].oneof.as_deref(), Some("target"));
        assert_eq!(method_schema.fields["status"].values["ERR_FATAL"], -20);

        // JSON -> TaggedRecord (signed enum, nested record, repeated, map<string/int, V>, flat oneof)
        let req_json = serde_json::json!({
            "status": "ERR_FAIL",
            "primary": { "label": 42, "key": "hex:aa:bb", "status": "ERR_FATAL" },
            "peers": [
                { "label": "p1", "key": "hex:ccdd", "status": "OK" }
            ],
            "by_name": {
                "alpha": { "label": "a", "key": "hex:0102", "status": "ERR_FAIL" }
            },
            "ports": { "80": 8080 },
            // Both oneof members supplied simultaneously: translator remains flat & does not reject.
            "node_id": "n1",
            "mac": "00:11:22:33:44:55"
        });
        let record = schema.record_from_value("demo.sync", &req_json).unwrap();
        assert_eq!(record.env.get(&NameOrTag::Tag(1)), Some(&serde_json::json!(-1)));
        assert_eq!(record.env.get(&NameOrTag::Tag(6)), Some(&serde_json::json!("n1")));
        assert_eq!(
            record.env.get(&NameOrTag::Tag(7)),
            Some(&serde_json::json!("00:11:22:33:44:55"))
        );

        let wire = schema.encode_request(&record).unwrap();
        let decoded = crate::cbor::decode_record(&wire).unwrap();
        let primary = decoded.env.get(&NameOrTag::Tag(2)).unwrap();
        assert_eq!(primary["1"], serde_json::json!("42"));
        assert_eq!(primary["2"], serde_json::json!("base64:qrs="));
        assert_eq!(primary["3"], serde_json::json!(-20));

        // Argv signed enum + negative literal
        let argv_rec = schema
            .parse_argv("demo.sync", &["status=ERR_FATAL".into()])
            .unwrap();
        assert_eq!(argv_rec.env.get(&NameOrTag::Tag(1)), Some(&serde_json::json!(-20)));

        // Response projection handles nested repeated structs + enum ints + unknown enum ints.
        let response = TaggedRecord {
            id: Some(serde_json::json!(9)),
            result: Some(serde_json::json!({
                "1": -20,
                "2": [
                    { "1": "relay", "3": -1 },
                    { "1": "future", "3": -99 }
                ]
            })),
            ..Default::default()
        };
        assert_eq!(
            schema.to_jsonl_response(&record, &response),
            serde_json::json!({
                "method": "demo.sync",
                "id": 9,
                "result": {
                    "status": "ERR_FATAL",
                    "peers": [
                        { "label": "relay", "status": "ERR_FAIL" },
                        { "label": "future", "status": -99 }
                    ]
                }
            })
        );
    }

    #[test]
    fn private_methods_in_schema_doc_are_excluded_from_public_translation_catalog() {
        use crate::api_schema::{ComponentDef, MethodDef, SCHEMA_FORMAT, SchemaDoc};

        let doc = SchemaDoc {
            format: SCHEMA_FORMAT.into(),
            components: vec![ComponentDef {
                name: "demo".into(),
                index: Some(12),
                ..Default::default()
            }],
            methods: vec![
                MethodDef {
                    name: "demo.public_ping".into(),
                    component: "demo".into(),
                    method: "public_ping".into(),
                    index: Some(1),
                    visibility: "public".into(),
                    ..Default::default()
                },
                MethodDef {
                    name: "demo.internal_reset".into(),
                    component: "demo".into(),
                    method: "internal_reset".into(),
                    index: Some(2),
                    visibility: "private".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let json_val = doc.to_json_value();
        let cbor_bytes = doc.encode_cbor().unwrap();
        for schema in [
            TaggedSchema::from_schema_doc(&doc),
            TaggedSchema::from_api_json(&json_val).unwrap(),
            TaggedSchema::from_api_cbor(&cbor_bytes).unwrap(),
        ] {
            assert!(schema.method("demo.public_ping").is_some());
            assert!(schema.method("demo.internal_reset").is_none());

            let by_name = TaggedRecord {
                component: NameOrTag::Name("demo".into()),
                method: NameOrTag::Name("internal_reset".into()),
                id: Some(serde_json::json!(1)),
                ..Default::default()
            };
            assert!(schema.documented_request(&by_name).is_err());

            let by_tag = TaggedRecord {
                component: NameOrTag::Tag(12),
                method: NameOrTag::Tag(2),
                id: Some(serde_json::json!(2)),
                ..Default::default()
            };
            assert!(schema.documented_request(&by_tag).is_err());
        }
    }

    #[test]
    fn schema_encodes_relay_bytes_any_mac_udp_and_two_token_flags_as_cbor_bytes() {
        let schema = TaggedSchema::from_tools_json(&serde_json::json!([{
            "name": "disc.relay_create",
            "x-component-index": 47,
            "x-method-index": 3,
            "inputSchema": {
                "properties": {
                    "transport": {"type": "string", "x-protobuf-index": 2, "x-protobuf-type": "string"},
                    "dest": {"type": "string", "x-protobuf-index": 3, "x-protobuf-type": "any"},
                    "rewritten_dcid": {"type": "string", "x-protobuf-index": 4, "x-protobuf-type": "bytes"},
                    "idle_ms": {"type": "string", "x-protobuf-index": 7, "x-protobuf-type": "uint"}
                }
            },
            "outputSchema": {
                "properties": {
                    "dcid": {"type": "string", "x-protobuf-index": 1, "x-protobuf-type": "bytes"},
                    "reused": {"type": "boolean", "x-protobuf-index": 7, "x-protobuf-type": "bool"}
                }
            }
        }]))
        .unwrap();

        // 1. Two-token `--key value` flags + MAC `dest` + hex `rewritten_dcid`.
        let mut rec = schema
            .parse_argv(
                "disc.relay_create",
                &[
                    "--transport".into(),
                    "espnow".into(),
                    "--dest".into(),
                    "84:0d:8e:07:41:70".into(),
                    "--rewritten_dcid=03".into(),
                    "idle_ms=1000".into(),
                ],
            )
            .unwrap();
        rec.id = Some(serde_json::json!(9));
        let wire = schema.encode_request(&rec).unwrap();
        let decoded = crate::cbor::decode_record(&wire).unwrap();
        assert_eq!(decoded.component, NameOrTag::Tag(47));
        assert_eq!(decoded.method, NameOrTag::Tag(3));
        assert_eq!(
            decoded.env.get(&NameOrTag::Tag(2)),
            Some(&serde_json::json!("espnow"))
        );
        // Both tag 3 (6-byte MAC) and tag 4 (1-byte DCID) arrived as CBOR byte strings.
        assert_eq!(
            decoded.env.get(&NameOrTag::Tag(3)),
            Some(&serde_json::json!(format!(
                "base64:{}",
                crate::cbor::base64(&[0x84, 0x0d, 0x8e, 0x07, 0x41, 0x70])
            )))
        );
        assert_eq!(
            decoded.env.get(&NameOrTag::Tag(4)),
            Some(&serde_json::json!(format!(
                "base64:{}",
                crate::cbor::base64(&[0x03])
            )))
        );
        assert_eq!(
            decoded.env.get(&NameOrTag::Tag(7)),
            Some(&serde_json::json!(1000))
        );

        // 2. UDP `dest` encodes as 22-byte compact (IPv4-mapped IPv6 + BE port + BE scope).
        let mut udp_rec = schema
            .parse_argv(
                "disc.relay_create",
                &[
                    "--transport=udp".into(),
                    "--dest=udp://127.0.0.1:5228".into(),
                    "--rewritten_dcid=hex:0a0b".into(),
                ],
            )
            .unwrap();
        udp_rec.id = Some(serde_json::json!(10));
        let udp_wire = schema.encode_request(&udp_rec).unwrap();
        let udp_dec = crate::cbor::decode_record(&udp_wire).unwrap();
        let mut expected_udp = std::net::Ipv4Addr::LOCALHOST
            .to_ipv6_mapped()
            .octets()
            .to_vec();
        expected_udp.extend(5228u16.to_be_bytes());
        expected_udp.extend(0u32.to_be_bytes());
        assert_eq!(
            udp_dec.env.get(&NameOrTag::Tag(3)),
            Some(&serde_json::json!(format!(
                "base64:{}",
                crate::cbor::base64(&expected_udp)
            )))
        );

        // 3. Numeric link token `dest` stays u64 integer, and port 0 is rejected.
        let tok_rec = schema
            .parse_argv(
                "disc.relay_create",
                &[
                    "--transport=uart".into(),
                    "--dest=42".into(),
                    "--rewritten_dcid=01".into(),
                ],
            )
            .unwrap();
        assert_eq!(
            tok_rec.env.get(&NameOrTag::Tag(3)),
            Some(&serde_json::json!(42))
        );
        assert!(
            schema
                .parse_argv("disc.relay_create", &["--dest=udp://127.0.0.1:0".into()])
                .is_err()
        );

        // 4. Response projection maps integer tags to outputSchema names.
        let resp = TaggedRecord {
            id: Some(serde_json::json!(9)),
            result: Some(serde_json::json!({"1": "hex:21", "7": false})),
            ..Default::default()
        };
        let projected = schema.to_jsonl_response(&rec, &resp);
        assert_eq!(projected["result"]["dcid"], serde_json::json!("hex:21"));
        assert_eq!(projected["result"]["reused"], serde_json::json!(false));
    }

    #[test]
    fn positional_args_and_bare_booleans_bind_from_schema() {
        let catalog = TaggedCatalog::from_tools_json(&json!([
            {
                "name": "mesh-init.stop",
                "x-component-index": 3,
                "x-method-index": 3,
                "inputSchema": {"properties": {
                    "name": {"type": "string", "x-protobuf-index": 1, "x-protobuf-type": "string"},
                    "signal": {"type": "integer", "x-protobuf-index": 2, "x-protobuf-type": "i32"}
                }}
            },
            {
                "name": "mesh-init.start",
                "x-component-index": 3,
                "x-method-index": 2,
                "inputSchema": {"properties": {
                    "name": {"type": "string", "x-protobuf-index": 1, "x-protobuf-type": "string"},
                    "args": {"type": "array", "x-protobuf-index": 2, "x-protobuf-type": "string[]"}
                }}
            },
            {
                "name": "mesh-init.pivot",
                "x-component-index": 3,
                "x-method-index": 14,
                "inputSchema": {"properties": {
                    "name": {"type": "string", "x-protobuf-index": 1, "x-protobuf-type": "string"},
                    "args": {"type": "array", "x-protobuf-index": 2, "x-protobuf-type": "array"}
                }}
            },
            {
                "name": "mesh-init.register_namespace",
                "x-component-index": 3,
                "x-method-index": 17,
                "inputSchema": {"properties": {
                    "name": {"type": "string", "x-protobuf-index": 1, "x-protobuf-type": "string"},
                    "kind": {"type": "string", "x-protobuf-index": 2, "x-protobuf-type": "string"},
                    "target_pid": {"type": "integer", "x-protobuf-index": 3, "x-protobuf-type": "u32"}
                }}
            },
            {
                "name": "disc.publish",
                "x-component-index": 6,
                "x-method-index": 5,
                "x-positional": ["target", "mode"],
                "inputSchema": {"properties": {
                    "refresh": {"type": "boolean", "x-protobuf-index": 1},
                    "target": {"type": "string", "x-protobuf-index": 2, "x-protobuf-type": "string"},
                    "mode": {"type": "string", "x-protobuf-index": 3, "x-protobuf-type": "string"}
                }}
            }
        ]))
        .unwrap();

        let stop = catalog
            .parse_argv("mesh-init.stop", &["example".into()])
            .unwrap();
        assert_eq!(stop.env.get(&NameOrTag::Tag(1)), Some(&json!("example")));

        let stop_sig = catalog
            .parse_argv("mesh-init.stop", &["example".into(), "--signal".into(), "15".into()])
            .unwrap();
        assert_eq!(stop_sig.env.get(&NameOrTag::Tag(1)), Some(&json!("example")));
        assert_eq!(stop_sig.env.get(&NameOrTag::Tag(2)), Some(&json!(15)));

        // Extra positional arg and conflicting positional+named arg are rejected.
        assert!(
            catalog
                .parse_argv("mesh-init.stop", &["example".into(), "extra".into()])
                .is_err()
        );
        assert!(
            catalog
                .parse_argv("mesh-init.stop", &["name=example".into(), "other".into()])
                .is_err()
        );

        // `mesh-init.start` binds `name` + trailing variadic `args` after `--`.
        let start = catalog
            .parse_argv(
                "mesh-init.start",
                &["demo".into(), "--".into(), "--port".into(), "8080".into()],
            )
            .unwrap();
        assert_eq!(start.env.get(&NameOrTag::Tag(1)), Some(&json!("demo")));
        assert_eq!(
            start.env.get(&NameOrTag::Tag(2)),
            Some(&json!(["--port", "8080"]))
        );

        // Untyped `args` array (matching `mesh-init` tools.json) keeps numeric tokens as strings.
        let pivot = catalog
            .parse_argv(
                "mesh-init.pivot",
                &["demo".into(), "--".into(), "--port".into(), "8080".into()],
            )
            .unwrap();
        assert_eq!(pivot.env.get(&NameOrTag::Tag(1)), Some(&json!("demo")));
        assert_eq!(
            pivot.env.get(&NameOrTag::Tag(2)),
            Some(&json!(["--port", "8080"]))
        );

        // Bare `--flag`, `--no-flag`, `--flag true`, `--flag false`, `--flag=false`, and explicit `x-positional`.
        let pub_bare = catalog
            .parse_argv("disc.publish", &["--refresh".into(), "lora1".into(), "fast".into()])
            .unwrap();
        assert_eq!(pub_bare.env.get(&NameOrTag::Tag(1)), Some(&json!(true)));
        assert_eq!(pub_bare.env.get(&NameOrTag::Tag(2)), Some(&json!("lora1")));
        assert_eq!(pub_bare.env.get(&NameOrTag::Tag(3)), Some(&json!("fast")));

        let pub_neg = catalog
            .parse_argv("disc.publish", &["--no-refresh".into(), "lora1".into()])
            .unwrap();
        assert_eq!(pub_neg.env.get(&NameOrTag::Tag(1)), Some(&json!(false)));

        let pub_explicit = catalog
            .parse_argv("disc.publish", &["--refresh".into(), "false".into(), "lora1".into()])
            .unwrap();
        assert_eq!(
            pub_explicit.env.get(&NameOrTag::Tag(1)),
            Some(&json!(false))
        );
        assert_eq!(pub_explicit.env.get(&NameOrTag::Tag(2)), Some(&json!("lora1")));

        let pub_eq = catalog
            .parse_argv("disc.publish", &["--refresh=false".into()])
            .unwrap();
        assert_eq!(pub_eq.env.get(&NameOrTag::Tag(1)), Some(&json!(false)));

        // Hyphen-normalized method and field names.
        let ns = catalog
            .parse_argv(
                "mesh-init.register-namespace",
                &["app1".into(), "--kind=net".into(), "--target-pid".into(), "4242".into()],
            )
            .unwrap();
        assert_eq!(ns.component, NameOrTag::Tag(3));
        assert_eq!(ns.method, NameOrTag::Tag(17));
        assert_eq!(ns.env.get(&NameOrTag::Tag(1)), Some(&json!("app1")));
        assert_eq!(ns.env.get(&NameOrTag::Tag(2)), Some(&json!("net")));
        assert_eq!(ns.env.get(&NameOrTag::Tag(3)), Some(&json!(4242)));

        // SchemaDoc `options.cli.positional` also populates positional slots.
        use crate::api_schema::{ComponentDef, FieldDef, MethodDef, SCHEMA_FORMAT, SchemaDoc, ShapeDef};
        let doc = SchemaDoc {
            format: SCHEMA_FORMAT.to_owned(),
            components: vec![ComponentDef {
                name: "demo".to_owned(),
                index: Some(9),
                ..Default::default()
            }],
            methods: vec![MethodDef {
                name: "demo.ping".to_owned(),
                component: "demo".to_owned(),
                method: "ping".to_owned(),
                index: Some(4),
                visibility: "public".to_owned(),
                request: ShapeDef {
                    fields: vec![FieldDef {
                        tag: 3,
                        name: "peer".to_owned(),
                        field_type: "string".to_owned(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                options: [(
                    "cli".to_owned(),
                    json!({"positional": ["peer"]}),
                )]
                .into_iter()
                .collect(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let doc_catalog = TaggedCatalog::from_schema_doc(&doc);
        let ping = doc_catalog
            .parse_argv("demo.ping", &["host6".into()])
            .unwrap();
        assert_eq!(ping.component, NameOrTag::Tag(9));
        assert_eq!(ping.method, NameOrTag::Tag(4));
        assert_eq!(ping.env.get(&NameOrTag::Tag(3)), Some(&json!("host6")));
    }

    #[test]
    fn record_from_value_preserves_declared_id_field() {
        let with_id_catalog = TaggedCatalog::from_tools_json(&json!([
            {
                "name": "ssh-mesh.sshc_forward",
                "x-component-index": 4,
                "x-method-index": 5,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "integer", "x-protobuf-index": 1 },
                        "direction": { "type": "string", "x-protobuf-index": 6 }
                    }
                }
            },
            {
                "name": "demo.status",
                "x-component-index": 9,
                "x-method-index": 1,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "verbose": { "type": "boolean", "x-protobuf-index": 1 }
                    }
                }
            }
        ]))
        .unwrap();

        let with_id = with_id_catalog
            .record_from_value(
                "ssh-mesh.sshc_forward",
                &json!({"id": 42, "direction": "local"}),
            )
            .unwrap();
        assert_eq!(with_id.id, None);
        assert_eq!(with_id.env.get(&NameOrTag::Tag(1)), Some(&json!(42)));
        assert_eq!(with_id.env.get(&NameOrTag::Tag(6)), Some(&json!("local")));

        let without_id = with_id_catalog
            .record_from_value("demo.status", &json!({"id": 7, "verbose": true}))
            .unwrap();
        assert_eq!(without_id.id, Some(json!(7)));
        assert_eq!(without_id.env.get(&NameOrTag::Tag(1)), Some(&json!(true)));

        let schemaless = TaggedCatalog::default()
            .record_from_value("demo.status", &json!({"id": 8}))
            .unwrap();
        assert_eq!(schemaless.id, Some(json!(8)));
    }
}
