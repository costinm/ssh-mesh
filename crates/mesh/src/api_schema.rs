//! Unified FVal 1.0 schema helpers (`fval::schema::Schema` projections and JSON bridges).

use std::collections::BTreeMap;

use anyhow::{Result, anyhow, bail};
pub use fval::schema::{
    AccessLevel, CType, ContainerKind, EnumVal, FieldDef, FieldFlags, FieldType, FieldUi,
    MethodDef, Schema, SchemaView, ServiceDef, TypeDef, TypeKind,
};
use serde_json::{Map, Value, json};

/// Canonical format label emitted on JSON projections of [`Schema`].
pub const SCHEMA_FORMAT: &str = "fval-schema/1";

/// Maximum accepted size (4 MiB) for an imported or cached schema artifact.
pub const MAX_SCHEMA_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Supported map key families for tagged JSON/CLI translation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MapKeyKind {
    String,
    Int,
}

/// Convert `PascalCase` / `camelCase` proto service and RPC identifiers into `snake_case`.
pub fn to_snake_case(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 4);
    let chars: Vec<char> = input.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                let prev = chars[i - 1];
                let next_is_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
                if prev.is_ascii_lowercase()
                    || prev.is_ascii_digit()
                    || (prev.is_ascii_uppercase() && next_is_lower)
                {
                    out.push('_');
                }
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// True when `method` should be excluded from wire/CLI/HTTP catalogs (`LOCAL` and `PRIVATE`).
pub fn is_hidden_visibility(method: &MethodDef) -> bool {
    method
        .visibility
        .iter()
        .any(|v| matches!(v.as_str(), "LOCAL" | "PRIVATE"))
}

/// Decode a binary `schema.fval` (FVal4 or FVal2) into a canonical [`Schema`].
pub fn decode_schema_bytes(bytes: &[u8]) -> Result<Schema> {
    if bytes.len() > MAX_SCHEMA_FILE_BYTES {
        bail!(
            "schema payload exceeds {} byte limit ({} bytes)",
            MAX_SCHEMA_FILE_BYTES,
            bytes.len()
        );
    }
    Schema::decode_bytes(bytes).map_err(|e| anyhow!("decode fval schema: {e}"))
}

/// Encode a canonical [`Schema`] as Part 2 FVal4 (`schema.fval`).
pub fn encode_schema_bytes(schema: &Schema) -> Result<Vec<u8>> {
    schema
        .encode_flat()
        .map_err(|e| anyhow!("encode fval schema: {e}"))
}

/// Project a canonical [`Schema`] into the public tool descriptor array used by CLI help,
/// HTTP `/tools`, and `TaggedSchema` translation.
pub fn schema_to_tools_json(schema: &Schema) -> Vec<Value> {
    let mut out = Vec::new();
    for svc in &schema.services {
        let svc_snake = to_snake_case(&svc.name);
        for m in &svc.methods {
            if is_hidden_visibility(m) {
                continue;
            }
            let meth_snake = to_snake_case(&m.name);
            let full_name = if svc_snake.is_empty() {
                meth_snake.clone()
            } else {
                format!("{svc_snake}.{meth_snake}")
            };
            let desc = m
                .doc
                .get("summary")
                .or_else(|| m.doc.get(""))
                .cloned()
                .unwrap_or_default();
            let input_schema = m
                .request_type
                .and_then(|idx| schema.types.get(idx as usize))
                .map(|td| type_to_json_schema(schema, td, 0, false))
                .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
            let output_schema = m
                .response_type
                .and_then(|idx| schema.types.get(idx as usize))
                .map(|td| type_to_json_schema(schema, td, 0, false))
                .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
            let mut obj = Map::new();
            obj.insert("name".to_owned(), Value::String(full_name));
            if !desc.is_empty() {
                obj.insert("description".to_owned(), Value::String(desc));
            }
            obj.insert("inputSchema".to_owned(), input_schema);
            obj.insert("outputSchema".to_owned(), output_schema);
            if let Some(cid) = svc.id {
                obj.insert("x-component-index".to_owned(), json!(cid));
            }
            if m.id != 0 {
                obj.insert("x-method-index".to_owned(), json!(m.id));
            }
            if let Some(mcp_desc) = m.doc.get("mcp").filter(|s| !s.trim().is_empty()) {
                obj.insert("x-mcp".to_owned(), Value::Bool(true));
                obj.insert(
                    "x-mcp-description".to_owned(),
                    Value::String(mcp_desc.clone()),
                );
            }
            if !m.tags.is_empty() {
                obj.insert("x-tags".to_owned(), json!(m.tags));
            }
            if !m.visibility.is_empty() {
                obj.insert("x-visibility".to_owned(), json!(m.visibility));
            }
            let ui_vis = if m.visibility.is_empty() {
                "default"
            } else if m.visibility.iter().all(|v| v == "ADVANCED") {
                "advanced"
            } else {
                "hidden"
            };
            obj.insert("x-ui-visibility".to_owned(), json!(ui_vis));
            out.push(Value::Object(obj));
        }
    }
    out
}

/// Project a canonical [`Schema`] into MCP tool descriptors.
///
/// When any method carries an `@mcp:` doc view (`doc["mcp"]`), ONLY `@mcp:` methods
/// (and their `@mcp:` request fields, using agent-tailored descriptions) are exported.
/// Otherwise (e.g. legacy imported schemas without `@mcp:` docs), falls back to all
/// public methods via [`schema_to_tools_json`].
pub fn schema_to_mcp_tools_json(schema: &Schema) -> Vec<Value> {
    let has_mcp = schema.services.iter().any(|svc| {
        svc.methods
            .iter()
            .any(|m| m.doc.get("mcp").is_some_and(|s| !s.trim().is_empty()))
    });
    if !has_mcp {
        return schema_to_tools_json(schema);
    }
    let mut out = Vec::new();
    for svc in &schema.services {
        let svc_snake = to_snake_case(&svc.name);
        for m in &svc.methods {
            let Some(mcp_desc) = m.doc.get("mcp").filter(|s| !s.trim().is_empty()) else {
                continue;
            };
            let meth_snake = to_snake_case(&m.name);
            let full_name = if svc_snake.is_empty() {
                meth_snake
            } else {
                format!("{svc_snake}.{meth_snake}")
            };
            let input_schema = m
                .request_type
                .and_then(|idx| schema.types.get(idx as usize))
                .map(|td| type_to_json_schema(schema, td, 0, true))
                .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
            out.push(json!({
                "name": full_name,
                "description": mcp_desc,
                "inputSchema": input_schema,
            }));
        }
    }
    out
}

fn type_to_json_schema(schema: &Schema, td: &TypeDef, depth: usize, mcp_only: bool) -> Value {
    if depth >= 8 {
        return json!({ "type": "object" });
    }
    let mut props = Map::new();
    let mut required = Vec::new();
    for f in &td.fields {
        if mcp_only {
            if f.flags.has(FieldFlags::OUTPUT_ONLY) {
                continue;
            }
            if f.doc.get("mcp").is_none_or(|s| s.trim().is_empty()) {
                continue;
            }
        }
        let mut prop = field_to_json_schema(schema, f, td, depth, mcp_only);
        if mcp_only
            && let Some(desc) = f.doc.get("mcp").filter(|s| !s.trim().is_empty())
            && let Some(obj) = prop.as_object_mut()
        {
            obj.insert("description".to_owned(), Value::String(desc.clone()));
        }
        props.insert(f.name.clone(), prop);
        if f.flags.has(FieldFlags::REQUIRED) {
            required.push(Value::String(f.name.clone()));
        }
    }
    let mut obj = Map::new();
    obj.insert("type".to_owned(), Value::String("object".to_owned()));
    obj.insert("properties".to_owned(), Value::Object(props));
    if !required.is_empty() {
        obj.insert("required".to_owned(), Value::Array(required));
    }
    Value::Object(obj)
}

fn scalar_json_schema(schema: &Schema, f: &FieldDef, depth: usize, mcp_only: bool) -> Value {
    let mut obj = Map::new();
    match f.ftype {
        FieldType::Bool => {
            obj.insert("type".to_owned(), json!("boolean"));
        }
        FieldType::Int32
        | FieldType::Int64
        | FieldType::Sint32
        | FieldType::Sint64
        | FieldType::Uint32
        | FieldType::Uint64
        | FieldType::Fixed32
        | FieldType::Sfixed32
        | FieldType::Fixed64
        | FieldType::Sfixed64 => {
            obj.insert("type".to_owned(), json!("integer"));
        }
        FieldType::F32 | FieldType::F64 => {
            obj.insert("type".to_owned(), json!("number"));
        }
        FieldType::String => {
            obj.insert("type".to_owned(), json!("string"));
        }
        FieldType::Bytes => {
            obj.insert("type".to_owned(), json!("string"));
            if !mcp_only {
                let kind = f
                    .ui
                    .as_ref()
                    .map(|u| u.format.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("hex");
                obj.insert("x-fval-type".to_owned(), json!(kind));
            }
        }
        FieldType::Enum => {
            obj.insert("type".to_owned(), json!("string"));
            if let Some(target) = f.target
                && let Some(td) = schema.types.get(target as usize)
            {
                let names: Vec<Value> = td
                    .values
                    .iter()
                    .map(|v| Value::String(v.name.clone()))
                    .collect();
                obj.insert("enum".to_owned(), Value::Array(names));
                if !mcp_only {
                    let mut map = Map::new();
                    for v in &td.values {
                        map.insert(v.name.clone(), json!(v.id));
                    }
                    obj.insert("x-enum-values".to_owned(), Value::Object(map));
                }
            }
        }
        FieldType::Tagged => {
            if let Some(target) = f.target
                && let Some(td) = schema.types.get(target as usize)
            {
                return type_to_json_schema(schema, td, depth + 1, false);
            }
            obj.insert("type".to_owned(), json!("object"));
        }
        FieldType::Any => {}
    }
    Value::Object(obj)
}

fn field_to_json_schema(
    schema: &Schema,
    f: &FieldDef,
    parent: &TypeDef,
    depth: usize,
    mcp_only: bool,
) -> Value {
    let elem = scalar_json_schema(schema, f, depth, mcp_only);
    let mut node = match f.container {
        ContainerKind::Scalar => elem,
        ContainerKind::List | ContainerKind::Packed | ContainerKind::Set => {
            let mut arr = Map::new();
            arr.insert("type".to_owned(), json!("array"));
            arr.insert("items".to_owned(), elem);
            if f.container == ContainerKind::Set {
                arr.insert("uniqueItems".to_owned(), json!(true));
            }
            Value::Object(arr)
        }
        ContainerKind::Map => {
            let mut map = Map::new();
            map.insert("type".to_owned(), json!("object"));
            map.insert("additionalProperties".to_owned(), elem);
            if !mcp_only {
                let key_kind = match f.key_type {
                    FieldType::String => "string",
                    _ => "int",
                };
                map.insert("x-map-key".to_owned(), json!(key_kind));
            }
            Value::Object(map)
        }
    };
    if let Some(obj) = node.as_object_mut() {
        if !mcp_only {
            obj.insert("x-protobuf-index".to_owned(), json!(f.tag));
            if let Some(idx) = f.oneof_idx
                && let Some(oneof_name) = parent.oneofs.get(idx as usize)
            {
                obj.insert("x-oneof".to_owned(), json!(oneof_name));
            }
        }
        if let Some(desc) = f.doc.get("summary").or_else(|| f.doc.get(""))
            && !desc.is_empty()
        {
            obj.insert("description".to_owned(), Value::String(desc.clone()));
        }
        if let Some(ui) = &f.ui {
            if !ui.format.is_empty() {
                obj.insert("format".to_owned(), Value::String(ui.format.clone()));
            }
            if !ui.unit.is_empty() {
                obj.insert("x-unit".to_owned(), Value::String(ui.unit.clone()));
            }
            if !ui.label.is_empty() {
                obj.insert("x-label".to_owned(), Value::String(ui.label.clone()));
            }
        }
    }
    node
}

// ============================================================================
// Lossless JSON projection for `api.json` / `mesh-schema export --format json`
// ============================================================================

fn type_kind_str(k: TypeKind) -> &'static str {
    match k {
        TypeKind::Tagged => "tagged",
        TypeKind::Tuple => "tuple",
        TypeKind::Enum => "enum",
    }
}

fn parse_type_kind(s: &str) -> Result<TypeKind> {
    match s {
        "tagged" | "" => Ok(TypeKind::Tagged),
        "tuple" => Ok(TypeKind::Tuple),
        "enum" => Ok(TypeKind::Enum),
        other => bail!("unknown TypeKind {other:?}"),
    }
}

fn field_type_str(t: FieldType) -> &'static str {
    match t {
        FieldType::Bool => "bool",
        FieldType::Int32 => "int32",
        FieldType::Int64 => "int64",
        FieldType::Sint32 => "sint32",
        FieldType::Sint64 => "sint64",
        FieldType::Uint32 => "uint32",
        FieldType::Uint64 => "uint64",
        FieldType::Fixed32 => "fixed32",
        FieldType::Sfixed32 => "sfixed32",
        FieldType::Fixed64 => "fixed64",
        FieldType::Sfixed64 => "sfixed64",
        FieldType::F32 => "float",
        FieldType::F64 => "double",
        FieldType::String => "string",
        FieldType::Bytes => "bytes",
        FieldType::Tagged => "message",
        FieldType::Enum => "enum",
        FieldType::Any => "any",
    }
}

fn parse_field_type(s: &str) -> Result<FieldType> {
    match s {
        "bool" | "" => Ok(FieldType::Bool),
        "int32" => Ok(FieldType::Int32),
        "int64" => Ok(FieldType::Int64),
        "sint32" => Ok(FieldType::Sint32),
        "sint64" => Ok(FieldType::Sint64),
        "uint32" => Ok(FieldType::Uint32),
        "uint64" => Ok(FieldType::Uint64),
        "fixed32" => Ok(FieldType::Fixed32),
        "sfixed32" => Ok(FieldType::Sfixed32),
        "fixed64" => Ok(FieldType::Fixed64),
        "sfixed64" => Ok(FieldType::Sfixed64),
        "float" | "f32" => Ok(FieldType::F32),
        "double" | "f64" => Ok(FieldType::F64),
        "string" => Ok(FieldType::String),
        "bytes" => Ok(FieldType::Bytes),
        "message" | "tagged" => Ok(FieldType::Tagged),
        "enum" => Ok(FieldType::Enum),
        "any" => Ok(FieldType::Any),
        other => bail!("unknown FieldType {other:?}"),
    }
}

fn container_str(c: ContainerKind) -> &'static str {
    match c {
        ContainerKind::Scalar => "scalar",
        ContainerKind::List => "list",
        ContainerKind::Packed => "packed",
        ContainerKind::Set => "set",
        ContainerKind::Map => "map",
    }
}

fn parse_container(s: &str) -> Result<ContainerKind> {
    match s {
        "scalar" | "" => Ok(ContainerKind::Scalar),
        "list" => Ok(ContainerKind::List),
        "packed" => Ok(ContainerKind::Packed),
        "set" => Ok(ContainerKind::Set),
        "map" => Ok(ContainerKind::Map),
        other => bail!("unknown ContainerKind {other:?}"),
    }
}

fn ctype_str(c: CType) -> &'static str {
    match c {
        CType::Default => "",
        CType::U8 => "u8",
        CType::I8 => "i8",
        CType::U16 => "u16",
        CType::I16 => "i16",
    }
}

fn access_str(a: AccessLevel) -> &'static str {
    match a {
        AccessLevel::Unspecified => "",
        AccessLevel::Anon => "anon",
        AccessLevel::User => "user",
        AccessLevel::Admin => "admin",
        AccessLevel::System => "system",
    }
}

fn parse_access(s: &str) -> Result<AccessLevel> {
    match s {
        "" | "unspecified" => Ok(AccessLevel::Unspecified),
        "anon" => Ok(AccessLevel::Anon),
        "user" => Ok(AccessLevel::User),
        "admin" => Ok(AccessLevel::Admin),
        "system" => Ok(AccessLevel::System),
        other => bail!("unknown AccessLevel {other:?}"),
    }
}

/// Serialize a canonical [`Schema`] into a lossless JSON object (`format = "fval-schema/1"`).
pub fn schema_to_json(schema: &Schema) -> Value {
    let types: Vec<Value> = schema
        .types
        .iter()
        .map(|td| {
            let mut obj = Map::new();
            obj.insert("name".to_owned(), json!(td.name));
            obj.insert("kind".to_owned(), json!(type_kind_str(td.kind)));
            if !td.fields.is_empty() {
                let fields: Vec<Value> = td
                    .fields
                    .iter()
                    .map(|f| {
                        let mut fo = Map::new();
                        fo.insert("tag".to_owned(), json!(f.tag));
                        fo.insert("name".to_owned(), json!(f.name));
                        fo.insert("ftype".to_owned(), json!(field_type_str(f.ftype)));
                        if f.container != ContainerKind::Scalar {
                            fo.insert("container".to_owned(), json!(container_str(f.container)));
                        }
                        if f.container == ContainerKind::Map {
                            fo.insert("key_type".to_owned(), json!(field_type_str(f.key_type)));
                        }
                        if let Some(target) = f.target {
                            fo.insert("target".to_owned(), json!(target));
                        }
                        if let Some(idx) = f.oneof_idx {
                            fo.insert("oneof_idx".to_owned(), json!(idx));
                        }
                        if f.flags.0 != 0 {
                            fo.insert("flags".to_owned(), json!(f.flags.0));
                        }
                        if f.exact_bytes != 0 {
                            fo.insert("exact_bytes".to_owned(), json!(f.exact_bytes));
                        }
                        if f.max_bytes != 0 {
                            fo.insert("max_bytes".to_owned(), json!(f.max_bytes));
                        }
                        if f.max_items != 0 {
                            fo.insert("max_items".to_owned(), json!(f.max_items));
                        }
                        if f.c_type != CType::Default {
                            fo.insert("c_type".to_owned(), json!(ctype_str(f.c_type)));
                        }
                        if f.cbor_tag != 0 {
                            fo.insert("cbor_tag".to_owned(), json!(f.cbor_tag));
                        }
                        if !f.json_name.is_empty() {
                            fo.insert("json_name".to_owned(), json!(f.json_name));
                        }
                        if let Some(ui) = &f.ui
                            && !ui.is_empty()
                        {
                            fo.insert(
                                "ui".to_owned(),
                                json!({
                                    "format": ui.format,
                                    "unit": ui.unit,
                                    "label": ui.label,
                                }),
                            );
                        }
                        if !f.doc.is_empty() {
                            fo.insert("doc".to_owned(), json!(f.doc));
                        }
                        Value::Object(fo)
                    })
                    .collect();
                obj.insert("fields".to_owned(), Value::Array(fields));
            }
            if !td.values.is_empty() {
                let values: Vec<Value> = td
                    .values
                    .iter()
                    .map(|ev| {
                        let mut eo = Map::new();
                        eo.insert("id".to_owned(), json!(ev.id));
                        eo.insert("name".to_owned(), json!(ev.name));
                        if !ev.label.is_empty() {
                            eo.insert("label".to_owned(), json!(ev.label));
                        }
                        if !ev.doc.is_empty() {
                            eo.insert("doc".to_owned(), json!(ev.doc));
                        }
                        Value::Object(eo)
                    })
                    .collect();
                obj.insert("values".to_owned(), Value::Array(values));
            }
            if !td.oneofs.is_empty() {
                obj.insert("oneofs".to_owned(), json!(td.oneofs));
            }
            if td.allow_alias {
                obj.insert("allow_alias".to_owned(), json!(true));
            }
            if let Some(id) = td.id {
                obj.insert("id".to_owned(), json!(id));
            }
            if !td.doc.is_empty() {
                obj.insert("doc".to_owned(), json!(td.doc));
            }
            Value::Object(obj)
        })
        .collect();

    let services: Vec<Value> = schema
        .services
        .iter()
        .map(|svc| {
            let mut so = Map::new();
            so.insert("name".to_owned(), json!(svc.name));
            if let Some(id) = svc.id {
                so.insert("id".to_owned(), json!(id));
            }
            if svc.version != 0 {
                so.insert("version".to_owned(), json!(svc.version));
            }
            let methods: Vec<Value> = svc
                .methods
                .iter()
                .map(|m| {
                    let mut mo = Map::new();
                    mo.insert("name".to_owned(), json!(m.name));
                    mo.insert("id".to_owned(), json!(m.id));
                    if let Some(req) = m.request_type {
                        mo.insert("request_type".to_owned(), json!(req));
                    }
                    if let Some(resp) = m.response_type {
                        mo.insert("response_type".to_owned(), json!(resp));
                    }
                    if !m.visibility.is_empty() {
                        mo.insert("visibility".to_owned(), json!(m.visibility));
                    }
                    if m.access != AccessLevel::Unspecified {
                        mo.insert("access".to_owned(), json!(access_str(m.access)));
                    }
                    if m.client_streaming {
                        mo.insert("client_streaming".to_owned(), json!(true));
                    }
                    if m.server_streaming {
                        mo.insert("server_streaming".to_owned(), json!(true));
                    }
                    if !m.tags.is_empty() {
                        mo.insert("tags".to_owned(), json!(m.tags));
                    }
                    if !m.doc.is_empty() {
                        mo.insert("doc".to_owned(), json!(m.doc));
                    }
                    Value::Object(mo)
                })
                .collect();
            so.insert("methods".to_owned(), Value::Array(methods));
            if !svc.doc.is_empty() {
                so.insert("doc".to_owned(), json!(svc.doc));
            }
            Value::Object(so)
        })
        .collect();

    json!({
        "format": SCHEMA_FORMAT,
        "package": schema.package,
        "types": types,
        "services": services,
    })
}

fn parse_doc_map(val: Option<&Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(map) = val.and_then(Value::as_object) {
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_owned());
            }
        }
    }
    out
}

/// True when `value` is a JSON [`Schema`] document produced by [`schema_to_json`].
pub fn is_schema_json(value: &Value) -> bool {
    value.get("format").and_then(Value::as_str) == Some(SCHEMA_FORMAT)
        && value.get("services").and_then(Value::as_array).is_some()
}

/// Parse a JSON [`Schema`] document produced by [`schema_to_json`].
pub fn schema_from_json(value: &Value) -> Result<Schema> {
    let obj = value
        .as_object()
        .ok_or_else(|| anyhow!("schema JSON must be an object"))?;
    if obj.get("format").and_then(Value::as_str) != Some(SCHEMA_FORMAT) {
        bail!("expected schema JSON format {SCHEMA_FORMAT:?}");
    }
    let package = obj
        .get("package")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let mut types = Vec::new();
    if let Some(arr) = obj.get("types").and_then(Value::as_array) {
        for item in arr {
            let to = item
                .as_object()
                .ok_or_else(|| anyhow!("type entry must be an object"))?;
            let name = to
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let kind = parse_type_kind(to.get("kind").and_then(Value::as_str).unwrap_or("tagged"))?;
            let mut fields = Vec::new();
            if let Some(farr) = to.get("fields").and_then(Value::as_array) {
                for fitem in farr {
                    let fo = fitem
                        .as_object()
                        .ok_or_else(|| anyhow!("field entry must be an object"))?;
                    let ui = fo.get("ui").and_then(Value::as_object).map(|u| FieldUi {
                        format: u
                            .get("format")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        unit: u
                            .get("unit")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        label: u
                            .get("label")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                    });
                    fields.push(FieldDef {
                        tag: fo.get("tag").and_then(Value::as_u64).unwrap_or(0) as u32,
                        name: fo
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        ftype: parse_field_type(
                            fo.get("ftype").and_then(Value::as_str).unwrap_or("bool"),
                        )?,
                        container: parse_container(
                            fo.get("container")
                                .and_then(Value::as_str)
                                .unwrap_or("scalar"),
                        )?,
                        key_type: parse_field_type(
                            fo.get("key_type")
                                .and_then(Value::as_str)
                                .unwrap_or("string"),
                        )?,
                        target: fo.get("target").and_then(Value::as_u64).map(|v| v as u32),
                        oneof_idx: fo
                            .get("oneof_idx")
                            .and_then(Value::as_u64)
                            .map(|v| v as u32),
                        flags: FieldFlags(
                            fo.get("flags").and_then(Value::as_u64).unwrap_or(0) as u32
                        ),
                        exact_bytes: fo
                            .get("exact_bytes")
                            .and_then(Value::as_u64)
                            .unwrap_or(0) as u32,
                        max_bytes: fo.get("max_bytes").and_then(Value::as_u64).unwrap_or(0) as u32,
                        max_items: fo.get("max_items").and_then(Value::as_u64).unwrap_or(0) as u32,
                        c_type: CType::from_name(
                            fo.get("c_type").and_then(Value::as_str).unwrap_or(""),
                        )
                        .map_err(|_| anyhow!("invalid c_type"))?,
                        cbor_tag: fo.get("cbor_tag").and_then(Value::as_u64).unwrap_or(0) as u32,
                        json_name: fo
                            .get("json_name")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        ui,
                        doc: parse_doc_map(fo.get("doc")),
                    });
                }
            }
            let mut values = Vec::new();
            if let Some(varr) = to.get("values").and_then(Value::as_array) {
                for vitem in varr {
                    let vo = vitem
                        .as_object()
                        .ok_or_else(|| anyhow!("enum value must be an object"))?;
                    values.push(EnumVal {
                        id: vo.get("id").and_then(Value::as_i64).unwrap_or(0) as i32,
                        name: vo
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        label: vo
                            .get("label")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        doc: parse_doc_map(vo.get("doc")),
                    });
                }
            }
            let oneofs = to
                .get("oneofs")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            types.push(TypeDef {
                name,
                kind,
                fields,
                values,
                oneofs,
                allow_alias: to
                    .get("allow_alias")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                id: to.get("id").and_then(Value::as_u64).map(|v| v as u32),
                doc: parse_doc_map(to.get("doc")),
            });
        }
    }
    let mut services = Vec::new();
    if let Some(sarr) = obj.get("services").and_then(Value::as_array) {
        for sitem in sarr {
            let so = sitem
                .as_object()
                .ok_or_else(|| anyhow!("service entry must be an object"))?;
            let mut methods = Vec::new();
            if let Some(marr) = so.get("methods").and_then(Value::as_array) {
                for mitem in marr {
                    let mo = mitem
                        .as_object()
                        .ok_or_else(|| anyhow!("method entry must be an object"))?;
                    let str_vec = |key: &str| -> Vec<String> {
                        mo.get(key)
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default()
                    };
                    methods.push(MethodDef {
                        name: mo
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        id: mo.get("id").and_then(Value::as_u64).unwrap_or(0) as u32,
                        request_type: mo
                            .get("request_type")
                            .and_then(Value::as_u64)
                            .map(|v| v as u32),
                        response_type: mo
                            .get("response_type")
                            .and_then(Value::as_u64)
                            .map(|v| v as u32),
                        visibility: str_vec("visibility"),
                        access: parse_access(
                            mo.get("access").and_then(Value::as_str).unwrap_or(""),
                        )?,
                        client_streaming: mo
                            .get("client_streaming")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        server_streaming: mo
                            .get("server_streaming")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        tags: str_vec("tags"),
                        doc: parse_doc_map(mo.get("doc")),
                    });
                }
            }
            services.push(ServiceDef {
                name: so
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                id: so.get("id").and_then(Value::as_u64).map(|v| v as u32),
                version: so.get("version").and_then(Value::as_u64).unwrap_or(1) as u32,
                methods,
                doc: parse_doc_map(so.get("doc")),
            });
        }
    }
    Ok(Schema {
        package,
        types,
        services,
    })
}

/// Convert a legacy `tools.json` array into a canonical FVal 1.0 [`Schema`].
pub fn schema_from_tools_json(default_component: &str, tools: &[Value]) -> Schema {
    let mut types: Vec<TypeDef> = Vec::new();
    let mut svc_indices: BTreeMap<(String, Option<u32>), usize> = BTreeMap::new();
    let mut services: Vec<ServiceDef> = Vec::new();

    for (tool_ord, tool) in tools.iter().enumerate() {
        let Some(full_name) = tool.get("name").and_then(Value::as_str) else {
            continue;
        };
        let (comp_name, meth_name) = full_name
            .split_once('.')
            .unwrap_or((default_component, full_name));
        let wire = tool.get("x-mesh-wire");
        let comp_id = tool
            .get("x-component-index")
            .or_else(|| wire.and_then(|w| w.get("component")))
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v > 0);
        let meth_id = tool
            .get("x-method-index")
            .or_else(|| wire.and_then(|w| w.get("method")))
            .or_else(|| wire.and_then(|w| w.get("method_id")))
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v > 0)
            .unwrap_or((tool_ord + 1) as u32);

        let svc_key = (comp_name.to_owned(), comp_id);
        let svc_idx = match svc_indices.get(&svc_key).copied() {
            Some(i) => i,
            None => {
                let idx = services.len();
                svc_indices.insert(svc_key, idx);
                services.push(ServiceDef {
                    name: comp_name.to_owned(),
                    id: comp_id,
                    version: 1,
                    methods: Vec::new(),
                    doc: BTreeMap::new(),
                });
                idx
            }
        };

        let req_type = tool
            .get("inputSchema")
            .and_then(|s| s.get("properties"))
            .and_then(Value::as_object)
            .filter(|p| !p.is_empty())
            .map(|props| {
                let req_set: Vec<&str> = tool
                    .pointer("/inputSchema/required")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let name = format!("{comp_name}_{meth_name}_request");
                build_type_from_properties(&mut types, name, props, &req_set)
            });

        let resp_type = tool
            .get("outputSchema")
            .and_then(|s| s.get("properties"))
            .and_then(Value::as_object)
            .filter(|p| !p.is_empty())
            .map(|props| {
                let name = format!("{comp_name}_{meth_name}_response");
                build_type_from_properties(&mut types, name, props, &[])
            });

        let mut doc = BTreeMap::new();
        if let Some(d) = tool.get("description").and_then(Value::as_str)
            && !d.is_empty()
        {
            doc.insert("summary".to_owned(), d.to_owned());
        }
        if tool.get("x-mcp").and_then(Value::as_bool) == Some(true) {
            let mcp_d = tool
                .get("x-mcp-description")
                .or_else(|| tool.get("description"))
                .and_then(Value::as_str)
                .unwrap_or(full_name);
            doc.insert("mcp".to_owned(), mcp_d.to_owned());
        }

        services[svc_idx].methods.push(MethodDef {
            name: meth_name.to_owned(),
            id: meth_id,
            request_type: req_type,
            response_type: resp_type,
            visibility: Vec::new(),
            access: AccessLevel::Unspecified,
            client_streaming: false,
            server_streaming: false,
            tags: Vec::new(),
            doc,
        });
    }

    Schema {
        package: default_component.to_owned(),
        types,
        services,
    }
}

fn build_type_from_properties(
    types: &mut Vec<TypeDef>,
    type_name: String,
    props: &Map<String, Value>,
    required: &[&str],
) -> u32 {
    let mut fields = Vec::new();
    let mut next_tag = 1u32;
    for (fname, fval) in props {
        let tag = fval
            .get("x-protobuf-index")
            .or_else(|| fval.pointer("/x-mesh-cbor/id"))
            .or_else(|| fval.pointer("/x-mesh-wire/tag"))
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v > 0)
            .unwrap_or_else(|| {
                let t = next_tag;
                next_tag += 1;
                t
            });
        next_tag = next_tag.max(tag + 1);

        let fval_ty = fval
            .get("x-fval-type")
            .or_else(|| fval.get("x-mesh-cbor-type"))
            .or_else(|| fval.get("x-dmesh-kind"))
            .and_then(Value::as_str);
        let enum_map = fval
            .get("x-enum-values")
            .or_else(|| fval.get("x-mesh-values"))
            .or_else(|| fval.get("x-dmesh-values"))
            .and_then(Value::as_object);

        let json_ty = fval.get("type").and_then(Value::as_str);
        let mut container = ContainerKind::Scalar;
        let mut key_type = FieldType::String;
        let mut target = None;
        let mut ui = FieldUi::default();

        let elem_val = if json_ty == Some("array") {
            container = ContainerKind::List;
            fval.get("items").unwrap_or(fval)
        } else if fval.get("x-map-key").is_some()
            || (fval.get("properties").is_none()
                && fval.get("additionalProperties").is_some_and(Value::is_object))
        {
            container = ContainerKind::Map;
            if matches!(
                fval.get("x-map-key").and_then(Value::as_str),
                Some("int" | "i32" | "i64" | "u32" | "u64")
            ) {
                key_type = FieldType::Int64;
            }
            fval.get("additionalProperties").unwrap_or(fval)
        } else {
            fval
        };

        let elem_enum = enum_map.or_else(|| {
            elem_val
                .get("x-enum-values")
                .or_else(|| elem_val.get("x-mesh-values"))
                .or_else(|| elem_val.get("x-dmesh-values"))
                .and_then(Value::as_object)
        });
        let ftype = if let Some(em) = elem_enum {
            let enum_idx = types.len() as u32;
            let mut vals: Vec<EnumVal> = em
                .iter()
                .filter_map(|(k, v)| {
                    v.as_i64().map(|n| EnumVal {
                        id: n as i32,
                        name: k.clone(),
                        label: String::new(),
                        doc: BTreeMap::new(),
                    })
                })
                .collect();
            vals.sort_by_key(|v| v.id);
            types.push(TypeDef {
                name: format!("{type_name}_{fname}_enum"),
                kind: TypeKind::Enum,
                values: vals,
                ..TypeDef::default()
            });
            target = Some(enum_idx);
            FieldType::Enum
        } else if let Some(nested_props) = elem_val.get("properties").and_then(Value::as_object) {
            let nested_idx = build_type_from_properties(
                types,
                format!("{type_name}_{fname}"),
                nested_props,
                &[],
            );
            target = Some(nested_idx);
            FieldType::Tagged
        } else if matches!(fval_ty, Some("hex" | "bytes" | "mac")) {
            if let Some(fmt) = fval_ty
                && fmt != "bytes"
            {
                ui.format = fmt.to_owned();
            }
            FieldType::Bytes
        } else {
            match elem_val.get("type").and_then(Value::as_str) {
                Some("boolean") => FieldType::Bool,
                Some("integer") => FieldType::Int64,
                Some("number") => FieldType::F64,
                Some("string") => FieldType::String,
                _ => FieldType::Any,
            }
        };

        if let Some(fmt) = fval.get("format").and_then(Value::as_str)
            && ui.format.is_empty()
        {
            ui.format = fmt.to_owned();
        }
        if let Some(unit) = fval.get("x-unit").and_then(Value::as_str) {
            ui.unit = unit.to_owned();
        }
        if let Some(label) = fval.get("x-label").and_then(Value::as_str) {
            ui.label = label.to_owned();
        }
        let mut flags = FieldFlags::NONE;
        if required.contains(&fname.as_str()) {
            flags = flags.with(FieldFlags::REQUIRED);
        }
        let mut doc = BTreeMap::new();
        if let Some(d) = fval.get("description").and_then(Value::as_str)
            && !d.is_empty()
        {
            doc.insert("summary".to_owned(), d.to_owned());
        }
        fields.push(FieldDef {
            tag,
            name: fname.clone(),
            ftype,
            container,
            key_type,
            target,
            flags,
            ui: (!ui.is_empty()).then_some(ui),
            doc,
            ..FieldDef::default()
        });
    }
    fields.sort_by_key(|f| f.tag);
    let idx = types.len() as u32;
    types.push(TypeDef {
        name: type_name,
        kind: TypeKind::Tagged,
        fields,
        ..TypeDef::default()
    });
    idx
}
