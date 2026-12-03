//! `api.json`: the full-fidelity, generated form of an API, from which the other forms are derived
//! (`tools.json` for MCP and LLM clients, the schema, the manifest, the Markdown). It carries what
//! `tools.json` leaves out: prose, field descriptions, enums, named records, and the native layout
//! of the types and functions a native host implements (`x-c`). It is never edited.

use std::collections::BTreeSet;

use anyhow::{Result, bail};
use serde_json::{Map, Value, json};

use crate::document::DocIndex;
use crate::rustdoc::{Kind, RustCatalog, Struct, c_name};
use crate::{ApiField, ApiMethod, ApiShape};

pub const FORMAT: &str = "mesh-api/1";

/// The native C prefix cbindgen puts before a Rust type name.
const C_PREFIX: &str = "xip_";

pub fn api_json(
    methods: &[ApiMethod],
    docs: &DocIndex,
    rust: Option<&RustCatalog>,
) -> Result<Value> {
    let enums: BTreeSet<&str> = docs.enums.iter().map(|e| e.name.as_str()).collect();
    let mut problems = Vec::new();

    let mut components = Vec::new();
    let mut seen = BTreeSet::new();
    for method in methods {
        if seen.insert(method.component.clone()) {
            let mut c = Map::new();
            c.insert("name".into(), json!(method.component));
            if let Some(index) = method.component_index {
                c.insert("index".into(), json!(index));
            }
            if let Some(doc) = docs
                .component_docs
                .get(&method.component)
                .filter(|d| !d.is_empty())
            {
                c.insert("doc".into(), json!(doc));
            }
            components.push(Value::Object(c));
        }
    }

    // named records, in order of first use
    let mut records: Vec<(String, &ApiShape)> = Vec::new();
    for method in methods {
        for (names, shape) in [
            (&docs.request_types, &method.request),
            (&docs.response_types, &method.response),
        ] {
            if let Some(name) = names.get(&method.id) {
                if !records.iter().any(|(n, _)| n == name) {
                    records.push((name.clone(), shape));
                }
            }
        }
    }
    let mut types = Vec::new();
    for (name, shape) in &records {
        let mut t = Map::new();
        t.insert("kind".into(), json!("record"));
        t.insert("name".into(), json!(name));
        if let Some(doc) = docs.record_docs.get(name).filter(|d| !d.is_empty()) {
            t.insert("doc".into(), json!(doc));
        }
        let owner = format!("type:{name}");
        let native = match docs.c_types.get(name) {
            Some(rust_name) => {
                let Some(catalog) = rust else {
                    bail!(
                        "{name} names the native type {rust_name}, but no rustdoc JSON was given"
                    );
                };
                let Some(native) = catalog.structs.get(rust_name) else {
                    let why = catalog
                        .skipped
                        .get(rust_name)
                        .map(|w| format!(" ({w})"))
                        .unwrap_or_default();
                    bail!("{name}: native type {rust_name} is not in the rustdoc JSON{why}");
                };
                Some(native)
            }
            None => None,
        };
        t.insert(
            "fields".into(),
            fields_json(
                &shape.fields,
                docs.descriptions.get(&owner),
                native,
                &enums,
                name,
                &mut problems,
            ),
        );
        if let Some(native) = native {
            let mut x = json!({
                "rust": native.name,
                "c": c_name(&native.name, C_PREFIX),
                "size": native.size,
                "align": native.align,
            });
            // a leading `size` member (the caller sets sizeof, so the struct can grow)
            if let Some(first) = native
                .fields
                .first()
                .filter(|f| f.name == "size" && f.offset == 0 && f.size == 4)
            {
                x["size_field"] = json!({"offset": first.offset, "size": first.size});
            }
            t.insert("x-c".into(), x);
        }
        types.push(Value::Object(t));
    }
    for method in methods {
        for row in &method.row_types {
            let owner = format!("row:{}", row.name);
            let fields = fields_json(
                &row.fields,
                docs.descriptions.get(&owner),
                None,
                &enums,
                &row.name,
                &mut problems,
            );
            types.push(json!({
                "kind": "row",
                "name": row.name,
                "fields": fields,
            }));
        }
    }
    for e in &docs.enums {
        let mut t = Map::new();
        t.insert("kind".into(), json!("enum"));
        t.insert("name".into(), json!(e.name));
        if !e.doc.is_empty() {
            t.insert("doc".into(), json!(e.doc));
        }
        t.insert(
            "values".into(),
            Value::Array(
                e.values
                    .iter()
                    .map(|v| {
                        let mut o = Map::new();
                        o.insert("value".into(), json!(v.value));
                        o.insert("name".into(), json!(v.name));
                        if !v.description.is_empty() {
                            o.insert("description".into(), json!(v.description));
                        }
                        Value::Object(o)
                    })
                    .collect(),
            ),
        );
        types.push(Value::Object(t));
    }

    let mut out_methods = Vec::new();
    for method in methods {
        let mut m = Map::new();
        m.insert("name".into(), json!(method.id));
        m.insert("component".into(), json!(method.component));
        m.insert("method".into(), json!(method.method));
        if let Some(index) = method.method_index {
            m.insert("index".into(), json!(index));
        }
        m.insert("summary".into(), json!(method.summary));
        if let Some(doc) = docs.method_docs.get(&method.id).filter(|d| !d.is_empty()) {
            m.insert("doc".into(), json!(doc));
        }
        m.insert("visibility".into(), json!(method.visibility));
        for (key, value) in [
            ("ui", &method.ui_visibility),
            ("execution", &method.execution),
            ("recommended_timeout", &method.recommended_timeout),
            ("access", &method.access),
            ("tier", &method.tier),
        ] {
            if let Some(value) = value {
                m.insert(key.into(), json!(value));
            }
        }
        if !method.errors.is_empty() {
            let errs: Vec<Value> = method
                .errors
                .iter()
                .map(|e| json!({"name": e.name, "description": e.description}))
                .collect();
            m.insert("errors".into(), Value::Array(errs));
        }
        for (key, names, shape) in [
            ("request", &docs.request_types, &method.request),
            ("response", &docs.response_types, &method.response),
        ] {
            let mut s = Map::new();
            if let Some(name) = names.get(&method.id) {
                s.insert("type".into(), json!(name));
            } else {
                let owner = format!("{}#{key}", method.id);
                let fields = fields_json(
                    &shape.fields,
                    docs.descriptions.get(&owner),
                    None,
                    &enums,
                    &owner,
                    &mut problems,
                );
                s.insert("fields".into(), fields);
            }
            if let Some(max) = &shape.max_encoded_size {
                s.insert("max_encoded_size".into(), json!(max));
            }
            m.insert(key.into(), Value::Object(s));
        }
        if let Some(spec) = docs.c_functions.get(&method.id) {
            let Some(catalog) = rust else {
                bail!(
                    "{} names the native function {spec}, but no rustdoc JSON was given",
                    method.id
                );
            };
            match function_json(method, spec, docs, catalog) {
                Ok(v) => {
                    m.insert("x-c".into(), v);
                }
                Err(e) => problems.push(format!("{}: {e}", method.id)),
            }
        }
        out_methods.push(Value::Object(m));
    }
    if !problems.is_empty() {
        bail!(
            "the API and its native layout disagree:\n  {}",
            problems.join("\n  ")
        );
    }
    Ok(json!({
        "format": FORMAT,
        "components": components,
        "types": types,
        "methods": out_methods,
    }))
}

/// Encode the generated API catalog as canonical integer-tagged `mesh-api/2` CBOR (`api.cbor`).
///
/// `api_json()` continues emitting `mesh-api/1` JSON for downstream JSON consumers; this binary
/// encoder transforms that JSON into canonical integer-keyed `mesh-api/2` CBOR matching
/// `crates/mesh-api/SCHEMA.API.md` (with `x-*` hints consolidated into tag `15` `options`).
pub fn api_cbor(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    let Some(obj) = value.as_object().filter(|o| o.get("methods").is_some()) else {
        write_cbor_value(&mut out, value);
        return out;
    };
    write_v2_schema_doc(&mut out, obj);
    out
}

fn write_text(out: &mut Vec<u8>, s: &str) {
    cbor_head_u64(out, 3, s.len() as u64);
    out.extend(s.as_bytes());
}

fn write_bool(out: &mut Vec<u8>, b: bool) {
    out.push(if b { 0xf5 } else { 0xf4 });
}

fn write_i64(out: &mut Vec<u8>, i: i64) {
    if i >= 0 {
        cbor_head_u64(out, 0, i as u64);
    } else {
        cbor_head_u64(out, 1, (!i) as u64);
    }
}

fn write_tagged_map(out: &mut Vec<u8>, entries: Vec<(u64, Vec<u8>)>) {
    cbor_head_u64(out, 5, entries.len() as u64);
    for (tag, encoded_val) in entries {
        cbor_head_u64(out, 0, tag);
        out.extend(encoded_val);
    }
}

fn cbor_bytes(f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut buf = Vec::new();
    f(&mut buf);
    buf
}

fn collect_options(obj: &Map<String, Value>, mappings: &[(&str, &str)]) -> Map<String, Value> {
    let mut opts = obj
        .get("options")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    for &(src, dst) in mappings {
        if let Some(v) = obj.get(src)
            && !v.is_null()
        {
            opts.entry(dst.to_owned()).or_insert_with(|| v.clone());
        }
    }
    for (k, v) in obj {
        if let Some(stripped) = k.strip_prefix("x-")
            && !v.is_null()
            && !mappings.iter().any(|&(src, _)| src == k)
        {
            opts.entry(stripped.to_owned()).or_insert_with(|| v.clone());
        }
    }
    opts
}

fn write_v2_schema_doc(out: &mut Vec<u8>, obj: &Map<String, Value>) {
    let mut entries: Vec<(u64, Vec<u8>)> = Vec::new();
    entries.push((1, cbor_bytes(|b| write_text(b, "mesh-api/2"))));
    if let Some(pkg) = obj
        .get("package")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        entries.push((2, cbor_bytes(|b| write_text(b, pkg))));
    }
    if let Some(ver) = obj
        .get("version")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        entries.push((3, cbor_bytes(|b| write_text(b, ver))));
    }
    if let Some(imports) = obj.get("imports").and_then(Value::as_array) {
        let strs: Vec<&str> = imports.iter().filter_map(Value::as_str).collect();
        if !strs.is_empty() {
            entries.push((
                4,
                cbor_bytes(|b| {
                    cbor_head_u64(b, 4, strs.len() as u64);
                    for s in strs {
                        write_text(b, s);
                    }
                }),
            ));
        }
    }

    let components: Vec<&Map<String, Value>> = obj
        .get("components")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_object).collect())
        .unwrap_or_default();
    entries.push((
        5,
        cbor_bytes(|b| {
            cbor_head_u64(b, 4, components.len() as u64);
            for comp in components {
                write_v2_component(b, comp);
            }
        }),
    ));

    let types: Vec<&Map<String, Value>> = obj
        .get("types")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_object).collect())
        .unwrap_or_default();
    entries.push((
        6,
        cbor_bytes(|b| {
            cbor_head_u64(b, 4, types.len() as u64);
            for ty in types {
                write_v2_typedef(b, ty);
            }
        }),
    ));

    let methods: Vec<&Map<String, Value>> = obj
        .get("methods")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_object).collect())
        .unwrap_or_default();
    entries.push((
        7,
        cbor_bytes(|b| {
            cbor_head_u64(b, 4, methods.len() as u64);
            for method in methods {
                write_v2_method(b, method);
            }
        }),
    ));

    let opts = collect_options(obj, &[]);
    if !opts.is_empty() {
        entries.push((15, cbor_bytes(|b| write_cbor_value(b, &Value::Object(opts)))));
    }
    write_tagged_map(out, entries);
}

fn write_v2_component(out: &mut Vec<u8>, obj: &Map<String, Value>) {
    let mut entries = Vec::new();
    let name = obj.get("name").and_then(Value::as_str).unwrap_or_default();
    entries.push((1, cbor_bytes(|b| write_text(b, name))));
    if let Some(idx) = obj.get("index").and_then(Value::as_u64) {
        entries.push((2, cbor_bytes(|b| cbor_head_u64(b, 0, idx))));
    }
    if let Some(doc) = obj
        .get("doc")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        entries.push((3, cbor_bytes(|b| write_text(b, doc))));
    }
    if obj.get("deprecated").and_then(Value::as_bool) == Some(true) {
        entries.push((4, cbor_bytes(|b| write_bool(b, true))));
    }
    let opts = collect_options(obj, &[("x-c", "c")]);
    if !opts.is_empty() {
        entries.push((15, cbor_bytes(|b| write_cbor_value(b, &Value::Object(opts)))));
    }
    write_tagged_map(out, entries);
}

fn write_v2_typedef(out: &mut Vec<u8>, obj: &Map<String, Value>) {
    let mut entries = Vec::new();
    let kind_str = obj.get("kind").and_then(Value::as_str).unwrap_or("record");
    let kind_id = match kind_str {
        "row" => 2u64,
        "enum" => 3u64,
        _ => 1u64,
    };
    entries.push((1, cbor_bytes(|b| cbor_head_u64(b, 0, kind_id))));
    let name = obj.get("name").and_then(Value::as_str).unwrap_or_default();
    entries.push((2, cbor_bytes(|b| write_text(b, name))));
    if let Some(doc) = obj
        .get("doc")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        entries.push((3, cbor_bytes(|b| write_text(b, doc))));
    }
    if let Some(fields) = obj.get("fields").and_then(Value::as_array)
        && (!fields.is_empty() || kind_id != 3)
    {
        let items: Vec<&Map<String, Value>> = fields.iter().filter_map(Value::as_object).collect();
        entries.push((
            4,
            cbor_bytes(|b| {
                cbor_head_u64(b, 4, items.len() as u64);
                for f in items {
                    write_v2_field(b, f);
                }
            }),
        ));
    }
    if let Some(values) = obj.get("values").and_then(Value::as_array)
        && (!values.is_empty() || kind_id == 3)
    {
        let items: Vec<&Map<String, Value>> = values.iter().filter_map(Value::as_object).collect();
        entries.push((
            5,
            cbor_bytes(|b| {
                cbor_head_u64(b, 4, items.len() as u64);
                for ev in items {
                    write_v2_enum_value(b, ev);
                }
            }),
        ));
    }
    if obj.get("deprecated").and_then(Value::as_bool) == Some(true) {
        entries.push((8, cbor_bytes(|b| write_bool(b, true))));
    }
    if obj.get("allow_alias").and_then(Value::as_bool) == Some(true) {
        entries.push((9, cbor_bytes(|b| write_bool(b, true))));
    }
    let opts = collect_options(obj, &[("x-c", "c"), ("x-proto", "proto")]);
    if !opts.is_empty() {
        entries.push((15, cbor_bytes(|b| write_cbor_value(b, &Value::Object(opts)))));
    }
    write_tagged_map(out, entries);
}

fn parse_legacy_field_type(
    raw_type: &str,
    explicit_repeated: Option<bool>,
    explicit_map_key: Option<u64>,
) -> (String, bool, Option<u64>) {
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
        let mk = match k.trim() {
            "string" => Some(1u64),
            "int" | "i8" | "i16" | "i32" | "i64" | "u8" | "u16" | "u32" | "u64" | "sint32"
            | "sint64" | "fixed32" | "fixed64" | "sfixed32" | "sfixed64" => Some(2u64),
            _ => None,
        };
        if let Some(mk) = mk {
            let val = v.trim();
            let val = if val.is_empty() { "string" } else { val };
            return (val.to_owned(), false, Some(mk));
        }
    }
    (raw_type.to_owned(), false, None)
}

fn write_v2_field(out: &mut Vec<u8>, obj: &Map<String, Value>) {
    let mut entries = Vec::new();
    let tag = obj.get("tag").and_then(Value::as_u64).unwrap_or(0);
    let name = obj.get("name").and_then(Value::as_str).unwrap_or_default();
    let raw_type = obj.get("type").and_then(Value::as_str).unwrap_or_default();
    let explicit_repeated = obj.get("repeated").and_then(Value::as_bool);
    let explicit_map_key = obj.get("map_key").and_then(|v| match v {
        Value::String(s) => match s.as_str() {
            "string" => Some(1u64),
            "int" => Some(2u64),
            _ => None,
        },
        Value::Number(n) => n.as_u64(),
        _ => None,
    });
    let (field_type, repeated, map_key) =
        parse_legacy_field_type(raw_type, explicit_repeated, explicit_map_key);

    entries.push((1, cbor_bytes(|b| cbor_head_u64(b, 0, tag))));
    entries.push((2, cbor_bytes(|b| write_text(b, name))));
    entries.push((3, cbor_bytes(|b| write_text(b, &field_type))));
    if repeated {
        entries.push((4, cbor_bytes(|b| write_bool(b, true))));
    }
    if let Some(mk) = map_key {
        entries.push((5, cbor_bytes(|b| cbor_head_u64(b, 0, mk))));
    }
    if obj.get("required").and_then(Value::as_bool) == Some(true) {
        entries.push((6, cbor_bytes(|b| write_bool(b, true))));
    }
    if let Some(def) = obj.get("default")
        && !def.is_null()
    {
        entries.push((7, cbor_bytes(|b| write_cbor_value(b, def))));
    }
    if let Some(oneof) = obj
        .get("oneof")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        entries.push((8, cbor_bytes(|b| write_text(b, oneof))));
    }
    if let Some(desc) = obj
        .get("description")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        entries.push((9, cbor_bytes(|b| write_text(b, desc))));
    }
    if let Some(max) = obj.get("max").and_then(|v| match v {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }) {
        entries.push((10, cbor_bytes(|b| write_text(b, &max))));
    }
    if obj.get("deprecated").and_then(Value::as_bool) == Some(true) {
        entries.push((11, cbor_bytes(|b| write_bool(b, true))));
    }
    let opts = collect_options(
        obj,
        &[
            ("x-c", "c"),
            ("x-proto", "proto"),
            ("cbor_type", "cbor"),
            ("format", "format"),
            ("title", "title"),
        ],
    );
    if !opts.is_empty() {
        entries.push((15, cbor_bytes(|b| write_cbor_value(b, &Value::Object(opts)))));
    }
    write_tagged_map(out, entries);
}

fn write_v2_enum_value(out: &mut Vec<u8>, obj: &Map<String, Value>) {
    let mut entries = Vec::new();
    let value = obj
        .get("value")
        .and_then(|v| v.as_i64().or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok())))
        .unwrap_or(0);
    let name = obj.get("name").and_then(Value::as_str).unwrap_or_default();
    entries.push((1, cbor_bytes(|b| write_i64(b, value))));
    entries.push((2, cbor_bytes(|b| write_text(b, name))));
    if let Some(desc) = obj
        .get("description")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        entries.push((3, cbor_bytes(|b| write_text(b, desc))));
    }
    if obj.get("deprecated").and_then(Value::as_bool) == Some(true) {
        entries.push((4, cbor_bytes(|b| write_bool(b, true))));
    }
    let opts = collect_options(obj, &[]);
    if !opts.is_empty() {
        entries.push((15, cbor_bytes(|b| write_cbor_value(b, &Value::Object(opts)))));
    }
    write_tagged_map(out, entries);
}

fn write_v2_method(out: &mut Vec<u8>, obj: &Map<String, Value>) {
    let mut entries = Vec::new();
    let name = obj.get("name").and_then(Value::as_str).unwrap_or_default();
    let (default_comp, default_meth) = name.split_once('.').unwrap_or(("", name));
    let component = obj
        .get("component")
        .and_then(Value::as_str)
        .unwrap_or(default_comp);
    let method = obj
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or(default_meth);
    let summary = obj
        .get("summary")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let visibility = obj
        .get("visibility")
        .and_then(Value::as_str)
        .unwrap_or("public");

    entries.push((1, cbor_bytes(|b| write_text(b, name))));
    entries.push((2, cbor_bytes(|b| write_text(b, component))));
    entries.push((3, cbor_bytes(|b| write_text(b, method))));
    if let Some(idx) = obj.get("index").and_then(Value::as_u64) {
        entries.push((4, cbor_bytes(|b| cbor_head_u64(b, 0, idx))));
    }
    if let Some(cidx) = obj.get("component_index").and_then(Value::as_u64) {
        entries.push((5, cbor_bytes(|b| cbor_head_u64(b, 0, cidx))));
    }
    entries.push((6, cbor_bytes(|b| write_text(b, summary))));
    if let Some(doc) = obj
        .get("doc")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        entries.push((7, cbor_bytes(|b| write_text(b, doc))));
    }
    entries.push((8, cbor_bytes(|b| write_text(b, visibility))));

    if let Some(req) = obj.get("request").and_then(Value::as_object) {
        entries.push((9, cbor_bytes(|b| write_v2_shape(b, req))));
    } else {
        entries.push((9, cbor_bytes(|b| write_tagged_map(b, Vec::new()))));
    }
    if let Some(resp) = obj.get("response").and_then(Value::as_object) {
        entries.push((10, cbor_bytes(|b| write_v2_shape(b, resp))));
    } else {
        entries.push((10, cbor_bytes(|b| write_tagged_map(b, Vec::new()))));
    }

    if let Some(errors) = obj.get("errors").and_then(Value::as_array) {
        let errs: Vec<&Map<String, Value>> = errors.iter().filter_map(Value::as_object).collect();
        if !errs.is_empty() {
            entries.push((
                11,
                cbor_bytes(|b| {
                    cbor_head_u64(b, 4, errs.len() as u64);
                    for err in errs {
                        let ename = err.get("name").and_then(Value::as_str).unwrap_or_default();
                        let edesc = err
                            .get("description")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        write_tagged_map(
                            b,
                            vec![
                                (1, cbor_bytes(|eb| write_text(eb, ename))),
                                (2, cbor_bytes(|eb| write_text(eb, edesc))),
                            ],
                        );
                    }
                }),
            ));
        }
    }
    if obj.get("deprecated").and_then(Value::as_bool) == Some(true) {
        entries.push((12, cbor_bytes(|b| write_bool(b, true))));
    }
    let opts = collect_options(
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
    );
    if !opts.is_empty() {
        entries.push((15, cbor_bytes(|b| write_cbor_value(b, &Value::Object(opts)))));
    }
    write_tagged_map(out, entries);
}

fn write_v2_shape(out: &mut Vec<u8>, obj: &Map<String, Value>) {
    let mut entries = Vec::new();
    if let Some(t) = obj
        .get("type")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        entries.push((1, cbor_bytes(|b| write_text(b, t))));
    }
    if let Some(fields) = obj.get("fields").and_then(Value::as_array) {
        let items: Vec<&Map<String, Value>> = fields.iter().filter_map(Value::as_object).collect();
        if !items.is_empty() {
            entries.push((
                2,
                cbor_bytes(|b| {
                    cbor_head_u64(b, 4, items.len() as u64);
                    for f in items {
                        write_v2_field(b, f);
                    }
                }),
            ));
        }
    }
    if let Some(max) = obj.get("max_encoded_size").and_then(|v| match v {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }) {
        entries.push((3, cbor_bytes(|b| write_text(b, &max))));
    }
    write_tagged_map(out, entries);
}

fn write_cbor_value(out: &mut Vec<u8>, value: &Value) {
    match value {
        Value::Null => out.push(0xf6),
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Number(num) => {
            if let Some(u) = num.as_u64() {
                cbor_head_u64(out, 0, u);
            } else if let Some(i) = num.as_i64() {
                write_i64(out, i);
            } else if let Some(f) = num.as_f64() {
                out.push(0xfb);
                out.extend(f.to_bits().to_be_bytes());
            } else {
                out.push(0xf6);
            }
        }
        Value::String(text) => {
            cbor_head_u64(out, 3, text.len() as u64);
            out.extend(text.as_bytes());
        }
        Value::Array(items) => {
            cbor_head_u64(out, 4, items.len() as u64);
            for item in items {
                write_cbor_value(out, item);
            }
        }
        Value::Object(entries) => {
            cbor_head_u64(out, 5, entries.len() as u64);
            for (key, val) in entries {
                cbor_head_u64(out, 3, key.len() as u64);
                out.extend(key.as_bytes());
                write_cbor_value(out, val);
            }
        }
    }
}

fn cbor_head_u64(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xff => out.extend([m | 24, n as u8]),
        0x100..=0xffff => out.extend([m | 25, (n >> 8) as u8, n as u8]),
        0x10000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend((n as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend(n.to_be_bytes());
        }
    }
}

fn fields_json(
    fields: &[ApiField],
    descriptions: Option<&std::collections::BTreeMap<String, String>>,
    native: Option<&Struct>,
    enums: &BTreeSet<&str>,
    owner: &str,
    problems: &mut Vec<String>,
) -> Value {
    Value::Array(
        fields
            .iter()
            .map(|f| {
                let mut o = Map::new();
                o.insert("tag".into(), json!(f.index));
                o.insert("name".into(), json!(f.name));
                o.insert("type".into(), json!(f.value_type));
                let mut description = descriptions
                    .and_then(|d| d.get(&f.name))
                    .cloned()
                    .unwrap_or_default();
                if let Some(native) = native {
                    match native.fields.iter().find(|n| n.name == f.name) {
                        None => problems.push(format!(
                            "{owner}.{}: no field of that name in {}",
                            f.name, native.name
                        )),
                        Some(n) => {
                            if let Some(why) = incompatible(&f.value_type, &n.kind, n.size, enums) {
                                problems
                                    .push(format!("{owner}.{}: {} is {why}", f.name, native.name));
                            }
                            if description.is_empty() {
                                description = n.docs.clone();
                            }
                            let mut c = json!({
                                "offset": n.offset,
                                "size": n.size,
                                "kind": n.kind.name(),
                            });
                            let len_name = format!("{}_len", f.name);
                            if let Some(len) = native.fields.iter().find(|l| l.name == len_name) {
                                c["len_field"] = json!({
                                    "name": len.name,
                                    "offset": len.offset,
                                    "size": len.size,
                                });
                            }
                            o.insert("x-c".into(), c);
                        }
                    }
                }
                if !description.is_empty() {
                    o.insert("description".into(), json!(description));
                }
                if f.required {
                    o.insert("required".into(), json!(true));
                }
                if let Some(default) = &f.default {
                    o.insert("default".into(), default.clone());
                }
                if let Some(max) = &f.max {
                    o.insert("max".into(), json!(max));
                }
                Value::Object(o)
            })
            .collect(),
    )
}

/// Why a native field cannot carry an API field of this type, or None.
fn incompatible(api: &str, native: &Kind, size: u32, enums: &BTreeSet<&str>) -> Option<String> {
    let want_bits = match api {
        "bool" | "u8" | "i8" => Some(8),
        "u16" | "i16" => Some(16),
        "u32" | "i32" | "f32" => Some(32),
        "u64" | "i64" | "f64" => Some(64),
        _ => None,
    };
    match (api, native) {
        ("string" | "bytes", Kind::Bytes) => None,
        ("string" | "bytes", _) => Some(format!(
            "{} bytes of {}, not a byte array",
            size,
            native.name()
        )),
        (_, Kind::Int { bits, .. }) if enums.contains(api) => {
            (*bits > 32).then(|| format!("{bits} bits for an enum"))
        }
        (_, Kind::Int { bits, .. }) if want_bits == Some(*bits) => None,
        (_, Kind::Bool) if api == "bool" => None,
        (_, Kind::Int { bits, .. }) => Some(format!("{bits} bits, the API says {api}")),
        _ => Some(format!("{}, the API says {api}", native.name())),
    }
}

/// `component/Table.member`: where the native function is, and how it is called.
fn function_json(
    method: &ApiMethod,
    spec: &str,
    docs: &DocIndex,
    catalog: &RustCatalog,
) -> Result<Value> {
    let (component, rest) = spec
        .split_once('/')
        .unwrap_or((method.component.as_str(), spec));
    let Some((table, member)) = rest.split_once('.') else {
        bail!("`{spec}` is not Table.member");
    };
    let Some(native) = catalog.structs.get(table) else {
        let why = catalog
            .skipped
            .get(table)
            .map(|w| format!(" ({w})"))
            .unwrap_or_default();
        bail!("native table {table} is not in the rustdoc JSON{why}");
    };
    let Some(field) = native.fields.iter().find(|f| f.name == member) else {
        bail!("{table} has no member {member}");
    };
    if field.kind != Kind::Function {
        bail!("{table}.{member} is not a function pointer");
    }
    let mut params = Vec::new();
    for p in &field.params {
        let mut o = json!({"name": p.name, "role": p.role, "type": p.target});
        if p.role == "in" || p.role == "out" {
            // A struct parameter is the request or the response record;
            // a scalar one is a field of the response.
            if let Some(s) = catalog.structs.get(&p.target) {
                let (names, shape) = if p.role == "in" {
                    (&docs.request_types, "request")
                } else {
                    (&docs.response_types, "response")
                };
                let ok = names
                    .get(&method.id)
                    .and_then(|t| docs.c_types.get(t))
                    .is_some_and(|c| *c == s.name);
                if !ok {
                    bail!(
                        "parameter {} is a {} but the {shape} of the method is not that C type",
                        p.name,
                        p.target
                    );
                }
            } else if p.role == "out" && !method.response.fields.iter().any(|f| f.name == p.name) {
                // A scalar output that the response does not carry (the
                // generation of `get`) is not mapped.
                o["mapped"] = json!(false);
            }
            o["kind"] = json!(p.target);
        }
        params.push(o);
    }
    Ok(json!({
        "component": component,
        "table": table,
        "c_table": c_name(table, C_PREFIX),
        "member": member,
        "offset": field.offset,
        "params": params,
    }))
}
