use mesh::api_schema::{encode_schema_bytes, schema_from_tools_json};
use mesh::catalog::{CatalogResolver, import_bytes_to_cache};
use mesh::tagged::{NameOrTag, TaggedSchema};
use serde_json::json;

#[test]
fn raw_proto_and_descriptor_set_require_fval_gen_at_runtime() {
    let temp = tempfile::tempdir().unwrap();
    let cache = temp.path().join("cache");
    let err_pb = import_bytes_to_cache("meshsync", "1", "pb", b"dummy", &[], &cache, false)
        .unwrap_err()
        .to_string();
    assert!(err_pb.contains("fval-gen"), "err={err_pb}");
    let err_proto = import_bytes_to_cache("meshsync", "1", "proto", b"syntax = \"proto3\";", &[], &cache, false)
        .unwrap_err()
        .to_string();
    assert!(err_proto.contains("fval-gen"), "err={err_proto}");
}

#[test]
fn schema_fval_in_cache_dir_takes_precedence_and_round_trips_with_tagged_schema() {
    let tools = json!([
        {
            "name": "demo.echo",
            "x-component-index": 7,
            "x-method-index": 2,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "msg": {"type": "string", "x-protobuf-index": 1},
                    "code": {"type": "integer", "x-protobuf-index": 2}
                },
                "required": ["msg"]
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "ok": {"type": "boolean", "x-protobuf-index": 1}
                }
            }
        }
    ]);
    let doc = schema_from_tools_json("demo", tools.as_array().unwrap());
    let fval_bytes = encode_schema_bytes(&doc).unwrap();

    // Conflicting api.cbor in the same directory MUST lose to schema.fval.
    let stale_tools = json!([
        {
            "name": "demo.stale",
            "x-component-index": 7,
            "x-method-index": 99,
            "inputSchema": {"type": "object", "properties": {}},
            "outputSchema": {"type": "object", "properties": {}}
        }
    ]);
    let stale_cbor = encode_schema_bytes(&schema_from_tools_json(
        "demo",
        stale_tools.as_array().unwrap(),
    ))
    .unwrap();

    let temp = tempfile::tempdir().unwrap();
    let ver_dir = temp.path().join("demo").join("1");
    std::fs::create_dir_all(&ver_dir).unwrap();
    std::fs::write(ver_dir.join("api.cbor"), &stale_cbor).unwrap();
    std::fs::write(ver_dir.join("schema.fval"), &fval_bytes).unwrap();

    let resolver = CatalogResolver::default();
    let resolved = resolver
        .resolve_in(&[temp.path().to_path_buf()], "demo", Some("1"))
        .unwrap()
        .unwrap();
    assert!(resolved.schema.is_some());
    assert!(resolved.catalog.method("demo.stale").is_none());
    let rec = resolved
        .catalog
        .record_from_value("demo.echo", &json!({"msg": "hi", "code": 42}))
        .unwrap();
    assert_eq!(rec.env.get(&NameOrTag::Tag(1)), Some(&json!("hi")));
    assert_eq!(rec.env.get(&NameOrTag::Tag(2)), Some(&json!(42)));
    let _ = TaggedSchema::from_schema(&doc);
}
