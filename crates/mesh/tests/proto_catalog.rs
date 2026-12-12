use fval_schema::api_schema::SchemaDoc;
use fval_schema::proto_import::schema_doc_from_descriptor_set;
use mesh::catalog::{CatalogResolver, ImportOptions, import_bytes_to_cache, import_path_to_cache};
use mesh::cbor;
use mesh::tagged::{NameOrTag, TaggedRecord, TaggedSchema};
use serde_json::json;

fn pb_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

fn pb_key(out: &mut Vec<u8>, field: u32, wire_type: u8) {
    pb_varint(out, (u64::from(field) << 3) | u64::from(wire_type));
}

fn pb_u64(out: &mut Vec<u8>, field: u32, v: u64) {
    pb_key(out, field, 0);
    pb_varint(out, v);
}

fn pb_i32(out: &mut Vec<u8>, field: u32, v: i32) {
    pb_key(out, field, 0);
    pb_varint(out, (v as i64) as u64);
}

fn pb_bytes(out: &mut Vec<u8>, field: u32, data: &[u8]) {
    pb_key(out, field, 2);
    pb_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn pb_str(out: &mut Vec<u8>, field: u32, s: &str) {
    pb_bytes(out, field, s.as_bytes());
}

fn pb_msg(f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut buf = Vec::new();
    f(&mut buf);
    buf
}

fn build_rich_descriptor_set() -> Vec<u8> {
    let enum_status = pb_msg(|e| {
        pb_str(e, 1, "OpStatus");
        pb_bytes(e, 2, &pb_msg(|v| { pb_str(v, 1, "OP_OK"); pb_i32(v, 2, 0); }));
        pb_bytes(e, 2, &pb_msg(|v| { pb_str(v, 1, "OP_ERR_FAIL"); pb_i32(v, 2, -5); }));
        pb_bytes(e, 2, &pb_msg(|v| { pb_str(v, 1, "OP_ALIAS"); pb_i32(v, 2, -5); }));
        pb_bytes(e, 2, &pb_msg(|v| { pb_str(v, 1, "OP_ERR_TIMEOUT"); pb_i32(v, 2, -12); }));
        pb_bytes(e, 3, &pb_msg(|opts| pb_u64(opts, 2, 1)));
    });

    let nested_inner = pb_msg(|m| {
        pb_str(m, 1, "Inner");
        pb_bytes(m, 2, &pb_msg(|f| {
            pb_str(f, 1, "key"); pb_i32(f, 3, 1); pb_i32(f, 4, 1); pb_i32(f, 5, 12);
        }));
        pb_bytes(m, 2, &pb_msg(|f| {
            pb_str(f, 1, "delta"); pb_i32(f, 3, 2); pb_i32(f, 4, 1); pb_i32(f, 5, 17);
        }));
    });

    let labels_entry = pb_msg(|m| {
        pb_str(m, 1, "LabelsEntry");
        pb_bytes(m, 7, &pb_msg(|opts| pb_u64(opts, 7, 1)));
        pb_bytes(m, 2, &pb_msg(|f| { pb_str(f, 1, "key"); pb_i32(f, 3, 1); pb_i32(f, 4, 1); pb_i32(f, 5, 9); }));
        pb_bytes(m, 2, &pb_msg(|f| {
            pb_str(f, 1, "value"); pb_i32(f, 3, 2); pb_i32(f, 4, 1); pb_i32(f, 5, 11);
            pb_str(f, 6, ".mesh.test.Outer.Inner");
        }));
    });

    let ports_entry = pb_msg(|m| {
        pb_str(m, 1, "PortsEntry");
        pb_bytes(m, 7, &pb_msg(|opts| pb_u64(opts, 7, 1)));
        pb_bytes(m, 2, &pb_msg(|f| { pb_str(f, 1, "key"); pb_i32(f, 3, 1); pb_i32(f, 4, 1); pb_i32(f, 5, 5); }));
        pb_bytes(m, 2, &pb_msg(|f| { pb_str(f, 1, "value"); pb_i32(f, 3, 2); pb_i32(f, 4, 1); pb_i32(f, 5, 13); }));
    });

    let outer_msg = pb_msg(|m| {
        pb_str(m, 1, "Outer");
        pb_bytes(m, 2, &pb_msg(|f| {
            pb_str(f, 1, "status"); pb_i32(f, 3, 1); pb_i32(f, 4, 1); pb_i32(f, 5, 14);
            pb_str(f, 6, ".mesh.test.OpStatus");
        }));
        pb_bytes(m, 2, &pb_msg(|f| {
            pb_str(f, 1, "labels"); pb_i32(f, 3, 2); pb_i32(f, 4, 3); pb_i32(f, 5, 11);
            pb_str(f, 6, ".mesh.test.Outer.LabelsEntry");
        }));
        pb_bytes(m, 2, &pb_msg(|f| {
            pb_str(f, 1, "ports"); pb_i32(f, 3, 3); pb_i32(f, 4, 3); pb_i32(f, 5, 11);
            pb_str(f, 6, ".mesh.test.Outer.PortsEntry");
        }));
        pb_bytes(m, 2, &pb_msg(|f| {
            pb_str(f, 1, "node_id"); pb_i32(f, 3, 4); pb_i32(f, 4, 1); pb_i32(f, 5, 9); pb_i32(f, 9, 0);
        }));
        pb_bytes(m, 3, &nested_inner);
        pb_bytes(m, 3, &labels_entry);
        pb_bytes(m, 3, &ports_entry);
        pb_bytes(m, 8, &pb_msg(|o| pb_str(o, 1, "target")));
    });

    let service = pb_msg(|s| {
        pb_str(s, 1, "MeshSync");
        pb_bytes(s, 2, &pb_msg(|m| {
            pb_str(m, 1, "Push");
            pb_str(m, 2, ".mesh.test.Outer");
            pb_str(m, 3, ".mesh.test.Outer");
        }));
    });

    let file = pb_msg(|f| {
        pb_str(f, 1, "mesh/test/sync.proto");
        pb_str(f, 2, "mesh.test");
        pb_bytes(f, 4, &outer_msg);
        pb_bytes(f, 5, &enum_status);
        pb_bytes(f, 6, &service);
        pb_str(f, 12, "proto3");
    });

    pb_msg(|fds| pb_bytes(fds, 1, &file))
}

#[test]
fn proto_pb_imports_to_cache_and_translates_wire_requests() {
    let pb = build_rich_descriptor_set();
    let temp = tempfile::tempdir().unwrap();
    let cache = temp.path().join("cache");
    let imported =
        import_bytes_to_cache("meshsync", "1", "pb", &pb, &[], &cache, false).unwrap();
    assert!(imported.api_cbor.is_file());

    let resolver = CatalogResolver::default();
    let resolved = resolver
        .resolve_in(&[cache.clone()], "meshsync", Some("1"))
        .unwrap()
        .unwrap();
    assert!(resolved.schema.is_some());

    let req = json!({
        "status": "OP_ERR_FAIL",
        "labels": { "edge": { "key": "hex:01fe", "delta": -7 } },
        "ports": { "443": 8443 },
        "node_id": "node-a"
    });
    let rec = resolved.catalog.record_from_value("MeshSync.Push", &req).unwrap();
    assert_eq!(rec.env.get(&NameOrTag::Tag(1)), Some(&json!(-5)));

    let wire = resolved.catalog.encode_request(&rec).unwrap();
    let decoded = cbor::decode_record(&wire).unwrap();
    assert_eq!(decoded.env.get(&NameOrTag::Tag(1)), Some(&json!(-5)));
    assert_eq!(
        decoded.env.get(&NameOrTag::Tag(2)).unwrap()["edge"]["1"],
        json!("base64:Af4=")
    );
    assert_eq!(decoded.env.get(&NameOrTag::Tag(3)).unwrap()["443"], json!(8443));

    let resp = TaggedRecord {
        id: Some(json!(1)),
        result: Some(json!({ "1": -12, "4": "node-a" })),
        ..Default::default()
    };
    assert_eq!(
        resolved.catalog.to_jsonl_response(&rec, &resp),
        json!({
            "method": "MeshSync.Push",
            "id": 1,
            "result": { "status": "OP_ERR_TIMEOUT", "node_id": "node-a" }
        })
    );

    let pb_file = temp.path().join("sync.pb");
    std::fs::write(&pb_file, &pb).unwrap();
    let file_imported =
        import_path_to_cache(&pb_file, &cache, &ImportOptions::default()).unwrap();
    assert_eq!(file_imported[0].component, "sync");

    let pb_bin_file = temp.path().join("mesh.pb.bin");
    std::fs::write(&pb_bin_file, &pb).unwrap();
    let bin_imported =
        import_path_to_cache(&pb_bin_file, &cache, &ImportOptions::default()).unwrap();
    assert_eq!(bin_imported[0].component, "mesh");
}

#[test]
fn merges_multi_package_descriptor_set_with_consistent_qualified_names() {
    let common_item = pb_msg(|m| {
        pb_str(m, 1, "Item");
        pb_bytes(m, 2, &pb_msg(|f| { pb_str(f, 1, "common_id"); pb_i32(f, 3, 1); pb_i32(f, 4, 1); pb_i32(f, 5, 9); }));
    });
    let common_status = pb_msg(|e| {
        pb_str(e, 1, "Status");
        pb_bytes(e, 2, &pb_msg(|v| { pb_str(v, 1, "OK"); pb_i32(v, 2, 0); }));
        pb_bytes(e, 2, &pb_msg(|v| { pb_str(v, 1, "BAD"); pb_i32(v, 2, -2); }));
    });
    let common_wrapper = pb_msg(|m| {
        pb_str(m, 1, "Wrapper");
        pb_bytes(m, 2, &pb_msg(|f| {
            pb_str(f, 1, "item"); pb_i32(f, 3, 1); pb_i32(f, 4, 1); pb_i32(f, 5, 11);
            pb_str(f, 6, ".acme.common.Item");
        }));
        pb_bytes(m, 2, &pb_msg(|f| {
            pb_str(f, 1, "status"); pb_i32(f, 3, 2); pb_i32(f, 4, 1); pb_i32(f, 5, 14);
            pb_str(f, 6, ".acme.common.Status");
        }));
    });
    let common_file = pb_msg(|f| {
        pb_str(f, 1, "common.proto");
        pb_str(f, 2, "acme.common");
        pb_bytes(f, 4, &common_item);
        pb_bytes(f, 4, &common_wrapper);
        pb_bytes(f, 5, &common_status);
        pb_str(f, 12, "proto3");
    });

    let svc_item = pb_msg(|m| {
        pb_str(m, 1, "Item");
        pb_bytes(m, 2, &pb_msg(|f| { pb_str(f, 1, "svc_code"); pb_i32(f, 3, 1); pb_i32(f, 4, 1); pb_i32(f, 5, 5); }));
    });
    let svc_def = pb_msg(|s| {
        pb_str(s, 1, "Sync");
        pb_bytes(s, 2, &pb_msg(|m| {
            pb_str(m, 1, "Apply");
            pb_str(m, 2, ".acme.common.Wrapper");
            pb_str(m, 3, ".acme.svc.Item");
        }));
    });
    let svc_file = pb_msg(|f| {
        pb_str(f, 1, "svc.proto");
        pb_str(f, 2, "acme.svc");
        pb_str(f, 3, "common.proto");
        pb_bytes(f, 4, &svc_item);
        pb_bytes(f, 6, &svc_def);
        pb_str(f, 12, "proto3");
    });

    let fds = pb_msg(|fds| {
        pb_bytes(fds, 1, &common_file);
        pb_bytes(fds, 1, &svc_file);
    });

    let doc = schema_doc_from_descriptor_set(&fds, None).unwrap();
    let schema = TaggedSchema::from_schema_doc(&doc);
    let apply = schema.method("Sync.Apply").unwrap();
    assert_eq!(apply.fields["item"].tag, 1);
    assert_eq!(apply.fields["item"].nested.as_ref().unwrap()["common_id"].tag, 1);
    assert_eq!(apply.fields["status"].values["BAD"], -2);
    assert_eq!(apply.response_fields["svc_code"].tag, 1);

    let rec = schema
        .record_from_value("Sync.Apply", &json!({"item": {"common_id": "n1"}, "status": "BAD"}))
        .unwrap();
    assert_eq!(rec.env[&NameOrTag::Tag(1)]["1"], json!("n1"));
    assert_eq!(rec.env[&NameOrTag::Tag(2)], json!(-2));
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
    let doc = SchemaDoc::from_tools_json("demo", tools.as_array().unwrap());
    let fval_bytes = doc.encode_fval().unwrap();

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
    let stale_cbor = SchemaDoc::from_tools_json("demo", stale_tools.as_array().unwrap())
        .encode_cbor()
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
    let _ = TaggedSchema::from_schema_doc(&doc);
}
