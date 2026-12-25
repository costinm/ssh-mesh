use std::ffi::OsStr;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;

use cfs_cas::PullOptions;
use cfs_cas::store::{CasStore, ObjectWriteMode, RefBundle};
use cfs_cas::verify::VerifyConfig;
use cfs_mesh::MeshClient;
use composefs::erofs::writer::{
    ErofsOptions, RedirectMode, ValidatedFileSystem, mkfs_erofs_with_options,
};
use composefs::tree::{FileSystem, Inode, LeafContent, RegularFile, Stat};
use fs_verity::{Sha256HashValue, compute_verity_sha256};

fn test_stat(mode: u32) -> Stat {
    let mut s = Stat::uninitialized();
    s.st_mode = mode;
    s
}

fn populate_cas(cas: &Path, ref_name: &str, files: &[(&str, &[u8])]) -> (RefBundle, Vec<([u8; 32], Vec<u8>)>) {
    let store = CasStore::open_or_create(cas).unwrap();
    let mut fs = FileSystem::<Sha256HashValue>::new(test_stat(0o755));
    let mut objs = Vec::new();
    for (name, data) in files {
        let digest: [u8; 32] = compute_verity_sha256(data);
        store
            .write_verified_object_from_reader(
                &digest,
                &mut Cursor::new(data),
                ObjectWriteMode::VerifyDigestOnly,
            )
            .unwrap();
        objs.push((digest, data.to_vec()));
        let fid = fs.push_leaf(
            test_stat(0o644),
            LeafContent::Regular(RegularFile::External(digest.into(), data.len() as u64)),
        );
        fs.root.insert(OsStr::new(name), Inode::leaf(fid));
    }
    let validated = ValidatedFileSystem::new(fs).unwrap();
    let erofs = mkfs_erofs_with_options(&validated, &ErofsOptions::composefs(RedirectMode::Cas))
        .into_vec();
    let digest: [u8; 32] = compute_verity_sha256(&erofs);
    let bundle = RefBundle {
        digest,
        erofs,
        sidecars: Vec::new(),
    };
    store
        .commit_ref_and_sidecars(ref_name, &bundle, ObjectWriteMode::VerifyDigestOnly)
        .unwrap();
    (bundle, objs)
}

#[tokio::test]
async fn fval_duplex_list_pull_and_warm() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    let f1 = vec![0x33u8; 16 * 1024];
    let f2 = (0..128 * 1024).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let (bundle, objs) = populate_cas(src.path(), "appfval.cfs", &[("a.bin", &f1), ("b.bin", &f2)]);

    let (c_io, s_io) = tokio::io::duplex(256 * 1024);
    let srv = tokio::spawn(cfs_mesh::serve_stream(s_io, src.path().to_path_buf()));
    let client = Arc::new(MeshClient::connect_stream(c_io).await.unwrap());

    let refs = client.list_refs().await.unwrap();
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].ref_name, "appfval.cfs");

    let (d2, full2) = &objs[1];
    let h2 = hex::encode(d2);
    let got = client
        .read_all(&["objects", &h2[..2], &h2[2..]])
        .await
        .unwrap();
    assert_eq!(&got, full2);

    let opts = PullOptions {
        cas: dst.path().to_path_buf(),
        image: "appfval.cfs".into(),
        dest_image: None,
        native_dir: None,
        require_verity: false,
        verify_existing: false,
        unverified: true,
        skip_hash: false,
        verify: VerifyConfig::default(),
    };
    let report = Arc::clone(&client).pull(&opts).await.unwrap();
    assert_eq!(report.objects_required, 2);
    assert_eq!(report.objects_transferred, 2);
    assert_eq!(report.erofs_digest, hex::encode(bundle.digest));

    let report2 = Arc::clone(&client).pull(&opts).await.unwrap();
    assert_eq!(report2.objects_transferred, 0);

    drop(client);
    srv.await.unwrap().unwrap();
}

#[tokio::test]
async fn fval_tcp_loopback_multi_read_pull() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    let data = vec![0x7au8; 2 * 1024 * 1024]; // > default msize to exercise offset READ loop
    let (bundle, _) = populate_cas(src.path(), "big.cfs", &[("big.bin", &data)]);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let srv = tokio::spawn(cfs_mesh::serve_tcp_listener(listener, src.path().to_path_buf()));

    let client = cfs_mesh::connect_tcp(&addr).await.unwrap();
    let report = Arc::clone(&client)
        .pull(&PullOptions {
            cas: dst.path().to_path_buf(),
            image: "big.cfs".into(),
            dest_image: None,
            native_dir: None,
            require_verity: false,
            verify_existing: false,
            unverified: true,
            skip_hash: false,
            verify: VerifyConfig::default(),
        })
        .await
        .unwrap();
    assert_eq!(report.objects_transferred, 1);
    assert_eq!(report.bytes_transferred, data.len() as u64);
    assert_eq!(report.erofs_digest, hex::encode(bundle.digest));
    assert!(
        client.pool().data_pool().cached_available() >= 1,
        "expected LazyPool data slots retained for reuse"
    );

    srv.abort();
}

#[test]
fn mesh_pool_reuses_lazy_packet_slots() {
    let pool = cfs_mesh::MeshPool::new(256 * 1024, 4);
    let mut f1 = cfs_mesh::proto::encode_response_with_body_pooled(
        &pool,
        cfs_mesh::proto::METHOD_READ,
        1,
        cfs_mesh::proto::EMPTY_RESULT,
        64 * 1024,
        |dst| {
            dst[..1024].fill(0xab);
            Ok(1024)
        },
    )
    .unwrap();
    assert!(f1.is_pooled());
    let p1 = f1.slot_ptr();
    f1.consume_prefix(4).unwrap();
    drop(f1);
    assert_eq!(pool.data_pool().allocated(), 1);
    assert_eq!(pool.data_pool().cached_available(), 1);

    let f2 = cfs_mesh::proto::encode_response_with_body_pooled(
        &pool,
        cfs_mesh::proto::METHOD_READ,
        2,
        cfs_mesh::proto::EMPTY_RESULT,
        128 * 1024,
        |dst| {
            dst[..2048].fill(0xcd);
            Ok(2048)
        },
    )
    .unwrap();
    assert_eq!(f2.slot_ptr(), p1, "expected LazyPool slot reuse");
    assert_eq!(pool.data_pool().allocated(), 1);
}

#[tokio::test]
async fn fval_exact_multiple_of_msize_pull() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    let exact = vec![0x66u8; 256 * 1024];
    let (bundle, _) = populate_cas(src.path(), "exact.cfs", &[("exact.bin", &exact)]);

    let (c_io, s_io) = tokio::io::duplex(256 * 1024);
    let srv = tokio::spawn(cfs_mesh::serve_stream(s_io, src.path().to_path_buf()));
    let client = Arc::new(MeshClient::connect_stream(c_io).await.unwrap());

    let report = Arc::clone(&client)
        .pull(&PullOptions {
            cas: dst.path().to_path_buf(),
            image: "exact.cfs".into(),
            dest_image: None,
            native_dir: None,
            require_verity: false,
            verify_existing: false,
            unverified: true,
            skip_hash: false,
            verify: VerifyConfig::default(),
        })
        .await
        .unwrap();
    assert_eq!(report.objects_transferred, 1);
    assert_eq!(report.bytes_transferred, exact.len() as u64);
    assert_eq!(report.erofs_digest, hex::encode(bundle.digest));

    drop(client);
    srv.await.unwrap().unwrap();
}
