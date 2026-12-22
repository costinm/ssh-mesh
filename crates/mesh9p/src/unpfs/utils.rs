use {
    crate::fcall::*,
    std::{fs::Metadata, os::unix::prelude::*, path::Path},
    tokio::fs,
};

#[macro_export]
macro_rules! INVALID_FID {
    () => {
        io_err!(InvalidInput, "Invalid fid")
    };
}

pub fn create_buffer(size: usize) -> Vec<u8> {
    vec![0; size]
}

pub async fn get_qid<T: AsRef<Path> + ?Sized>(path: &T) -> crate::Result<Qid> {
    Ok(qid_from_attr(&fs::symlink_metadata(path.as_ref()).await?))
}

pub fn qid_from_attr(attr: &Metadata) -> Qid {
    Qid {
        typ: From::from(attr.file_type()),
        // Nonzero so clients treat readdir qids as fresh and skip per-entry
        // revalidation; mtime seconds keep it changing with content edits.
        version: attr.mtime().unsigned_abs() as u32,
        path: attr.ino(),
    }
}

/// Linux `d_type` values (linux/d_type.h) as used by the 9P directory entry
/// type byte. Unknown/unsupported types stay 0 (DT_UNKNOWN).
pub fn d_type_from_attr(attr: &Metadata) -> u8 {
    use nix::libc::{S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK};

    match attr.mode() & S_IFMT as u32 {
        x if x == S_IFDIR as u32 => 4,   // DT_DIR
        x if x == S_IFREG as u32 => 8,   // DT_REG
        x if x == S_IFLNK as u32 => 10,  // DT_LNK
        x if x == S_IFSOCK as u32 => 12, // DT_SOCK
        x if x == S_IFBLK as u32 => 6,   // DT_BLK
        x if x == S_IFCHR as u32 => 2,   // DT_CHR
        x if x == S_IFIFO as u32 => 1,   // DT_FIFO
        _ => 0,
    }
}
