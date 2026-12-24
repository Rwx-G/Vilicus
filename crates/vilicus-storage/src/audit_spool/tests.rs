//! The file of the audit spool (Story 6.3).

use std::os::unix::fs::MetadataExt as _;

use super::*;
use crate::tests::scratch_dir;

const IDENTITY: AuditSpoolIdentity = AuditSpoolIdentity {
    spool: [7; 16],
    slots: 3,
};

#[test]
fn a_slot_gives_back_what_was_written_in_it() {
    let directory = scratch_dir("spool-slots");
    assert!(AuditSpoolFile::open(&directory).expect("read").is_none());
    let file = AuditSpoolFile::create(&directory, IDENTITY).expect("created");
    let longest = vec![0xab; AUDIT_SPOOL_ENTRY_MAX_LEN];
    file.write(0, 40, b"first").expect("written");
    file.write(2, u64::MAX, &longest).expect("written");
    assert!(file.write(1, 41, &[&longest[..], b"x"].concat()).is_err());
    drop(file);
    let file = AuditSpoolFile::open(&directory)
        .expect("read")
        .expect("there");
    assert_eq!(file.identity().expect("read"), Some(IDENTITY));
    assert_eq!(file.read(0).expect("read"), Some((40, b"first".to_vec())));
    assert_eq!(file.read(1).expect("read"), None, "never written");
    assert_eq!(file.read(2).expect("read"), Some((u64::MAX, longest)));
    assert_eq!(file.read(3).expect("read"), None, "past the end");
    file.write(0, 43, b"over").expect("written");
    assert_eq!(file.read(0).expect("read"), Some((43, b"over".to_vec())));
}

/// The file has all its space from the start, and nobody but the Core reads it.
#[test]
fn the_space_is_taken_as_the_file_is_made() {
    let directory = scratch_dir("spool-space");
    let identity = AuditSpoolIdentity {
        slots: 700,
        ..IDENTITY
    };
    AuditSpoolFile::create(&directory, identity).expect("created");
    let found = fs::metadata(directory.join(AUDIT_SPOOL_FILE_NAME)).expect("metadata");
    assert_eq!(found.len(), 701 * SLOT_LEN as u64);
    assert!(found.blocks() * 512 >= found.len(), "{}", found.blocks());
    assert_eq!(found.mode() & 0o777, 0o600);
}

/// A new file takes the place of the old one, and what a crash left of one being made is discarded.
#[test]
fn a_new_file_replaces_the_old_one() {
    let directory = scratch_dir("spool-replaced");
    let file = AuditSpoolFile::create(&directory, IDENTITY).expect("created");
    file.write(0, 1, b"old").expect("written");
    let staging = directory.join(format!("{AUDIT_SPOOL_FILE_NAME}.create"));
    fs::write(&staging, b"half").expect("written");
    let other = AuditSpoolIdentity {
        spool: [8; 16],
        slots: 2,
    };
    AuditSpoolFile::create(&directory, other).expect("created");
    assert!(!staging.exists());
    let file = AuditSpoolFile::open(&directory)
        .expect("read")
        .expect("there");
    assert_eq!(file.identity().expect("read"), Some(other));
    assert_eq!(file.read(0).expect("read"), None);
}

#[test]
fn a_file_that_is_cut_or_foreign_has_no_identity() {
    let directory = scratch_dir("spool-foreign");
    let path = directory.join(AUDIT_SPOOL_FILE_NAME);
    let file = AuditSpoolFile::create(&directory, IDENTITY).expect("created");
    file.write(2, 1, b"last").expect("written");
    let whole = fs::read(&path).expect("read");
    let foreign = [b"X", &whole[1..]].concat();
    for bytes in [&whole[..whole.len() - 1], &foreign, b"", b"short"] {
        fs::write(&path, bytes).expect("written");
        let file = AuditSpoolFile::open(&directory)
            .expect("read")
            .expect("there");
        assert_eq!(file.identity().expect("read"), None);
    }
    fs::write(&path, &whole[..whole.len() - 1]).expect("written");
    let file = AuditSpoolFile::open(&directory)
        .expect("read")
        .expect("there");
    assert_eq!(file.read(2).expect("read"), None, "it lost its end");
}
