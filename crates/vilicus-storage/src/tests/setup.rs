//! AC1, AC4, AC5, AC6, AC10 and AC11: keying, the setup order and its read-back, the key epoch,
//! closing and checkpointing.

use std::fs;
use std::path::Path;

use super::{
    EPOCH, KEY, KEY_BYTES, KEY_TEXT, create_module_file, key_text, module_file, raw_connection,
    scratch_dir,
};
use crate::authorizer::{self, Policy};
use crate::error::Error;
use crate::handle::Setup;
use crate::{
    BUSY_TIMEOUT, FileKeying, Handle, JOURNAL_SIZE_LIMIT, KEY_TEXT_LEN, KeyEpoch, Migration, Read,
    Role, RoleKind, Settings, Write, create, open, read_epoch,
};

const OTHER_KEY_TEXT: [u8; KEY_TEXT_LEN] = key_text([0xa5; 32]);
const OTHER_KEY: super::TestKey = super::TestKey(OTHER_KEY_TEXT);

/// A value no page of a file holds unless it was written there, to look for in raw bytes.
const MARKER: &str = "vilicus-storage-plaintext-marker-6d1f0c";

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn wal_len(path: &Path) -> u64 {
    fs::metadata(path).map_or(0, |metadata| metadata.len())
}

// --- AC1 ---

#[test]
fn create_writes_an_encrypted_file_named_module_dot_partition() {
    let dir = scratch_dir("ac1-create");
    let file = module_file(&dir);
    let handle = create(&file, &KEY, EPOCH).expect("create");
    handle
        .execute("CREATE TABLE IF NOT EXISTS t (v TEXT)", [])
        .expect_err("schema is refused on a write handle");
    handle.close().expect("close");
    raw_connection(&file.path())
        .execute_batch(&format!(
            "CREATE TABLE t (v TEXT); INSERT INTO t VALUES ('{MARKER}');"
        ))
        .expect("write marker");
    assert_eq!(file.path(), dir.join("fixture.household.db"));
    let bytes = fs::read(file.path()).expect("read file");
    assert!(
        !bytes.starts_with(b"SQLite format 3\0"),
        "the file has a plaintext header"
    );
    assert!(
        !contains(&bytes, MARKER.as_bytes()),
        "the marker is in the file in clear"
    );
}

/// The file key is the raw key itself: the same 64 hex digits given as a passphrase, which
/// SQLCipher would run through its KDF, do not open the file.
#[test]
fn the_file_is_keyed_with_the_raw_key_not_a_passphrase_kdf() {
    let dir = scratch_dir("ac1-raw");
    let file = create_module_file(&dir);
    let hex: String = KEY_BYTES.iter().map(|byte| format!("{byte:02x}")).collect();
    let as_passphrase = crate::connection::open_bare(file.path());
    as_passphrase
        .execute_batch(&format!("PRAGMA key = '{hex}';"))
        .expect("key as passphrase");
    let read = as_passphrase.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
        row.get::<_, i64>(0)
    });
    assert!(
        read.is_err(),
        "the hex digits as a passphrase opened the file: {read:?}"
    );
    let raw = raw_connection(&file.path());
    assert!(
        raw.query_row("SELECT count(*) FROM items", [], |row| row.get::<_, i64>(0))
            .is_ok()
    );
}

#[test]
fn another_key_fails_without_exposing_content() {
    let dir = scratch_dir("ac1-wrong-key");
    let file = create_module_file(&dir);
    raw_connection(&file.path())
        .execute_batch(&format!("INSERT INTO items (label) VALUES ('{MARKER}')"))
        .expect("write marker");
    let outcomes = [
        open::<Migration>(&file, &OTHER_KEY).map(drop),
        open::<Write>(&file, &OTHER_KEY).map(drop),
        open::<Read>(&file, &OTHER_KEY).map(drop),
    ];
    for outcome in outcomes {
        let error = outcome.expect_err("another key opened the file");
        assert!(matches!(error, Error::WrongKey), "{error:?}");
        let shown = format!("{error} {error:?}");
        assert!(
            !shown.contains(MARKER) && !shown.contains("items"),
            "{shown}"
        );
    }
}

// --- AC6 ---

fn expected_settings(kind: RoleKind) -> Settings {
    Settings {
        secure_delete: 1,
        trusted_schema: false,
        journal_size_limit: JOURNAL_SIZE_LIMIT,
        journal_mode: "wal".to_owned(),
        synchronous: 2,
        query_only: kind == RoleKind::Read,
        foreign_keys: true,
        temp_store: 0,
        defensive: true,
        extension_loading_api: false,
    }
}

/// AC6: every setting reads back as set on every role, `secure_delete` 1 on a migration
/// connection as on the others, and the extension loading C API off.
#[test]
fn every_role_reads_back_the_setup() {
    let dir = scratch_dir("ac6-settings");
    let file = create_module_file(&dir);
    fn check<R: Role>(file: &crate::ModuleFile) {
        let handle = open::<R>(file, &KEY).expect("open");
        assert_eq!(
            handle.settings(),
            &expected_settings(R::KIND),
            "{:?}",
            R::KIND
        );
    }
    check::<Migration>(&file);
    check::<Write>(&file);
    check::<Read>(&file);
}

/// A setting that does not read back as required fails the open, with a typed error.
#[test]
fn a_setting_that_reads_back_wrong_is_a_typed_error() {
    let wrong = [
        Settings {
            secure_delete: 2,
            ..expected_settings(RoleKind::Write)
        },
        Settings {
            trusted_schema: true,
            ..expected_settings(RoleKind::Write)
        },
        Settings {
            journal_mode: "delete".to_owned(),
            ..expected_settings(RoleKind::Write)
        },
        Settings {
            synchronous: 1,
            ..expected_settings(RoleKind::Write)
        },
        Settings {
            query_only: true,
            ..expected_settings(RoleKind::Write)
        },
        Settings {
            temp_store: 1,
            ..expected_settings(RoleKind::Write)
        },
        Settings {
            defensive: false,
            ..expected_settings(RoleKind::Write)
        },
        Settings {
            extension_loading_api: true,
            ..expected_settings(RoleKind::Write)
        },
    ];
    for settings in wrong {
        let outcome = settings.clone().require(Setup::Role(RoleKind::Write));
        assert!(
            matches!(outcome, Err(Error::SetupMismatch { .. })),
            "{settings:?}: {outcome:?}"
        );
    }
    let read = Settings {
        query_only: false,
        ..expected_settings(RoleKind::Read)
    };
    assert!(matches!(
        read.require(Setup::Role(RoleKind::Read)),
        Err(Error::SetupMismatch { .. })
    ));
}

/// The read-back runs on a real open: a read handle, which does not set the journal mode, on a
/// file left in rollback-journal mode reads `delete` back and refuses to open.
#[test]
fn an_open_whose_setting_reads_back_wrong_fails() {
    let dir = scratch_dir("ac6-open-mismatch");
    let file = create_module_file(&dir);
    raw_connection(&file.path())
        .execute_batch("PRAGMA journal_mode = DELETE")
        .expect("leave WAL mode");
    let outcome = open::<Read>(&file, &KEY);
    assert!(
        matches!(&outcome, Err(Error::SetupMismatch { setting: "journal_mode", found, .. }) if found == "delete"),
        "{outcome:?}"
    );
}

/// Why the authorizer goes on last: SQLCipher's `key` and the setup pragmas go through it, so a
/// connection that installed it first could not be set up (Story 1.7, finding 6).
#[test]
fn the_setup_pragmas_are_refused_once_the_authorizer_is_on() {
    let dir = scratch_dir("ac6-order");
    let file = create_module_file(&dir);
    let connection = crate::connection::open_bare(file.path());
    authorizer::install(&connection, Policy::Write).expect("install");
    for sql in [
        super::raw_key_pragma(&KEY_TEXT),
        "PRAGMA secure_delete = ON".to_owned(),
        "PRAGMA trusted_schema = OFF".to_owned(),
        format!("PRAGMA journal_size_limit = {JOURNAL_SIZE_LIMIT}"),
        "PRAGMA journal_mode = WAL".to_owned(),
        "PRAGMA synchronous = FULL".to_owned(),
    ] {
        let outcome = connection.execute_batch(&sql).map_err(Error::from);
        assert!(
            outcome.as_ref().is_err_and(Error::is_refusal),
            "{sql}: {outcome:?}"
        );
    }
}

// --- AC5 ---

#[test]
fn the_epoch_is_in_the_sidecar_and_in_meta() {
    let dir = scratch_dir("ac5-epoch");
    let file = create_module_file(&dir);
    assert_eq!(read_epoch(&file).expect("sidecar"), EPOCH);
    assert_eq!(
        fs::read_to_string(file.epoch_path()).expect("sidecar text"),
        "vilicus key epoch 1\npartition_root_version 1\ngeneration 0\n"
    );
    let meta: Vec<(String, i64)> = raw_connection(&file.path())
        .prepare("SELECT key, value FROM _meta ORDER BY key")
        .expect("prepare")
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("read");
    assert_eq!(
        meta,
        [
            (
                "core_schema_version".to_owned(),
                i64::from(crate::CORE_SCHEMA_VERSION)
            ),
            ("generation".to_owned(), 0),
            ("partition_root_version".to_owned(), 1)
        ]
    );
    assert_eq!(open::<Read>(&file, &KEY).expect("open").epoch(), EPOCH);
}

#[test]
fn write_epoch_updates_both_and_leaves_no_staging_file() {
    let dir = scratch_dir("ac5-write");
    let file = create_module_file(&dir);
    let next = KeyEpoch {
        partition_root_version: 2,
        generation: 5,
    };
    let mut handle = open::<Write>(&file, &KEY).expect("open");
    handle.write_epoch(next).expect("write epoch");
    assert_eq!(handle.epoch(), next);
    handle.close().expect("close");
    assert_eq!(read_epoch(&file).expect("sidecar"), next);
    assert_eq!(open::<Write>(&file, &KEY).expect("reopen").epoch(), next);
    let names: Vec<String> = fs::read_dir(&dir)
        .expect("list")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert!(
        !names
            .iter()
            .any(|name| name.ends_with(".tmp") || name.ends_with(".next")),
        "{names:?}"
    );
}

/// Story 4.3, AC2: a re-key moves the file to the new key and the new epoch, written in the
/// sidecar and in `_meta`; the rows stay, the old key no longer opens it, and no pending sidecar or
/// WAL content is left.
#[test]
fn a_rekey_moves_the_file_to_its_new_key_and_epoch() {
    let dir = scratch_dir("story43-rekey");
    let file = create_module_file(&dir);
    let next = KeyEpoch {
        partition_root_version: 1,
        generation: 1,
    };
    let mut handle = open::<Write>(&file, &KEY).expect("open");
    handle
        .execute("INSERT INTO items (label) VALUES ('second')", [])
        .expect("write");
    handle.rekey(&OTHER_KEY, next).expect("rekey");
    assert_eq!(handle.epoch(), next);
    handle.close().expect("close");
    assert_eq!(read_epoch(&file).expect("sidecar"), next);
    assert!(!file.pending_epoch_path().exists());
    assert_eq!(wal_len(&file.wal_path()), 0);
    assert!(matches!(open::<Read>(&file, &KEY), Err(Error::WrongKey)));
    let reader = open::<Read>(&file, &OTHER_KEY).expect("open under the new key");
    assert_eq!(reader.epoch(), next);
    let labels: Vec<String> = reader
        .prepare("SELECT label FROM items ORDER BY id")
        .expect("prepare")
        .query_map([], |row| row.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("read");
    assert_eq!(labels, ["first", "second"]);
    reader.close().expect("close");
    let in_meta: i64 = super::raw_connection_keyed(&file.path(), &OTHER_KEY_TEXT)
        .query_row(
            "SELECT value FROM _meta WHERE key = 'generation'",
            [],
            |row| row.get(0),
        )
        .expect("read _meta");
    assert_eq!(in_meta, 1);
}

/// A key text lent once for the re-key and another for every later lend: the read-back of the
/// re-key then opens the file with a key it is not under, as it would after a re-key that failed
/// while SQLCipher reported success.
struct Switching {
    first: [u8; KEY_TEXT_LEN],
    then: [u8; KEY_TEXT_LEN],
    lends: std::cell::Cell<usize>,
}

impl FileKeying for Switching {
    fn lend_key_text(
        &self,
        key_with: &mut dyn FnMut(&[u8]) -> crate::Result<()>,
    ) -> crate::Result<()> {
        self.lends.set(self.lends.get() + 1);
        key_with(if self.lends.get() == 1 {
            &self.first
        } else {
            &self.then
        })
    }
}

/// Story 4.3 review, L4: a re-key is read back under its new key before its pending sidecar is
/// renamed; when the file does not open under that key, the re-key fails and leaves the pending
/// sidecar, so no open guesses which epoch holds.
#[test]
fn a_rekey_that_does_not_read_back_leaves_its_epoch_pending() {
    let dir = scratch_dir("l4-read-back");
    let file = create_module_file(&dir);
    let next = KeyEpoch {
        partition_root_version: 1,
        generation: 1,
    };
    let keying = Switching {
        first: OTHER_KEY_TEXT,
        then: key_text([0x33; 32]),
        lends: std::cell::Cell::new(0),
    };
    let mut handle = open::<Write>(&file, &KEY).expect("open");
    assert!(matches!(handle.rekey(&keying, next), Err(Error::WrongKey)));
    assert_eq!(keying.lends.get(), 2, "the re-key and its read-back");
    handle.close().expect("close");
    assert!(file.pending_epoch_path().exists());
    assert!(matches!(
        open::<Read>(&file, &OTHER_KEY),
        Err(Error::EpochTransitionPending { .. })
    ));
}

/// A re-key whose key text is refused leaves the file under its key and epoch, with no pending
/// sidecar, and one inside a transaction is refused before anything is written.
#[test]
fn a_refused_rekey_leaves_the_file_as_it_was() {
    let dir = scratch_dir("story43-rekey-refused");
    let file = create_module_file(&dir);
    let next = KeyEpoch {
        partition_root_version: 2,
        generation: 0,
    };
    let mut handle = open::<Write>(&file, &KEY).expect("open");
    let malformed = KEY_TEXT.to_ascii_uppercase();
    let keying = Lent::new(&malformed);
    assert!(matches!(
        handle.rekey(&keying, next),
        Err(Error::MalformedKeyText)
    ));
    assert_eq!(handle.epoch(), EPOCH);
    assert!(!file.pending_epoch_path().exists());
    handle.execute_batch("BEGIN").expect("begin");
    assert!(matches!(
        handle.rekey(&OTHER_KEY, next),
        Err(Error::TransactionOpen)
    ));
    handle.execute_batch("ROLLBACK").expect("rollback");
    handle.close().expect("close");
    assert_eq!(read_epoch(&file).expect("sidecar"), EPOCH);
    assert_eq!(open::<Read>(&file, &KEY).expect("open").epoch(), EPOCH);
}

const REKEY_DIRECTORY_VAR: &str = "VILICUS_TEST_REKEY_DIRECTORY";

/// A re-key whose commit fails is an error that leaves the file under its key and epoch, with no
/// frame of the failed commit in the WAL and no pending sidecar. The commit fails on a limit of the
/// size of a file, which binds a whole process: the re-key runs in one of its own.
#[test]
fn a_rekey_whose_commit_fails_leaves_the_file_as_it_was() {
    let dir = scratch_dir("rekey-commit");
    let file = create_module_file(&dir);
    let writer = open::<Write>(&file, &KEY).expect("open");
    writer
        .execute(
            "INSERT INTO items (label) VALUES (hex(zeroblob(200000)))",
            [],
        )
        .expect("write");
    writer.close().expect("close");
    // 128 blocks are 64 KiB or 128 KiB, by the shell: more than the shared-memory file, and less
    // than the 400 KiB of the WAL of the re-key. An ignored SIGXFSZ makes the write fail.
    let child = std::process::Command::new("sh")
        .args(["-c", "trap '' XFSZ; ulimit -f 128; exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().expect("this binary"))
        .args(["--exact", "--ignored", "tests::setup::rekey_process"])
        .env(REKEY_DIRECTORY_VAR, &dir)
        .output()
        .expect("run the process");
    let output = String::from_utf8_lossy(&child.stdout);
    assert!(child.status.success(), "{output}");
    assert!(output.contains("1 passed"), "{output}");
    assert_eq!(read_epoch(&file).expect("sidecar"), EPOCH);
    assert!(matches!(
        open::<Read>(&file, &OTHER_KEY),
        Err(Error::WrongKey)
    ));
    let reader = open::<Read>(&file, &KEY).expect("open under the old key");
    let length: i64 = reader
        .query_row("SELECT max(length(label)) FROM items", [], |row| row.get(0))
        .expect("read");
    assert_eq!(length, 400_000);
}

#[test]
#[ignore = "the process of a_rekey_whose_commit_fails_leaves_the_file_as_it_was"]
fn rekey_process() {
    let Some(dir) = std::env::var_os(REKEY_DIRECTORY_VAR) else {
        return;
    };
    let file = module_file(Path::new(&dir));
    let next = KeyEpoch {
        partition_root_version: 1,
        generation: 1,
    };
    let mut handle = open::<Write>(&file, &KEY).expect("open");
    let failed = handle.rekey(&OTHER_KEY, next);
    assert!(matches!(failed, Err(Error::Sqlite(_))), "{failed:?}");
    assert_eq!(wal_len(&file.wal_path()), 0);
    assert!(!file.pending_epoch_path().exists());
    assert_eq!(handle.epoch(), EPOCH);
    handle
        .execute("INSERT INTO items (label) VALUES ('after')", [])
        .expect("the handle writes under the old key");
    handle.close().expect("close");
}

/// Review item 4: a read handle relies on `query_only`, which the authorizer keeps anyone from
/// turning off: a pragma with a value is refused unless it is a table-argument introspection
/// pragma.
#[test]
fn query_only_cannot_be_turned_off_on_a_read_handle() {
    let dir = scratch_dir("item4-query-only");
    let file = create_module_file(&dir);
    let reader = open::<Read>(&file, &KEY).expect("open");
    for sql in [
        "PRAGMA query_only = 0",
        "PRAGMA query_only = OFF",
        "PRAGMA main.query_only = false",
        "PRAGMA query_only",
    ] {
        let outcome = reader.execute_batch(sql);
        assert!(
            outcome.as_ref().is_err_and(Error::is_refusal),
            "{sql}: {outcome:?}"
        );
    }
    let still_on: i64 = super::without_authorizer(&reader, |raw| {
        raw.pragma_query_value(None, "query_only", |row| row.get(0))
            .expect("read query_only")
    });
    assert_eq!(still_on, 1);
    assert!(reader.execute_batch("PRAGMA table_info(items)").is_ok());
}

#[test]
fn a_sidecar_that_disagrees_with_meta_fails_every_open() {
    let dir = scratch_dir("ac5-mismatch-sidecar");
    let file = create_module_file(&dir);
    let other = KeyEpoch {
        partition_root_version: 1,
        generation: 1,
    };
    crate::file::write_sidecar(&file.epoch_path(), other).expect("rewrite sidecar");
    let outcomes = [
        open::<Migration>(&file, &KEY).map(drop),
        open::<Write>(&file, &KEY).map(drop),
        open::<Read>(&file, &KEY).map(drop),
    ];
    for outcome in outcomes {
        assert!(
            matches!(outcome, Err(Error::EpochMismatch { sidecar, file: in_file }) if sidecar == other && in_file == EPOCH),
            "{outcome:?}"
        );
    }
}

#[test]
fn a_meta_that_disagrees_with_the_sidecar_fails_the_open() {
    let dir = scratch_dir("ac5-mismatch-meta");
    let file = create_module_file(&dir);
    raw_connection(&file.path())
        .execute_batch("UPDATE _meta SET value = 9 WHERE key = 'partition_root_version'")
        .expect("edit _meta");
    let outcome = open::<Write>(&file, &KEY);
    assert!(
        matches!(outcome, Err(Error::EpochMismatch { .. })),
        "{outcome:?}"
    );
}

#[test]
fn a_missing_or_malformed_epoch_fails_the_open() {
    let dir = scratch_dir("ac5-malformed");
    let file = create_module_file(&dir);
    fs::write(
        file.epoch_path(),
        "vilicus key epoch 1\npartition_root_version one\ngeneration 0\n",
    )
    .expect("write");
    assert!(matches!(
        open::<Read>(&file, &KEY),
        Err(Error::MalformedEpoch(_))
    ));

    let dir = scratch_dir("ac5-missing-meta");
    let file = create_module_file(&dir);
    raw_connection(&file.path())
        .execute_batch("DELETE FROM _meta")
        .expect("empty _meta");
    assert!(matches!(
        open::<Read>(&file, &KEY),
        Err(Error::MissingEpoch)
    ));

    let dir = scratch_dir("ac5-empty-sidecar");
    let file = create_module_file(&dir);
    fs::write(file.epoch_path(), "").expect("truncate sidecar");
    assert!(matches!(
        open::<Read>(&file, &KEY),
        Err(Error::MalformedEpoch(_))
    ));

    let dir = scratch_dir("ac5-missing-sidecar");
    let file = create_module_file(&dir);
    fs::remove_file(file.epoch_path()).expect("remove sidecar");
    let outcome = open::<Read>(&file, &KEY);
    assert!(
        matches!(&outcome, Err(Error::EpochSidecarMissing(path)) if *path == file.epoch_path()),
        "{outcome:?}"
    );
    assert!(matches!(
        read_epoch(&file),
        Err(Error::EpochSidecarMissing(_))
    ));
}

#[test]
fn create_refuses_an_existing_file_or_an_unexplained_sidecar() {
    let dir = scratch_dir("ac5-exists");
    let file = create_module_file(&dir);
    assert!(matches!(
        create(&file, &KEY, EPOCH),
        Err(Error::AlreadyExists(_))
    ));
    let dir = scratch_dir("ac5-sidecar-exists");
    let file = module_file(&dir);
    fs::write(file.epoch_path(), "").expect("write sidecar");
    assert!(matches!(
        create(&file, &KEY, EPOCH),
        Err(Error::EpochSidecarWithoutFile(_))
    ));
}

/// Review item 2: a crash inside `create` leaves a staging file, with or without a sidecar,
/// never a file under the final name; the next `create` discards the staging file and succeeds.
#[test]
fn an_interrupted_create_is_discarded_by_the_next_one() {
    for with_sidecar in [false, true] {
        let dir = scratch_dir("ac5-interrupted-create");
        let file = module_file(&dir);
        fs::write(file.staging_path(), b"half-built file").expect("leave a staging file");
        if with_sidecar {
            crate::file::write_sidecar(&file.epoch_path(), EPOCH).expect("leave a sidecar");
        }
        assert!(matches!(open::<Read>(&file, &KEY), Err(Error::Sqlite(_))));
        let handle = create(&file, &KEY, EPOCH).expect("create after the interruption");
        assert_eq!(handle.epoch(), EPOCH);
        handle.close().expect("close");
        assert!(!file.staging_path().exists());
        assert_eq!(read_epoch(&file).expect("sidecar"), EPOCH);
    }
}

/// Review item 2: a change of epoch interrupted after its pending sidecar, before or after
/// `_meta`, fails every open with both epochs, rather than opening with either.
#[test]
fn an_interrupted_change_of_epoch_fails_closed_with_both_epochs() {
    let next = KeyEpoch {
        partition_root_version: 1,
        generation: 1,
    };
    for meta_written in [false, true] {
        let dir = scratch_dir("ac5-interrupted-epoch");
        let file = create_module_file(&dir);
        crate::file::write_sidecar(&file.pending_epoch_path(), next).expect("pending sidecar");
        if meta_written {
            raw_connection(&file.path())
                .execute_batch("UPDATE _meta SET value = 1 WHERE key = 'generation'")
                .expect("_meta at the new epoch");
        }
        for outcome in [
            open::<Migration>(&file, &KEY).map(drop),
            open::<Write>(&file, &KEY).map(drop),
            open::<Read>(&file, &KEY).map(drop),
        ] {
            assert!(
                matches!(outcome, Err(Error::EpochTransitionPending { current, pending }) if current == EPOCH && pending == next),
                "{outcome:?}"
            );
        }
    }
}

/// A failed change of epoch removes its pending sidecar and leaves the file openable at its
/// previous epoch; the handle's own open transaction makes the `_meta` update fail.
#[test]
fn a_failed_change_of_epoch_leaves_the_previous_epoch() {
    let dir = scratch_dir("ac5-failed-epoch");
    let file = create_module_file(&dir);
    let mut handle = open::<Write>(&file, &KEY).expect("open");
    handle.execute_batch("BEGIN").expect("open a transaction");
    let next = KeyEpoch {
        partition_root_version: 4,
        generation: 4,
    };
    assert!(handle.write_epoch(next).is_err());
    handle
        .execute_batch("ROLLBACK")
        .expect("end the transaction");
    assert_eq!(handle.epoch(), EPOCH);
    handle.close().expect("close");
    assert!(!file.pending_epoch_path().exists());
    assert_eq!(open::<Write>(&file, &KEY).expect("reopen").epoch(), EPOCH);
}

// --- AC4 ---

fn write_rows(handle: &Handle<Write>, count: usize) {
    for index in 0..count {
        handle
            .execute(
                "INSERT INTO items (label) VALUES (?1)",
                [format!("row {index}")],
            )
            .expect("insert");
    }
}

/// The writer's close truncates the WAL even while a reader is still open, and the last close,
/// here the reader's, leaves no WAL file.
#[test]
fn the_last_close_leaves_no_wal_content() {
    let dir = scratch_dir("ac4-close");
    let file = create_module_file(&dir);
    let writer = open::<Write>(&file, &KEY).expect("writer");
    let reader = open::<Read>(&file, &KEY).expect("reader");
    write_rows(&writer, 20);
    assert!(wal_len(&file.wal_path()) > 0, "the writes went to the WAL");
    writer.close().expect("close writer");
    assert_eq!(
        wal_len(&file.wal_path()),
        0,
        "the writer's close truncated the WAL"
    );
    reader.close().expect("close reader");
    assert!(!file.wal_path().exists(), "the last close removed the WAL");
}

/// A reader that holds a snapshot keeps the writer's checkpoint from completing; when the reader
/// is the last connection, its close checkpoints and no WAL content remains.
#[test]
fn a_reader_closing_last_leaves_no_wal_content() {
    let dir = scratch_dir("ac4-reader-last");
    let file = create_module_file(&dir);
    let writer = open::<Write>(&file, &KEY).expect("writer");
    let reader = open::<Read>(&file, &KEY).expect("reader");
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM items;")
        .expect("hold a snapshot");
    write_rows(&writer, 20);
    writer.close().expect("close writer");
    assert!(
        wal_len(&file.wal_path()) > 0,
        "the snapshot kept the WAL content"
    );
    reader
        .execute_batch("COMMIT")
        .expect("release the snapshot");
    reader.close().expect("close reader");
    assert!(
        wal_len(&file.wal_path()) == 0,
        "WAL content after the last close"
    );
}

// --- AC10 ---

#[test]
fn the_checkpoint_pragma_is_refused_on_every_handle() {
    let dir = scratch_dir("ac10-pragma");
    let file = create_module_file(&dir);
    let sql = "PRAGMA wal_checkpoint(TRUNCATE)";
    for outcome in [
        open::<Migration>(&file, &KEY)
            .expect("open")
            .execute_batch(sql),
        open::<Write>(&file, &KEY).expect("open").execute_batch(sql),
        open::<Read>(&file, &KEY).expect("open").execute_batch(sql),
    ] {
        assert!(
            outcome.as_ref().is_err_and(Error::is_refusal),
            "{outcome:?}"
        );
    }
}

/// After a deletion, the C API checkpoint runs under the authorizer and empties the WAL; while a
/// reader holds a snapshot it is retried and then reported incomplete, never silently partial.
#[test]
fn checkpoint_truncate_empties_the_wal_and_reports_a_busy_one() {
    let dir = scratch_dir("ac10-checkpoint");
    let file = create_module_file(&dir);
    let writer = open::<Write>(&file, &KEY).expect("writer");
    let reader = open::<Read>(&file, &KEY).expect("reader");
    write_rows(&writer, 20);
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM items;")
        .expect("hold a snapshot");
    writer
        .execute("DELETE FROM items WHERE label LIKE 'row %'", [])
        .expect("delete");
    let started = std::time::Instant::now();
    let busy = writer.checkpoint_truncate();
    assert!(
        matches!(busy, Err(Error::CheckpointIncomplete { .. })),
        "{busy:?}"
    );
    assert!(
        started.elapsed() >= BUSY_TIMEOUT,
        "the checkpoint did not wait for the reader"
    );
    reader
        .execute_batch("COMMIT")
        .expect("release the snapshot");
    writer
        .checkpoint_truncate()
        .expect("checkpoint once the reader is done");
    assert_eq!(wal_len(&file.wal_path()), 0);
    let left: i64 = writer
        .query_row("SELECT count(*) FROM items", [], |row| row.get(0))
        .expect("count");
    assert_eq!(left, 1);
}

// --- AC11 ---

/// A key text that is not `x'`, 64 lowercase hex digits, then `'` is refused before it keys the
/// connection, since SQLCipher would take it for a passphrase and derive another key from it: the
/// whole text in uppercase, one digit short or long, a quote missing, and at each digit position
/// one byte outside the lowercase hex digits, an uppercase hex digit among them.
#[test]
fn a_malformed_key_text_is_refused_before_it_keys() {
    let dir = scratch_dir("ac11-malformed-text");
    let file = create_module_file(&dir);
    let mut malformed: Vec<Vec<u8>> = vec![
        KEY_TEXT.to_ascii_uppercase(),
        KEY_TEXT[..KEY_TEXT_LEN - 2]
            .iter()
            .chain(b"'")
            .copied()
            .collect(),
        KEY_TEXT[..KEY_TEXT_LEN - 1]
            .iter()
            .chain(b"a'")
            .copied()
            .collect(),
        KEY_TEXT[1..].to_vec(),
        KEY_TEXT[..KEY_TEXT_LEN - 1].to_vec(),
        Vec::new(),
    ];
    for position in 2..KEY_TEXT_LEN - 1 {
        for outside in [b'/', b':', b'`', b'g', b'G', b'A', b'F', 0xff] {
            let mut text = KEY_TEXT;
            text[position] = outside;
            malformed.push(text.to_vec());
        }
    }
    for text in malformed {
        let keying = Lent::new(&text);
        let outcome = open::<Read>(&file, &keying).map(drop);
        assert!(
            matches!(outcome, Err(Error::MalformedKeyText)),
            "{text:?}: {outcome:?}"
        );
    }
    assert!(open::<Read>(&file, &KEY).is_ok());
}

/// A key text lent through [`FileKeying`], counting its lends and refusing them on request.
struct Lent<'a> {
    text: &'a [u8],
    lends: std::cell::Cell<usize>,
    refuse: bool,
}

impl<'a> Lent<'a> {
    fn new(text: &'a [u8]) -> Self {
        Self {
            text,
            lends: std::cell::Cell::new(0),
            refuse: false,
        }
    }
}

impl FileKeying for Lent<'_> {
    fn lend_key_text(
        &self,
        key_with: &mut dyn FnMut(&[u8]) -> crate::Result<()>,
    ) -> crate::Result<()> {
        if self.refuse {
            return Err(Error::KeyUnavailable);
        }
        self.lends.set(self.lends.get() + 1);
        key_with(self.text)
    }
}

/// The key text is lent once for each connection the storage layer keys, and never kept: `open`
/// keys one connection, `create` its staging file's and then the handle's. A text that cannot be
/// lent stops the open or the creation with [`Error::KeyUnavailable`], and nothing is created.
#[test]
fn the_key_text_is_lent_once_per_connection() {
    let dir = scratch_dir("ac11-lent");
    let file = module_file(&dir);
    let keying = Lent::new(&KEY_TEXT);
    create(&file, &keying, EPOCH)
        .expect("create")
        .close()
        .expect("close");
    assert_eq!(keying.lends.get(), 2);
    open::<Read>(&file, &keying)
        .expect("open")
        .close()
        .expect("close");
    assert_eq!(keying.lends.get(), 3);
    let refused = Lent {
        refuse: true,
        ..Lent::new(&KEY_TEXT)
    };
    assert!(matches!(
        open::<Read>(&file, &refused),
        Err(Error::KeyUnavailable)
    ));
    let other = module_file(&scratch_dir("ac11-lent-refused"));
    assert!(matches!(
        create(&other, &refused, EPOCH),
        Err(Error::KeyUnavailable)
    ));
    assert!(!other.path().exists() && !other.epoch_path().exists());
}

/// No product source builds `PRAGMA key` or `PRAGMA rekey` SQL text, which SQLite would keep in its
/// statement memory and `rusqlite` in its errors; keying goes through `sqlite3_key_v2` (AC11) and
/// re-keying through `sqlite3_rekey_v2` (Story 4.3).
#[test]
fn no_product_source_keys_through_sql_text() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut offenders = Vec::new();
    for entry in fs::read_dir(&src).expect("list src") {
        let path = entry.expect("entry").path();
        if path.extension().is_some_and(|extension| extension == "rs") {
            let source = fs::read_to_string(&path).expect("read source");
            let code: String = source
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join(
                    "
",
                )
                .to_ascii_lowercase();
            // The SQL of `PRAGMA key` and `rekey`, and their pragma name in rusqlite's
            // `pragma_update(None, "key", ..)`; a column named `key` is no keying.
            let pragma = [
                "pragma key",
                "pragma rekey",
                "none, \"key\"",
                "none, \"rekey\"",
            ];
            if pragma.iter().any(|text| code.contains(text)) {
                offenders.push(path);
            }
        }
    }
    assert!(offenders.is_empty(), "{offenders:?}");
}

/// Neither a handle's `Debug` nor an error shows the key or its hex form.
#[test]
fn the_key_is_never_printed() {
    let dir = scratch_dir("ac11-print");
    let file = create_module_file(&dir);
    let hex: String = KEY_BYTES.iter().map(|byte| format!("{byte:02x}")).collect();
    let handle = open::<Write>(&file, &KEY).expect("open");
    let error = open::<Write>(&file, &OTHER_KEY).expect_err("wrong key");
    let shown = format!("{handle:?} {error} {error:?}");
    assert!(
        !shown.contains(&hex) && !shown.contains("5a5a5a5a"),
        "{shown}"
    );
}
