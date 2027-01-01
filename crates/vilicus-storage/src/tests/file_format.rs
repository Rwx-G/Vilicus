//! The file format across releases of the engine (D143, D215): a module file that the release pinned
//! before this one wrote, its WAL not checkpointed, as an upgrade of the package after an unclean
//! stop finds it, opens under this build and is read, written and re-keyed.
//!
//! The fixtures hold no household data and are encrypted under the fixed key of these tests. To
//! replace them when the pin moves, run the ignored test below on the tree before the move
//! (`sqlcipher/README.md`).

use std::fs;
use std::path::PathBuf;

use super::{
    EPOCH, KEY, KEY_TEXT, TestKey, create_module_file, key_text, module_file, raw_connection,
    raw_connection_keyed, scratch_dir,
};
use crate::{KEY_TEXT_LEN, KeyEpoch, Migration, ModuleFile, Read, Write, file, open};

const WRITTEN_BEFORE: &[u8] = include_bytes!("../../fixtures/written-by-4.20.0.db");
const WAL_BEFORE: &[u8] = include_bytes!("../../fixtures/written-by-4.20.0.db-wal");

const OTHER_KEY_TEXT: [u8; KEY_TEXT_LEN] = key_text([0xa5; 32]);

/// Where the ignored test writes the fixtures of its build.
const FIXTURE_DIRECTORY_VAR: &str = "VILICUS_FIXTURE_DIRECTORY";

/// The kinds of table a module file holds: `STRICT`, `WITHOUT ROWID` and FTS5, beside the Core's.
const TABLES: &str = "CREATE TABLE notes (id BLOB NOT NULL PRIMARY KEY, body TEXT NOT NULL, \
         weight REAL) STRICT, WITHOUT ROWID;
     CREATE INDEX notes_weight ON notes (weight);
     CREATE VIRTUAL TABLE words USING fts5(body);
     INSERT INTO words (words, rank) VALUES ('secure-delete', 1);";

/// Rows in the database file, then a transaction that is in the WAL alone.
const CHECKPOINTED: &str = "INSERT INTO notes VALUES (x'01', 'kept', 0.1), (x'02', 'removed', 2.5);
     INSERT INTO words (rowid, body) VALUES (1, 'kept words'), (2, 'removed words');";
const IN_THE_WAL: &str = "BEGIN;
     INSERT INTO notes VALUES (x'03', 'in the WAL', -1e300);
     DELETE FROM notes WHERE id = x'02';
     INSERT INTO words (rowid, body) VALUES (3, 'late words');
     DELETE FROM words WHERE rowid = 2;
     COMMIT;";

/// The fixture laid down in a new directory, as the release before left it.
fn file_written_before(label: &str) -> ModuleFile {
    let file = module_file(&scratch_dir(label));
    fs::write(file.path(), WRITTEN_BEFORE).expect("the database");
    fs::write(file.wal_path(), WAL_BEFORE).expect("its WAL");
    file::write_sidecar(&file.epoch_path(), EPOCH).expect("its epoch");
    file
}

fn notes(file: &ModuleFile, key: &TestKey) -> Vec<(Vec<u8>, String, f64)> {
    let reader = open::<Read>(file, key).expect("open to read");
    let found = reader
        .prepare("SELECT id, body, weight FROM notes ORDER BY id")
        .expect("prepare")
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("read");
    reader.close().expect("close");
    found
}

fn words(file: &ModuleFile, key: &TestKey) -> Vec<i64> {
    let reader = open::<Read>(file, key).expect("open to read");
    let found = reader
        .prepare("SELECT rowid FROM words WHERE words MATCH 'words' ORDER BY rowid")
        .expect("prepare")
        .query_map([], |row| row.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("search");
    reader.close().expect("close");
    found
}

/// Every page authenticates, and SQLite finds the tables and their indexes whole.
fn assert_intact(file: &ModuleFile, key_text: &[u8]) {
    let connection = raw_connection_keyed(&file.path(), key_text);
    let pages: Vec<String> = connection
        .prepare("PRAGMA cipher_integrity_check")
        .expect("prepare")
        .query_map([], |row| row.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("check the pages");
    assert!(pages.is_empty(), "{pages:?}");
    let found: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .expect("check the tables");
    assert_eq!(found, "ok");
}

#[test]
fn a_file_of_the_release_before_is_read_written_and_rekeyed() {
    assert!(!WAL_BEFORE.is_empty());
    let file = file_written_before("format-before");
    let first = (b"\x01".to_vec(), "kept".to_owned(), 0.1);
    let in_the_wal = (b"\x03".to_vec(), "in the WAL".to_owned(), -1e300);
    assert_eq!(notes(&file, &KEY), [first.clone(), in_the_wal.clone()]);
    assert_eq!(words(&file, &KEY), [1, 3]);
    assert_intact(&file, &KEY_TEXT);

    let mut writer = open::<Write>(&file, &KEY).expect("open to write");
    writer
        .execute_batch(
            "INSERT INTO notes VALUES (x'04', 'written now', NULL);
             DELETE FROM notes WHERE id = x'04';
             INSERT INTO words (rowid, body) VALUES (4, 'new words');
             DELETE FROM words WHERE rowid = 1;",
        )
        .expect("write");
    let next = KeyEpoch {
        partition_root_version: 1,
        generation: 1,
    };
    let other = TestKey(OTHER_KEY_TEXT);
    writer.rekey(&other, next).expect("re-key");
    writer.close().expect("close");
    assert_eq!(notes(&file, &other), [first, in_the_wal]);
    assert_eq!(words(&file, &other), [3, 4]);
    assert_intact(&file, &OTHER_KEY_TEXT);
}

/// What a file states nowhere and an engine must therefore assume alike: the defaults of SQLCipher 4.
#[test]
fn the_parameters_of_a_file_are_those_of_sqlcipher_4() {
    let connection = raw_connection(&file_written_before("format-parameters").path());
    let settings: Vec<String> = connection
        .prepare("PRAGMA cipher_settings")
        .expect("prepare")
        .query_map([], |row| row.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("read");
    assert_eq!(
        settings,
        [
            "PRAGMA kdf_iter = 256000;",
            "PRAGMA cipher_page_size = 4096;",
            "PRAGMA cipher_use_hmac = 1;",
            "PRAGMA cipher_plaintext_header_size = 0;",
            "PRAGMA cipher_hmac_algorithm = HMAC_SHA512;",
            "PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;",
        ]
    );
}

#[test]
#[ignore = "writes the fixtures of this build to VILICUS_FIXTURE_DIRECTORY"]
fn write_the_fixtures() {
    // The run of all ignored tests (`oracles/argon2id/run.sh`) names no directory.
    let Some(directory) = std::env::var_os(FIXTURE_DIRECTORY_VAR).map(PathBuf::from) else {
        return;
    };
    let file = create_module_file(&scratch_dir("format-write"));
    let mut migration = open::<Migration>(&file, &KEY).expect("open to migrate");
    migration.apply_migration(TABLES).expect("the tables");
    migration.close().expect("close");
    let writer = open::<Write>(&file, &KEY).expect("open to write");
    writer.execute_batch(CHECKPOINTED).expect("write");
    writer.checkpoint_truncate().expect("checkpoint");
    writer.execute_batch(IN_THE_WAL).expect("write to the WAL");
    let version: String = raw_connection(&file.path())
        .query_row("PRAGMA cipher_version", [], |row| row.get(0))
        .expect("the version");
    let name = format!(
        "written-by-{}.db",
        version.split(' ').next().expect("a number")
    );
    // The writer is still open, so the WAL holds its last transaction.
    fs::copy(file.path(), directory.join(&name)).expect("the database");
    fs::copy(file.wal_path(), directory.join(format!("{name}-wal"))).expect("its WAL");
}
