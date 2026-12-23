//! Every connection of the crate is opened here, once SQLite and SQLCipher are both initialised.
//!
//! The first connection of a process initialises them, and SQLite reports itself initialised before
//! it runs SQLCipher's part (`SQLITE_EXTRA_INIT`, outside its mutex, in `sqlite3Initialize` of the
//! amalgamation). Another thread that opened and keyed a file in between was refused, "could not
//! key the database" (Story 5.1). So one thread opens a first connection, and the others wait
//! until it is open.

use std::path::Path;
use std::sync::Once;

use rusqlite::{Connection, OpenFlags};

static INITIALISED: Once = Once::new();

/// Returns once the library is initialised. A failure is not reported here: SQLCipher keeps it, and
/// refuses to key any file.
fn initialise() {
    INITIALISED.call_once(|| drop(Connection::open_in_memory()));
}

/// A connection to the database at `path`.
pub(crate) fn open(path: &Path, flags: OpenFlags) -> rusqlite::Result<Connection> {
    initialise();
    Connection::open_with_flags(path, flags)
}

/// A connection to a new in-memory database.
pub(crate) fn open_in_memory() -> rusqlite::Result<Connection> {
    initialise();
    Connection::open_in_memory()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No other source of the crate opens a connection, which would skip the wait: the test
    /// modules open their own.
    #[test]
    fn no_other_source_of_the_crate_opens_a_connection() {
        fn sources(directory: &Path, found: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(directory).expect("read the directory") {
                let path = entry.expect("an entry").path();
                if path.file_stem().is_some_and(|name| name == "tests") {
                    continue;
                }
                if path.is_dir() {
                    sources(&path, found);
                } else if !path.ends_with("connection.rs") {
                    found.push(path);
                }
            }
        }
        let mut found = Vec::new();
        sources(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut found,
        );
        assert!(found.iter().any(|path| path.ends_with("handle.rs")));
        for path in found {
            let text = std::fs::read_to_string(&path).expect("read a source");
            assert!(!text.contains("Connection::open"), "{}", path.display());
        }
    }

    /// Both ways of opening a connection leave the library initialised.
    #[test]
    fn an_open_connection_means_an_initialised_library() {
        drop(open_in_memory().expect("open"));
        assert!(INITIALISED.is_completed());
    }
}
