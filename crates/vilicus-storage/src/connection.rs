//! Every connection of the crate is opened here, once SQLite and SQLCipher are both initialised.
//!
//! The first connection of a process initialises them, and SQLite reports itself initialised before
//! it runs SQLCipher's part (`SQLITE_EXTRA_INIT`, outside its mutex, in `sqlite3Initialize` of the
//! amalgamation). Another thread that opened and keyed a file in between was refused, "could not
//! key the database" (Story 5.1). So one thread initialises both, and the others wait for it.
//!
//! A failure is returned, and the next call tries again. SQLite's own part then runs again;
//! SQLCipher's does not, because SQLite calls it once per process, so its failure lasts until the
//! process ends. The Core therefore initialises the library as it starts, and does not start
//! without it.

use std::path::Path;
use std::sync::{Mutex, PoisonError};

use rusqlite::{Connection, OpenFlags};

use crate::{KEY_TEXT_LEN, Result, ffi};

/// Whether the library is initialised, set once and only by a success.
struct Initialisation(Mutex<bool>);

impl Initialisation {
    /// Returns once the library is initialised: by an earlier call, or by `attempt`, which one
    /// thread runs while the others wait.
    fn finish(&self, attempt: impl FnOnce() -> Result<()>) -> Result<()> {
        let mut done = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !*done {
            attempt()?;
            *done = true;
        }
        Ok(())
    }
}

static LIBRARY: Initialisation = Initialisation(Mutex::new(false));

/// A key text that protects nothing: it keys the empty in-memory database of [`attempt`].
const PROBE_KEY_TEXT: [u8; KEY_TEXT_LEN] = {
    let mut text = [b'0'; KEY_TEXT_LEN];
    text[0] = b'x';
    text[1] = b'\'';
    text[KEY_TEXT_LEN - 1] = b'\'';
    text
};

/// Initialises SQLite by a first connection, then has SQLCipher key it, which it refuses when its
/// own part failed.
fn attempt() -> Result<()> {
    let connection = Connection::open_in_memory()?;
    Ok(ffi::key(&connection, &PROBE_KEY_TEXT)?)
}

/// Initialises SQLite and SQLCipher, unless an earlier call did. The Core calls it before it
/// reports itself ready; every open of the crate goes through it.
pub fn initialise() -> Result<()> {
    LIBRARY.finish(attempt)
}

/// A connection to the database at `path`.
pub(crate) fn open(path: &Path, flags: OpenFlags) -> Result<Connection> {
    initialise()?;
    Ok(Connection::open_with_flags(path, flags)?)
}

/// A connection to a new in-memory database.
pub(crate) fn open_in_memory() -> Result<Connection> {
    initialise()?;
    Ok(Connection::open_in_memory()?)
}

/// A connection without the storage layer's setup, for a test that looks at a file from outside.
#[cfg(test)]
pub(crate) fn open_bare(path: impl AsRef<Path>) -> Connection {
    initialise().expect("the library is initialised");
    Connection::open(path).expect("open without the storage layer")
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;
    use crate::Error;

    /// No other source opens a connection, which would skip the wait. The tests of this crate and
    /// of the Core look at files from outside through [`open_bare`] and the Core's own.
    #[test]
    fn no_other_source_opens_a_connection() {
        fn sources(directory: &Path, found: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(directory).expect("read the directory") {
                let path = entry.expect("an entry").path();
                if path.is_dir() {
                    sources(&path, found);
                } else {
                    found.push(path);
                }
            }
        }
        let mut found = Vec::new();
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        for member in ["vilicus-storage", "vilicus-core"] {
            sources(&crates.join(member).join("src"), &mut found);
        }
        let mut opening = 0;
        for path in &found {
            let text = std::fs::read_to_string(path).expect("read a source");
            if text.contains("Connection::open") {
                opening += 1;
                assert!(
                    path.ends_with("connection.rs") || path.ends_with("record/tests.rs"),
                    "{}",
                    path.display()
                );
            }
        }
        assert_eq!(opening, 2);
    }

    fn failure() -> Error {
        Error::SetupMismatch {
            setting: "library",
            expected: "initialised".to_owned(),
            found: "refused".to_owned(),
        }
    }

    /// A failed attempt is an error, not a success, and the next call tries again; once one
    /// succeeded no other runs.
    #[test]
    fn a_failed_initialisation_is_reported_and_tried_again() {
        let library = Initialisation(Mutex::new(false));
        assert!(library.finish(|| Err(failure())).is_err());
        assert!(library.finish(|| Err(failure())).is_err());
        library.finish(|| Ok(())).expect("tried again");
        library
            .finish(|| panic!("initialised already"))
            .expect("kept");
    }

    /// A thread that comes during the first attempt waits for its end and makes none of its own.
    #[test]
    fn another_thread_waits_for_the_first_attempt() {
        let library = Initialisation(Mutex::new(false));
        let (first_runs, first_running) = mpsc::channel();
        let (second_runs, second_running) = mpsc::channel();
        let shared = &library;
        std::thread::scope(|scope| {
            scope.spawn(move || {
                shared.finish(|| {
                    first_runs.send(()).expect("the test waits");
                    // Without the wait the second attempt runs now, and says so.
                    let second = second_running.recv_timeout(Duration::from_millis(300));
                    assert!(second.is_err(), "a second attempt runs beside the first");
                    Ok(())
                })
            });
            first_running.recv().expect("the first attempt runs");
            shared
                .finish(|| {
                    second_runs.send(()).expect("the first attempt waits");
                    Ok(())
                })
                .expect("initialised");
        });
    }

    /// The attempt asks SQLCipher itself, not SQLite alone: its probe is a key SQLCipher takes.
    #[test]
    fn the_library_is_initialised_with_sqlcipher() {
        initialise().expect("initialised");
        crate::handle::check_key_text(&PROBE_KEY_TEXT).expect("a raw key text");
    }
}
