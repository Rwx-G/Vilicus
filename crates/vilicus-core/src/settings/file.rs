//! The settings file as bytes: what it must be before one of them is trusted.
//!
//! Whoever can write the file, or its directory, chooses the settings, so both must belong to root
//! and be writable by nobody else. The file is opened once, without following a link and without
//! waiting for a pipe's writer, and its kind, its owner, its mode and its content are all read from
//! that one descriptor. The directory is looked at by its path, before: only a user who can write
//! `/etc` could put another in its place, and that user is root.

use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use super::{Distrust, SettingsError, line_at};

/// The longest file accepted, in bytes: far above three settings and their comments.
const MAX_LENGTH: u64 = 16 * 1024;

const WRITABLE_BY_OTHERS: u32 = 0o022;

/// The text of `path`, which `owner` must own; `None` when there is no such file or no such
/// directory. Any other obstacle is an error.
pub(super) fn read(path: &Path, owner: u32) -> Result<Option<String>, SettingsError> {
    let directory = path
        .parent()
        .ok_or(SettingsError::Directory(Distrust::Kind))?;
    let Some(metadata) =
        found(fs::symlink_metadata(directory)).map_err(SettingsError::Directory)?
    else {
        return Ok(None);
    };
    trusted(&metadata, metadata.is_dir(), owner).map_err(SettingsError::Directory)?;

    let Some(file) = found(open(path)).map_err(SettingsError::File)? else {
        return Ok(None);
    };
    let metadata = file
        .metadata()
        .map_err(|error| SettingsError::File(Distrust::from(error)))?;
    trusted(&metadata, metadata.is_file(), owner).map_err(SettingsError::File)?;

    let mut bytes = Vec::new();
    file.take(MAX_LENGTH + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| SettingsError::File(Distrust::from(error)))?;
    if bytes.len() as u64 > MAX_LENGTH {
        return Err(SettingsError::TooLong { most: MAX_LENGTH });
    }
    String::from_utf8(bytes).map(Some).map_err(|error| {
        let line = line_at(error.as_bytes(), error.utf8_error().valid_up_to());
        SettingsError::Syntax { line: Some(line) }
    })
}

fn open(path: &Path) -> io::Result<File> {
    File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

/// `None` for what does not exist, and only for that.
fn found<T>(result: io::Result<T>) -> Result<Option<T>, Distrust> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Distrust::from(error)),
    }
}

fn trusted(metadata: &Metadata, right_kind: bool, owner: u32) -> Result<(), Distrust> {
    if !right_kind {
        return Err(Distrust::Kind);
    }
    if metadata.uid() != owner {
        return Err(Distrust::Owner);
    }
    if metadata.mode() & WRITABLE_BY_OTHERS != 0 {
        return Err(Distrust::Writable);
    }
    Ok(())
}

impl From<io::Error> for Distrust {
    fn from(error: io::Error) -> Self {
        // What O_NOFOLLOW answers when the last component is a link.
        if error.raw_os_error() == Some(libc::ELOOP) {
            return Self::Kind;
        }
        Self::Unreadable(error.kind())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::process::Command;

    use super::*;

    /// A directory of the test's own, with the file's path in it.
    struct Scratch {
        directory: PathBuf,
        file: PathBuf,
        owner: u32,
    }

    impl Scratch {
        fn new(label: &str) -> Self {
            let directory =
                std::env::temp_dir().join(format!("settings-{label}-{}", std::process::id()));
            fs::create_dir(&directory).expect("scratch directory");
            set_mode(&directory, 0o755);
            let owner = fs::metadata(&directory).expect("metadata").uid();
            let file = directory.join("vilicus.toml");
            Self {
                directory,
                file,
                owner,
            }
        }

        fn with(label: &str, content: &[u8]) -> Self {
            let scratch = Self::new(label);
            fs::write(&scratch.file, content).expect("written");
            set_mode(&scratch.file, 0o644);
            scratch
        }

        fn read(&self) -> Result<Option<String>, SettingsError> {
            read(&self.file, self.owner)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    fn set_mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("mode");
    }

    #[test]
    fn a_file_of_its_owner_is_read_whole() {
        let scratch = Scratch::with("read", b"backup_schedule = 12\n");
        for mode in [0o644, 0o640, 0o600, 0o444] {
            set_mode(&scratch.file, mode);
            assert_eq!(
                scratch.read(),
                Ok(Some("backup_schedule = 12\n".to_owned()))
            );
        }
    }

    #[test]
    fn a_missing_file_and_a_missing_directory_are_no_file() {
        let scratch = Scratch::new("missing");
        assert_eq!(scratch.read(), Ok(None));
        let deeper = scratch.directory.join("absent").join("vilicus.toml");
        assert_eq!(read(&deeper, scratch.owner), Ok(None));
    }

    /// An error other than "not found" is not a missing file. The release gate
    /// `package-core-checks-its-settings-file` sees the refusals of a user without the permission,
    /// which root, who may run this test, always has.
    #[test]
    fn a_path_that_cannot_be_followed_is_refused() {
        let scratch = Scratch::with("obstacle", b"");
        let below = scratch.file.join("directory").join("vilicus.toml");
        assert_eq!(
            read(&below, scratch.owner),
            Err(SettingsError::Directory(Distrust::Unreadable(
                io::ErrorKind::NotADirectory
            )))
        );
        let too_long = scratch.directory.join("a".repeat(300));
        assert!(matches!(
            read(&too_long, scratch.owner),
            Err(SettingsError::File(Distrust::Unreadable(_)))
        ));
    }

    #[test]
    fn a_link_is_refused_whatever_it_leads_to() {
        let scratch = Scratch::with("link", b"");
        let link = scratch.directory.join("link.toml");
        for target in [scratch.file.clone(), scratch.directory.join("absent")] {
            symlink(&target, &link).expect("a link");
            assert_eq!(
                read(&link, scratch.owner),
                Err(SettingsError::File(Distrust::Kind))
            );
            fs::remove_file(&link).expect("removed");
        }
        let directory = scratch.directory.join("linked");
        symlink(&scratch.directory, &directory).expect("a link");
        assert_eq!(
            read(&directory.join("vilicus.toml"), scratch.owner),
            Err(SettingsError::Directory(Distrust::Kind))
        );
    }

    /// A pipe without a writer would hold a plain open for ever.
    #[test]
    fn what_is_not_a_regular_file_is_refused_without_waiting() {
        let scratch = Scratch::new("kind");
        let made = Command::new("mkfifo").arg(&scratch.file).status();
        assert!(made.expect("mkfifo").success());
        assert_eq!(scratch.read(), Err(SettingsError::File(Distrust::Kind)));
        fs::remove_file(&scratch.file).expect("removed");
        fs::create_dir(&scratch.file).expect("a directory");
        assert_eq!(scratch.read(), Err(SettingsError::File(Distrust::Kind)));
        let in_a_file = scratch.directory.join("plain");
        fs::write(&in_a_file, b"").expect("written");
        assert_eq!(
            read(&in_a_file.join("vilicus.toml"), scratch.owner),
            Err(SettingsError::Directory(Distrust::Kind))
        );
    }

    /// Only root can give a file away, so the file of another user in a directory of the right owner
    /// is the release gate's, `package-core-checks-its-settings-file`.
    #[test]
    fn another_owner_is_refused() {
        let scratch = Scratch::with("owner", b"");
        assert_eq!(
            read(&scratch.file, scratch.owner + 1),
            Err(SettingsError::Directory(Distrust::Owner))
        );
        let metadata = fs::metadata(&scratch.file).expect("metadata");
        assert_eq!(
            trusted(&metadata, true, scratch.owner + 1),
            Err(Distrust::Owner)
        );
    }

    #[test]
    fn a_file_or_directory_that_others_can_write_is_refused() {
        let scratch = Scratch::with("mode", b"");
        for bit in [0o020, 0o002] {
            set_mode(&scratch.file, 0o644 | bit);
            assert_eq!(scratch.read(), Err(SettingsError::File(Distrust::Writable)));
            set_mode(&scratch.file, 0o644);
            set_mode(&scratch.directory, 0o755 | bit);
            assert_eq!(
                scratch.read(),
                Err(SettingsError::Directory(Distrust::Writable))
            );
            set_mode(&scratch.directory, 0o755);
        }
        assert_eq!(scratch.read(), Ok(Some(String::new())));
    }

    /// Without the file, the directory's owner still decides that the defaults were meant.
    #[test]
    fn a_missing_file_in_a_directory_that_others_can_write_is_refused() {
        let scratch = Scratch::new("emptied");
        set_mode(&scratch.directory, 0o777);
        assert_eq!(
            scratch.read(),
            Err(SettingsError::Directory(Distrust::Writable))
        );
    }

    #[test]
    fn a_file_over_the_bound_is_refused() {
        let longest = usize::try_from(MAX_LENGTH).expect("fits");
        let scratch = Scratch::with("length", &vec![b'#'; longest]);
        assert_eq!(scratch.read().map(|text| text.map(|text| text.len())), {
            Ok(Some(longest))
        });
        fs::write(&scratch.file, vec![b'#'; longest + 1]).expect("written");
        assert_eq!(
            scratch.read(),
            Err(SettingsError::TooLong { most: MAX_LENGTH })
        );
    }

    #[test]
    fn a_file_that_is_not_text_is_refused_by_its_line() {
        let scratch = Scratch::with("text", b"# one\n# two\n\xff\n");
        assert_eq!(scratch.read(), Err(SettingsError::Syntax { line: Some(3) }));
    }
}
