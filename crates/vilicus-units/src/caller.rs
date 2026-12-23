//! Who connected, as systemd saw it.
//!
//! systemd reads the credentials of a client of an `Accept=yes` socket from the kernel, and ends the
//! instance name of the unit it starts with the user's number: `<number>-<pid>-<uid>`, the middle part
//! with an addition in later versions. The standard library has no stable way to ask the kernel here.
//!
//! The mode of the socket already keeps every user but its owner out. This check holds when a changed
//! unit file opens it to others.

use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Whether the caller `instance` names is the user that owns `socket`. Not known is no.
pub(crate) fn is_owner(instance: &str, socket: &Path) -> bool {
    let owner = std::fs::symlink_metadata(socket).map(|found| found.uid());
    matches!((uid(instance), owner), (Some(uid), Ok(owner)) if uid == owner)
}

fn uid(instance: &str) -> Option<u32> {
    let (_, uid) = instance.rsplit_once('-')?;
    let is_number = !uid.is_empty() && uid.bytes().all(|byte| byte.is_ascii_digit());
    is_number.then(|| uid.parse().ok())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_user_is_the_end_of_the_instance_name() {
        assert_eq!(uid("3-1234-998"), Some(998));
        assert_eq!(uid("3-1234_5678-0"), Some(0));
        for unknown in [
            "",
            "3",
            "3-1234-",
            "3-unknown",
            "3-1234-+5",
            "3-1-4294967296",
        ] {
            assert_eq!(uid(unknown), None, "{unknown}");
        }
    }

    #[test]
    fn the_owner_of_the_socket_alone_is_the_caller_to_serve() {
        let file = std::env::temp_dir().join(format!("vilicus-units-owner-{}", std::process::id()));
        std::fs::write(&file, "").expect("written");
        let owner = std::fs::metadata(&file).expect("there").uid();
        assert!(is_owner(&format!("1-2-{owner}"), &file));
        assert!(!is_owner(&format!("1-2-{}", owner + 1), &file));
        assert!(!is_owner("1-unknown", &file));
        std::fs::remove_file(&file).expect("removed");
        assert!(!is_owner(&format!("1-2-{owner}"), &file), "no socket");
    }
}
