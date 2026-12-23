//! The unit files a release gate installs in the guest, which gets executables only. Those of the units
//! helper (D166) are what Story 5.4 starts from for the files the package ships.

use std::io::Write;
use std::process::ExitCode;

const FILES: [(&str, &str); 4] = [
    (
        "vilicus-gate-sockets.service",
        include_str!("../units/vilicus-gate-sockets.service"),
    ),
    (
        "vilicus-plugin@.service",
        include_str!("../units/vilicus-plugin@.service"),
    ),
    (
        "vilicus-units.socket",
        include_str!("../units/vilicus-units.socket"),
    ),
    (
        "vilicus-units@.service",
        include_str!("../units/vilicus-units@.service"),
    ),
];

/// Prints the file `name`.
pub(crate) fn print(name: &str) -> ExitCode {
    let Some((_, text)) = FILES.iter().find(|(known, _)| *known == name) else {
        return ExitCode::from(2);
    };
    match std::io::stdout().write_all(text.as_bytes()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
