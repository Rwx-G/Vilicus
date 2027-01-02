//! A time as the clock of the host shows it, with its zone: the operator compares it with what they remember. The rules
//! of the zone are the host's, so its own program tells it.

use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;

use vilicus_core::host_cli::UtcMillis;

use super::program::{Program, Words};

const PROGRAM: &str = "/usr/bin/date";

const BOUND: Duration = Duration::from_secs(4);

/// Longer than any time it tells, and shorter than a pipe.
const MAX_ANSWER_LEN: u64 = 128;

/// `at` in the zone of the host, or in UTC when the host does not say.
pub(super) fn local_time(at: UtcMillis) -> String {
    told_by(Path::new(PROGRAM), at).unwrap_or_else(|_| at.to_string())
}

fn told_by(program: &Path, at: UtcMillis) -> io::Result<String> {
    let mut said = String::new();
    let at = format!("--date=@{}", at.as_millis().div_euclid(1000));
    let program = Program {
        path: program,
        bound: BOUND,
        words: Words::Dropped,
        variables: &[],
    };
    let status = program.run(
        &[&at, "+%Y-%m-%d %H:%M:%S %Z (UTC%:z)"],
        &mut |_| Ok(()),
        &mut |output| {
            output
                .take(MAX_ANSWER_LEN)
                .read_to_string(&mut said)
                .map(drop)
        },
    )?;
    let time = said.strip_suffix('\n').unwrap_or_default();
    let is_told = status.success() && !time.is_empty() && !time.contains(char::is_control);
    is_told
        .then(|| time.to_owned())
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

#[cfg(test)]
mod tests {
    use super::super::program::tests::with_script;
    use super::*;

    #[test]
    fn a_time_is_told_with_its_zone() {
        let at = UtcMillis::from_millis(1_700_000_000_999).expect("in range");
        let told = local_time(at);
        assert!(
            told.contains("2023-11-1") && told.contains("(UTC"),
            "{told}"
        );
        let of_script =
            |label: &str, script: &str| with_script(label, script, |program| told_by(program, at));
        let arguments = of_script("date-arguments", "echo \"$*\"").expect("told");
        assert!(arguments.starts_with("--date=@1700000000 +"), "{arguments}");
        for (label, script) in [
            ("date-failed", "echo 1; exit 1"),
            ("date-empty", "echo"),
            ("date-control", "printf '1\\033[2J\\n'"),
        ] {
            let refused = of_script(label, script).expect_err(label);
            assert_eq!(refused.kind(), io::ErrorKind::InvalidData, "{label}");
        }
    }
}
