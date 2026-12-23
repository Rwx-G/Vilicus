//! Story 5.4 on the shipped unit files and the executables they start: a unit whose process does not
//! exist yet says so to whoever reads its status.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Stdio};

const NOT_BUILT: &str = "(not built in this version)";

/// Each shipped service: its `Description=` and its `ExecStart=`.
fn services() -> BTreeMap<String, (String, String)> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/systemd");
    let mut services = BTreeMap::new();
    for entry in std::fs::read_dir(directory).expect("the unit files") {
        let path = entry.expect("an entry").path();
        if path.extension().is_none_or(|kind| kind != "service") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("read");
        let value = |key: &str| {
            let line = text.lines().find_map(|line| line.strip_prefix(key));
            line.unwrap_or_else(|| panic!("{} has no {key}", path.display()))
                .to_owned()
        };
        let name = path.file_name().expect("a name").to_string_lossy();
        services.insert(
            name.into_owned(),
            (value("Description="), value("ExecStart=")),
        );
    }
    services
}

/// Whether `vilicus <role>` is a role that runs, asked of the executable itself.
fn is_built(role: &str) -> bool {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vilicus"))
        .arg(role)
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("started");
    let mut line = String::new();
    let messages = child.stderr.take().expect("piped");
    std::io::BufRead::read_line(&mut std::io::BufReader::new(messages), &mut line).expect("UTF-8");
    let _ = child.kill();
    child.wait().expect("ended");
    !(line.contains("is not built in this version") || line.starts_with("Usage:"))
}

#[test]
fn a_unit_says_that_its_process_is_not_built_exactly_while_it_is_not() {
    let services = services();
    let mut roles = 0;
    for (name, (description, command)) in &services {
        if let Some(arguments) = command.strip_prefix("/usr/bin/vilicus ") {
            let role = arguments.split(' ').next().expect("a role");
            assert_eq!(
                description.contains(NOT_BUILT),
                !is_built(role),
                "{name}: {description}"
            );
            roles += 1;
        }
    }
    assert!(roles > 1);
}
