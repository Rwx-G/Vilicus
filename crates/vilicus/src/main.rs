//! The `vilicus` executable: one binary whose subcommands run the Core, the Gateway, the audit
//! writer, the egress proxy and each AI process role as separate systemd units, and the host CLI
//! (`vilicus <noun> <verb>`).
//!
//! It links no test crate: the reference module and the test doubles reach `vilicus-testbed`
//! only (`doc/architecture-spine.md`, AD-2, AD-3 and Consistency Conventions, CLI).

mod cli;
mod registry;

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;

use cli::{Command, End};

// The Gateway asks the Core for no more at once than it takes on a connection.
const _: () =
    assert!(vilicus_gateway::REQUESTS_AT_ONCE <= vilicus_core::sockets::Limits::CORE.requests);

/// Runs what the command line names. The Core sets its key memory up before anything else
/// ([`vilicus_core::process::run`]), so nothing here starts a thread or reads anything.
fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    match cli::parse(arguments.iter().cloned(), cli::COMMANDS) {
        Some(Command::Core) => match vilicus_core::process::run(registry::HANDLERS) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                // Nobody left to tell when standard error is closed; the status says it.
                let _ = writeln!(std::io::stderr(), "vilicus core: not started: {error}");
                ExitCode::FAILURE
            }
        },
        Some(Command::Gateway) => vilicus_gateway::run(),
        Some(Command::GatewayAddresses) => vilicus_gateway::socket_units::run(),
        Some(Command::HostSecretCheck) => cli::host_secret::check(),
        Some(Command::SwapLook) => cli::swap::leave(),
        Some(Command::SwapCheck) => cli::swap::check(),
        Some(Command::Audit) => vilicus_audit::run(),
        Some(Command::Egress) => vilicus_egress::run(),
        Some(Command::Ended(holder, end)) => {
            if end == End::NoCredentials {
                let _ = std::io::stderr().write_all(cli::no_credentials(holder).as_bytes());
            }
            ExitCode::SUCCESS
        }
        Some(Command::Host(command)) => cli::run(command, cli::words_after(command, arguments)),
        Some(Command::HostOnOne(command, id)) => cli::run_on_one(command, id),
        Some(Command::Help) => print(&cli::usage(cli::COMMANDS)),
        Some(Command::Version) => print(concat!("vilicus ", env!("CARGO_PKG_VERSION"), "\n")),
        None => {
            let refused = cli::refused(&arguments, cli::COMMANDS);
            let _ = std::io::stderr().write_all(refused.as_bytes());
            ExitCode::from(cli::USAGE_ERROR)
        }
    }
}

/// Writes `text` to standard output: a failure is the command's.
fn print(text: &str) -> ExitCode {
    match std::io::stdout().write_all(text.as_bytes()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
