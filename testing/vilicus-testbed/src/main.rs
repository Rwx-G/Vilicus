//! The `vilicus-testbed` executable: built from the same workspace crates as `vilicus`, it also
//! links the reference module, and release gates that need a module or a test double run against
//! it (`doc/prd.md` FR-109, D102; `doc/architecture-spine.md` AD-3). The test doubles are
//! separate executables that ship beside it in the testbed artefact, not libraries it links.
//!
//! It is never packaged: `ci/check_packaging.py` fails when it reaches a release artefact. Without
//! an argument it exits with status 0; `vilicus-testbed core --hang main-loop` and `--hang workers`
//! run the Core with the testbed's modules until it hangs, for the release gate that sees systemd
//! restart it (Story 5.1); `core --stop-during-a-call <directory> [<audit socket>]` and
//! `--stop-during-an-endless-call <directory>` run it for the tests of its end, on the `core.db` that
//! `--create-core-db <directory>` made and `--read-core-db` reads, if one is there, and
//! `core --without-storage` with a storage library that cannot be initialised.
//! `core --unlock <directory> <audit socket>` runs it on files that the next one unlocks again, for the test
//! that kills it before it knows that an entry is recorded (Story 6.2). `core --replay <directory> <audit socket>` has root
//! replay an event that the reference module kept failing (Story 11.5), and `core --ending-consumer <directory> <audit socket>`
//! has a consumer that ends the process each time (Story 10.3). `core --peers <unit>...` opens a socket for each unit, for the release gate that has
//! doubles and intruders connect to them (Story 5.3), `core --instances <unlock> <stop> <plugin>` has systemd start the
//! plugin and the AI process double, unlocks their member once the first file exists, and stops them once the second does
//! (Stories 10.1 and 10.3), and `core --pending-delay` starts a security delay, for
//! the one that has the host's CLI end its suspension (Story 5.6). `core --access <directory> <name>` serves the
//! Gateway as the instance `name`, enrols members and has them confirm an action, for the browser tests of the web
//! client (Story 7.6). `core --setup <directory> <name>` does as that instance before it has an administrator, for the
//! browser test of the setup (Story 8.4). `core --external-content <directory> <contents> <socket> <name>` stores texts from outside as
//! records and gives them to the Gateway of the instance `name`, for the browser tests of the content origin
//! (Story 7.5). `audit --append <socket>` and `audit --status <socket>` ask the
//! audit writer something as whoever runs them (Story 6.1). A later story adds the CI test key of D102. Its tests hold the registry of the modules it links, the reference module and a
//! second module that reads it, and run the gates that need them against the Core's own paths
//! (Story 3.10): the module contract end to end, and the fault isolation release gate of AD-9.

mod access;
mod audit;
#[cfg(test)]
mod contract;
mod external;
#[cfg(test)]
mod gates;
mod peers;
mod pending;
mod reader;
mod registry;
mod replay;
mod stop;
#[cfg(test)]
mod support;

use std::path::Path;
use std::process::ExitCode;

use stop::CallLength;
use vilicus_core::process::{Hang, StartError, run_until_hang, run_without_storage};
use vilicus_core::testing::{create_core_db, read_core_db};

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let hang = match arguments[..] {
        [] => return ExitCode::SUCCESS,
        ["core", "--stop-during-a-call", directory] => {
            return ended(stop::run(directory, CallLength::Short, None));
        }
        ["core", "--stop-during-a-call", directory, audit] => {
            return ended(stop::run(directory, CallLength::Short, Some(audit)));
        }
        ["core", "--stop-during-an-endless-call", directory] => {
            return ended(stop::run(directory, CallLength::Endless, None));
        }
        ["core", "--unlock", directory, audit] => return ended(stop::unlock(directory, audit)),
        ["core", "--replay", directory, audit] => return ended(replay::run(directory, audit)),
        ["core", "--ending-consumer", directory, audit] => {
            return ended(replay::run_ending(directory, audit));
        }
        ["core", "--peers", ref units @ ..] => return ended(peers::run(units)),
        ["core", "--instances", unlock, until, plugin] => {
            return ended(peers::run_instances(unlock, until, plugin));
        }
        ["audit", "--append", socket] => return audit::append(socket),
        ["audit", "--status", socket] => return audit::status(socket),
        ["core", "--access", directory, name] => return ended(access::run(directory, name)),
        ["core", "--setup", directory, name] => return ended(access::run_setup(directory, name)),
        [
            "core",
            "--external-content",
            directory,
            contents,
            socket,
            name,
        ] => {
            return ended(external::run(directory, contents, socket, name));
        }
        ["core", "--pending-delay"] => return ended(pending::run()),
        ["core", "--create-core-db", directory] => {
            create_core_db(Path::new(directory));
            return ExitCode::SUCCESS;
        }
        ["core", "--read-core-db", directory] => {
            let read = read_core_db(Path::new(directory));
            println!("uptime: {} ms", read.uptime.as_millis());
            println!("spooled: {}", read.spooled);
            for one in read.alerts {
                println!("alert: {:?}", one.alert);
            }
            return ExitCode::SUCCESS;
        }
        ["core", "--without-storage"] => return ended(run_without_storage(registry::HANDLERS)),
        ["core", "--hang", "main-loop"] => Hang::MainLoop,
        ["core", "--hang", "workers"] => Hang::Workers,
        _ => {
            eprintln!(
                "Usage: vilicus-testbed [core --hang main-loop|workers | core --stop-during-a-call \
                 <directory> [<audit socket>] | core --stop-during-an-endless-call <directory> | core \
                 --unlock|--replay|--ending-consumer <directory> <audit socket> | core --create-core-db <directory> | core --read-core-db <directory> | core \
                 --without-storage | core --peers <unit>... | core --instances <unlock> <stop> <plugin> | core --pending-delay | core \
                 --access|--setup <directory> <name> | core --external-content <directory> <contents> <socket> <name> | audit \
                 --append|--status <socket>]"
            );
            return ExitCode::from(2);
        }
    };
    ended(run_until_hang(registry::HANDLERS, hang))
}

fn ended(core: Result<(), StartError>) -> ExitCode {
    match core {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("vilicus-testbed core: not started: {error}");
            ExitCode::FAILURE
        }
    }
}
