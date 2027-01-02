//! The Gateway's process.

use std::fmt;
use std::io;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use sd_notify::NotifyState;
use tokio::runtime::Builder;

use crate::certificate::Given;
use crate::client::Core;
use crate::listener::{self, Refused};
use crate::server::{self, Limits, Pulse};
use crate::tls::{self, CertificateError};
use crate::{activation, log};

/// Where systemd puts the credentials of the Gateway's unit. No variable of the environment is read for it.
const CREDENTIALS: &str = "/run/credentials/vilicus-gateway.service";

/// Threads of the runtime: the Gateway waits for sockets, and its handshakes are short.
const WORKERS: usize = 2;

/// Keep-alives that fit in the `WatchdogSec=` of the unit at least.
const BEATS_PER_WATCHDOG: u32 = 10;

/// Why the Gateway did not start.
enum Failed {
    Activation(io::Error),
    Sockets(Refused),
    Certificate(CertificateError),
    Runtime(io::Error),
}

impl fmt::Display for Failed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Activation(error) => write!(formatter, "the sockets systemd passed: {error}"),
            Self::Sockets(refused) => refused.fmt(formatter),
            Self::Certificate(error) => error.fmt(formatter),
            Self::Runtime(error) => write!(formatter, "the runtime: {error}"),
        }
    }
}

/// Runs the Gateway role until it is stopped. It returns only when it cannot start, and systemd then starts it
/// again. SIGTERM ends it at once: it keeps nothing.
pub fn run() -> ExitCode {
    let Err(failed) = serve();
    log::line(format_args!("not started: {failed}"));
    ExitCode::FAILURE
}

fn serve() -> Result<std::convert::Infallible, Failed> {
    let passed = activation::take().map_err(Failed::Activation)?;
    let listeners = listener::take(passed).map_err(Failed::Sockets)?;
    let runtime = Builder::new_multi_thread()
        .worker_threads(WORKERS)
        .enable_all()
        .build()
        .map_err(Failed::Runtime)?;
    let core = Core::installed();
    let given = match tls::of_instance(Path::new(CREDENTIALS)) {
        Ok(instance) => instance.map_or(Given::Nothing, Given::Pair),
        // Whoever sets the instance up is told what is wrong with what they gave it. Afterwards the Gateway does not
        // start, which the program that renewed the certificate sees.
        Err(error) if runtime.block_on(server::is_setup_pending(&core)) => Given::Refused(error),
        Err(error) => return Err(Failed::Certificate(error)),
    };
    let places: Vec<String> = listeners
        .iter()
        .map(|listener| format!("{} {}", listener.kind.name(), listener.address))
        .collect();
    let certificate = match given {
        Given::Pair(_) => "its",
        Given::Nothing | Given::Refused(_) => "no",
    };
    let pulse = server::start(runtime.handle(), listeners, given, core, Limits::GATEWAY)
        .map_err(Failed::Runtime)?;
    log::line(format_args!(
        "ready, with {certificate} instance certificate, on {}",
        places.join(", ")
    ));
    if let Err(error) = sd_notify::notify(&[NotifyState::Ready]) {
        log::line(format_args!(
            "systemd was not told that the Gateway is ready: {error}"
        ));
    }
    if let Some(watchdog) = sd_notify::watchdog_enabled() {
        runtime.spawn(keep_alive(pulse, watchdog, || {
            // One that is lost is made up by the next.
            let _ = sd_notify::notify(&[NotifyState::Watchdog]);
        }));
    }
    runtime.block_on(std::future::pending())
}

/// Has systemd told by `tell`, often within `watchdog`, for as long as the loops that take the clients answer. A Core
/// that is away changes nothing of it: to start the Gateway again would not bring it back.
async fn keep_alive(mut pulse: Pulse, watchdog: Duration, tell: impl Fn()) {
    loop {
        pulse.beat().await;
        tell();
        tokio::time::sleep(watchdog / BEATS_PER_WATCHDOG).await;
    }
}

#[cfg(test)]
mod tests;
