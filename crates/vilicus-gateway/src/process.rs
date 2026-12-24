//! The Gateway's process.

use std::fmt;
use std::io;
use std::path::Path;
use std::process::ExitCode;

use sd_notify::NotifyState;
use tokio::runtime::Builder;

use crate::client::Core;
use crate::listener::{self, Refused};
use crate::server::{self, Limits};
use crate::tls::{self, CertificateError};
use crate::{activation, log};

/// Where systemd puts the credentials of the Gateway's unit. No variable of the environment is read for it.
const CREDENTIALS: &str = "/run/credentials/vilicus-gateway.service";

/// Threads of the runtime: the Gateway waits for sockets, and its handshakes are short.
const WORKERS: usize = 2;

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
    let instance = tls::of_instance(Path::new(CREDENTIALS)).map_err(Failed::Certificate)?;
    let runtime = Builder::new_multi_thread()
        .worker_threads(WORKERS)
        .enable_all()
        .build()
        .map_err(Failed::Runtime)?;
    let places: Vec<String> = listeners
        .iter()
        .map(|listener| format!("{} {}", listener.kind.name(), listener.address))
        .collect();
    let certificate = if instance.is_some() { "its" } else { "no" };
    server::start(
        runtime.handle(),
        listeners,
        instance,
        Core::installed(),
        Limits::GATEWAY,
    )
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
    runtime.block_on(std::future::pending())
}
