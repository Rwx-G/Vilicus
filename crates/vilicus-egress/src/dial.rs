//! Reaching one of the checked addresses.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout};

use crate::race::{First, first};

/// How long after one address the next is tried, while the earlier ones are pending: the delay RFC 8305
/// recommends.
const STAGGER: Duration = Duration::from_millis(250);

/// Addresses tried for one tunnel, each with a socket of its own until one answers: a name may have many
/// more. `[ASSUMPTION]`.
const MAX_DIALS: usize = 8;

/// What [`Dial::dial`] gives, once awaited.
pub(crate) type Dialled = Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send>>;

/// How an address is reached.
pub(crate) trait Dial: Send + Sync + 'static {
    /// Connects to `address` and no other.
    fn dial(&self, address: SocketAddr) -> Dialled;
}

/// Over the network of the host.
pub(crate) struct Direct;

impl Dial for Direct {
    fn dial(&self, address: SocketAddr) -> Dialled {
        Box::pin(TcpStream::connect(address))
    }
}

/// Connects to the first of `addresses` that answers within `deadline`, the two families in turn, and no
/// more than [`MAX_DIALS`] of them. The others are given up.
pub(crate) async fn any(
    dialer: &Arc<dyn Dial>,
    addresses: Vec<SocketAddr>,
    deadline: Duration,
) -> Result<(SocketAddr, TcpStream), String> {
    let attempt = async {
        let mut errors = Vec::new();
        let mut pending = JoinSet::new();
        for address in interleaved(addresses).into_iter().take(MAX_DIALS) {
            let dialled = dialer.dial(address);
            pending.spawn(async move { (address, dialled.await) });
            let next = Instant::now() + STAGGER;
            loop {
                match first(pending.join_next(), sleep_until(next)).await {
                    First::A(Some(Ok((address, Ok(stream))))) => return Ok((address, stream)),
                    First::A(Some(Ok((address, Err(error))))) => {
                        errors.push(format!("{address}: {error}"));
                    }
                    First::A(Some(Err(_))) => {}
                    // None is pending, so the next is not waited for.
                    First::A(None) | First::B(()) => break,
                }
            }
        }
        while let Some(ended) = pending.join_next().await {
            match ended {
                Ok((address, Ok(stream))) => return Ok((address, stream)),
                Ok((address, Err(error))) => errors.push(format!("{address}: {error}")),
                Err(_) => {}
            }
        }
        Err(format!("upstream connect failed ({})", errors.join("; ")))
    };
    timeout(deadline, attempt)
        .await
        .unwrap_or_else(|_| Err("upstream connect deadline reached".to_owned()))
}

/// IPv6 first, then each family in turn, in the order of the answer (RFC 8305 section 4).
fn interleaved(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let (six, four): (Vec<_>, Vec<_>) = addresses.into_iter().partition(SocketAddr::is_ipv6);
    let mut order = Vec::with_capacity(six.len() + four.len());
    let (mut six, mut four) = (six.into_iter(), four.into_iter());
    loop {
        match (six.next(), four.next()) {
            (None, None) => return order,
            (a, b) => order.extend(a.into_iter().chain(b)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn families_are_interleaved_ipv6_first() {
        let texts = [
            "203.0.113.1:1",
            "203.0.113.2:1",
            "[2001:db8::1]:1",
            "203.0.113.3:1",
        ];
        let given = texts.map(|text| text.parse().expect("an address"));
        let expected = [2, 0, 1, 3].map(|index| given[index]);
        assert_eq!(interleaved(given.to_vec()), expected);
    }
}
