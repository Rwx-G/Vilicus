//! The listeners at work: who is let in, with which TLS, and what the Core says of both (PRD FR-4; D137, D138;
//! Story 7.1).
//!
//! The Gateway asks the Core whom it may serve ([`follow`]) until nothing can change any more: the bootstrap
//! completed, and the setup listener, if there is one, ended. What it does not know yet it takes for the
//! stricter answer: with the Core away since the start, only private peers are served, and the setup listener
//! has no certificate, so it closes every connection.

use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Poll;
use std::time::Duration;

use rustls::ServerConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use vilicus_proto::gateway::{GatewayReply, GatewayRequest, ListenerAddress, ListenerState};

use crate::address::canonical;
use crate::client::Core;
use crate::http::{self, HttpLimits};
use crate::listener::{self, Kind, Listener};
use crate::log::{self, RefusedPeers};
use crate::tls;

/// Pause after the kernel refused to accept, when no descriptor is left for example.
const ACCEPT_AGAIN: Duration = Duration::from_millis(200);

/// What the clients may take together. `[ASSUMPTION]`: no document fixes these values. They fit in what the
/// unit gives the process.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// Connections open at once, on all the listeners.
    pub(crate) connections: usize,
    /// Those of one peer, so that one device does not keep the others out. The reverse proxy has no such limit.
    pub(crate) of_one_peer: usize,
    /// Wait for the end of the TLS handshake.
    pub(crate) handshake: Duration,
    /// Time between two questions to the Core.
    pub(crate) ask_again: Duration,
    pub(crate) http: HttpLimits,
}

impl Limits {
    pub(crate) const GATEWAY: Self = Self {
        connections: 256,
        of_one_peer: 32,
        handshake: Duration::from_secs(10),
        ask_again: Duration::from_secs(3),
        http: HttpLimits::GATEWAY,
    };
}

/// What the Core said last.
#[derive(Clone, Default)]
struct Known {
    bootstrap_complete: bool,
    /// TLS of the setup listener, with the certificate it is made of.
    setup: Option<(Vec<u8>, Arc<ServerConfig>)>,
    setup_has_ended: bool,
}

/// The connections open, by peer.
struct Places {
    all: Arc<Semaphore>,
    of_peers: Mutex<HashMap<IpAddr, usize>>,
    of_one_peer: usize,
}

/// The place of one connection, given back as it is dropped.
struct Place {
    places: Arc<Places>,
    peer: Option<IpAddr>,
    _one_of_all: OwnedSemaphorePermit,
}

/// `peer` as it is counted: a device has as many IPv6 addresses as it likes in its network of 64 bits.
fn counted(peer: IpAddr) -> IpAddr {
    match canonical(peer) {
        IpAddr::V6(address) => Ipv6Addr::from(u128::from(address) & !u128::from(u64::MAX)).into(),
        address => address,
    }
}

impl Places {
    /// The place of a connection of `peer`, or of the proxy's; `None` when the peer has all of its own.
    fn of(self: &Arc<Self>, peer: Option<IpAddr>, one: OwnedSemaphorePermit) -> Option<Place> {
        let peer = peer.map(counted);
        if let Some(peer) = peer {
            let mut of_peers = self.of_peers.lock().unwrap_or_else(PoisonError::into_inner);
            let taken = of_peers.entry(peer).or_default();
            if *taken >= self.of_one_peer {
                return None;
            }
            *taken += 1;
        }
        Some(Place {
            places: Arc::clone(self),
            peer,
            _one_of_all: one,
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let Some(peer) = self.peer else { return };
        let of_peers = &self.places.of_peers;
        let mut of_peers = of_peers.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(taken) = of_peers.get_mut(&peer) {
            *taken -= 1;
            if *taken == 0 {
                of_peers.remove(&peer);
            }
        }
    }
}

/// What every connection shares.
struct Shared {
    core: Arc<Core>,
    /// TLS with the instance certificate, once there is one.
    instance: Option<Arc<ServerConfig>>,
    known: watch::Receiver<Known>,
    places: Arc<Places>,
    limits: Limits,
}

/// Serves `listeners` on `runtime`, for as long as it lives.
pub(crate) fn start(
    runtime: &Handle,
    listeners: Vec<Listener>,
    instance: Option<Arc<ServerConfig>>,
    core: Core,
    limits: Limits,
) -> io::Result<()> {
    let _entered = runtime.enter();
    let core = Arc::new(core);
    let setup: Vec<ListenerAddress> = listeners
        .iter()
        .filter(|listener| listener.kind == Kind::Setup)
        .map(|listener| ListenerAddress {
            address: canonical(listener.address.ip()),
            port: listener.address.port(),
        })
        .collect();
    let (tell, known) = watch::channel(Known::default());
    let shared = Arc::new(Shared {
        core: Arc::clone(&core),
        instance,
        known,
        places: Arc::new(Places {
            all: Arc::new(Semaphore::new(limits.connections)),
            of_peers: Mutex::default(),
            of_one_peer: limits.of_one_peer,
        }),
        limits,
    });
    for Listener {
        kind,
        address,
        socket,
    } in listeners
    {
        socket.set_nonblocking(true)?;
        let socket = TcpListener::from_std(socket)?;
        runtime.spawn(listen(kind, address, socket, Arc::clone(&shared)));
    }
    runtime.spawn(follow(core, setup, tell, limits.ask_again));
    Ok(())
}

/// Accepts the clients of one listener, each into a task of its own. A setup listener ends once the instance
/// has its certificate, for systemd too.
async fn listen(kind: Kind, address: SocketAddr, socket: TcpListener, shared: Arc<Shared>) {
    let has_ended = end_of_setup(kind, shared.known.clone());
    let refused = RefusedPeers::default();
    let accepting = async {
        loop {
            let Ok(one) = Arc::clone(&shared.places.all).acquire_owned().await else {
                return;
            };
            match socket.accept().await {
                Ok((stream, peer)) => {
                    if let Err(why) = let_in(kind, stream, peer.ip(), one, &shared) {
                        refused.record(kind.name(), canonical(peer.ip()), why);
                    }
                }
                Err(error) => {
                    log::line(format_args!("{}: {address}: {error}", kind.name()));
                    sleep(ACCEPT_AGAIN).await;
                }
            }
        }
    };
    first(has_ended, accepting).await;
    match listener::end(&socket) {
        Ok(()) => log::line(format_args!(
            "the setup listener on {address} ended: the instance has its certificate"
        )),
        Err(error) => log::line(format_args!(
            "the setup listener on {address} is served no more, and its port could not be closed: {error}"
        )),
    }
}

/// Comes when the setup of the instance ended, and never for a listener of another kind.
fn end_of_setup(
    kind: Kind,
    mut known: watch::Receiver<Known>,
) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        // The sender goes only with the runtime.
        if kind != Kind::Setup || known.wait_for(|known| known.setup_has_ended).await.is_err() {
            std::future::pending::<()>().await;
        }
    })
}

/// Ends with the first of `one` and `other` that does.
async fn first(one: impl Future<Output = ()>, other: impl Future<Output = ()>) {
    let (mut one, mut other) = (pin!(one), pin!(other));
    poll_fn(|context| {
        if one.as_mut().poll(context).is_ready() || other.as_mut().poll(context).is_ready() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

/// Serves `stream` in a task of its own, or closes it and says why.
fn let_in(
    kind: Kind,
    stream: TcpStream,
    peer: IpAddr,
    one: OwnedSemaphorePermit,
    shared: &Arc<Shared>,
) -> Result<(), &'static str> {
    let known = shared.known.borrow().clone();
    if !kind.takes(peer, known.bootstrap_complete) {
        return Err("it is not one this listener serves now");
    }
    let tls = match kind {
        Kind::Https | Kind::Overlay => {
            let instance = shared.instance.clone();
            Some(instance.ok_or("the instance has no certificate yet")?)
        }
        Kind::Setup => {
            let (_, setup) = known
                .setup
                .ok_or("the Core gave no temporary certificate yet")?;
            Some(setup)
        }
        Kind::Proxy => None,
    };
    let counted = (kind != Kind::Proxy).then_some(peer);
    let place = shared.places.of(counted, one);
    let place = place.ok_or("it has as many connections as one address may")?;
    let shared = Arc::clone(shared);
    tokio::spawn(async move {
        let _place = place;
        let closed = end_of_setup(kind, shared.known.clone());
        let (core, limits) = (Arc::clone(&shared.core), shared.limits);
        match tls {
            Some(tls) => {
                let handshake = TlsAcceptor::from(tls).accept(stream);
                if let Ok(Ok(stream)) = timeout(limits.handshake, handshake).await {
                    http::serve(stream, core, limits.http, closed).await;
                }
            }
            None => http::serve(stream, core, limits.http, closed).await,
        }
    });
    Ok(())
}

/// Asks the Core whom to serve, and `tell`s it, until nothing changes any more.
async fn follow(
    core: Arc<Core>,
    mut setup: Vec<ListenerAddress>,
    tell: watch::Sender<Known>,
    again: Duration,
) {
    let mut last_told = String::new();
    loop {
        let request = GatewayRequest::Listeners {
            setup: setup.clone(),
        };
        let problem = match core.ask(request).await {
            Ok(GatewayReply::Listeners(state)) => learn(state, &mut setup, &tell).err(),
            Ok(GatewayReply::Instance(_)) => Some("the Core answered something else".to_owned()),
            Err(error) => Some(error.to_string()),
        };
        // Each problem once, until it changes or goes.
        let problem = problem.unwrap_or_default();
        if problem != last_told && !problem.is_empty() {
            log::line(format_args!(
                "it is not known whom to serve: {problem}. Until it is, what was known last holds, and at \
                 first private addresses alone are served"
            ));
        }
        last_told = problem;
        if last_told.is_empty() && setup.is_empty() && tell.borrow().bootstrap_complete {
            // Those who wait for a change that comes no more keep the last value.
            tell.closed().await;
            return;
        }
        sleep(again).await;
    }
}

/// Takes what the Core said for what holds from now on. The addresses of a setup listener that ended leave
/// `setup`.
fn learn(
    state: ListenerState,
    setup: &mut Vec<ListenerAddress>,
    tell: &watch::Sender<Known>,
) -> Result<(), String> {
    let mut known = tell.borrow().clone();
    known.bootstrap_complete = state.bootstrap_complete;
    let mut refused = Ok(());
    match state.temporary {
        None => {
            if !setup.is_empty() {
                known.setup_has_ended = true;
                setup.clear();
            }
            known.setup = None;
        }
        Some(made)
            if known
                .setup
                .as_ref()
                .is_some_and(|(held, _)| *held == made.certificate) => {}
        Some(made) => {
            let certificate = made.certificate.clone();
            match tls::of_setup(made) {
                Ok(config) => known.setup = Some((certificate, config)),
                Err(error) => {
                    refused = Err(format!("the temporary certificate is refused: {error}"))
                }
            }
        }
    }
    tell.send_replace(known);
    refused
}

#[cfg(test)]
mod tests;
