//! The listeners at work: who is let in, with which TLS, and what the Core says of both (PRD FR-4; D137, D138;
//! Story 7.1).
//!
//! The Gateway asks the Core whom it may serve ([`follow`]) until nothing can change any more: the bootstrap
//! completed, the instance named, and the setup listener, if there is one, ended. It says with each question what it
//! has for the name of the instance, that chosen for it included ([`Given`]). An instance that is renamed has another
//! certificate, which is read as the Gateway starts. What it does not know yet it takes for the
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
use rustls::pki_types::UnixTime;
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use vilicus_proto::client::Ask;
use vilicus_proto::client::CertificateFinding;
use vilicus_proto::gateway::{
    CertificateReport, GatewayReply, GatewayRequest, ListenerAddress, ListenerState, Naming,
};
use vilicus_types::InstanceName;

use crate::certificate::{Found, Given};
use crate::client::Core;
use crate::host::Entrance;
use crate::http::{self, HttpLimits};
use crate::listener::{self, Kind, Listener};
use crate::log::{self, Seldom};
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
    /// The same once nothing but the time changes what the Core is told: the end of the instance certificate.
    pub(crate) tell_again: Duration,
    pub(crate) http: HttpLimits,
}

impl Limits {
    pub(crate) const GATEWAY: Self = Self {
        connections: 256,
        of_one_peer: 32,
        handshake: Duration::from_secs(10),
        ask_again: Duration::from_secs(3),
        // `[ASSUMPTION]`. The lead time of the alert is told in days.
        tell_again: Duration::from_secs(24 * 60 * 60),
        http: HttpLimits::GATEWAY,
    };
}

/// What the Core said last.
#[derive(Clone, Default)]
pub(crate) struct Known {
    /// `None` until the Core was asked once, whatever became of that.
    pub(crate) naming: Option<Naming>,
    /// The name that was chosen for the instance, which it does not have yet.
    pub(crate) chosen: Option<InstanceName>,
    /// The origins of the setup page, until the setup listener ends.
    pub(crate) setup_pages: Arc<[String]>,
    pub(crate) bootstrap_complete: bool,
    /// TLS of the setup listener, with the certificate it is made of.
    setup: Option<(Vec<u8>, Arc<ServerConfig>)>,
    setup_has_ended: bool,
}

impl Known {
    /// The name the instance has, or is to have.
    fn name(&self) -> Option<&InstanceName> {
        match &self.naming {
            Some(Naming::Named(name)) => Some(name),
            _ => self.chosen.as_ref(),
        }
    }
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
    match peer.to_canonical() {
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
    /// What there is a listener for.
    kinds: Vec<Kind>,
    /// TLS with the instance certificate, once there is one.
    instance: Option<Arc<ServerConfig>>,
    known: watch::Receiver<Known>,
    places: Arc<Places>,
    /// What the kernel says when it hands over no connection, for all the listeners.
    not_accepted: Seldom,
    limits: Limits,
}

/// Serves `listeners` on `runtime`, for as long as it lives.
pub(crate) fn start(
    runtime: &Handle,
    listeners: Vec<Listener>,
    given: Given,
    core: Core,
    limits: Limits,
) -> io::Result<()> {
    let _entered = runtime.enter();
    let core = Arc::new(core);
    let has_proxy = listeners.iter().any(|listener| listener.kind.is_of_proxy());
    let setup: Vec<ListenerAddress> = listeners
        .iter()
        .filter(|listener| listener.kind == Kind::Setup)
        .map(|listener| ListenerAddress {
            address: listener.address.ip().to_canonical(),
            port: listener.address.port(),
        })
        .collect();
    let origin = |page: &ListenerAddress| page.to_url().trim_end_matches('/').to_owned();
    let (tell, known) = watch::channel(Known {
        setup_pages: setup.iter().map(origin).collect(),
        ..Known::default()
    });
    let shared = Arc::new(Shared {
        core: Arc::clone(&core),
        kinds: listeners.iter().map(|listener| listener.kind).collect(),
        instance: given.tls(),
        known,
        places: Arc::new(Places {
            all: Arc::new(Semaphore::new(limits.connections)),
            of_peers: Mutex::default(),
            of_one_peer: limits.of_one_peer,
        }),
        not_accepted: Seldom::default(),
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
    let has = Has { given, has_proxy };
    runtime.spawn(follow(core, has, setup, tell, limits));
    Ok(())
}

/// Serves one listener. That of the setup ends once the instance has its certificate, for systemd too.
async fn listen(kind: Kind, address: SocketAddr, socket: TcpListener, shared: Arc<Shared>) {
    let has_ended = end_of_setup(kind, shared.known.clone());
    first(
        has_ended,
        accept(kind, address, || socket.accept(), &shared),
    )
    .await;
    let name = kind.name();
    match listener::end(&socket) {
        Ok(()) => log::line(format_args!("the {name} listener on {address} is closed")),
        Err(error) => log::line(format_args!(
            "the {name} listener on {address} is served no more, and its port could not be closed: {error}"
        )),
    }
}

/// Takes the clients that `next` gives, each into a task of its own, until the socket listens no more. A client
/// waits for its place here, not the listener before it has one: a listener nobody uses holds none.
async fn accept<F>(kind: Kind, address: SocketAddr, next: impl Fn() -> F, shared: &Arc<Shared>)
where
    F: Future<Output = io::Result<(TcpStream, SocketAddr)>>,
{
    let refused = Seldom::default();
    let name = kind.name();
    loop {
        let (stream, peer) = match next().await {
            Ok(client) => client,
            // It was shut down, by the Gateway that ran before this one: systemd hands it over again.
            Err(error) if error.kind() == io::ErrorKind::InvalidInput => return,
            Err(error) => {
                shared.not_accepted.line(format_args!(
                    "{name}: no connection is taken on {address}: {error}"
                ));
                sleep(ACCEPT_AGAIN).await;
                continue;
            }
        };
        let Ok(one) = Arc::clone(&shared.places.all).acquire_owned().await else {
            return;
        };
        let peer = peer.ip().to_canonical();
        if let Err(why) = let_in(kind, stream, peer, one, shared) {
            refused.line(format_args!(
                "{name}: refused a connection from {peer}: {why}"
            ));
        }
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
        Kind::Https | Kind::Overlay | Kind::Content | Kind::OverlayContent => {
            let instance = shared.instance.clone();
            Some(instance.ok_or("the instance has no certificate yet")?)
        }
        Kind::Setup => {
            let (_, setup) = known
                .setup
                .ok_or("the Core gave no temporary certificate yet")?;
            Some(setup)
        }
        Kind::Proxy | Kind::ProxyContent => None,
    };
    let counted = (!kind.is_of_proxy()).then_some(peer);
    let place = shared.places.of(counted, one);
    let place = place.ok_or("it has as many connections as one address may")?;
    let from = place.peer;
    let local = stream.local_addr();
    let address = local.map_err(|_| "it is gone already")?.ip();
    let has_frame = kind
        .of_content()
        .is_some_and(|kind| shared.kinds.contains(&kind));
    let entrance = Entrance {
        kind,
        address,
        peer,
        has_frame,
        has_setup: kind == Kind::Setup,
    };
    let shared = Arc::clone(shared);
    tokio::spawn(async move {
        let _place = place;
        let closed = end_of_setup(kind, shared.known.clone());
        let (core, limits) = (Arc::clone(&shared.core), shared.limits.http);
        let known = shared.known.clone();
        match tls {
            Some(tls) => {
                let handshake = TlsAcceptor::from(tls).accept(stream);
                if let Ok(Ok(stream)) = timeout(shared.limits.handshake, handshake).await {
                    http::serve(entrance, known, stream, from, core, limits, closed).await;
                }
            }
            None => http::serve(entrance, known, stream, from, core, limits, closed).await,
        }
    });
    Ok(())
}

/// What the Gateway has for a browser that comes to the name of the instance.
struct Has {
    given: Given,
    has_proxy: bool,
}

impl Has {
    /// What this is for `name`, which is told in `told` when it changed and there is something wrong with it.
    fn report(
        &self,
        name: InstanceName,
        told: &mut Option<CertificateFinding>,
    ) -> CertificateReport {
        let Found {
            finding,
            ends,
            problem,
        } = if self.has_proxy {
            Found {
                finding: CertificateFinding::BehindProxy,
                ends: None,
                problem: None,
            }
        } else {
            self.given.finding(&name, UnixTime::now())
        };
        if let Some(problem) = problem.filter(|_| told.as_ref() != Some(&finding)) {
            log::line(format_args!(
                "what it was given for {name} is not a certificate a browser takes: {problem}"
            ));
        }
        *told = Some(finding.clone());
        CertificateReport {
            name,
            finding,
            ends,
        }
    }

    /// Whether it serves a certificate, whose end the Core watches.
    fn has_an_end(&self) -> bool {
        !self.has_proxy && matches!(self.given, Given::Pair(_))
    }
}

/// Whether the Core says that the instance has neither a name nor an administrator yet. One that does not say so is
/// taken for the other.
pub(crate) async fn is_setup_pending(core: &Core) -> bool {
    let request = GatewayRequest::Listeners {
        setup: Vec::new(),
        certificate: None,
    };
    let answer = core.ask(None, Ask::read(request)).await;
    matches!(
        answer,
        Ok(GatewayReply::Listeners(ListenerState {
            bootstrap_complete: false,
            naming: Naming::Unnamed,
            ..
        }))
    )
}

/// Asks the Core whom to serve, and `tell`s it, until nothing changes any more. A Gateway that serves the instance
/// certificate goes on, seldom, as the Core learns from it that the end of it is near.
async fn follow(
    core: Arc<Core>,
    has: Has,
    mut setup: Vec<ListenerAddress>,
    tell: watch::Sender<Known>,
    limits: Limits,
) {
    let mut last_told = String::new();
    let mut last_finding = None;
    loop {
        let name = tell.borrow().name().cloned();
        let request = GatewayRequest::Listeners {
            setup: setup.clone(),
            certificate: name.clone().map(|name| has.report(name, &mut last_finding)),
        };
        let problem = match core.ask(None, Ask::read(request)).await {
            Ok(GatewayReply::Listeners(state)) => learn(state, &mut setup, &tell).err(),
            Ok(_) => Some("the Core answered something else".to_owned()),
            Err(error) => Some(error.to_string()),
        };
        tell.send_if_modified(|known| {
            let is_first = known.naming.is_none();
            known.naming.get_or_insert(Naming::Unread);
            is_first
        });
        // Each problem once, until it changes or goes.
        let problem = problem.unwrap_or_default();
        if problem != last_told && !problem.is_empty() {
            log::line(format_args!(
                "it is not known whom to serve: {problem}. Until it is, what was known last holds, and at \
                 first private addresses alone are served"
            ));
        }
        last_told = problem;
        let (is_settled, is_new) = {
            let known = tell.borrow();
            let is_named = matches!(known.naming, Some(Naming::Named(_)));
            (
                known.bootstrap_complete && is_named,
                known.name() != name.as_ref(),
            )
        };
        // The Core waits to be told what there is for it.
        if is_new && last_told.is_empty() {
            continue;
        }
        if last_told.is_empty() && setup.is_empty() && is_settled {
            if has.has_an_end() {
                sleep(limits.tell_again).await;
                continue;
            }
            // Those who wait for a change that comes no more keep the last value.
            tell.closed().await;
            return;
        }
        first(sleep(limits.ask_again), core.setup_changed.notified()).await;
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
    known.chosen = state.chosen;
    // An instance keeps its name for as long as this runs: one that the Core cannot read now is still it.
    if !(state.naming == Naming::Unread && known.naming.is_some()) {
        known.naming = Some(state.naming);
    }
    let mut refused = Ok(());
    match state.temporary {
        None => {
            if !setup.is_empty() {
                known.setup_has_ended = true;
                known.setup_pages = Arc::default();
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
