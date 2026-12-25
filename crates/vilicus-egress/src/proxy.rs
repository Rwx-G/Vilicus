//! The CONNECT proxy: one Unix socket per caller, tunnels only, no TLS interception.
//!
//! For each connection, in order: a place among those of the caller; the peer is a process of the caller's
//! unit (AD-24), and of no other; one `CONNECT host:port`; the target is on the caller's allowlist or one
//! of its named private destinations, which is decided before any lookup, so a refused name never reaches
//! a DNS server; one lookup; a check of every address it gave; the budget of the host; a connection to
//! exactly the checked addresses. The name is not resolved again for that tunnel.
//!
//! A tunnel to a public destination begins with a TLS ClientHello for its host (D134), whoever the caller:
//! nothing reaches the other end before, and no other ClientHello after (`handshake`). A named private
//! destination may speak anything.
//!
//! A tunnel ends when both sides are done, when it is idle, at its longest life, when the process that
//! opened it ends, and when the rules no longer allow it.

use std::collections::BTreeSet;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::{Semaphore, watch};
use tokio::time::{sleep, timeout};
use vilicus_peer::thread::{ClientStream, ClosedThere, SocketThread};
use vilicus_peer::{Evidence, ExpectedUnit, PeerUnit, ProcessEnd, Waits};
use vilicus_proto::egress::{EgressRefusal, EgressRefusalReason};

use crate::address::{self, Prefix};
use crate::budget::Budgets;
use crate::dial::{self, Dial};
use crate::dns::Resolve;
use crate::handshake::Handshake;
use crate::household::Household;
use crate::log::SocketLog;
use crate::race::{First, first};
use crate::refusal::Refusal;
use crate::request;
use crate::rules::{Caller, Permission, Rules, in_nameable_private};
use crate::stream::write_all;
use crate::target::{HostPort, TargetError, parse_authority};
use crate::tunnel::{self, Broken, End};

/// Pause after the kernel refused to accept: the client waits in the queue meanwhile.
const ACCEPT_AGAIN: Duration = Duration::from_millis(100);

/// What a caller can take of the proxy. `[ASSUMPTION]`, the values E14 ran with but for `refusals`,
/// `cgroup` and `cgroup_again`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// Connections open at once on the socket of one caller.
    pub(crate) connections: usize,
    /// Those told at once that there is no place; any more are closed without a word.
    pub(crate) refusals: usize,
    /// For the whole header, then for the ClientHello, and for a refusal to be taken.
    pub(crate) header: Duration,
    pub(crate) lookup: Duration,
    pub(crate) dial: Duration,
    pub(crate) idle: Duration,
    pub(crate) lifetime: Duration,
    /// For the word on the cgroup of a caller's unit.
    pub(crate) cgroup: Duration,
    /// After a question about it without an answer.
    pub(crate) cgroup_again: Duration,
}

impl Limits {
    /// The proxy's.
    pub(crate) const EGRESS: Self = Self {
        connections: 64,
        refusals: 8,
        header: Duration::from_secs(10),
        lookup: Duration::from_secs(5),
        dial: Duration::from_secs(10),
        idle: Duration::from_secs(300),
        lifetime: Duration::from_secs(3600),
        cgroup: Duration::from_secs(5),
        cgroup_again: Duration::from_secs(1),
    };

    pub(crate) fn waits(&self) -> Waits {
        Waits {
            answer: self.cgroup,
            again: self.cgroup_again,
        }
    }
}

/// What the callers share.
pub(crate) struct Proxy {
    rules: watch::Sender<Arc<Rules>>,
    budgets: Budgets,
    resolver: Arc<dyn Resolve>,
    dialer: Arc<dyn Dial>,
    household: Household,
    /// Whom it refused since the Core last asked: at most one for each caller and reason.
    refusals: Mutex<BTreeSet<EgressRefusal>>,
    log_key: RandomState,
    pub(crate) limits: Limits,
}

/// A tunnel that is open, and what allowed it.
struct Tunnel {
    address: SocketAddr,
    upstream: TcpStream,
    permission: Permission,
}

/// A tunnel whose caller waits to hear of it.
struct Open {
    tunnel: Tunnel,
    target: HostPort,
    /// What the caller sent after its request.
    after: Vec<u8>,
    /// The rules, but for those that allowed it.
    changes: watch::Receiver<Arc<Rules>>,
}

impl Proxy {
    /// One that lets nobody out until it has rules.
    pub(crate) fn new(
        resolver: Arc<dyn Resolve>,
        dialer: Arc<dyn Dial>,
        household: Household,
        limits: Limits,
    ) -> Self {
        Self {
            rules: watch::Sender::new(Arc::default()),
            budgets: Budgets::default(),
            resolver,
            dialer,
            household,
            refusals: Mutex::default(),
            log_key: RandomState::new(),
            limits,
        }
    }

    /// Puts `rules` in force, for the tunnels that are open too.
    pub(crate) fn set_rules(&self, rules: Rules) {
        self.rules.send_replace(Arc::new(rules));
    }

    /// Whom it refused since this was last asked, for what the audit log is to have.
    pub(crate) fn take_refusals(&self) -> Vec<EgressRefusal> {
        std::mem::take(&mut *self.refusals()).into_iter().collect()
    }

    fn refusals(&self) -> MutexGuard<'_, BTreeSet<EgressRefusal>> {
        self.refusals.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn note(&self, unit: &PeerUnit, reason: EgressRefusalReason) {
        self.refusals().insert(EgressRefusal {
            unit: unit.to_string(),
            reason,
        });
    }

    /// Serves the caller that `expected` tells, on `listener`, for as long as it is awaited. No error of
    /// the kernel ends it: a host out of descriptors has some again later.
    pub(crate) async fn serve(
        self: Arc<Self>,
        expected: ExpectedUnit,
        listener: UnixListener,
        thread: Arc<SocketThread>,
    ) {
        let socket = Arc::new(Socket {
            log: SocketLog::new(expected.unit().as_str()),
            expected,
        });
        let accepting = self.accept(Arc::clone(&socket), listener, thread);
        first(accepting, socket.log.keep_telling()).await;
    }

    async fn accept(
        self: Arc<Self>,
        socket: Arc<Socket>,
        listener: UnixListener,
        thread: Arc<SocketThread>,
    ) {
        let listener = ClosedThere::new(listener, Arc::clone(&thread));
        let places = Arc::new(Semaphore::new(self.limits.connections));
        let refusals = Arc::new(Semaphore::new(self.limits.refusals));
        loop {
            let stream = match listener.get().accept().await {
                Ok((stream, _)) => stream,
                Err(error) => {
                    socket
                        .log
                        .capped(format_args!("event=accept-error error={error:?}"));
                    sleep(ACCEPT_AGAIN).await;
                    continue;
                }
            };
            let refused = match Arc::clone(&places).try_acquire_owned() {
                Ok(place) => {
                    let client = ClientStream::new(stream, place, Arc::clone(&thread));
                    let (proxy, socket) = (Arc::clone(&self), Arc::clone(&socket));
                    tokio::spawn(async move { proxy.client(&socket, client).await });
                    continue;
                }
                Err(_) => Refusal::new(503, "caller connection limit reached"),
            };
            socket.refused(None, &refused);
            match Arc::clone(&refusals).try_acquire_owned() {
                Ok(place) => {
                    let client = ClientStream::new(stream, place, Arc::clone(&thread));
                    let bound = self.limits.header;
                    tokio::spawn(async move { timeout(bound, refused.send(client.get())).await });
                }
                Err(_) => drop(ClosedThere::<UnixStream>::new(stream, Arc::clone(&thread))),
            }
        }
    }

    /// Serves one client, and writes how it ended.
    async fn client(&self, socket: &Socket, client: ClientStream) {
        // The first thing done with it: the longer the wait, the likelier the process is gone.
        let evidence = Evidence::of(client.get());
        let verified = async {
            let evidence = evidence?;
            let waits = self.limits.waits();
            socket.expected.verify(&evidence, &waits).await?;
            Ok::<_, vilicus_peer::Unverified>(evidence)
        };
        let evidence = match verified.await {
            Ok(evidence) => evidence,
            Err(unverified) => {
                let who = vilicus_peer::identity::client(client.get()).ok();
                socket.log.capped(format_args!(
                    "event=not-the-caller peer={who:?} {unverified:?}"
                ));
                let refused = Refusal::new(403, "caller identity mismatch");
                self.refuse(socket, &client, None, &refused).await;
                return;
            }
        };
        let asked = self.request(socket, &client);
        match first(evidence.end.come(), asked).await {
            First::A(()) => socket.log.capped(format_args!("event=process-ended")),
            First::B(None) => {}
            First::B(Some(open)) => self.carry(socket, &client, &evidence.end, open).await,
        }
    }

    /// Opens the tunnel `client` asks for, or refuses it.
    async fn request(&self, socket: &Socket, client: &ClientStream) -> Option<Open> {
        let read = timeout(self.limits.header, request::read(client)).await;
        let read = read.unwrap_or_else(|_| Err(Refusal::new(408, "request header timeout")));
        let request = match read {
            Ok(Some(request)) => request,
            Ok(None) => return None,
            Err(refused) => return self.refuse(socket, client, None, &refused).await,
        };
        let unit = socket.expected.unit();
        let hidden = self.redacted(&request.target);
        let target = match parse_authority(&request.target) {
            Ok(target) => target,
            Err(error) => {
                if matches!(error, TargetError::IpLiteral) {
                    self.note(unit, EgressRefusalReason::NotAllowed);
                }
                let refused = not_a_target(&error);
                return self.refuse(socket, client, Some(&hidden), &refused).await;
            }
        };
        // Those of a change made from here on are seen by `disallowed`.
        let mut changes = self.rules.subscribe();
        let rules = Arc::clone(&changes.borrow_and_update());
        let allowed = rules
            .caller(unit)
            .and_then(|caller| Some((caller, caller.permission(&target)?)));
        let Some((caller, permission)) = allowed else {
            self.note(unit, EgressRefusalReason::NotAllowed);
            let refused = Refusal::new(403, "not on the caller's allowlist");
            return self.refuse(socket, client, Some(&hidden), &refused).await;
        };
        // The target is on the caller's allowlist, so its name tells the log nothing new.
        let shown = target.to_string();
        let tunnel = match self.open(&rules, caller, &target, permission).await {
            Ok(tunnel) => tunnel,
            Err(refused) => return self.refuse(socket, client, Some(&shown), &refused).await,
        };
        Some(Open {
            tunnel,
            target,
            after: request.after,
            changes,
        })
    }

    /// Carries a tunnel until it ends, and writes that it was there: these lines are never left out.
    async fn carry(
        &self,
        socket: &Socket,
        client: &ClientStream,
        process: &ProcessEnd,
        open: Open,
    ) {
        let (target, tunnel) = (&open.target, &open.tunnel);
        socket.log.line(format_args!(
            "target={target} decision=allow addr={}",
            tunnel.address
        ));
        let served = self.tunnel(client, tunnel, target, open.after);
        let bounded = timeout(self.limits.lifetime, served);
        let disallowed = disallowed(open.changes, socket.expected.unit(), target, tunnel);
        let end = match first(process.come(), first(disallowed, bounded)).await {
            First::A(()) => "process-ended".to_owned(),
            First::B(First::A(())) => "no-longer-allowed".to_owned(),
            First::B(First::B(Err(_))) => "lifetime-reached".to_owned(),
            First::B(First::B(Ok(Ok(End::Closed)))) => "closed".to_owned(),
            First::B(First::B(Ok(Ok(End::Idle)))) => "idle-timeout".to_owned(),
            First::B(First::B(Ok(Err(Broken::Hello(reason))))) => {
                socket.log.line(format_args!(
                    "target={target} decision=close-tunnel reason={reason:?}"
                ));
                return;
            }
            // Its process may have ended at the same time, which is no error of the network.
            First::B(First::B(Ok(Err(Broken::Io(_))))) if process.has_come().unwrap_or(false) => {
                "process-ended".to_owned()
            }
            First::B(First::B(Ok(Err(Broken::Io(error))))) => format!("io-error error={error:?}"),
        };
        socket
            .log
            .line(format_args!("target={target} event=tunnel-end end={end}"));
    }

    /// Resolves, checks and dials `target`.
    async fn open(
        &self,
        rules: &Rules,
        caller: &Caller,
        target: &HostPort,
        permission: Permission,
    ) -> Result<Tunnel, Refusal> {
        let resolved = timeout(self.limits.lookup, self.resolver.resolve(&target.host))
            .await
            .map_err(|_| Refusal::new(502, "resolution timeout"))?
            .map_err(|error| Refusal::new(502, format!("resolution failed: {error}")))?;
        let own = match permission {
            Permission::Public => self.household.prefixes(&rules.household_names).await,
            // It is named with the range it lies in, which may hold the host.
            Permission::Private(_) => Ok(Vec::new()),
        };
        let own = own.map_err(|unknown| Refusal::new(503, unknown.to_string()))?;
        // One refused address refuses the name.
        let checked = resolved
            .into_iter()
            .map(|address| {
                let address = check(address, permission, rules, &own)?;
                Ok(SocketAddr::new(address, target.port))
            })
            .collect::<Result<Vec<_>, String>>()
            .map_err(|why| {
                self.note(&caller.unit, EgressRefusalReason::Address);
                Refusal::new(403, why)
            })?;
        if checked.is_empty() {
            return Err(Refusal::new(502, "name has no address"));
        }
        let is_core_side = caller.kind.is_core_side();
        if !self
            .budgets
            .try_take(rules, &target.host, is_core_side, Instant::now())
        {
            return Err(Refusal::new(429, "host budget exhausted"));
        }
        let (address, upstream) = dial::any(&self.dialer, checked, self.limits.dial)
            .await
            .map_err(|why| Refusal::new(502, why))?;
        Ok(Tunnel {
            address,
            upstream,
            permission,
        })
    }

    /// Tells the caller that its tunnel is open, and carries it.
    async fn tunnel(
        &self,
        client: &ClientStream,
        tunnel: &Tunnel,
        target: &HostPort,
        after: Vec<u8>,
    ) -> Result<End, Broken> {
        write_all(client.get(), b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
        let (begin, handshake) = match tunnel.permission {
            Permission::Public => {
                let hello = request::client_hello(client, after, &target.host);
                let begin = timeout(self.limits.header, hello)
                    .await
                    .unwrap_or(Err("no ClientHello before the header timeout"))
                    .map_err(Broken::Hello)?;
                let mut handshake = Handshake::new(&target.host);
                let ready = handshake.caller_sent(&begin).map_err(Broken::Hello)?;
                (ready.into_owned(), Some(handshake))
            }
            Permission::Private(_) => (after, None),
        };
        write_all(&tunnel.upstream, &begin).await?;
        tunnel::relay(client, &tunnel.upstream, self.limits.idle, handshake).await
    }

    async fn refuse(
        &self,
        socket: &Socket,
        client: &ClientStream,
        shown: Option<&str>,
        refused: &Refusal,
    ) -> Option<Open> {
        socket.refused(shown, refused);
        // It is refused whether it hears it or not.
        let _ = timeout(self.limits.header, refused.send(client.get())).await;
        None
    }

    /// What the log shows of a target the caller may not reach: its length, and a hash under a key of this
    /// process, which tells two apart. The name may hold what a caller wants out of the house.
    fn redacted(&self, target: &str) -> String {
        let hash = self.log_key.hash_one(target);
        format!("redacted(len={},hash={hash:016x})", target.len())
    }
}

/// One caller's socket.
struct Socket {
    expected: ExpectedUnit,
    log: SocketLog,
}

impl Socket {
    fn refused(&self, shown: Option<&str>, refused: &Refusal) {
        self.log.capped(format_args!(
            "target={} decision=refuse status={} reason={:?}",
            shown.unwrap_or("-"),
            refused.status,
            refused.reason
        ));
    }
}

/// Returns once the rules no longer allow `unit` its tunnel to `target`, or no longer the address it leads
/// to.
async fn disallowed(
    mut changes: watch::Receiver<Arc<Rules>>,
    unit: &PeerUnit,
    target: &HostPort,
    tunnel: &Tunnel,
) {
    // The sender lives as long as the proxy, which this task holds.
    while changes.changed().await.is_ok() {
        let rules = Arc::clone(&changes.borrow_and_update());
        let is_allowed = rules
            .caller(unit)
            .and_then(|caller| caller.permission(target))
            .is_some_and(|permission| {
                permission == tunnel.permission
                    && check(tunnel.address.ip(), permission, &rules, &[]).is_ok()
            });
        if !is_allowed {
            return;
        }
    }
}

fn not_a_target(error: &TargetError) -> Refusal {
    let status = match error {
        TargetError::IpLiteral => 403,
        TargetError::BadPort | TargetError::BadHostname => 400,
    };
    Refusal::new(status, error.reason())
}

/// The address to dial for `address`, which the name gave, or why it is not dialled. `own` are the
/// prefixes of the host and the household.
fn check(
    address: IpAddr,
    permission: Permission,
    rules: &Rules,
    own: &[Prefix],
) -> Result<IpAddr, String> {
    match permission {
        Permission::Public => {
            let mut policy = rules.policy.clone();
            policy.blocked.extend(own);
            address::check(address, &policy).map_err(|why| format!("internal address: {why}"))
        }
        Permission::Private(range) => check_private(address, range, rules),
    }
}

fn check_private(address: IpAddr, range: Prefix, rules: &Rules) -> Result<IpAddr, String> {
    let address = address.to_canonical();
    if !range.contains(address) {
        return Err(format!(
            "{address} is outside the named private destination ({range})"
        ));
    }
    if !in_nameable_private(address) {
        return Err(format!(
            "{address} is not in RFC 1918 or unique local space"
        ));
    }
    let blocked = rules.policy.blocked.iter();
    if let Some(prefix) = blocked.clone().find(|prefix| prefix.contains(address)) {
        return Err(format!(
            "{address} is blocked by deployment policy ({prefix})"
        ));
    }
    Ok(address)
}

#[cfg(test)]
mod tests;
