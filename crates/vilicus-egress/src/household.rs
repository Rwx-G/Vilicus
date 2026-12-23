//! The addresses of the host and of the household, learnt while the proxy runs (D133): behind a public
//! address of theirs is a service of the host, or the router of the home.
//!
//! The kernel tells the host's own, read again for each tunnel, since a provider changes them. A router
//! hides the household's public IPv4 address: the names the household has there tell it.

use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::time::{Instant, timeout};

use crate::address::Prefix;
use crate::dns::Resolve;

/// How long the addresses of the household's names are used before they are asked for again.
/// `[ASSUMPTION]`, as the next one.
const FRESH: Duration = Duration::from_secs(5 * 60);

/// After names that did not resolve, how long before they are asked for again.
const AGAIN: Duration = Duration::from_secs(15);

/// The prefix a provider delegates to a home, or a longer one within it: all the addresses this long
/// a prefix shares with one of the host are refused. No rule bounds what a provider delegates; RFC 6177
/// recommends nothing shorter than a /48 for a site. `[ASSUMPTION]`.
const DELEGATED: u8 = 48;

/// Why the addresses are not known: nothing public is reached until they are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unknown {
    /// The kernel's tables could not be read.
    Host,
    /// A name of the household never resolved.
    Household,
}

impl fmt::Display for Unknown {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Host => "the host's own addresses cannot be read",
            Self::Household => "the household's public addresses are not known yet",
        })
    }
}

/// Where the kernel tells the addresses of the host.
#[derive(Clone, Debug)]
pub(crate) struct KernelTables {
    pub(crate) ipv4: PathBuf,
    pub(crate) ipv6: PathBuf,
}

impl KernelTables {
    /// Those of the network this process has. They are under the process's own directory, the one part
    /// of `/proc` its unit sees.
    pub(crate) fn of_host() -> Self {
        Self {
            ipv4: "/proc/self/net/fib_trie".into(),
            ipv6: "/proc/self/net/if_inet6".into(),
        }
    }

    fn read(&self) -> Result<Vec<Prefix>, Unknown> {
        let ipv4 = fs::read_to_string(&self.ipv4).map_err(|_| Unknown::Host)?;
        let mut own = own_ipv4(&ipv4);
        // Loopback has an address at least, or this is no such table.
        if own.is_empty() {
            return Err(Unknown::Host);
        }
        match fs::read_to_string(&self.ipv6) {
            Ok(ipv6) => own.extend(own_ipv6(&ipv6).ok_or(Unknown::Host)?),
            // A kernel without IPv6 has no such file, and no such address.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Unknown::Host),
        }
        Ok(own)
    }
}

/// The local addresses in the kernel's routing table: each is a leaf (`|-- 192.0.2.10`) with a line
/// `/32 host LOCAL` under it, or with a shorter length, when the host answers for a whole range.
fn own_ipv4(table: &str) -> Vec<Prefix> {
    let mut leaf: Option<Ipv4Addr> = None;
    let mut own = Vec::new();
    for line in table.lines() {
        let line = line.trim_start();
        if let Some(address) = line.strip_prefix("|-- ") {
            leaf = address.trim_end().parse().ok();
        } else if let Some((length, rest)) =
            line.strip_prefix('/').and_then(|line| line.split_once(' '))
            && rest.starts_with("host LOCAL")
            && let Ok(length) = length.parse()
            && let Some(address) = leaf
        {
            own.push(Prefix::v4(address.octets(), length));
        }
    }
    own
}

/// The addresses of the host's interfaces, each line beginning with one in hexadecimal; `None` when a
/// line does not.
fn own_ipv6(table: &str) -> Option<Vec<Prefix>> {
    table
        .lines()
        .map(|line| {
            let digits = line.split_ascii_whitespace().next()?;
            (digits.len() == 32).then_some(())?;
            let bits = u128::from_str_radix(digits, 16).ok()?;
            Some(around(Ipv6Addr::from(bits)))
        })
        .collect()
}

/// What is refused for an address of the household's.
fn around(address: Ipv6Addr) -> Prefix {
    Prefix::around(address, DELEGATED)
}

/// What the names resolved to last.
#[derive(Debug, Default)]
struct Named {
    names: Vec<String>,
    /// `None` until every name resolved once, in both families.
    addresses: Option<Vec<Prefix>>,
    asked: Option<Instant>,
    is_fresh: bool,
}

/// The addresses, as they are now.
pub(crate) struct Household {
    tables: KernelTables,
    resolver: Arc<dyn Resolve>,
    /// How long a lookup may take.
    lookup: Duration,
    named: Mutex<Named>,
}

impl Household {
    pub(crate) fn new(tables: KernelTables, resolver: Arc<dyn Resolve>, lookup: Duration) -> Self {
        Self {
            tables,
            resolver,
            lookup,
            named: Mutex::default(),
        }
    }

    /// The prefixes to refuse, those `names` resolve to among them. Names that stop resolving keep the
    /// addresses they had.
    pub(crate) async fn prefixes(&self, names: &[String]) -> Result<Vec<Prefix>, Unknown> {
        self.prefixes_at(names, Instant::now()).await
    }

    async fn prefixes_at(&self, names: &[String], now: Instant) -> Result<Vec<Prefix>, Unknown> {
        let mut own = self.tables.read()?;
        if names.is_empty() {
            return Ok(own);
        }
        // Tunnels opened meanwhile wait for the same answer.
        let mut named = self.named.lock().await;
        if named.names != names {
            *named = Named {
                names: names.to_vec(),
                ..Named::default()
            };
        }
        let keep = if named.is_fresh { FRESH } else { AGAIN };
        if named
            .asked
            .is_none_or(|asked| now.duration_since(asked) >= keep)
        {
            let resolved = self.resolve(names).await;
            named.is_fresh = resolved.is_some();
            if resolved.is_some() {
                named.addresses = resolved;
            }
            named.asked = Some(now);
        }
        own.extend(named.addresses.as_ref().ok_or(Unknown::Household)?);
        Ok(own)
    }

    async fn resolve(&self, names: &[String]) -> Option<Vec<Prefix>> {
        let all = async {
            let mut prefixes = Vec::new();
            for name in names {
                let found = self.resolver.resolve_whole(name).await.ok()?;
                prefixes.extend(found.into_iter().map(|address| match address {
                    IpAddr::V4(address) => Prefix::v4(address.octets(), 32),
                    IpAddr::V6(address) => around(address),
                }));
            }
            Some(prefixes)
        };
        timeout(self.lookup, all).await.ok()?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIB: &str = "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 0.0.0.0\n        /0 universe UNICAST\n\
        \x20    |-- 192.0.2.0\n        /24 link UNICAST\n     |-- 192.0.2.10\n        /32 host LOCAL\n\
        Local:\n     |-- 127.0.0.1\n        /32 host LOCAL\n     |-- 192.0.2.255\n        /32 link BROADCAST\n";

    #[test]
    fn the_host_s_addresses_are_the_local_leaves() {
        let own: Vec<_> = own_ipv4(FIB).iter().map(ToString::to_string).collect();
        assert_eq!(own, ["192.0.2.10/32", "127.0.0.1/32"]);
    }

    /// `ip route add local 192.0.2.0/24 dev lo` has the host answer for all of them.
    #[test]
    fn a_range_the_host_answers_for_is_its_own() {
        let table = "Local:\n  |-- 192.0.2.0\n     /24 host LOCAL\n     /24 link UNICAST\n";
        let own: Vec<_> = own_ipv4(table).iter().map(ToString::to_string).collect();
        assert_eq!(own, ["192.0.2.0/24"]);
    }

    /// Gives what it holds, and counts how often.
    #[derive(Default)]
    struct Names(std::sync::Mutex<(Option<IpAddr>, usize)>);

    impl Names {
        fn say(&self, address: Option<&str>) {
            self.0.lock().expect("held").0 = address.map(|text| text.parse().expect("an address"));
        }
    }

    impl Resolve for Names {
        fn resolve<'a>(&'a self, _: &'a str) -> crate::dns::Lookup<'a> {
            unreachable!("a part of the addresses is not enough")
        }

        fn resolve_whole<'a>(&'a self, _: &'a str) -> crate::dns::Lookup<'a> {
            let mut held = self.0.lock().expect("held");
            held.1 += 1;
            let found = held.0.map(|address| vec![address]);
            Box::pin(async { found.ok_or(crate::dns::LookupError::Failed) })
        }
    }

    /// The names are followed (AC7): asked for again after a while, sooner when they did not resolve, and
    /// the last addresses stand meanwhile.
    #[test]
    fn the_household_s_names_are_asked_for_again() {
        let names = Arc::new(Names::default());
        let tables = KernelTables::of_host();
        let household = Household::new(tables, names.clone(), Duration::from_secs(5));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let start = Instant::now();
        let mut now = start;
        // What is known of 9.9.9.9 and 1.1.1.1 after `later`, and how often the names were asked for.
        let mut after = |later: Duration| {
            now += later;
            let given = ["home.test".to_owned()];
            let known = runtime.block_on(household.prefixes_at(&given, now));
            let holds = |address: [u8; 4]| {
                let known = known.as_ref().ok()?;
                Some(known.iter().any(|prefix| prefix.contains(address.into())))
            };
            let asked = names.0.lock().expect("held").1;
            ([holds([9, 9, 9, 9]), holds([1, 1, 1, 1])], asked)
        };
        let (no, yes) = (Some(false), Some(true));
        let little = Duration::from_secs(1);
        assert_eq!(after(Duration::ZERO), ([None, None], 1));
        names.say(Some("9.9.9.9"));
        assert_eq!(after(AGAIN - little), ([None, None], 1));
        assert_eq!(after(little), ([yes, no], 2));
        names.say(Some("1.1.1.1"));
        assert_eq!(after(FRESH - little), ([yes, no], 2));
        assert_eq!(after(little), ([no, yes], 3));
        names.say(None);
        assert_eq!(after(FRESH), ([no, yes], 4));
        assert_eq!(after(AGAIN - little), ([no, yes], 4));
        names.say(Some("9.9.9.9"));
        assert_eq!(after(little), ([yes, no], 5));
    }

    #[test]
    fn an_address_of_the_host_stands_for_the_delegated_prefix() {
        let table = "00000000000000000000000000000001 01 80 10 80       lo\n\
                     20010db800010002000000000000000a 02 40 00 00     eth0\n";
        let own = own_ipv6(table).expect("a table");
        let holds = |text: &str| {
            let address = text.parse().expect("an address");
            own.iter().any(|prefix| prefix.contains(address))
        };
        assert!(holds("2001:db8:1:2::a"));
        assert!(holds("2001:db8:1:ffff::1"), "another subnet of the home");
        assert!(!holds("2001:db8:2::1"));
        assert_eq!(own_ipv6("not a table"), None);
    }

    /// The tables of the host this runs on, which has loopback, are readable; those that are not say so.
    #[test]
    fn tables_that_cannot_be_read_are_no_empty_tables() {
        let real = KernelTables::of_host();
        let own = real.read().expect("the kernel's tables");
        let loopback: IpAddr = [127, 0, 0, 1].into();
        assert!(own.iter().any(|prefix| prefix.contains(loopback)));
        let missing = KernelTables {
            ipv4: "/nonexistent".into(),
            ..real.clone()
        };
        assert_eq!(missing.read(), Err(Unknown::Host));
        let empty = KernelTables {
            ipv4: "/dev/null".into(),
            ..real.clone()
        };
        assert_eq!(empty.read(), Err(Unknown::Host));
        let wrong = KernelTables {
            ipv6: "/proc/self/status".into(),
            ..real
        };
        assert_eq!(wrong.read(), Err(Unknown::Host));
    }
}
