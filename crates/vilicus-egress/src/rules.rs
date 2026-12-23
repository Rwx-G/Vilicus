//! The rules the Core gives (`vilicus_proto::egress`), checked: whoever is refused here never gets a
//! socket. One entry that is wrong refuses them all, since the Core makes them and none is to be guessed.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use vilicus_peer::PeerUnit;
use vilicus_proto::egress::{EgressCaller, EgressRules, TunnelBudget};

use crate::address::{AddressPolicy, Prefix};
use crate::target::{HostPort, parse_authority, parse_hostname};

/// The unit of the Core.
pub(crate) const CORE_UNIT: &str = "vilicus-core.service";

/// The unit of the backup caller, `[ASSUMPTION]` until the story that ships it.
const BACKUP_UNIT: &str = "vilicus-backup.service";

/// Most callers at once: each has a thread of its own, and `TasksMax=` of the unit covers them all.
/// `[ASSUMPTION]`.
pub(crate) const MAX_CALLERS: usize = 64;

/// The budget of a host without one of its own. `[ASSUMPTION]`, the values E14 ran with.
const DEFAULT_BUDGET: BudgetLimit = BudgetLimit {
    tunnels: 600,
    window: Duration::from_secs(600),
    reserve: 60,
};

/// The longest window: a budget keeps the time of each tunnel for as long.
const MAX_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

/// The most tunnels in a window, for the same reason.
const MAX_TUNNELS: u64 = 100_000;

/// What a caller is, by its unit alone: no word of the rules can make a plugin the Core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CallerKind {
    /// The Core's own fetches.
    Core,
    /// The upload of a backup.
    Backup,
    /// A plugin, or an AI process.
    Instance,
}

impl CallerKind {
    fn of(unit: &PeerUnit) -> Option<Self> {
        match unit.as_str() {
            CORE_UNIT => Some(Self::Core),
            BACKUP_UNIT => Some(Self::Backup),
            name if ["vilicus-plugin@", "vilicus-ai@"]
                .iter()
                .any(|template| name.starts_with(template)) =>
            {
                Some(Self::Instance)
            }
            _ => None,
        }
    }

    /// The Core and the backup caller: only they hold named private destinations (D105) and draw on the
    /// reserve of a budget (D133).
    pub(crate) fn is_core_side(self) -> bool {
        matches!(self, Self::Core | Self::Backup)
    }
}

/// What a caller may do with a destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Permission {
    /// Reach it at a public address, over TLS.
    Public,
    /// Reach it at an address of this private range.
    Private(Prefix),
}

/// One caller and what it may reach.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Caller {
    pub(crate) unit: PeerUnit,
    pub(crate) kind: CallerKind,
    /// The cgroup of its unit, but for the Core.
    pub(crate) control_group: Option<String>,
    allow: HashSet<HostPort>,
    private: HashMap<HostPort, Prefix>,
}

impl Caller {
    /// Whether it may reach `target`, and how.
    pub(crate) fn permission(&self, target: &HostPort) -> Option<Permission> {
        if self.allow.contains(target) {
            return Some(Permission::Public);
        }
        self.private.get(target).copied().map(Permission::Private)
    }
}

/// Tunnels to a host in a sliding window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BudgetLimit {
    /// Tunnels in a window, the reserve included.
    pub(crate) tunnels: usize,
    pub(crate) window: Duration,
    /// How many of them only the Core and the backup caller may take.
    pub(crate) reserve: usize,
}

/// The rules in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rules {
    pub(crate) callers: Vec<Caller>,
    pub(crate) policy: AddressPolicy,
    /// The household's own public names.
    pub(crate) household_names: Vec<String>,
    budgets: HashMap<String, BudgetLimit>,
    default_budget: BudgetLimit,
}

/// Why the rules are refused, in words for the log of the proxy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Refused(String);

impl fmt::Display for Refused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

fn refused(why: impl Into<String>) -> Refused {
    Refused(why.into())
}

/// Ranges a named private destination may point into: RFC 1918 and unique local. Loopback, link-local and
/// the rest of the refused set stay refused even for the Core.
const NAMEABLE_PRIVATE: &[Prefix] = &[
    Prefix::v4([10, 0, 0, 0], 8),
    Prefix::v4([172, 16, 0, 0], 12),
    Prefix::v4([192, 168, 0, 0], 16),
    Prefix::v6([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7),
];

/// Whether `ip` lies in a range a named private destination may use; checked again at connect time, so
/// that rules which bypassed the check below still reach no loopback.
pub(crate) fn in_nameable_private(ip: IpAddr) -> bool {
    NAMEABLE_PRIVATE.iter().any(|range| range.contains(ip))
}

/// Those of nobody.
impl Default for Rules {
    fn default() -> Self {
        Self {
            callers: Vec::new(),
            policy: AddressPolicy::default(),
            household_names: Vec::new(),
            budgets: HashMap::new(),
            default_budget: DEFAULT_BUDGET,
        }
    }
}

/// Whether this build may take part in a test network.
const TEST_BUILD: bool = cfg!(any(test, feature = "testing"));

impl Rules {
    /// Checks `given`.
    pub(crate) fn check(given: &EgressRules) -> Result<Self, Refused> {
        Self::check_in(given, TEST_BUILD)
    }

    fn check_in(given: &EgressRules, is_test_build: bool) -> Result<Self, Refused> {
        if given.documentation_ranges_public && !is_test_build {
            return Err(refused(
                "the documentation ranges are public in a test build only",
            ));
        }
        if given.callers.len() > MAX_CALLERS {
            return Err(refused(format!("more than {MAX_CALLERS} callers")));
        }
        let mut units = HashSet::new();
        let callers: Vec<_> = given.callers.iter().map(caller).collect::<Result<_, _>>()?;
        if let Some(twice) = callers.iter().find(|caller| !units.insert(&caller.unit)) {
            return Err(refused(format!("{} is a caller twice", twice.unit)));
        }
        let budgets = given
            .budgets
            .iter()
            .map(|one| Ok((hostname(&one.host)?, limit(&one.budget)?)))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            callers,
            policy: AddressPolicy {
                blocked: prefixes(&given.blocked)?,
                documentation_ranges_public: given.documentation_ranges_public,
                nat64_prefixes: nat64(&given.nat64_prefixes, given.documentation_ranges_public)?,
            },
            household_names: given
                .household_names
                .iter()
                .map(|name| hostname(name))
                .collect::<Result<_, _>>()?,
            budgets,
            default_budget: given
                .default_budget
                .as_ref()
                .map_or(Ok(DEFAULT_BUDGET), limit)?,
        })
    }

    /// The budget of `host`.
    pub(crate) fn budget(&self, host: &str) -> BudgetLimit {
        self.budgets
            .get(host)
            .copied()
            .unwrap_or(self.default_budget)
    }

    /// The caller that is `unit`.
    pub(crate) fn caller(&self, unit: &PeerUnit) -> Option<&Caller> {
        self.callers.iter().find(|caller| caller.unit == *unit)
    }
}

fn hostname(text: &str) -> Result<String, Refused> {
    parse_hostname(text).map_err(|error| refused(format!("a host name: {}", error.reason())))
}

fn destination(host: &str, port: u16) -> Result<HostPort, Refused> {
    parse_authority(&format!("{host}:{port}"))
        .map_err(|error| refused(format!("a destination: {}", error.reason())))
}

fn prefix(text: &str) -> Result<Prefix, Refused> {
    Prefix::parse(text).map_err(refused)
}

fn prefixes(texts: &[String]) -> Result<Vec<Prefix>, Refused> {
    texts.iter().map(|text| prefix(text)).collect()
}

fn nat64(texts: &[String], documentation_ranges_public: bool) -> Result<Vec<Prefix>, Refused> {
    let found = prefixes(texts)?;
    let is_nat64 = |prefix: &Prefix| prefix.is_nat64(documentation_ranges_public);
    if !found.iter().all(is_nat64) {
        return Err(refused(
            "a NAT64 prefix is an IPv6 /96 in global space that is not refused, or in the space set aside for NAT64",
        ));
    }
    Ok(found)
}

fn caller(given: &EgressCaller) -> Result<Caller, Refused> {
    let unit = PeerUnit::parse(&given.unit).ok_or_else(|| refused("a caller is no unit"))?;
    let kind = CallerKind::of(&unit)
        .ok_or_else(|| refused(format!("{unit} is no caller of the proxy")))?;
    if (kind == CallerKind::Core) != given.control_group.is_none() {
        return Err(refused(format!(
            "{unit}: the cgroup of every caller is given, but that of the Core"
        )));
    }
    // systemd names the cgroup of a unit after it. Another one would make that unit this caller, with what
    // is this caller's alone. Who a process is of is still asked of the kernel (D125).
    let names_another = |path: &String| path.rsplit('/').next() != Some(unit.as_str());
    if given.control_group.as_ref().is_some_and(names_another) {
        return Err(refused(format!("{unit}: the cgroup is another unit's")));
    }
    if !given.private.is_empty() && !kind.is_core_side() {
        return Err(refused(format!(
            "{unit}: a named private destination is for the Core and the backup caller only (D105)"
        )));
    }
    let allow = given
        .allow
        .iter()
        .map(|one| destination(&one.host, one.port))
        .collect::<Result<HashSet<_>, _>>()?;
    let mut private = HashMap::new();
    for one in &given.private {
        let target = destination(&one.host, one.port)?;
        let range = prefix(&one.range)?;
        if !NAMEABLE_PRIVATE.iter().any(|whole| whole.covers(&range)) {
            return Err(refused(format!(
                "{range}: a named private destination lies in RFC 1918 or unique local space"
            )));
        }
        // Allowed as public too, it would be one or the other by chance.
        if allow.contains(&target) || private.insert(target.clone(), range).is_some() {
            return Err(refused(format!("{target} is given twice")));
        }
    }
    Ok(Caller {
        unit,
        kind,
        control_group: given.control_group.clone(),
        allow,
        private,
    })
}

fn limit(given: &TunnelBudget) -> Result<BudgetLimit, Refused> {
    let window = Duration::from_secs(given.window_seconds);
    if window.is_zero() || window > MAX_WINDOW || given.tunnels > MAX_TUNNELS {
        return Err(refused("a budget out of bounds"));
    }
    if given.reserve >= given.tunnels {
        return Err(refused("the reserve of a budget leaves others no tunnel"));
    }
    let count = |number| usize::try_from(number).map_err(|_| refused("a budget out of bounds"));
    Ok(BudgetLimit {
        tunnels: count(given.tunnels)?,
        window,
        reserve: count(given.reserve)?,
    })
}

#[cfg(test)]
mod tests {
    use vilicus_proto::egress::{Destination, HostBudget, PrivateDestination};

    use super::*;

    fn given(unit: &str) -> EgressCaller {
        EgressCaller {
            unit: unit.to_owned(),
            control_group: (unit != CORE_UNIT).then(|| format!("/system.slice/{unit}")),
            allow: vec![],
            private: vec![],
        }
    }

    fn rules(callers: Vec<EgressCaller>) -> EgressRules {
        EgressRules {
            callers,
            ..EgressRules::default()
        }
    }

    fn private(range: &str) -> Vec<PrivateDestination> {
        vec![PrivateDestination {
            host: "Push.lan".to_owned(),
            port: 8443,
            range: range.to_owned(),
        }]
    }

    fn why(rules: &EgressRules) -> String {
        Rules::check(rules).expect_err("refused").to_string()
    }

    const PLUGIN: &str = "vilicus-plugin@a.service";

    #[test]
    fn a_caller_reaches_what_its_own_entry_names() {
        let mut core = given(CORE_UNIT);
        core.private = private("10.77.0.10/32");
        let mut plugin = given(PLUGIN);
        plugin.allow = vec![Destination {
            host: "ALLOWED.test".to_owned(),
            port: 443,
        }];
        let rules = Rules::check(&rules(vec![core, plugin])).expect("rules");
        let target = |text| parse_authority(text).expect("a target");
        let of = |unit: &str, text| {
            let unit = PeerUnit::parse(unit).expect("a unit");
            rules
                .caller(&unit)
                .expect("a caller")
                .permission(&target(text))
        };
        assert_eq!(of(PLUGIN, "allowed.test:443"), Some(Permission::Public));
        assert_eq!(of(PLUGIN, "allowed.test:80"), None);
        assert_eq!(of(PLUGIN, "www.allowed.test:443"), None);
        assert_eq!(of(PLUGIN, "push.lan:8443"), None);
        assert!(matches!(
            of(CORE_UNIT, "push.lan:8443"),
            Some(Permission::Private(_))
        ));
        assert_eq!(of(CORE_UNIT, "allowed.test:443"), None);
    }

    #[test]
    fn a_release_refuses_the_documentation_ranges_as_public() {
        let mut given = rules(vec![]);
        assert!(Rules::check_in(&given, false).is_ok());
        given.documentation_ranges_public = true;
        assert!(Rules::check_in(&given, true).is_ok());
        let refused = Rules::check_in(&given, false).expect_err("a release");
        assert!(refused.to_string().contains("test build"));
    }

    /// D105, whatever the unit calls itself after its template.
    #[test]
    fn a_private_destination_is_for_the_core_and_the_backup_caller() {
        for unit in [CORE_UNIT, BACKUP_UNIT] {
            let mut caller = given(unit);
            caller.private = private("fd00:77::/64");
            assert!(Rules::check(&rules(vec![caller])).is_ok(), "{unit}");
        }
        for unit in [
            PLUGIN,
            "vilicus-ai@reader.service",
            "vilicus-plugin@vilicus-core.service",
        ] {
            let mut caller = given(unit);
            caller.private = private("10.77.0.10/32");
            assert!(why(&rules(vec![caller])).contains("D105"), "{unit}");
        }
    }

    #[test]
    fn a_private_range_stays_in_private_space() {
        for range in [
            "127.0.0.1/32",
            "169.254.0.0/16",
            "0.0.0.0/0",
            "10.0.0.0/7",
            "fc00::/6",
            "fe80::/10",
            "203.0.113.0/24",
        ] {
            let mut core = given(CORE_UNIT);
            core.private = private(range);
            assert!(why(&rules(vec![core])).contains("RFC 1918"), "{range}");
        }
    }

    #[test]
    fn a_unit_that_is_no_caller_is_refused() {
        for unit in [
            "vilicus-gateway.service",
            "ssh.service",
            "vilicus-plugin.service",
            "xvilicus-plugin@a.service",
        ] {
            let refused = why(&rules(vec![given(unit)]));
            assert!(refused.contains("no caller"), "{unit}");
        }
        assert!(why(&rules(vec![given("../x")])).contains("no unit"));
        assert!(why(&rules(vec![given(PLUGIN), given(PLUGIN)])).contains("twice"));
        let many = (0..=MAX_CALLERS).map(|n| given(&format!("vilicus-plugin@{n}.service")));
        assert!(why(&rules(many.collect())).contains("more than"));
    }

    #[test]
    fn the_cgroup_of_every_caller_but_the_core_is_given() {
        let mut plugin = given(PLUGIN);
        plugin.control_group = None;
        assert!(why(&rules(vec![plugin])).contains("cgroup"));
        let mut core = given(CORE_UNIT);
        core.control_group = Some("/system.slice/vilicus-plugin@a.service".to_owned());
        assert!(why(&rules(vec![core])).contains("cgroup"));
    }

    /// The backup caller has private destinations and the reserve: no plugin is made one.
    #[test]
    fn the_cgroup_of_a_caller_is_that_of_its_unit() {
        for path in [
            "/system.slice/system-vilicus\\x2dplugin.slice/vilicus-plugin@a.service",
            "/system.slice/vilicus-backup.service/vilicus-plugin@a.service",
            "/system.slice/xvilicus-backup.service",
            "/system.slice/vilicus-backup.service/",
            "",
        ] {
            let mut backup = given("vilicus-backup.service");
            backup.control_group = Some(path.to_owned());
            let refused = why(&rules(vec![backup]));
            assert!(refused.contains("another unit's"), "{path}: {refused}");
        }
    }

    #[test]
    fn a_destination_is_a_host_name_and_given_once() {
        for host in ["203.0.113.10", "allowed.test.", "*.allowed.test", ""] {
            let mut plugin = given(PLUGIN);
            plugin.allow = vec![Destination {
                host: host.to_owned(),
                port: 443,
            }];
            assert!(Rules::check(&rules(vec![plugin])).is_err(), "{host}");
        }
        let mut plugin = given(PLUGIN);
        plugin.allow = vec![Destination {
            host: "allowed.test".to_owned(),
            port: 0,
        }];
        assert!(why(&rules(vec![plugin])).contains("port"));
        let mut core = given(CORE_UNIT);
        core.private = private("10.77.0.10/32");
        core.allow = vec![Destination {
            host: "push.lan".to_owned(),
            port: 8443,
        }];
        assert!(why(&rules(vec![core])).contains("twice"));
    }

    #[test]
    fn budgets_and_prefixes_are_within_bounds() {
        let budget = |tunnels, window_seconds, reserve| EgressRules {
            budgets: vec![HostBudget {
                host: "a.test".to_owned(),
                budget: TunnelBudget {
                    tunnels,
                    window_seconds,
                    reserve,
                },
            }],
            ..EgressRules::default()
        };
        assert!(Rules::check(&budget(2, 60, 1)).is_ok());
        for wrong in [
            budget(1, 0, 0),
            budget(2, 60, 2),
            budget(MAX_TUNNELS + 1, 60, 0),
            budget(2, MAX_WINDOW.as_secs() + 1, 0),
        ] {
            assert!(why(&wrong).contains("budget"));
        }
        // In unique local or link-local space, it would open the addresses of the house (D105).
        let nat64 = |prefix: &str| {
            Rules::check(&EgressRules {
                nat64_prefixes: vec![prefix.to_owned()],
                ..EgressRules::default()
            })
        };
        for wrong in [
            "2a00:64::/64",
            "10.0.0.0/8",
            "x",
            "fd12:3456:789a:1::/96",
            "fe80::/96",
            "2002:a4d:a::/96",
            "2001::/96",
            "2001:db8::/96",
        ] {
            assert!(nat64(wrong).is_err(), "{wrong}");
        }
        for right in ["2a00:64::/96", "64:ff9b::/96", "64:ff9b:1:2::/96"] {
            assert!(nat64(right).is_ok(), "{right}");
        }
        let wrong = EgressRules {
            blocked: vec!["10.0.0.0/33".to_owned()],
            ..EgressRules::default()
        };
        assert!(Rules::check(&wrong).is_err());
    }
}
