//! The protocol of the egress proxy's control socket, `egress/control.sock` of the spine's AD-55: the
//! Core tells the proxy who may reach what, and asks whether it still answers.
//!
//! The Core connects and says `Hello`. The rules it gives are whole, never a change of the last ones, and
//! last as long as the connection: when it ends, the proxy serves nobody until the next one. These types
//! hold text as it came: what a name, an address range or a unit may be is the proxy's to check, and it
//! refuses the rules as a whole.

use vilicus_types::Id;

use crate::message::{Message, Request, RequestBody};
use crate::value::Cbor;
use crate::wire::{self, DecodeError, Fields, Wire};

/// The protocol a `Hello` on that socket names.
pub const EGRESS_PROTOCOL: &str = "vilicus.egress";

/// Every message of the socket after the handshake.
pub type EgressMessage = Message<EgressRequest, EgressReply>;

/// What the Core asks of the proxy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EgressRequest {
    /// Put these rules in the place of the last ones. A tunnel they no longer allow ends.
    Configure(Box<EgressRules>),
    /// Say that the proxy works.
    Health,
    /// Say whom the proxy refused since this was last asked. It forgets what it told.
    Refusals,
}

impl RequestBody for EgressRequest {
    /// None changes anything that lasts, and giving the same rules twice is giving them once.
    fn writes(&self) -> bool {
        false
    }
}

impl EgressRequest {
    /// The message that asks this.
    pub fn message(self, request_id: Id) -> EgressMessage {
        Message::Request(Request {
            request_id,
            call_id: None,
            body: self,
        })
    }
}

impl Wire for EgressRequest {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Configure(rules) => wire::tagged("configure", rules.to_cbor()),
            Self::Health => Cbor::from("health"),
            Self::Refusals => Cbor::from("refusals"),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "EgressRequest";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "configure" => EgressRules::from_cbor(read.payload(TYPE)?)
                .map(|rules| Self::Configure(Box::new(rules))),
            "health" => read.no_payload(TYPE).map(|()| Self::Health),
            "refusals" => read.no_payload(TYPE).map(|()| Self::Refusals),
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// The proxy's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EgressReply {
    /// The rules are in force.
    Configured,
    /// The proxy works.
    Healthy,
    /// Whom the proxy refused, each caller once for each reason.
    Refused(Vec<EgressRefusal>),
}

impl Wire for EgressReply {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Configured => Cbor::from("configured"),
            Self::Healthy => Cbor::from("healthy"),
            Self::Refused(refusals) => wire::tagged("refused", refusals.to_cbor()),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "EgressReply";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "configured" => read.no_payload(TYPE).map(|()| Self::Configured),
            "healthy" => read.no_payload(TYPE).map(|()| Self::Healthy),
            "refused" => Vec::from_cbor(read.payload(TYPE)?).map(Self::Refused),
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// That a caller was refused a connection, once or more. It does not say to where: a caller chooses the names it
/// asks for, and could write what it likes in the audit log with them.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EgressRefusal {
    /// The unit of the caller.
    pub unit: String,
    /// Why.
    pub reason: EgressRefusalReason,
}

impl Wire for EgressRefusal {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("unit", self.unit.to_cbor()),
            ("reason", self.reason.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "EgressRefusal")?;
        let refusal = Self {
            unit: fields.required("unit")?,
            reason: fields.required("reason")?,
        };
        fields.finish()?;
        Ok(refusal)
    }
}

/// Why a caller was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EgressRefusalReason {
    /// The caller may not reach what it asked for, a named private destination of the Core among others.
    NotAllowed,
    /// It may, and the name led to an address that it may not reach.
    Address,
}

impl EgressRefusalReason {
    /// Every reason, in declaration order.
    pub const ALL: &'static [Self] = &[Self::NotAllowed, Self::Address];

    /// Its name on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotAllowed => "not_allowed",
            Self::Address => "address",
        }
    }
}

impl Wire for EgressRefusalReason {
    fn to_cbor(&self) -> Cbor {
        Cbor::from(self.as_str())
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        wire::closed_name(value, "EgressRefusalReason", Self::ALL, Self::as_str)
    }
}

/// Who may reach what.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EgressRules {
    /// The callers, one socket each. Anybody else has none.
    pub callers: Vec<EgressCaller>,
    /// Address ranges nobody reaches, as `address/length`, beside those the proxy always refuses: the
    /// WireGuard subnet, for one.
    pub blocked: Vec<String>,
    /// The household's own public names. What they resolve to at the time is refused as its public
    /// addresses, which a host behind a router does not know.
    pub household_names: Vec<String>,
    /// Network-specific NAT64 prefixes, `/96` each, judged on the IPv4 address they embed.
    pub nat64_prefixes: Vec<String>,
    /// Budgets of named hosts.
    pub budgets: Vec<HostBudget>,
    /// The budget of every other host; without it, the proxy's own.
    pub default_budget: Option<TunnelBudget>,
    /// Treats the documentation ranges as public, for a test network. A release build refuses the rules.
    pub documentation_ranges_public: bool,
}

impl Wire for EgressRules {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("callers", self.callers.to_cbor()),
            ("blocked", self.blocked.to_cbor()),
            ("household_names", self.household_names.to_cbor()),
            ("nat64_prefixes", self.nat64_prefixes.to_cbor()),
            ("budgets", self.budgets.to_cbor()),
            (
                "documentation_ranges_public",
                self.documentation_ranges_public.to_cbor(),
            ),
        ];
        if let Some(budget) = &self.default_budget {
            fields.push(("default_budget", budget.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "EgressRules")?;
        let rules = Self {
            callers: fields.required("callers")?,
            blocked: fields.required("blocked")?,
            household_names: fields.required("household_names")?,
            nat64_prefixes: fields.required("nat64_prefixes")?,
            budgets: fields.required("budgets")?,
            default_budget: fields.optional("default_budget")?,
            documentation_ranges_public: fields.required("documentation_ranges_public")?,
        };
        fields.finish()?;
        Ok(rules)
    }
}

/// One caller, and all it may reach.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressCaller {
    /// Its systemd unit, which its socket is named after.
    pub unit: String,
    /// The cgroup systemd gives for the unit, as the Core learnt it; absent for the Core's own, which the
    /// proxy asks for itself.
    pub control_group: Option<String>,
    /// Public destinations, each by its exact host name and port.
    pub allow: Vec<Destination>,
    /// Named private destinations (D105, D133), for the Core and the backup caller only.
    pub private: Vec<PrivateDestination>,
}

impl Wire for EgressCaller {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("unit", self.unit.to_cbor()),
            ("allow", self.allow.to_cbor()),
            ("private", self.private.to_cbor()),
        ];
        if let Some(path) = &self.control_group {
            fields.push(("control_group", path.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "EgressCaller")?;
        let caller = Self {
            unit: fields.required("unit")?,
            control_group: fields.optional("control_group")?,
            allow: fields.required("allow")?,
            private: fields.required("private")?,
        };
        fields.finish()?;
        Ok(caller)
    }
}

/// A host name and a port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Destination {
    /// The name.
    pub host: String,
    /// The port.
    pub port: u16,
}

impl Wire for Destination {
    fn to_cbor(&self) -> Cbor {
        wire::record([("host", self.host.to_cbor()), ("port", self.port.to_cbor())])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "Destination")?;
        let destination = Self {
            host: fields.required("host")?,
            port: fields.required("port")?,
        };
        fields.finish()?;
        Ok(destination)
    }
}

/// A private destination and the range its addresses must fall in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateDestination {
    /// The host name.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The range, as `address/length`, within RFC 1918 or unique local space.
    pub range: String,
}

impl Wire for PrivateDestination {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("host", self.host.to_cbor()),
            ("port", self.port.to_cbor()),
            ("range", self.range.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "PrivateDestination")?;
        let destination = Self {
            host: fields.required("host")?,
            port: fields.required("port")?,
            range: fields.required("range")?,
        };
        fields.finish()?;
        Ok(destination)
    }
}

/// Tunnels to one host, by every caller together, in a sliding window (D133).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TunnelBudget {
    /// How many, the reserve included.
    pub tunnels: u64,
    /// The length of the window.
    pub window_seconds: u64,
    /// How many of them only the Core and the backup caller may take.
    pub reserve: u64,
}

impl Wire for TunnelBudget {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("tunnels", self.tunnels.to_cbor()),
            ("window_seconds", self.window_seconds.to_cbor()),
            ("reserve", self.reserve.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "TunnelBudget")?;
        let budget = Self {
            tunnels: fields.required("tunnels")?,
            window_seconds: fields.required("window_seconds")?,
            reserve: fields.required("reserve")?,
        };
        fields.finish()?;
        Ok(budget)
    }
}

/// The budget of one host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostBudget {
    /// The host name, whatever the port.
    pub host: String,
    /// Its budget.
    pub budget: TunnelBudget,
}

impl Wire for HostBudget {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("host", self.host.to_cbor()),
            ("budget", self.budget.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "HostBudget")?;
        let budget = Self {
            host: fields.required("host")?,
            budget: fields.required("budget")?,
        };
        fields.finish()?;
        Ok(budget)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{decode, encode};
    use vilicus_types::UtcMillis;

    fn full() -> EgressRules {
        let budget = TunnelBudget {
            tunnels: 60,
            window_seconds: 600,
            reserve: 6,
        };
        EgressRules {
            callers: vec![
                EgressCaller {
                    unit: "vilicus-core.service".to_owned(),
                    control_group: None,
                    allow: vec![],
                    private: vec![PrivateDestination {
                        host: "push.example.org".to_owned(),
                        port: 8443,
                        range: "10.0.0.10/32".to_owned(),
                    }],
                },
                EgressCaller {
                    unit: "vilicus-plugin@a.service".to_owned(),
                    control_group: Some("/system.slice/a.service".to_owned()),
                    allow: vec![Destination {
                        host: "example.org".to_owned(),
                        port: 443,
                    }],
                    private: vec![],
                },
            ],
            blocked: vec!["10.8.0.0/24".to_owned()],
            household_names: vec!["home.example.org".to_owned()],
            nat64_prefixes: vec!["2001:db8:64::/96".to_owned()],
            budgets: vec![HostBudget {
                host: "example.org".to_owned(),
                budget,
            }],
            default_budget: Some(budget),
            documentation_ranges_public: true,
        }
    }

    #[test]
    fn every_message_round_trips() {
        let id = Id::new_v7(UtcMillis::UNIX_EPOCH, [1; 10]).expect("an id");
        for rules in [full(), EgressRules::default()] {
            let message = EgressRequest::Configure(Box::new(rules)).message(id);
            let bytes = encode(&message).expect("in the profile");
            assert_eq!(decode::<EgressMessage>(&bytes), Ok(message));
        }
        for request in [EgressRequest::Health, EgressRequest::Refusals] {
            let message = request.message(id);
            let bytes = encode(&message).expect("in the profile");
            assert_eq!(decode::<EgressMessage>(&bytes), Ok(message));
        }
        let refusals = EgressRefusalReason::ALL
            .iter()
            .map(|&reason| EgressRefusal {
                unit: "vilicus-plugin@a.service".to_owned(),
                reason,
            });
        for reply in [
            EgressReply::Configured,
            EgressReply::Healthy,
            EgressReply::Refused(vec![]),
            EgressReply::Refused(refusals.collect()),
        ] {
            let bytes = encode(&reply).expect("in the profile");
            assert_eq!(decode::<EgressReply>(&bytes), Ok(reply));
        }
    }

    /// Whatever record of the rules it is added to, a field nobody declared refuses them all.
    #[test]
    fn an_undeclared_field_anywhere_refuses_the_rules() {
        fn planted(value: &Cbor, left: &mut usize) -> Cbor {
            match value {
                Cbor::Array(items) => {
                    Cbor::Array(items.iter().map(|item| planted(item, left)).collect())
                }
                Cbor::Map(map) => {
                    let mut entries: Vec<(Cbor, Cbor)> = Vec::new();
                    let is_here = *left == 0;
                    *left = left.wrapping_sub(1);
                    for (key, item) in map.iter() {
                        entries.push((key.clone(), planted(item, left)));
                    }
                    if is_here {
                        entries.push((Cbor::from("planted"), Cbor::from("x")));
                    }
                    crate::wire::tests::with_entries(entries)
                }
                other => other.clone(),
            }
        }
        let rules = full().to_cbor();
        let mut refused = 0;
        loop {
            let mut left = refused;
            let changed = planted(&rules, &mut left);
            if changed == rules {
                break;
            }
            assert!(
                EgressRules::from_cbor(&changed).is_err(),
                "record {refused}"
            );
            refused += 1;
        }
        assert!(refused > 5, "one of each type at least");
    }
}
