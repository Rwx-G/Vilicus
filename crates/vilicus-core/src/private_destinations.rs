//! The private destinations (D105, D133, D189; Story 11.7): hosts of the household's own network that the instance
//! admin lets the Core reach, each by its name, its port and the range its addresses must fall in.
//!
//! The egress proxy refuses every private address, and these are the one exception. The instance admin alone asks for
//! one, and confirms it with a step-up over the three together. What was confirmed is stored, and every adult is told
//! of it, in one transaction: there is none that nobody was told of. The rules of the proxy follow from what is stored
//! ([`crate::egress`]), and the proxy looks at the range again each time it connects.
//!
//! Taking one back asks for the same, since it can silence the notifications of the household.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use vilicus_proto::audit::AuditDestination;
use vilicus_proto::client::{
    ApiError, DestinationToName, DestinationToRemove, NamedDestination, NamedDestinations,
    StepUpPrompt,
};
use vilicus_proto::value::Cbor;
use vilicus_proto::wire::{DecodeError, Wire};
use vilicus_storage::{CoreTables, PrivateDestinationRow};
use vilicus_types::{ActionName, Id, InstanceName, UtcMillis};

use crate::alert::{AdultsAlert, Alert, queue};
use crate::core_db::Opening;
use crate::passkeys::access::finishing::is_unchecked;
use crate::passkeys::access::{Access, Admitted};
use crate::passkeys::step_up::{Done, NotDone, StepUpAction};

/// How many there may be. `[ASSUMPTION]`: a push server, a backup target and an audit sink, each twice, and room.
pub(crate) const PRIVATE_DESTINATIONS_MAX: usize = 16;

/// The networks a range may be in (RFC 1918, RFC 4193), which the egress proxy checks too (D133). Loopback and
/// link-local addresses are private too, and are the host's own.
const NAMEABLE: [(IpAddr, u8); 4] = [
    (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
    (IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
    (IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
    (IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
];

/// A range of a private network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateRange {
    first: IpAddr,
    length: u8,
}

impl PrivateRange {
    /// The range `text` is: its first address, `/` and its length, as they are written shortest. Nothing is
    /// corrected, so what the instance admin confirms is what they read.
    pub fn parse(text: &str) -> Option<Self> {
        let (first, length) = text.split_once('/')?;
        let (first, length) = (first.parse::<IpAddr>().ok()?, length.parse::<u8>().ok()?);
        let (bits, most) = bits_of(first);
        let is_in = |(network, of_network): &(IpAddr, u8)| {
            let (network, most_of_network) = bits_of(*network);
            most == most_of_network
                && (*of_network..=most).contains(&length)
                && (bits ^ network) >> (128 - u32::from(*of_network)) == 0
        };
        let is_first = bits.checked_shl(length.into()).unwrap_or(0) == 0;
        let is_range = NAMEABLE.iter().any(is_in) && is_first;
        let range = Self { first, length };
        (is_range && range.to_string() == text).then_some(range)
    }
}

impl fmt::Display for PrivateRange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.first, self.length)
    }
}

/// The bits of an address from the highest of 128, and how many it has.
fn bits_of(address: IpAddr) -> (u128, u8) {
    match address {
        IpAddr::V4(address) => (u128::from(u32::from(address)) << 96, 32),
        IpAddr::V6(address) => (u128::from(address), 128),
    }
}

/// Whether `named` has the port `port` of `host`.
pub(crate) fn has(named: &[PrivateDestinationRow], host: &str, port: u16) -> bool {
    named.iter().any(|one| one.host == host && one.port == port)
}

/// The parts of what is to be named, each as it must be.
fn checked(asked: &DestinationToName) -> Result<(InstanceName, u16, PrivateRange), ApiError> {
    let host = InstanceName::new(&asked.host).ok_or(ApiError::DestinationHostRefused)?;
    if asked.port == 0 {
        return Err(ApiError::DestinationPortRefused);
    }
    let range = PrivateRange::parse(&asked.range).ok_or(ApiError::DestinationRangeRefused)?;
    Ok((host, asked.port, range))
}

/// The private destinations, for the instance admin.
pub(crate) async fn list(access: &Access, by: &Admitted) -> Result<NamedDestinations, ApiError> {
    let named = of_admin(access, by).await?;
    let told = named.into_iter().map(|one| NamedDestination {
        host: one.host,
        port: one.port,
        range: one.range,
        named_at: one.named_at,
    });
    Ok(NamedDestinations {
        destinations: told.collect(),
    })
}

/// Asks the instance admin to confirm that `asked` is named.
pub(crate) async fn begin_naming(
    access: &Access,
    by: &Admitted,
    asked: DestinationToName,
) -> Result<StepUpPrompt, ApiError> {
    let named = of_admin(access, by).await?;
    checked(&asked)?;
    if is_too_many(&named, &asked) {
        return Err(ApiError::DestinationsFull);
    }
    let core_db = access.core_db_opening();
    access.begin_step_up(by, NameIt(asked), core_db).await
}

/// Asks the instance admin to confirm that `asked` is taken back.
pub(crate) async fn begin_removing(
    access: &Access,
    by: &Admitted,
    asked: DestinationToRemove,
) -> Result<StepUpPrompt, ApiError> {
    let named = of_admin(access, by).await?;
    if !has(&named, &asked.host, asked.port) {
        return Err(ApiError::DestinationUnknown);
    }
    let core_db = access.core_db_opening();
    access.begin_step_up(by, RemoveIt(asked), core_db).await
}

fn is_too_many(named: &[PrivateDestinationRow], asked: &DestinationToName) -> bool {
    named.len() >= PRIVATE_DESTINATIONS_MAX && !has(named, &asked.host, asked.port)
}

/// Every private destination, if it is the instance admin who asks.
async fn of_admin(access: &Access, by: &Admitted) -> Result<Vec<PrivateDestinationRow>, ApiError> {
    let core_db = access.core_db_opening();
    let core_db = core_db.get().ok_or(ApiError::StorageUnavailable)?;
    let member = by.member();
    let named = core_db.private_destinations(move |tables, _| {
        Ok(match stands(tables, member)? {
            Stands::Admin => Ok(tables.private_destinations()?),
            Stands::Unconfirmed => Err(ApiError::NotFound),
            Stands::Other => Err(ApiError::InstanceAdminOnly),
        })
    });
    named.await.map_err(|_| ApiError::StorageUnavailable)?
}

/// Who a member is to the private destinations.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stands {
    /// The instance admin.
    Admin,
    /// The same, and root did not say yet that it is the operator (D190): there is nothing of this for them.
    Unconfirmed,
    /// Somebody else.
    Other,
}

fn stands(tables: &CoreTables<'_>, member: Id) -> vilicus_storage::Result<Stands> {
    let own = tables.administrator()?;
    Ok(match own.filter(|own| own.member == member) {
        Some(own) if is_unchecked(&own) => Stands::Unconfirmed,
        Some(_) => Stands::Admin,
        None => Stands::Other,
    })
}

/// Runs `change` for `member` in a transaction that has it told to every adult; nothing changes when it gives no alert.
async fn change(
    core_db: &Opening,
    member: Id,
    change: impl FnOnce(&CoreTables<'_>, UtcMillis) -> vilicus_storage::Result<Option<AdultsAlert>>
    + Send
    + 'static,
) -> Result<(), NotDone> {
    let core_db = core_db.get().ok_or(NotDone)?;
    let changed = core_db.private_destinations(move |tables, now| {
        // They may be the instance admin no more since they asked.
        if stands(tables, member)? != Stands::Admin {
            return Ok(false);
        }
        let Some(alert) = change(tables, now)? else {
            return Ok(false);
        };
        queue::raise(tables, &Alert::from(alert), 1, now)?;
        Ok(true)
    });
    match changed.await {
        Ok(true) => Ok(()),
        Ok(false) | Err(_) => Err(NotDone),
    }
}

/// The naming of a private destination, as it is confirmed.
struct NameIt(DestinationToName);

impl Wire for NameIt {
    fn to_cbor(&self) -> Cbor {
        self.0.to_cbor()
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        DestinationToName::from_cbor(value).map(Self)
    }
}

impl StepUpAction for NameIt {
    const NAME: ActionName = ActionName::from_static("instance.name_private_destination");
    type Context = Arc<Opening>;

    fn destination(&self) -> Option<AuditDestination> {
        let (host, port, range) = checked(&self.0).ok()?;
        let range = Some((range.first, range.length));
        Some(AuditDestination { host, port, range })
    }

    fn run(self, member: Id, core_db: Arc<Opening>) -> Done<'static> {
        Box::pin(async move {
            let (host, port, range) = checked(&self.0).map_err(|_| NotDone)?;
            change(&core_db, member, move |tables, now| {
                let named = tables.private_destinations()?;
                if is_too_many(&named, &self.0) {
                    return Ok(None);
                }
                let before = named
                    .iter()
                    .find(|one| one.host == self.0.host && one.port == port);
                let before = before.and_then(|one| PrivateRange::parse(&one.range));
                let replaced = before.filter(|before| *before != range);
                tables.set_private_destination(&PrivateDestinationRow {
                    host: self.0.host,
                    port,
                    range: self.0.range,
                    named_at: now,
                })?;
                Ok(Some(AdultsAlert::PrivateDestinationNamed {
                    host,
                    port,
                    range,
                    replaced,
                    at: now,
                }))
            })
            .await
        })
    }
}

/// The removal of a private destination, as it is confirmed.
struct RemoveIt(DestinationToRemove);

impl Wire for RemoveIt {
    fn to_cbor(&self) -> Cbor {
        self.0.to_cbor()
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        DestinationToRemove::from_cbor(value).map(Self)
    }
}

impl StepUpAction for RemoveIt {
    const NAME: ActionName = ActionName::from_static("instance.remove_private_destination");
    type Context = Arc<Opening>;

    fn destination(&self) -> Option<AuditDestination> {
        Some(AuditDestination {
            host: InstanceName::new(&self.0.host)?,
            port: self.0.port,
            range: None,
        })
    }

    fn run(self, member: Id, core_db: Arc<Opening>) -> Done<'static> {
        Box::pin(async move {
            let DestinationToRemove { host, port } = self.0;
            change(&core_db, member, move |tables, at| {
                let is_removed = tables.remove_private_destination(&host, port)?;
                let host = InstanceName::new(&host).filter(|_| is_removed);
                Ok(host.map(|host| AdultsAlert::PrivateDestinationRemoved { host, port, at }))
            })
            .await
        })
    }
}

#[cfg(test)]
mod tests;
