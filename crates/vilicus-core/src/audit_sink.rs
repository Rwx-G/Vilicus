//! The remote audit sink (PRD FR-32, D106, D192; Story 11.6): a server that somebody else than the host's root holds, and
//! that is sent where the audit log ends. Whoever rewrites or cuts the log afterwards cannot change what the sink has.
//!
//! The instance admin alone sets it and removes it, each with a step-up over the whole address, and every adult is told
//! ([`crate::instance_admin`]). Without this, whoever has the session of the instance admin could have the records sent to
//! themselves, or to nobody.
//!
//! What is sent is a [`SinkRecord`](vilicus_proto::audit_sink::SinkRecord), which [`seal`] seals and [`sender`] sends.
//! `vilicus audit compare-sink` has the Core open the copy of the sink, and compares it with the log.

use std::sync::Arc;

use vilicus_proto::audit::AuditDestination;
use vilicus_proto::client::{
    ApiError, SinkInForce, SinkStatus, SinkToRemove, SinkToSet, StepUpPrompt,
};
use vilicus_proto::value::Cbor;
use vilicus_proto::wire::{DecodeError, Wire};
use vilicus_storage::AuditSinkRow;
use vilicus_types::{ActionName, Id, InstanceName};

use crate::alert::{AdultsAlert, Over, queue};
use crate::core_db::Opening;
use crate::instance_admin;
use crate::passkeys::access::{Access, Admitted};
use crate::passkeys::step_up::{Done, NotDone, StepUpAction};

pub(crate) mod seal;
pub mod sender;

/// The longest path taken. `[ASSUMPTION]`.
const PATH_MAX: usize = 256;

/// The port of an address that has none.
const HTTPS: u16 = 443;

/// Where a sink takes the records.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SinkUrl {
    host: InstanceName,
    port: u16,
    path: String,
}

impl SinkUrl {
    /// The address `text` is, in its one text: `https://`, a DNS name, the port unless it is that of HTTPS, and a path of
    /// letters, digits and `-._~/`. Nothing is corrected, so what the instance admin confirms is what they read. An
    /// address with a password or a query is refused: such secrets are written to more places than a path is.
    fn parse(text: &str) -> Option<Self> {
        let rest = text.strip_prefix("https://")?;
        let (server, path) = rest.split_at(rest.find('/')?);
        let (host, port) = match server.split_once(':') {
            None => (server, HTTPS),
            Some((host, port)) => {
                let number = port
                    .parse()
                    .ok()
                    .filter(|port| ![0, HTTPS].contains(port))?;
                (host, (number.to_string() == port).then_some(number)?)
            }
        };
        let is_plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte);
        let is_path = path.len() <= PATH_MAX && path.bytes().all(is_plain);
        is_path.then_some(Self {
            host: InstanceName::new(host)?,
            port,
            path: path.to_owned(),
        })
    }
}

/// The sink of the instance, for the instance admin.
pub(crate) async fn status(access: &Access, by: &Admitted) -> Result<SinkStatus, ApiError> {
    let sink = instance_admin::read(access, by, |tables| tables.audit_sink()).await?;
    let sink = sink.map(|row| SinkInForce {
        host: row.host,
        port: row.port,
        set_at: row.set_at,
        taken_at: row.taken.map(|(_, at)| at),
        failing_since: row.failing_since.map(|since| since.wall),
    });
    Ok(SinkStatus { sink })
}

/// Asks the instance admin to confirm that `asked` is the sink from then on.
pub(crate) async fn begin_setting(
    access: &Access,
    by: &Admitted,
    asked: SinkToSet,
) -> Result<StepUpPrompt, ApiError> {
    instance_admin::read(access, by, |_| Ok(())).await?;
    SinkUrl::parse(&asked.url).ok_or(ApiError::SinkUrlRefused)?;
    let core_db = access.core_db_opening();
    access.begin_step_up(by, SetIt(asked), core_db).await
}

/// Asks the instance admin to confirm that `asked` is removed.
pub(crate) async fn begin_removing(
    access: &Access,
    by: &Admitted,
    asked: SinkToRemove,
) -> Result<StepUpPrompt, ApiError> {
    let sink = instance_admin::read(access, by, |tables| tables.audit_sink()).await?;
    if !sink.is_some_and(|sink| is_that(&sink, &asked)) {
        return Err(ApiError::SinkUnknown);
    }
    let core_db = access.core_db_opening();
    access.begin_step_up(by, RemoveIt(asked), core_db).await
}

fn is_that(sink: &AuditSinkRow, asked: &SinkToRemove) -> bool {
    (sink.host.as_str(), sink.port) == (asked.host.as_str(), asked.port)
}

/// The setting of a sink, as it is confirmed.
struct SetIt(SinkToSet);

impl Wire for SetIt {
    fn to_cbor(&self) -> Cbor {
        self.0.to_cbor()
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        SinkToSet::from_cbor(value).map(Self)
    }
}

impl StepUpAction for SetIt {
    const NAME: ActionName = ActionName::from_static("instance.set_audit_sink");
    type Context = Arc<Opening>;

    /// The path is not among it: it is what keeps others from sending there.
    fn destination(&self) -> Option<AuditDestination> {
        let SinkUrl { host, port, .. } = SinkUrl::parse(&self.0.url)?;
        Some(AuditDestination {
            host,
            port,
            range: None,
        })
    }

    fn run(self, member: Id, core_db: Arc<Opening>) -> Done<'static> {
        Box::pin(async move {
            let SinkUrl { host, port, path } = SinkUrl::parse(&self.0.url).ok_or(NotDone)?;
            instance_admin::change(&core_db, member, move |tables, now| {
                tables.set_audit_sink(&AuditSinkRow {
                    host: host.as_str().to_owned(),
                    port,
                    path,
                    set_at: now,
                    taken: None,
                    failing_since: None,
                    is_told: false,
                })?;
                queue::end(tables, Over::AuditSinkUnreached, now)?;
                Ok(Some(AdultsAlert::AuditSinkSet {
                    host,
                    port,
                    at: now,
                }))
            })
            .await
        })
    }
}

/// The removal of the sink, as it is confirmed.
struct RemoveIt(SinkToRemove);

impl Wire for RemoveIt {
    fn to_cbor(&self) -> Cbor {
        self.0.to_cbor()
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        SinkToRemove::from_cbor(value).map(Self)
    }
}

impl StepUpAction for RemoveIt {
    const NAME: ActionName = ActionName::from_static("instance.remove_audit_sink");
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
            instance_admin::change(&core_db, member, move |tables, now| {
                let sink = tables.audit_sink()?;
                if !sink.is_some_and(|sink| is_that(&sink, &self.0)) {
                    return Ok(None);
                }
                tables.remove_audit_sink()?;
                queue::end(tables, Over::AuditSinkUnreached, now)?;
                let SinkToRemove { host, port } = self.0;
                let host = InstanceName::new(&host);
                Ok(host.map(|host| AdultsAlert::AuditSinkRemoved {
                    host,
                    port,
                    at: now,
                }))
            })
            .await
        })
    }
}

#[cfg(test)]
mod tests;
