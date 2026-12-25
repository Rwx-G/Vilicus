//! What the unit was given for the name of the instance, and whether a browser may take it (PRD FR-65; D186; Story 8.3).
//!
//! The browser that sets the instance up is the one that decides: nothing here can tell which authorities a device
//! trusts. What can be told from the files alone is told, so that the operator reads what is wrong with them and not
//! what a browser says of a page that does not open.
//!
//! The last certificate of the file is taken for the authority, whether or not it vouches for itself: the ones before
//! must lead to it. So a file that has the certificate of the name alone is incomplete, which is what most of the
//! renewal programs write beside the whole one. Its dates count as those of the others do: a browser may take a chain
//! whose authority it has with other dates, but a file that has one that is over was not made for this.

use std::sync::Arc;
use std::time::Duration;

use rustls::client::{verify_server_cert_signed_by_trust_anchor, verify_server_name};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{CertificateError as Refusal, Error, RootCertStore, ServerConfig};
use vilicus_proto::client::{CertificateFinding, ReadyCertificate};
use vilicus_types::{InstanceName, UtcMillis};

use crate::tls::{CertificateError, Instance};

/// What the unit was given.
pub(crate) enum Given {
    /// Neither a certificate nor a key.
    Nothing,
    /// A certificate and its key.
    Pair(Instance),
    /// Something that cannot be served.
    Refused(CertificateError),
}

/// What there is for a name.
pub(crate) struct Found {
    pub(crate) finding: CertificateFinding,
    /// The end of the certificate, once it is known to be one for the name.
    pub(crate) ends: Option<UtcMillis>,
    /// For the operator, what is wrong with it.
    pub(crate) problem: Option<String>,
}

/// A moment after the end of any certificate, whose last year is 9999.
const AFTER_ALL: Duration = Duration::from_secs(1 << 40);

impl Given {
    /// TLS with the certificate of the instance, if there is one to serve.
    pub(crate) fn tls(&self) -> Option<Arc<ServerConfig>> {
        match self {
            Self::Pair(instance) => Some(Arc::clone(&instance.tls)),
            Self::Nothing | Self::Refused(_) => None,
        }
    }

    /// What this is for the instance `name` at `now`.
    pub(crate) fn finding(&self, name: &InstanceName, now: UnixTime) -> Found {
        let finding = match self {
            Self::Nothing => CertificateFinding::Missing,
            Self::Refused(CertificateError::Missing(_)) => CertificateFinding::Incomplete,
            Self::Refused(CertificateError::Refused(Error::InconsistentKeys(_))) => {
                CertificateFinding::OtherKey
            }
            Self::Refused(_) => CertificateFinding::Unreadable,
            Self::Pair(instance) => match examine(&instance.chain, name, now) {
                Ok(ready) => {
                    return Found {
                        ends: Some(ready.valid_until),
                        finding: CertificateFinding::Ready(ready),
                        problem: None,
                    };
                }
                Err(error) => {
                    return Found {
                        finding: refused(&error),
                        ends: end_of(&error),
                        problem: Some(error.to_string()),
                    };
                }
            },
        };
        let problem = match self {
            Self::Refused(error) => Some(error.to_string()),
            Self::Nothing | Self::Pair(_) => None,
        };
        Found {
            finding,
            ends: None,
            problem,
        }
    }
}

/// Whether the certificates of `chain` are one for `name` at `now` with those that lead to its authority.
fn examine(
    chain: &[CertificateDer<'static>],
    name: &InstanceName,
    now: UnixTime,
) -> Result<ReadyCertificate, Error> {
    let none = Error::InvalidCertificate(Refusal::BadEncoding);
    let (Some((leaf, rest)), Some(authority)) = (chain.split_first(), chain.last()) else {
        return Err(none);
    };
    let leaf = ParsedCertificate::try_from(leaf)?;
    let name = ServerName::try_from(name.as_str()).map_err(|_| none.clone())?;
    verify_server_name(&leaf, &name)?;
    let mut authorities = RootCertStore::empty();
    authorities.add(authority.clone())?;
    let algorithms = aws_lc_rs::default_provider()
        .signature_verification_algorithms
        .all;
    let verify =
        |at| verify_server_cert_signed_by_trust_anchor(&leaf, &authorities, rest, at, algorithms);
    // The one that is trusted has no dates for `webpki`, so each is looked at by itself. Whatever else is refused of a
    // certificate that is asked alone says nothing.
    let of_dates = |one: &CertificateDer<'static>, at| {
        let Ok(one) = ParsedCertificate::try_from(one) else {
            return Ok(());
        };
        match verify_server_cert_signed_by_trust_anchor(&one, &authorities, &[], at, algorithms) {
            Err(error) if is_of_dates(&error) => Err(error),
            _ => Ok(()),
        }
    };
    let check = |at| verify(at).and_then(|()| of_dates(authority, at));
    check(now)?;
    // A file may have a certificate that nothing needs, whose end changes nothing: the end is the first one after which
    // the others no longer lead to the authority.
    let after_all = UnixTime::since_unix_epoch(AFTER_ALL);
    let last_second = |one| of_dates(one, after_all).err().as_ref().and_then(over_after);
    let mut ends: Vec<_> = chain.iter().filter_map(last_second).collect();
    ends.sort_unstable();
    let is_the_end = |end: &u64| {
        let next = UnixTime::since_unix_epoch(Duration::from_secs(end.saturating_add(1)));
        *end >= now.as_secs() && check(next).is_err()
    };
    let end = ends.into_iter().find(is_the_end);
    Ok(ReadyCertificate {
        valid_until: end.and_then(instant).ok_or(none)?,
        has_own_authority: authorities
            .roots
            .first()
            .is_some_and(|anchor| is_named_twice(authority, &anchor.subject)),
    })
}

fn is_of_dates(error: &Error) -> bool {
    matches!(
        refused(error),
        CertificateFinding::Expired | CertificateFinding::NotYetValid
    )
}

/// The end of the certificate that `error` says is over.
fn end_of(error: &Error) -> Option<UtcMillis> {
    over_after(error).and_then(instant)
}

/// The last second of the certificate that `error` says is over.
fn over_after(error: &Error) -> Option<u64> {
    let Error::InvalidCertificate(Refusal::ExpiredContext { not_after, .. }) = error else {
        return None;
    };
    Some(not_after.as_secs())
}

fn instant(seconds: u64) -> Option<UtcMillis> {
    let millis = i64::try_from(seconds.saturating_mul(1000)).ok()?;
    UtcMillis::from_millis(millis).ok()
}

/// Whether `subject` is in `certificate` twice: as its subject, and as who gave it.
fn is_named_twice(certificate: &[u8], subject: &[u8]) -> bool {
    let is_there = |window: &&[u8]| *window == subject;
    !subject.is_empty() && certificate.windows(subject.len()).filter(is_there).count() > 1
}

fn refused(error: &Error) -> CertificateFinding {
    let Error::InvalidCertificate(why) = error else {
        return CertificateFinding::Refused;
    };
    match why {
        Refusal::Expired | Refusal::ExpiredContext { .. } => CertificateFinding::Expired,
        Refusal::NotValidYet | Refusal::NotValidYetContext { .. } => {
            CertificateFinding::NotYetValid
        }
        Refusal::NotValidForName | Refusal::NotValidForNameContext { .. } => {
            CertificateFinding::OtherName
        }
        Refusal::UnknownIssuer => CertificateFinding::ChainIncomplete,
        _ => CertificateFinding::Refused,
    }
}

#[cfg(test)]
mod tests;
