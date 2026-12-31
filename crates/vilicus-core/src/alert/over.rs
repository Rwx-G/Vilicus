//! What some alerts are about, once it is over and the Core sees it (D188). The alert stays: whoever was told of it finds
//! in their list that it is over, and since when.

use vilicus_types::UtcMillis;

use super::{AdultsAlert, Alert, InstanceAdminAlert};

/// Something that is over, for [`Alerts::end`](super::Alerts::end).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Over {
    /// The Gateway has its socket of the Core.
    GatewaySocketMissing,
    /// The audit chain is whole again, or another log took its place.
    AuditChainBroken,
    /// A check of the audit chain ended.
    AuditChainUnchecked,
    /// The certificate of the instance was renewed.
    Certificates {
        /// When the new one ends: each that ends earlier is not used any more.
        before: UtcMillis,
    },
    /// The remote audit sink takes the records again, or there is another or none.
    AuditSinkUnreached,
}

impl Over {
    /// Whether this ends what `alert` is about.
    pub(super) fn ends(self, alert: &Alert) -> bool {
        match (self, alert) {
            (
                Self::GatewaySocketMissing,
                Alert::InstanceAdmin(InstanceAdminAlert::GatewaySocketMissing),
            )
            | (
                Self::AuditChainBroken,
                Alert::InstanceAdmin(InstanceAdminAlert::AuditChainBroken)
                | Alert::EveryAdult(AdultsAlert::AuditChainBroken),
            )
            | (
                Self::AuditChainUnchecked,
                Alert::InstanceAdmin(InstanceAdminAlert::AuditChainUnchecked),
            ) => true,
            (
                Self::Certificates { before },
                Alert::InstanceAdmin(InstanceAdminAlert::CertificateExpiring { not_after })
                | Alert::EveryAdult(AdultsAlert::CertificateExpiring { not_after }),
            ) => *not_after < before,
            (
                Self::AuditSinkUnreached,
                Alert::EveryAdult(AdultsAlert::AuditSinkUnreached { .. }),
            ) => true,
            _ => false,
        }
    }
}
