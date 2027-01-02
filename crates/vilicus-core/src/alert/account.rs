//! What is told of a change of somebody's own way in, or of where they are alerted (FR-56; Stories 9.8 and 9.9). Whoever has a
//! session and a passkey of theirs can make one, and the session alone is enough to remove a browser. It is seen by the
//! numbers: a passkey or a browser more than they know of is that of somebody else.

use core::fmt;

use vilicus_storage::{CoreTables, Result};
use vilicus_types::{Id, UtcMillis};

use super::{AdultsAlert, InstanceAdminAlert, queue};

/// What changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AccountChange {
    /// They have one passkey more.
    PasskeyAdded,
    /// They have one less.
    PasskeyRemoved,
    /// They are paired with one browser less.
    DeviceRemoved,
    /// Another passphrase opens their data.
    Passphrase,
    /// So does another, and their key and their recovery secret are others too.
    PassphraseAndKeys,
    /// They are alerted somewhere else.
    Destination,
}

impl AccountChange {
    /// Every one.
    #[cfg(test)]
    pub(crate) const ALL: [Self; 6] = [
        Self::PasskeyAdded,
        Self::PasskeyRemoved,
        Self::DeviceRemoved,
        Self::Passphrase,
        Self::PassphraseAndKeys,
        Self::Destination,
    ];
}

impl fmt::Display for AccountChange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::PasskeyAdded => "added a passkey",
            Self::PasskeyRemoved => "removed a passkey",
            Self::DeviceRemoved => "removed a paired device",
            Self::Passphrase => "changed their passphrase",
            Self::PassphraseAndKeys => {
                "changed their passphrase, their key and their recovery secret, since somebody may know them"
            }
            Self::Destination => "changed where they are alerted",
        })
    }
}

/// Has the adults told that `member` made `change` at `at`, and the instance admin too when it is their own account. While
/// there is no adult what is for them goes to the instance admin, who is told once then.
pub(crate) fn tell(
    tables: &CoreTables<'_>,
    member: Id,
    change: AccountChange,
    at: UtcMillis,
) -> Result<()> {
    let count = |of: usize| u32::try_from(of).unwrap_or(u32::MAX);
    let passkeys = tables.passkeys()?;
    let passkeys = count(passkeys.iter().filter(|one| one.member == member).count());
    let devices = tables.devices()?;
    let devices = count(devices.iter().filter(|one| one.member == member).count());
    let is_admin = tables.instance_admin()? == Some(member);
    let to_adults = AdultsAlert::AccountChanged {
        change,
        member: (!is_admin).then_some(member),
        passkeys,
        devices,
        at,
    };
    queue::raise(tables, &to_adults.into(), 1, at)?;
    if is_admin && !queue::adults(tables)?.is_empty() {
        let to_admin = InstanceAdminAlert::AccountChanged {
            change,
            passkeys,
            devices,
            at,
        };
        queue::raise(tables, &to_admin.into(), 1, at)?;
    }
    Ok(())
}
