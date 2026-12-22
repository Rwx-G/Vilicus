//! How far a member's access to the household key has come, one row of `wrappers.db` per member
//! (AD-36, D121, `doc/key-management.md` section 2). Each stage holds exactly the values it needs, by
//! this type and by the `CHECK` of each column, and a row moves on only in place of the row that was
//! read, so no write mixes two stages or brings an erased value back.

use rusqlite::{Connection, OptionalExtension, Row, params_from_iter};
use vilicus_types::Id;

use super::{PrivateKeyRow, PublicKeyKind, member_of};
use crate::error::{Error, Result};

/// The columns of `member_household_access` after `member_id` and `stage`, in the order
/// [`HouseholdAccess::columns`] gives their values.
const VALUE_COLUMNS: [&str; 8] = [
    "token_check",
    "enrollment_key",
    "enrollment_tag",
    "confirmation_key",
    "confirmation_tag",
    "permanent_mac",
    "household_key",
    "commitment",
];

type Columns<T> = [Option<T>; VALUE_COLUMNS.len()];

/// What `wrappers.db` holds of one member's access to the household key. Each value is one
/// `vilicus-crypto` encoded, its format version and algorithm identifiers first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HouseholdAccess {
    /// `member add` ran: a token was shown, and no key of the member exists.
    AwaitingEnrollment {
        /// What the token is checked against.
        token_check: Vec<u8>,
        /// The enrollment authentication key, wrapped under the household key.
        enrollment_key: Vec<u8>,
    },
    /// The member spent their token: their public keys wait for an adult's unlock.
    AwaitingHouseholdKey {
        /// The enrollment authentication key, as before.
        enrollment_key: Vec<u8>,
        /// The tag of the member's public keys under it.
        enrollment_tag: Vec<u8>,
        /// The confirmation key, wrapped under the member's DEK.
        confirmation_key: Vec<u8>,
    },
    /// The household key is wrapped to the member, who has not confirmed it yet.
    AwaitingFirstReceipt {
        /// The permanent MAC of the member's public keys.
        permanent_mac: Vec<u8>,
        /// The household key, wrapped to the member public key.
        household_key: Vec<u8>,
        /// The confirmation key, as before.
        confirmation_key: Vec<u8>,
        /// The tag of the household key under it.
        confirmation_tag: Vec<u8>,
    },
    /// The member confirmed the household key.
    Active {
        /// The permanent MAC, as before.
        permanent_mac: Vec<u8>,
        /// The household key, wrapped to the member public key.
        household_key: Vec<u8>,
        /// The member's commitment to the household key.
        commitment: Vec<u8>,
    },
}

impl HouseholdAccess {
    /// The identifier stored in `stage`.
    pub(super) const fn stage(&self) -> i64 {
        match self {
            Self::AwaitingEnrollment { .. } => 1,
            Self::AwaitingHouseholdKey { .. } => 2,
            Self::AwaitingFirstReceipt { .. } => 3,
            Self::Active { .. } => 4,
        }
    }

    /// The value of each of [`VALUE_COLUMNS`].
    pub(super) fn columns(&self) -> Columns<&[u8]> {
        let mut columns = [None; VALUE_COLUMNS.len()];
        match self {
            Self::AwaitingEnrollment {
                token_check,
                enrollment_key,
            } => {
                columns[0] = Some(token_check.as_slice());
                columns[1] = Some(enrollment_key.as_slice());
            }
            Self::AwaitingHouseholdKey {
                enrollment_key,
                enrollment_tag,
                confirmation_key,
            } => {
                columns[1] = Some(enrollment_key.as_slice());
                columns[2] = Some(enrollment_tag.as_slice());
                columns[3] = Some(confirmation_key.as_slice());
            }
            Self::AwaitingFirstReceipt {
                permanent_mac,
                household_key,
                confirmation_key,
                confirmation_tag,
            } => {
                columns[3] = Some(confirmation_key.as_slice());
                columns[4] = Some(confirmation_tag.as_slice());
                columns[5] = Some(permanent_mac.as_slice());
                columns[6] = Some(household_key.as_slice());
            }
            Self::Active {
                permanent_mac,
                household_key,
                commitment,
            } => {
                columns[5] = Some(permanent_mac.as_slice());
                columns[6] = Some(household_key.as_slice());
                columns[7] = Some(commitment.as_slice());
            }
        }
        columns
    }

    /// The stage `stage` with exactly the values it holds: any other combination is
    /// [`Error::MalformedWrapperRow`].
    pub(super) fn from_columns(stage: i64, columns: Columns<Vec<u8>>) -> Result<Self> {
        match (stage, columns) {
            (
                1,
                [
                    Some(token_check),
                    Some(enrollment_key),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                ],
            ) => Ok(Self::AwaitingEnrollment {
                token_check,
                enrollment_key,
            }),
            (
                2,
                [
                    None,
                    Some(enrollment_key),
                    Some(enrollment_tag),
                    Some(confirmation_key),
                    None,
                    None,
                    None,
                    None,
                ],
            ) => Ok(Self::AwaitingHouseholdKey {
                enrollment_key,
                enrollment_tag,
                confirmation_key,
            }),
            (
                3,
                [
                    None,
                    None,
                    None,
                    Some(confirmation_key),
                    Some(confirmation_tag),
                    Some(permanent_mac),
                    Some(household_key),
                    None,
                ],
            ) => Ok(Self::AwaitingFirstReceipt {
                permanent_mac,
                household_key,
                confirmation_key,
                confirmation_tag,
            }),
            (
                4,
                [
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(permanent_mac),
                    Some(household_key),
                    Some(commitment),
                ],
            ) => Ok(Self::Active {
                permanent_mac,
                household_key,
                commitment,
            }),
            _ => Err(Error::MalformedWrapperRow),
        }
    }
}

/// The household access of one member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HouseholdAccessRow {
    /// The member.
    pub member: Id,
    /// Their access.
    pub access: HouseholdAccess,
}

/// What a member's unlock reads of their own rows to reach the household key, before it can check the
/// set ([`WrapperStore::own_household_records`](super::WrapperStore::own_household_records)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnHouseholdRecords {
    /// Their household access, if they have any.
    pub access: Option<HouseholdAccess>,
    /// Their wrapped private keys, by kind.
    pub private_keys: Vec<PrivateKeyRow>,
}

fn read_access(row: &Row<'_>, first: usize) -> rusqlite::Result<(i64, Columns<Vec<u8>>)> {
    let mut columns = Columns::default();
    for (offset, column) in columns.iter_mut().enumerate() {
        *column = row.get(first + 1 + offset)?;
    }
    Ok((row.get(first)?, columns))
}

/// Every household access row, by member.
pub(super) fn read_all(connection: &Connection) -> Result<Vec<HouseholdAccessRow>> {
    let mut statement = connection.prepare(&format!(
        "SELECT member_id, stage, {} FROM member_household_access ORDER BY member_id",
        VALUE_COLUMNS.join(", ")
    ))?;
    let rows = statement.query_map([], |row| {
        Ok((row.get::<_, Vec<u8>>(0)?, read_access(row, 1)?))
    })?;
    rows.map(|row| {
        let (member, (stage, columns)) = row?;
        Ok(HouseholdAccessRow {
            member: member_of(member)?,
            access: HouseholdAccess::from_columns(stage, columns)?,
        })
    })
    .collect()
}

/// The household access and the wrapped private keys of `member`.
pub(super) fn read_own(connection: &Connection, member: Id) -> Result<OwnHouseholdRecords> {
    let access = connection
        .query_row(
            &format!(
                "SELECT stage, {} FROM member_household_access WHERE member_id = ?1",
                VALUE_COLUMNS.join(", ")
            ),
            [member.to_bytes()],
            |row| read_access(row, 0),
        )
        .optional()?
        .map(|(stage, columns)| HouseholdAccess::from_columns(stage, columns))
        .transpose()?;
    let mut statement = connection.prepare(
        "SELECT key_kind, wrapper FROM member_private_keys WHERE member_id = ?1 ORDER BY key_kind",
    )?;
    let rows = statement.query_map([member.to_bytes()], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
    })?;
    let private_keys = rows
        .map(|row| {
            let (kind, wrapper) = row?;
            Ok(PrivateKeyRow {
                member,
                kind: PublicKeyKind::from_id(kind)?,
                wrapper,
            })
        })
        .collect::<Result<_>>()?;
    Ok(OwnHouseholdRecords {
        access,
        private_keys,
    })
}

/// `?first`, `?first + 1`, ... joined as each of `VALUE_COLUMNS` with `operator` before it.
fn bound(operator: &str, first: usize, separator: &str) -> String {
    VALUE_COLUMNS
        .iter()
        .enumerate()
        .map(|(index, column)| format!("{column} {operator} ?{}", first + index))
        .collect::<Vec<_>>()
        .join(separator)
}

/// Runs `sql` with `member` as `?1`, then the stage and the values of each of `rows`, and returns how
/// many rows it changed.
fn execute(
    connection: &Connection,
    sql: &str,
    member: Id,
    rows: &[&HouseholdAccess],
) -> Result<usize> {
    use rusqlite::types::Value;
    let mut values = vec![Value::Blob(member.to_bytes().to_vec())];
    for access in rows {
        values.push(Value::Integer(access.stage()));
        values.extend(
            access
                .columns()
                .map(|value| value.map_or(Value::Null, |value| Value::Blob(value.to_vec()))),
        );
    }
    Ok(connection.execute(sql, params_from_iter(values))?)
}

/// Inserts the first row of `member`; 0 when they have one.
pub(super) fn insert(
    connection: &Connection,
    member: Id,
    access: &HouseholdAccess,
) -> Result<usize> {
    let values: Vec<String> = (3..3 + VALUE_COLUMNS.len())
        .map(|index| format!("?{index}"))
        .collect();
    execute(
        connection,
        &format!(
            "INSERT INTO member_household_access (member_id, stage, {}) VALUES (?1, ?2, {}) \
             ON CONFLICT (member_id) DO NOTHING",
            VALUE_COLUMNS.join(", "),
            values.join(", ")
        ),
        member,
        &[access],
    )
}

/// Writes `to` in place of `from`, every value of which must still be stored; 0 otherwise.
pub(super) fn replace(
    connection: &Connection,
    member: Id,
    from: &HouseholdAccess,
    to: &HouseholdAccess,
) -> Result<usize> {
    let replaced = 3 + VALUE_COLUMNS.len();
    execute(
        connection,
        &format!(
            "UPDATE member_household_access SET stage = ?2, {} \
             WHERE member_id = ?1 AND stage = ?{replaced} AND {}",
            bound("=", 3, ", "),
            bound("IS", replaced + 1, " AND ")
        ),
        member,
        &[to, from],
    )
}

/// Removes the row of `member`, every value of which must still be `from`'s; 0 otherwise.
pub(super) fn remove(connection: &Connection, member: Id, from: &HouseholdAccess) -> Result<usize> {
    execute(
        connection,
        &format!(
            "DELETE FROM member_household_access WHERE member_id = ?1 AND stage = ?2 AND {}",
            bound("IS", 3, " AND ")
        ),
        member,
        &[from],
    )
}
