//! How the instance is, for `vilicus status` (PRD FR-3, D195; Story 11.1).
//!
//! It says what root has to see to, and holds nothing else: no secret, no push topic or token, no path, and no id of a
//! member. The setup code and the names of the members are there only when root reads them at a terminal and the
//! command has its entry in the audit log ([`InstanceHealth::entry`]).

use vilicus_types::{AuditFlaw, AvailabilityState, ModuleName, SuspensionCause, UtcMillis};

use crate::admin::{SetupStatus, SinkDifference};
use crate::value::Cbor;
use crate::wire::{self, DecodeError, Fields, Wire};

/// How the instance is, as far as the Core knows. What is missing could not be asked in time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceHealth {
    /// The wall clock of the host, as the Core reads it.
    pub now: UtcMillis,
    /// What became of the entry of this very command, which says whether the audit log takes entries now.
    pub entry: EntryState,
    /// Whether `core.db` is open.
    pub is_core_db_open: bool,
    /// Where the setup stands.
    pub setup: Option<SetupStatus>,
    /// What `core.db` has.
    pub kept: Option<KeptHealth>,
    /// How the egress proxy answers the checks of the Core; `None` when it has none to watch.
    pub egress: Option<EgressHealth>,
    /// The module files that are open or could not be.
    pub files: Vec<FileHealth>,
}

impl Wire for InstanceHealth {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("now", self.now.to_cbor()),
            ("entry", self.entry.to_cbor()),
            ("is_core_db_open", self.is_core_db_open.to_cbor()),
            ("files", self.files.to_cbor()),
        ];
        if let Some(setup) = &self.setup {
            fields.push(("setup", setup.to_cbor()));
        }
        if let Some(kept) = &self.kept {
            fields.push(("kept", kept.to_cbor()));
        }
        if let Some(egress) = &self.egress {
            fields.push(("egress", egress.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "InstanceHealth")?;
        let read = Self {
            now: fields.required("now")?,
            entry: fields.required("entry")?,
            is_core_db_open: fields.required("is_core_db_open")?,
            setup: fields.optional("setup")?,
            kept: fields.optional("kept")?,
            egress: fields.optional("egress")?,
            files: fields.required("files")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// What became of the audit entry of a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryState {
    /// The audit log has it.
    InLog,
    /// It waits in the spool, on the disk: the audit writer does not record now.
    Waits,
    /// Neither is known to have it. No answer but this one is given then, and it leaves out the setup code and
    /// the names.
    Unrecorded,
}

impl Wire for EntryState {
    fn to_cbor(&self) -> Cbor {
        Cbor::from(match self {
            Self::InLog => "in_log",
            Self::Waits => "waits",
            Self::Unrecorded => "unrecorded",
        })
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "EntryState";
        let read = wire::variant(value, TYPE)?;
        let word = match read.name {
            "in_log" => Self::InLog,
            "waits" => Self::Waits,
            "unrecorded" => Self::Unrecorded,
            _ => return Err(read.unknown(TYPE)),
        };
        read.no_payload(TYPE).map(|()| word)
    }
}

/// What `core.db` says of the instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptHealth {
    /// The suspension of the security delays, while it lasts.
    pub suspension: Option<SuspendedDelays>,
    /// The audit log lost its last entries, and nobody acknowledged it.
    pub is_log_cut: bool,
    /// Another audit log took the place of the last one, and nobody acknowledged it.
    pub is_log_replaced: bool,
    /// What the last check of the audit chain found; `None` before the first one.
    pub check: Option<ChainCheck>,
    /// The chain could not be checked for two weeks.
    pub is_check_late: bool,
    /// The log is not what the remote audit sink was sent, though its chain may be whole, and nobody explained or
    /// acknowledged it.
    pub not_as_sent: Option<SinkDifference>,
    /// The remote audit sink, if there is one.
    pub audit_sink: Option<SinkHealth>,
    /// Who is not reached by the alerts of the instance outside the browser.
    pub unreached: Vec<Unreached>,
    /// When the certificate of the instance ends, once that is soon.
    pub certificate_ends: Option<UtcMillis>,
    /// The Gateway has no way to the Core.
    pub is_gateway_shut: bool,
    /// The members.
    pub members: Vec<MemberHealth>,
}

impl Wire for KeptHealth {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("is_log_cut", self.is_log_cut.to_cbor()),
            ("is_log_replaced", self.is_log_replaced.to_cbor()),
            ("is_check_late", self.is_check_late.to_cbor()),
            ("unreached", self.unreached.to_cbor()),
            ("is_gateway_shut", self.is_gateway_shut.to_cbor()),
            ("members", self.members.to_cbor()),
        ];
        if let Some(suspension) = &self.suspension {
            fields.push(("suspension", suspension.to_cbor()));
        }
        if let Some(check) = &self.check {
            fields.push(("check", check.to_cbor()));
        }
        if let Some(not_as_sent) = &self.not_as_sent {
            fields.push(("not_as_sent", not_as_sent.to_cbor()));
        }
        if let Some(audit_sink) = &self.audit_sink {
            fields.push(("audit_sink", audit_sink.to_cbor()));
        }
        if let Some(certificate_ends) = &self.certificate_ends {
            fields.push(("certificate_ends", certificate_ends.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "KeptHealth")?;
        let read = Self {
            suspension: fields.optional("suspension")?,
            is_log_cut: fields.required("is_log_cut")?,
            is_log_replaced: fields.required("is_log_replaced")?,
            check: fields.optional("check")?,
            is_check_late: fields.required("is_check_late")?,
            not_as_sent: fields.optional("not_as_sent")?,
            audit_sink: fields.optional("audit_sink")?,
            unreached: fields.required("unreached")?,
            certificate_ends: fields.optional("certificate_ends")?,
            is_gateway_shut: fields.required("is_gateway_shut")?,
            members: fields.required("members")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// Whether the remote audit sink takes its records. It says nothing of where the sink is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SinkHealth {
    /// When it was set.
    pub set_at: UtcMillis,
    /// When it last said that it took a record.
    pub taken_at: Option<UtcMillis>,
    /// Since when it takes none.
    pub failing_since: Option<UtcMillis>,
    /// That lasts so long that every adult was told.
    pub is_told: bool,
}

impl Wire for SinkHealth {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("set_at", self.set_at.to_cbor()),
            ("is_told", self.is_told.to_cbor()),
        ];
        if let Some(taken_at) = &self.taken_at {
            fields.push(("taken_at", taken_at.to_cbor()));
        }
        if let Some(failing_since) = &self.failing_since {
            fields.push(("failing_since", failing_since.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "SinkHealth")?;
        let read = Self {
            set_at: fields.required("set_at")?,
            taken_at: fields.optional("taken_at")?,
            failing_since: fields.optional("failing_since")?,
            is_told: fields.required("is_told")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// Security delays that do not end until somebody acknowledges why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuspendedDelays {
    /// Why.
    pub cause: SuspensionCause,
    /// Since when, on the clock that was in doubt.
    pub since: UtcMillis,
}

impl Wire for SuspendedDelays {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("cause", self.cause.to_cbor()),
            ("since", self.since.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "SuspendedDelays")?;
        let read = Self {
            cause: fields.required("cause")?,
            since: fields.required("since")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// The last check of the audit chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainCheck {
    /// When.
    pub at: UtcMillis,
    /// What it found.
    pub result: ChainResult,
    /// The log lost its last entries after it.
    pub is_cut_since: bool,
    /// Another log took the place of the one it was about.
    pub is_replaced_since: bool,
}

impl Wire for ChainCheck {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("at", self.at.to_cbor()),
            ("result", self.result.to_cbor()),
            ("is_cut_since", self.is_cut_since.to_cbor()),
            ("is_replaced_since", self.is_replaced_since.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "ChainCheck")?;
        let read = Self {
            at: fields.required("at")?,
            result: fields.required("result")?,
            is_cut_since: fields.required("is_cut_since")?,
            is_replaced_since: fields.required("is_replaced_since")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// How the audit chain stood.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainResult {
    /// Whole, with so many entries.
    Whole {
        /// How many.
        entries: u64,
    },
    /// Broken.
    Broken {
        /// The number of the earliest entry that did not hold.
        sequence: u64,
        /// Why.
        flaw: AuditFlaw,
    },
}

impl Wire for ChainResult {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Whole { entries } => {
                wire::tagged("whole", wire::record([("entries", entries.to_cbor())]))
            }
            Self::Broken { sequence, flaw } => wire::tagged(
                "broken",
                wire::record([("sequence", sequence.to_cbor()), ("flaw", flaw.to_cbor())]),
            ),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "ChainResult";
        let read = wire::variant(value, TYPE)?;
        let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
        let result = match read.name {
            "whole" => Self::Whole {
                entries: fields.required("entries")?,
            },
            "broken" => Self::Broken {
                sequence: fields.required("sequence")?,
                flaw: fields.required("flaw")?,
            },
            _ => return Err(read.unknown(TYPE)),
        };
        fields.finish()?;
        Ok(result)
    }
}

/// Somebody whom no alert reaches outside the browser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unreached {
    /// It is the instance admin, who is no member.
    pub is_instance_admin: bool,
    /// The name of the member, where names are shown.
    pub name: Option<String>,
    /// Since when each push to them fails; `None` when they have no destination.
    pub since: Option<UtcMillis>,
}

impl Wire for Unreached {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![("is_instance_admin", self.is_instance_admin.to_cbor())];
        if let Some(name) = &self.name {
            fields.push(("name", name.to_cbor()));
        }
        if let Some(since) = &self.since {
            fields.push(("since", since.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "Unreached")?;
        let read = Self {
            is_instance_admin: fields.required("is_instance_admin")?,
            name: fields.optional("name")?,
            since: fields.optional("since")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// A member, by what says nothing of their data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberHealth {
    /// Their name, where names are shown.
    pub name: Option<String>,
    /// Their partition is unlocked.
    pub is_unlocked: bool,
    /// They are suspended.
    pub is_suspended: bool,
}

impl Wire for MemberHealth {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("is_unlocked", self.is_unlocked.to_cbor()),
            ("is_suspended", self.is_suspended.to_cbor()),
        ];
        if let Some(name) = &self.name {
            fields.push(("name", name.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "MemberHealth")?;
        let read = Self {
            name: fields.optional("name")?,
            is_unlocked: fields.required("is_unlocked")?,
            is_suspended: fields.required("is_suspended")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// How the egress proxy answers the checks of the Core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EgressHealth {
    /// How many checks failed since the last one that passed.
    pub failed: u64,
    /// They are so many that the instance admin was told.
    pub is_told: bool,
}

impl Wire for EgressHealth {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("failed", self.failed.to_cbor()),
            ("is_told", self.is_told.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "EgressHealth")?;
        let read = Self {
            failed: fields.required("failed")?,
            is_told: fields.required("is_told")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// A module file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileHealth {
    /// The module.
    pub module: ModuleName,
    /// Whose partition it is in.
    pub partition: PartitionKind,
    /// Its state.
    pub state: AvailabilityState,
}

impl Wire for FileHealth {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("module", self.module.to_cbor()),
            ("partition", self.partition.to_cbor()),
            ("state", self.state.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "FileHealth")?;
        let read = Self {
            module: fields.required("module")?,
            partition: fields.required("partition")?,
            state: fields.required("state")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// The partition of a file, without the id of a member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartitionKind {
    /// That of the household.
    Household,
    /// That of the home.
    Home,
    /// That of a member.
    Member,
}

impl Wire for PartitionKind {
    fn to_cbor(&self) -> Cbor {
        Cbor::from(match self {
            Self::Household => "household",
            Self::Home => "home",
            Self::Member => "member",
        })
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "PartitionKind";
        let read = wire::variant(value, TYPE)?;
        let word = match read.name {
            "household" => Self::Household,
            "home" => Self::Home,
            "member" => Self::Member,
            _ => return Err(read.unknown(TYPE)),
        };
        read.no_payload(TYPE).map(|()| word)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use vilicus_types::Id;

    use super::*;
    use crate::wire::{decode, encode};

    fn at(millis: i64) -> UtcMillis {
        UtcMillis::from_millis(millis).expect("in range")
    }

    fn kept() -> KeptHealth {
        KeptHealth {
            suspension: Some(SuspendedDelays {
                cause: SuspensionCause::ClockJump,
                since: at(2),
            }),
            is_log_cut: true,
            is_log_replaced: false,
            check: Some(ChainCheck {
                at: at(3),
                result: ChainResult::Whole { entries: 4 },
                is_cut_since: false,
                is_replaced_since: true,
            }),
            is_check_late: true,
            not_as_sent: Some(SinkDifference {
                log: Id::new_v7(at(7), [7; 10]).expect("an id"),
                sequence: 4,
                found_at: at(7),
            }),
            audit_sink: Some(SinkHealth {
                set_at: at(8),
                taken_at: Some(at(9)),
                failing_since: Some(at(10)),
                is_told: true,
            }),
            unreached: vec![Unreached {
                is_instance_admin: false,
                name: Some("Ella".to_owned()),
                since: Some(at(5)),
            }],
            certificate_ends: Some(at(6)),
            is_gateway_shut: true,
            members: vec![MemberHealth {
                name: Some("Ella".to_owned()),
                is_unlocked: true,
                is_suspended: false,
            }],
        }
    }

    pub(crate) fn full() -> InstanceHealth {
        InstanceHealth {
            now: at(1),
            entry: EntryState::InLog,
            is_core_db_open: true,
            setup: Some(SetupStatus::Closed),
            kept: Some(kept()),
            egress: Some(EgressHealth {
                failed: 3,
                is_told: true,
            }),
            files: vec![FileHealth {
                module: ModuleName::from_static("tasks"),
                partition: PartitionKind::Member,
                state: AvailabilityState::FailedMigration,
            }],
        }
    }

    fn round_trips(health: &InstanceHealth) {
        let bytes = encode(health).expect("in the profile");
        assert_eq!(decode::<InstanceHealth>(&bytes).as_ref(), Ok(health));
    }

    #[test]
    fn what_is_known_and_what_is_not_round_trips() {
        round_trips(&full());
        for entry in [EntryState::InLog, EntryState::Waits, EntryState::Unrecorded] {
            round_trips(&InstanceHealth {
                entry,
                is_core_db_open: false,
                setup: None,
                kept: None,
                egress: None,
                files: vec![],
                ..full()
            });
        }
        for flaw in AuditFlaw::ALL {
            let mut kept = kept();
            kept.suspension = None;
            kept.certificate_ends = None;
            kept.not_as_sent = None;
            kept.audit_sink = Some(SinkHealth {
                set_at: at(8),
                taken_at: None,
                failing_since: None,
                is_told: false,
            });
            kept.check = Some(ChainCheck {
                at: at(3),
                result: ChainResult::Broken {
                    sequence: 9,
                    flaw: *flaw,
                },
                is_cut_since: true,
                is_replaced_since: false,
            });
            kept.unreached = vec![Unreached {
                is_instance_admin: true,
                name: None,
                since: None,
            }];
            kept.members[0].name = None;
            round_trips(&InstanceHealth {
                kept: Some(kept),
                ..full()
            });
        }
        for partition in [
            PartitionKind::Household,
            PartitionKind::Home,
            PartitionKind::Member,
        ] {
            let mut health = full();
            health.files[0].partition = partition;
            round_trips(&health);
        }
    }
}
