//! Story 11.6, AC3: what the operator is told of a file, beside a log that holds and one that was changed. The Core and
//! the audit writer here are doubles: a record is its number, and the log has the places the test says.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use vilicus_core::host_cli::{
    AUDIT_HASH_LEN, AskError, AuditFlaw, AuditHash, AuditPosition, OpenedSinkRecord, SecretText,
};

use super::*;

fn id(number: u32) -> Id {
    let mut random = [0; 10];
    random[..4].copy_from_slice(&number.to_be_bytes());
    Id::new_v7(UtcMillis::UNIX_EPOCH, random).expect("an id")
}

fn place(sequence: u64, hash: u8) -> AuditPosition {
    let hash = AuditHash([hash; AUDIT_HASH_LEN]);
    AuditPosition { sequence, hash }
}

const LOG: u32 = 1_000_000;

/// The note of record `number`, of entry `sequence` as the log had it with `hash`, after the record before it.
fn note(number: u32, sequence: u64, hash: u8) -> SinkNote {
    SinkNote {
        record: id(number),
        taken: number.checked_sub(1).filter(|before| *before > 0).map(id),
        at: UtcMillis::UNIX_EPOCH,
        end: Some(AuditReceipt {
            log: id(LOG),
            position: place(sequence, hash),
        }),
    }
}

/// An operator who gives the path of a file, and a Core and an audit writer that answer for it.
struct Scripted {
    path: String,
    /// What each record says, by the number that is its content.
    notes: BTreeMap<u32, SinkNote>,
    last_taken: Option<Id>,
    /// What the log has.
    places: Vec<AuditPosition>,
    finding: AuditFinding,
    /// The log of which the audit writer says what places it has.
    looked_at: Id,
    /// How many answers of the audit writer are left out.
    left_out: usize,
    /// Answers to other questions.
    is_confused: bool,
    /// How many records each request had.
    batches: Vec<usize>,
    told: Vec<Option<AuditFinding>>,
    said: String,
}

static NEXT: AtomicU32 = AtomicU32::new(0);

fn file(content: &[u8]) -> String {
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    let name = format!("vilicus-compare-sink-{}-{number}", std::process::id());
    let path: PathBuf = std::env::temp_dir().join(name);
    std::fs::write(&path, content).expect("written");
    path.to_str().expect("text").to_owned()
}

fn time(number: u32) -> String {
    let millis = i64::from(number) * 900_000;
    let time = UtcMillis::from_millis(1_700_000_000_000 + millis);
    time.expect("a time").to_string()
}

/// The line of the record `number`.
fn line(number: u32) -> String {
    format!("{} {number:08x}\n", time(number))
}

impl Scripted {
    /// A log with `hash` at entry 0 to `last`, and a file of `content`.
    fn new(content: &[u8], notes: &[SinkNote], last: u64) -> Self {
        let head = place(last, 7);
        Self {
            path: file(content),
            notes: (1..).zip(notes.iter().copied()).collect(),
            last_taken: notes.last().map(|note| note.record),
            places: (0..=last).map(|sequence| place(sequence, 7)).collect(),
            finding: AuditFinding::Whole { log: id(LOG), head },
            looked_at: id(LOG),
            left_out: 0,
            is_confused: false,
            batches: Vec::new(),
            told: Vec::new(),
            said: String::new(),
        }
    }

    /// The same, with a line for each of `notes`.
    fn of(notes: &[SinkNote], last: u64) -> Self {
        let lines: String = (1..).zip(notes).map(|(number, _)| line(number)).collect();
        Self::new(lines.as_bytes(), notes, last)
    }

    fn differs(&mut self) -> String {
        let failure = compare_sink(self).expect_err("it differs");
        assert_eq!(failure.status(), 3);
        let AuditFinding::Whole { log, head } = self.finding else {
            panic!("a whole chain")
        };
        assert_eq!(self.told, [Some(AuditFinding::NotAsNoted { log, head })]);
        assert!(self.said.is_empty(), "{}", self.said);
        failure.to_string()
    }

    fn holds(&mut self) -> String {
        compare_sink(self).expect("it holds");
        assert_eq!(self.told, [Some(self.finding)]);
        self.said.clone()
    }
}

impl Host for Scripted {
    fn say(&mut self, text: &str) -> Result<(), Failure> {
        self.said.push_str(text);
        Ok(())
    }

    fn confirm(&mut self, _: &str) -> Result<(), Failure> {
        panic!("this command asks for no confirmation")
    }

    fn answer(&mut self, _: &str) -> Result<String, Failure> {
        Ok(self.path.clone())
    }

    fn secret(&mut self, _: &str) -> Result<SecretText, Failure> {
        panic!("this command has no use for a secret")
    }

    fn ask(&mut self, request: AdminRequest) -> Result<AdminReply, Failure> {
        match request {
            AdminRequest::AuditChecked { finding } => {
                self.told.push(finding);
                Ok(AdminReply::AuditCheckKept)
            }
            AdminRequest::OpenSinkRecords { records } => {
                self.batches.push(records.len());
                let opened = (0..).zip(&records).filter_map(|(number, record)| {
                    let content = record.0.as_slice().try_into().ok()?;
                    let note = *self.notes.get(&u32::from_be_bytes(content))?;
                    Some(OpenedSinkRecord { number, note })
                });
                let mut opened: Vec<_> = opened.collect();
                if self.is_confused {
                    opened.reverse();
                }
                let last_taken = self.last_taken;
                Ok(AdminReply::SinkRecordsOpened { opened, last_taken })
            }
            other => panic!("{other:?}"),
        }
    }

    fn ask_audit_writer(&mut self, request: AuditAdminRequest) -> Result<AuditAdminReply, Failure> {
        Ok(match request {
            // What it says is not looked at.
            AuditAdminRequest::Status => AuditAdminReply::CheckedTo(place(0, 0)),
            AuditAdminRequest::Check(_) => AuditAdminReply::Found(self.finding),
            AuditAdminRequest::Has(places) => AuditAdminReply::Has {
                log: self.looked_at,
                has: places
                    .iter()
                    .skip(self.left_out)
                    .map(|one| self.places.contains(one))
                    .collect(),
            },
        })
    }

    fn ask_with_secret(&mut self, _: AdminRequest, _: &SecretText) -> Result<AdminReply, Failure> {
        panic!("this command has no secret to send")
    }
}

/// A log that has every place holds, up to the last one, and the operator is told what that does not show.
#[test]
fn a_log_that_has_every_place_holds() {
    let mut host = Scripted::of(&[note(1, 3, 7), note(2, 3, 7), note(3, 9, 7)], 20);
    let said = host.holds();
    for shown in [
        "every place that the sink was sent, up to entry 9, which",
        &time(3),
        "Records of this instance:  3\n",
        "nothing of the entries after 9",
        "make the comparison on a clean one",
    ] {
        assert!(said.contains(shown), "{shown}: {said}");
    }
    for no in ["not in the file", "do not open", "no record:"] {
        assert!(!said.contains(no), "{no}: {said}");
    }
}

/// The chain of a log that was rewritten under its key is whole. The last record that holds and the first one that does
/// not say between them what was changed, and since when.
#[test]
fn a_log_that_was_rewritten_is_found() {
    let notes = [
        note(1, 3, 7),
        note(2, 5, 7),
        note(3, 8, 6),
        note(4, 12, 6),
        // What was sent since is of the log that there is.
        note(5, 13, 7),
    ];
    let mut host = Scripted::of(&notes, 20);
    let told = host.differs();
    for shown in [
        "THE AUDIT LOG IS NOT WHAT THE SINK WAS SENT",
        "2 of the records",
        &format!("line 3, taken {}, of entry 8\n", time(3)),
        &format!("line 4, taken {}, of entry 12\n", time(4)),
        &format!(
            "up to 5 are as they were when the sink took line 2, {}",
            time(2)
        ),
        &format!("done after {}", time(3)),
    ] {
        assert!(told.contains(shown), "{shown}: {told}");
    }
    assert!(!told.contains("every place"), "{told}");
    assert!(!told.contains("another log"), "{told}");
}

/// One that was cut has not the places after its new end.
#[test]
fn a_log_that_was_cut_is_found() {
    let mut host = Scripted::of(&[note(1, 3, 7), note(2, 9, 7)], 5);
    let told = host.differs();
    assert!(told.contains("up to 3 are as they were"), "{told}");
    assert!(told.contains("of entry 9\n"), "{told}");
}

/// Another log in the place of the one that was sent has none of its places, even if a hash were the same.
#[test]
fn another_log_is_found() {
    let mut other = note(1, 3, 7);
    other.end = other.end.map(|end| AuditReceipt { log: id(7), ..end });
    let mut host = Scripted::of(&[other, note(2, 9, 7)], 20);
    let told = host.differs();
    assert!(told.contains("No record before it names a place"), "{told}");
    assert!(told.contains("1 of them name another log"), "{told}");
}

/// What somebody else put in the file, or took out of it, is counted, and changes nothing of the rest.
#[test]
fn what_is_wrong_with_the_file_is_said() {
    let notes = [note(1, 3, 7), note(2, 4, 7), note(3, 5, 7), note(4, 6, 7)];
    let long = "a".repeat(3 * LINE_MAX);
    // Without the second and the last one; the third one twice; one of another instance; the rest is no record.
    let mut content = format!(
        "{}{}{}{}\n{long}\nno time 00\n{} 0\n{} 0g\n{} \n",
        line(1),
        line(3),
        line(3),
        line(99),
        time(4),
        time(4),
        time(4)
    )
    .into_bytes();
    content.extend(b"\xff\xfe\x1b[2J\n");
    content.extend(line(1).trim_end().as_bytes());
    let mut host = Scripted::new(&content, &notes, 20);
    let said = host.holds();
    for shown in [
        "up to entry 5, which",
        "Records of this instance:  4\n",
        "  1 records do not open",
        "  7 lines are no record",
        "  2 records are in the file more than once",
        "  1 records that the sink said it took are not in the file",
        "The last record that the sink said it took is not in the file",
    ] {
        assert!(said.contains(shown), "{shown}: {said}");
    }
    // Nothing of the file is shown as it came.
    assert!(!said.contains(&long) && !said.contains('\x1b'), "{said}");
}

/// Records from before the Core knew its log name no place, and are not taken for a proof of anything.
#[test]
fn a_file_without_a_place_proves_nothing() {
    let empty = SinkNote {
        end: None,
        ..note(1, 0, 0)
    };
    for mut host in [
        Scripted::of(&[empty], 20),
        Scripted::new(b"", &[], 20),
        Scripted::new(line(99).as_bytes(), &[], 20),
    ] {
        let failure = compare_sink(&mut host).expect_err("nothing");
        assert_eq!(failure.status(), 1);
        assert!(failure.to_string().contains("nothing was compared"));
        assert!(host.told.is_empty() && host.said.is_empty());
    }
}

/// A file of any length goes in requests that are no larger than they may be, and every record is compared.
#[test]
fn a_long_file_is_compared_to_its_end() {
    let count = u32::try_from(SINK_BATCH_MAX).expect("few") + 1;
    let mut notes: Vec<_> = (1..=count).map(|number| note(number, 3, 7)).collect();
    let mut host = Scripted::of(&notes, 20);
    host.holds();
    assert_eq!(host.batches, [SINK_BATCH_MAX, 1]);
    *notes.last_mut().expect("one") = note(count, 4, 6);
    let told = Scripted::of(&notes, 20).differs();
    assert!(told.contains(&format!("line {count}, ")), "{told}");
}

/// A chain that does not hold is told as `vilicus audit verify` tells it.
#[test]
fn a_broken_chain_is_told_first() {
    let mut host = Scripted::of(&[note(1, 3, 7)], 20);
    let flaw = AuditFlaw::Hash;
    host.finding = AuditFinding::Broken { sequence: 2, flaw };
    let failure = compare_sink(&mut host).expect_err("broken");
    assert!(failure.to_string().contains("BROKEN at entry 2"));
    assert_eq!((host.told.len(), host.batches.len()), (1, 0));
}

#[test]
fn what_is_no_file_is_refused() {
    let directory = std::env::temp_dir().to_str().expect("text").to_owned();
    for path in ["/nowhere/at/all", "/dev/zero", &directory, ""] {
        let mut host = Scripted::of(&[note(1, 3, 7)], 20);
        path.clone_into(&mut host.path);
        let failure = compare_sink(&mut host).expect_err("no file");
        assert!(
            failure.to_string().contains("Nothing was checked"),
            "{path}"
        );
        assert!(host.told.is_empty() && host.batches.is_empty());
    }
}

/// Answers that do not fit the question are none.
#[test]
fn answers_to_another_question_are_refused() {
    let host = || Scripted::of(&[note(1, 3, 7), note(2, 4, 7)], 20);
    let refused = |mut host: Scripted| compare_sink(&mut host).expect_err("confused");
    let of_core = Scripted {
        is_confused: true,
        ..host()
    };
    assert!(matches!(
        refused(of_core),
        Failure::OtherAnswer(Server::Core)
    ));
    // Another log than the one whose chain was checked, and one place that nothing is said of.
    let of_another_log = Scripted {
        looked_at: id(1),
        ..host()
    };
    let too_short = Scripted {
        left_out: 1,
        ..host()
    };
    for host in [of_another_log, too_short] {
        assert!(matches!(
            refused(host),
            Failure::OtherAnswer(Server::AuditWriter)
        ));
    }
}

/// Without a writer nobody is asked for a path, and the Core learns that nothing was checked.
#[test]
fn without_the_audit_writer_nothing_is_asked() {
    struct NoWriter(Vec<Option<AuditFinding>>);
    impl Host for NoWriter {
        fn say(&mut self, _: &str) -> Result<(), Failure> {
            panic!("nothing to say")
        }
        fn confirm(&mut self, _: &str) -> Result<(), Failure> {
            panic!("no confirmation")
        }
        fn answer(&mut self, _: &str) -> Result<String, Failure> {
            panic!("no question")
        }
        fn secret(&mut self, _: &str) -> Result<SecretText, Failure> {
            panic!("no secret")
        }
        fn ask(&mut self, request: AdminRequest) -> Result<AdminReply, Failure> {
            let AdminRequest::AuditChecked { finding } = request else {
                panic!("{request:?}")
            };
            self.0.push(finding);
            Ok(AdminReply::AuditCheckKept)
        }
        fn ask_audit_writer(&mut self, _: AuditAdminRequest) -> Result<AuditAdminReply, Failure> {
            let gone = io::ErrorKind::ConnectionRefused.into();
            Err(Failure::Asked(
                Server::AuditWriter,
                AskError::NobodyListens(gone),
            ))
        }
        fn ask_with_secret(
            &mut self,
            _: AdminRequest,
            _: &SecretText,
        ) -> Result<AdminReply, Failure> {
            panic!("no secret")
        }
    }
    let mut host = NoWriter(Vec::new());
    compare_sink(&mut host).expect_err("nobody");
    assert_eq!(host.0, [None]);
}
