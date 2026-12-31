//! Story 11.6, AC3: what the operator is told of a file, beside a log that holds and one that was changed. The Core and
//! the audit writer here are doubles: what a record seals is its number, and the log has the places the test says.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use vilicus_core::host_cli::{
    AUDIT_HASH_LEN, AskError, AuditFlaw, AuditHash, AuditPosition, OpenedSinkRecord, SecretText,
    SinkRecord, decode, encode,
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
    /// How many records each request had, and whether it went on with a comparison.
    batches: Vec<(usize, bool)>,
    told: Vec<Option<AuditFinding>>,
    /// The entry of the first record that differs, as the Core was told.
    told_to_differ: Vec<u64>,
    /// The earliest and the latest entry of a file that holds, as the Core was told.
    told_to_hold: Vec<(u64, u64)>,
    /// What an earlier comparison found.
    waits: Option<SinkDifference>,
    now: UtcMillis,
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
    line_at(number, number)
}

/// The same, taken at [`time`] `at`.
fn line_at(at: u32, number: u32) -> String {
    let sealed = number.to_be_bytes().to_vec();
    let record = encode(&SinkRecord {
        backup: None,
        sealed,
    });
    let digits: String = record
        .expect("a record")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{} {digits}\n", time(at))
}

impl Scripted {
    /// A log with `hash` at entry 0 to `last`, and a file of `content`.
    fn new(content: &[u8], notes: &[SinkNote], last: u64) -> Self {
        let head = place(last, 7);
        let lines = content.split(|byte| *byte == b'\n');
        let mut times = lines.filter_map(|line| {
            let (time, _) = std::str::from_utf8(line).ok()?.split_once(' ')?;
            UtcMillis::parse_rfc3339(time).ok()
        });
        let now = times.next_back().unwrap_or(UtcMillis::UNIX_EPOCH);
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
            told_to_differ: Vec::new(),
            told_to_hold: Vec::new(),
            waits: None,
            now,
            said: String::new(),
        }
    }

    /// The same, with a line for each of `notes`.
    fn of(notes: &[SinkNote], last: u64) -> Self {
        let lines: String = (1..).zip(notes).map(|(number, _)| line(number)).collect();
        Self::new(lines.as_bytes(), notes, last)
    }

    /// What is told of a log whose first difference is at entry `sequence`.
    fn differs(&mut self, sequence: u64) -> String {
        let failure = compare_sink(self).expect_err("it differs");
        assert_eq!(failure.status(), 3);
        assert_eq!(self.told_to_differ, [sequence]);
        assert!(self.told.is_empty() && self.told_to_hold.is_empty());
        assert!(self.said.is_empty(), "{}", self.said);
        failure.to_string()
    }

    /// What is told of a file that has every place, and more to explain.
    fn is_unexplained(&mut self) -> String {
        let failure = compare_sink(self).expect_err("it needs an explanation");
        assert_eq!(failure.status(), 5);
        assert_eq!(self.told, [Some(self.finding)]);
        assert!(self.told_to_hold.is_empty(), "of the chain alone");
        assert!(self.said.is_empty(), "{}", self.said);
        let told = failure.to_string();
        assert!(
            told.starts_with("THE FILE OF THE SINK NEEDS AN EXPLANATION"),
            "{told}"
        );
        assert!(!told.contains("every place"), "{told}");
        told
    }

    fn holds(&mut self) -> String {
        compare_sink(self).expect("it holds");
        assert!(self.told.is_empty() && self.told_to_differ.is_empty());
        assert_eq!(self.told_to_hold.len(), 1);
        assert!(!self.said.contains("EXPLANATION"), "{}", self.said);
        self.said.clone()
    }
}

impl Host for Scripted {
    fn observe(&mut self) -> Result<crate::cli::status::Observed, Failure> {
        panic!("this command does not look at the whole instance")
    }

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
            AdminRequest::AuditSinkDiffers { log, sequence } => {
                let of = |one: &&SinkNote| one.end.is_some_and(|end| end.log == log);
                assert!(self.notes.values().find(of).is_some(), "a log of the file");
                self.told_to_differ.push(sequence);
                Ok(AdminReply::AuditCheckKept)
            }
            AdminRequest::AuditSinkHolds { end, first, last } => {
                let AuditFinding::Whole { log, head } = self.finding else {
                    panic!("it is not whole")
                };
                assert_eq!((end.log, end.position), (log, head));
                self.told_to_hold.push((first, last));
                Ok(AdminReply::AuditSinkHeld { waits: self.waits })
            }
            AdminRequest::OpenSinkRecords { goes_on, records } => {
                self.batches.push((records.len(), goes_on));
                let opened = (0..).zip(&records).filter_map(|(number, record)| {
                    let SinkRecord { sealed, .. } =
                        decode(&record.0).expect("the form of a record");
                    let content = sealed.try_into().ok()?;
                    let note = *self.notes.get(&u32::from_be_bytes(content))?;
                    Some(OpenedSinkRecord { number, note })
                });
                let mut opened: Vec<_> = opened.collect();
                if self.is_confused {
                    opened.reverse();
                }
                let last_taken = self.last_taken;
                Ok(AdminReply::SinkRecordsOpened {
                    opened,
                    last_taken,
                    now: self.now,
                })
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

    fn hold_finish(&mut self) -> Result<(), Failure> {
        panic!("this command finishes no setup")
    }

    fn restart_gateway(&mut self) -> Result<(), Failure> {
        panic!("this command starts nothing")
    }

    fn local_time(&mut self, _: UtcMillis) -> String {
        panic!("the times of the sink are told in UTC")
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
        "Longest time without one:  15 min, before line 2\n",
        "Longest time at one entry: 15 min, up to line 2\n",
        "Entries after the last one named: 11\n",
    ] {
        assert!(said.contains(shown), "{shown}: {said}");
    }
    assert_eq!(host.told_to_hold, [(3, 9)]);
    assert!(!said.contains("AN EARLIER COMPARISON"), "{said}");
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
    let told = host.differs(8);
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
        // Only when the records were honest is it known to be later.
        &format!(
            "If nobody but Vilicus made the records up to the last of them, it was done after that one, {}",
            time(4)
        ),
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
    let told = host.differs(9);
    assert!(told.contains("up to 3 are as they were"), "{told}");
    assert!(told.contains("of entry 9\n"), "{told}");
    assert!(!told.contains("If nobody but Vilicus"), "{told}");
}

/// Another log in the place of the one that was sent has none of its places, even if a hash were the same.
#[test]
fn another_log_is_found() {
    let mut other = note(1, 30, 7);
    other.end = other.end.map(|end| AuditReceipt { log: id(7), ..end });
    let mut host = Scripted::of(&[other, note(2, 9, 7)], 20);
    let told = host.differs(30);
    assert!(told.contains("No record before it names a place"), "{told}");
    assert!(told.contains("1 of them name another log"), "{told}");
    // The numbers of two logs do not follow each other.
    assert!(!told.contains("an earlier entry"), "{told}");
}

fn placeless(number: u32) -> SinkNote {
    SinkNote {
        end: None,
        ..note(number, 0, 0)
    }
}

/// Root who held the records back, or had them name an old place, could change the log of that time. A file with such
/// traces is not said to be well.
#[test]
fn what_a_host_that_runs_does_not_leave_needs_an_explanation() {
    let day = 24 * 4;
    // At which quarters of an hour the records were taken, which entries they name, and what is told.
    for (at, sequences, shown) in [
        // Ten days of nothing.
        (
            [1, 2, 2 + 10 * day, 3 + 10 * day],
            [3, 5, 500, 501],
            format!(
                "No record for more than 30 min, 1 times:\n    10 d 0 h 0 min, from line 2, taken {}, of entry 5\n      \
                 to line 3, taken {}, of entry 500\n",
                time(2),
                time(2 + 10 * day)
            ),
        ),
        // The shortest hole that is told.
        (
            [1, 4, 5, 6],
            [3, 4, 5, 6],
            "No record for more than 30 min, 1 times:\n    45 min, from line 1".to_owned(),
        ),
        // A Core never goes back in one log.
        (
            [1, 2, 3, 4],
            [900, 10, 9, 11],
            format!(
                "earlier entry than the one before it, 2 times:\n    line 2, taken {}, of entry 10\n    line 3, taken {}, \
                 of entry 9\n",
                time(2),
                time(3)
            ),
        ),
        (
            [1, 3, 2, 4],
            [3, 4, 5, 6],
            format!(
                "by the sink's clock, before the one it follows, 1 times:\n    line 3, taken {}",
                time(2)
            ),
        ),
    ] {
        let notes: Vec<_> = (1..)
            .zip(sequences)
            .map(|(number, sequence)| note(number, sequence, 7))
            .collect();
        let lines: String = (1..)
            .zip(at)
            .map(|(number, at)| line_at(at, number))
            .collect();
        let told = Scripted::new(lines.as_bytes(), &notes, 1000).is_unexplained();
        assert!(told.contains(&shown), "{shown}: {told}");
        // Nothing else is odd in it.
        assert_eq!(told.matches(" times:\n").count(), 1, "{told}");
    }
    let mut host = Scripted::of(
        &[placeless(1), note(2, 3, 7), placeless(3), note(4, 4, 7)],
        20,
    );
    let told = host.is_unexplained();
    let shown = format!(
        "names no place, after one that did, 1 times:\n    line 3, taken {}, without",
        time(3)
    );
    assert!(told.contains(&shown), "{told}");
}

/// The log of a household that is there does not stand still for a day, also when the records keep coming.
#[test]
fn a_place_that_stays_the_same_for_long_needs_an_explanation() {
    let of = |count: u32| {
        let mut notes: Vec<_> = (1..=count).map(|number| note(number, 5, 7)).collect();
        notes.insert(0, note(1000, 4, 7));
        notes.push(note(2000, 6, 7));
        for (number, note) in (1..).zip(&mut notes) {
            note.record = id(number);
            note.taken = None;
        }
        Scripted::of(&notes, 20)
    };
    of(24 * 4 + 1).holds();
    let told = of(24 * 4 + 2).is_unexplained();
    let shown = format!(
        "The same entry for more than 24 h, 1 times:\n    1 d 0 h 15 min, from line 2, taken {}, of entry 5\n      to line \
         99, ",
        time(2)
    );
    assert!(told.contains(&shown), "{told}");
}

/// Each place that stood still is told, that at which the file ends too.
#[test]
fn each_place_that_stands_still_is_told() {
    let day: u32 = 24 * 4;
    let sequences = (1..=3 * (day + 2)).map(|number| u64::from((number - 1) / (day + 2)));
    let notes: Vec<_> = (1..)
        .zip(sequences)
        .map(|(number, sequence)| note(number, sequence, 7))
        .collect();
    let told = Scripted::of(&notes, 2).is_unexplained();
    assert!(told.contains("more than 24 h, 3 times:\n"), "{told}");
    assert_eq!(told.matches("1 d 0 h 15 min, from").count(), 3, "{told}");
}

/// A hole with a reason hides no other: each is told, the longest of them once they are many, with how many there are.
#[test]
fn each_hole_is_told_up_to_a_bound() {
    // After record `number` nothing came for that many quarters of an hour, and one more.
    let file_of = |holes: &[u32]| {
        let mut at = 0;
        let mut lines = String::new();
        for (number, hole) in (1..).zip([0].iter().chain(holes)) {
            at += 1 + hole;
            lines += &line_at(at, number);
        }
        let count = u32::try_from(holes.len()).expect("few") + 1;
        let notes: Vec<_> = (1..=count)
            .map(|number| note(number, number.into(), 7))
            .collect();
        Scripted::new(lines.as_bytes(), &notes, 100).is_unexplained()
    };
    let told = file_of(&[3 * 96, 0, 2 * 96, 1]);
    assert!(told.contains("more than 30 min, 2 times:\n"), "{told}");
    assert!(told.contains("3 d 0 h 15 min, from line 1,"), "{told}");
    assert!(told.contains("2 d 0 h 15 min, from line 3,"), "{told}");
    // Twelve, of which the third and the seventh are the shortest.
    let told = file_of(&[40, 41, 2, 42, 43, 44, 3, 45, 46, 47, 48, 49]);
    assert!(
        told.contains("more than 30 min, 12 times; the 10 longest:\n"),
        "{told}"
    );
    let from: Vec<_> = told
        .lines()
        .filter_map(|line| line.split_once(", from line ")?.1.split(',').next())
        .collect();
    assert_eq!(
        from,
        ["1", "2", "4", "5", "6", "8", "9", "10", "11", "12"],
        "{told}"
    );
}

/// The same for the records that go back.
#[test]
fn each_step_back_is_told_up_to_a_bound() {
    let back = (1..=13).map(|number| note(number, 100 - u64::from(number), 7));
    let told = Scripted::of(&back.collect::<Vec<_>>(), 200).is_unexplained();
    assert!(told.contains("12 times; the first 10:\n"), "{told}");
    assert_eq!(told.matches("\n    line ").count(), 10, "{told}");
}

/// A file that ends long before the log does says nothing of what came after, however good the rest of it is.
#[test]
fn a_file_that_ends_long_before_the_log_needs_an_explanation() {
    let file = |last| Scripted::of(&[note(1, 3, 7), note(2, 5, 7)], last);
    let minutes = |host: &mut Scripted, minutes: i64| {
        let now = host.now.as_millis() + minutes * 60_000;
        host.now = UtcMillis::from_millis(now).expect("a time");
    };
    file(5 + AFTER_MAX).holds();
    let told = file(6 + AFTER_MAX).is_unexplained();
    assert!(
        told.contains("1001 entries come after its last place"),
        "{told}"
    );
    let mut host = file(6);
    minutes(&mut host, 30);
    host.holds();
    let mut host = file(6);
    minutes(&mut host, 31);
    let told = host.is_unexplained();
    let shown = format!(
        "1 entries come after its last place. Its last record was taken {}, and it is {} here",
        time(2),
        host.now
    );
    assert!(told.contains(&shown), "{told}");
    // Nothing came after it, or this host is behind the sink.
    let mut host = file(5);
    minutes(&mut host, 3000);
    host.holds();
    let mut host = file(6);
    minutes(&mut host, -3000);
    host.holds();
}

/// The Core holds what an earlier file showed against the log until a file has that place. The operator is told so.
#[test]
fn an_earlier_difference_is_told_beside_a_file_that_holds() {
    let mut host = Scripted::of(&[note(1, 13, 7), note(2, 15, 7)], 20);
    host.waits = Some(SinkDifference {
        log: id(LOG),
        sequence: 8,
        found_at: UtcMillis::UNIX_EPOCH,
    });
    let said = host.holds();
    assert_eq!(host.told_to_hold, [(13, 15)]);
    for shown in ["AN EARLIER COMPARISON", "from entry 8 on"] {
        assert!(said.contains(shown), "{shown}: {said}");
    }
}

/// A quarter of an hour that one record missed, and records without a place before the first one, are nothing to explain.
#[test]
fn what_a_good_host_leaves_needs_no_explanation() {
    let notes = [placeless(1), placeless(2), note(3, 3, 7), note(4, 3, 7)];
    let lines = [line_at(1, 1), line_at(2, 2), line_at(3, 3), line_at(5, 4)].concat();
    let said = Scripted::new(lines.as_bytes(), &notes, 20).holds();
    assert!(said.contains("  2 name no place"), "{said}");
    assert!(
        said.contains("Longest time without one:  30 min, before line 4"),
        "{said}"
    );
}

/// A log that differs is that first, and what else needs an explanation is told with it.
#[test]
fn a_difference_is_told_with_what_else_is_odd() {
    let notes = [note(1, 3, 7), note(2, 5, 6)];
    let lines = [line_at(1, 1), line_at(500, 2)].concat();
    let told = Scripted::new(lines.as_bytes(), &notes, 20).differs(5);
    assert!(told.starts_with("THE AUDIT LOG IS NOT"), "{told}");
    assert!(told.contains("    5 d 4 h 45 min, from line 1"), "{told}");
}

/// What somebody else put in the file, or took out of it, is counted.
#[test]
fn what_is_wrong_with_the_file_is_said() {
    let notes = [note(1, 3, 7), note(2, 4, 7), note(3, 5, 7), note(4, 6, 7)];
    let long = "a".repeat(3 * LINE_MAX);
    // Without the second and the last one; the third one twice; one of another instance; the rest is no record.
    let mut content = format!(
        "{}{}{}{}\n{long}\nno time 00\n{} 0\n{} 0g\n{} \n{} 00000001\n",
        line(1),
        line(3),
        line(3),
        line(99),
        time(4),
        time(4),
        time(4),
        // Bytes that have not the form of a record: the Core is not asked.
        time(4)
    )
    .into_bytes();
    content.extend(b"\xff\xfe\x1b[2J\n");
    content.extend(line(1).trim_end().as_bytes());
    let mut host = Scripted::new(&content, &notes, 20);
    let said = host.is_unexplained();
    assert_eq!(host.batches, [(5, false)]);
    for shown in [
        "up to entry 5, which",
        "Records of this instance:  4\n",
        "  1 records do not open",
        "  8 lines are no record",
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
    for mut host in [
        Scripted::of(&[placeless(1)], 20),
        Scripted::new(b"", &[], 20),
        Scripted::new(line(99).as_bytes(), &[], 20),
    ] {
        let failure = compare_sink(&mut host).expect_err("nothing");
        assert_eq!(failure.status(), 1);
        assert!(failure.to_string().contains("nothing was compared"));
        assert!(host.told.is_empty() && host.told_to_differ.is_empty() && host.said.is_empty());
    }
}

/// A file of any length goes in requests that are no larger than they may be, of which the audit log has the first, and
/// every record is compared.
#[test]
fn a_long_file_is_compared_to_its_end() {
    let count = u32::try_from(SINK_BATCH_MAX).expect("few") + 1;
    let last = u64::from(count) + 5;
    let mut notes: Vec<_> = (1..=count)
        .map(|number| note(number, number.into(), 7))
        .collect();
    let mut host = Scripted::of(&notes, last);
    host.holds();
    assert_eq!(host.told_to_hold, [(1, count.into())]);
    assert_eq!(host.batches, [(SINK_BATCH_MAX, false), (1, true)]);
    *notes.last_mut().expect("one") = note(count, last, 6);
    let told = Scripted::of(&notes, last).differs(last);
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
fn a_file_that_is_too_large_is_refused() {
    let mut host = Scripted::of(&[note(1, 3, 7)], 20);
    let grown = File::options().write(true).open(&host.path);
    grown
        .and_then(|file| file.set_len(FILE_MAX + 1))
        .expect("grown");
    let failure = compare_sink(&mut host).expect_err("too large");
    assert!(failure.to_string().contains("larger than any"), "{failure}");
    assert!(host.told.is_empty() && host.batches.is_empty());
    std::fs::remove_file(&host.path).expect("removed");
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
        fn observe(&mut self) -> Result<crate::cli::status::Observed, Failure> {
            panic!("this command does not look at the whole instance")
        }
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
        fn hold_finish(&mut self) -> Result<(), Failure> {
            panic!("this command finishes no setup")
        }
        fn restart_gateway(&mut self) -> Result<(), Failure> {
            panic!("this command starts nothing")
        }
        fn local_time(&mut self, _: UtcMillis) -> String {
            panic!("the times of the sink are told in UTC")
        }
    }
    let mut host = NoWriter(Vec::new());
    compare_sink(&mut host).expect_err("nobody");
    assert_eq!(host.0, [None]);
}
