//! `vilicus audit compare-sink` (PRD FR-32, D192; Story 11.6): compares the audit log with what the remote audit sink
//! was sent, from a copy of its file.
//!
//! The file has a line for each record, in the order the sink took them: the time it took it, a space, and the record in
//! hexadecimal. It was made by somebody else, so it is read within bounds, and nothing of it is shown as it came. The
//! Core opens the records, for which it has the key, and the audit writer says which places its log has.
//!
//! Whoever was root on the host could make records too, with any time in them and any place. So what is shown rests on
//! the order and the times of the sink, and on nothing that a record says of itself but the place it names.
//!
//! They could also hold the records back, or have them name one place for days, and change the log of that time unseen.
//! The Core sends its records in a fixed rhythm, so that this shows, and [`Trace`] looks for it. A host that was off looks
//! the same: only the operator knows, and the command ends with a status of its own then.

use std::collections::HashSet;
use std::fmt::{self, Write as _};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::time::Duration;

use vilicus_core::host_cli::{
    AdminReply, AdminRequest, AuditAdminReply, AuditAdminRequest, AuditFinding, AuditReceipt,
    ByteString, Id, SINK_BATCH_MAX, SINK_RECORD_EVERY, SINK_RECORD_MAX, Server, SinkDifference,
    SinkNote, UtcMillis, is_sink_record,
};

use super::HostCommand;
use super::audit::{conclude, found, is_there, keep, kept};
use super::host::{Failure, Host};

pub(crate) const COMPARE: HostCommand = HostCommand {
    noun: "audit",
    verb: Some("compare-sink"),
    summary: "the same, and that the log still has each place that the remote audit sink was sent",
    run: compare_sink,
};

/// The largest file that is read: at one record each quarter of an hour, more than fifteen years. `[ASSUMPTION]`.
const FILE_MAX: u64 = 1 << 28;

/// The longest time between two records that needs no explanation: one that did not arrive is tried again before it is
/// over.
const HOLE_MAX: Duration = SINK_RECORD_EVERY.saturating_mul(2);

/// The longest time for which the log may stay at one place without an explanation: a household that uses its instance has
/// entries each day. `[ASSUMPTION]`.
const STANDING_MAX: Duration = Duration::from_secs(24 * 60 * 60);

/// How many entries a log may have after the last place of the file, without an explanation, however new the file is. A
/// household makes far fewer in the time between two records. `[ASSUMPTION]`.
const AFTER_MAX: u64 = 1000;

/// The longest time of a line that is read, by far.
const TIME_MAX: usize = 64;

/// The longest line, its end left out.
const LINE_MAX: usize = TIME_MAX + 1 + 2 * SINK_RECORD_MAX;

fn compare_sink(host: &mut dyn Host) -> Result<(), Failure> {
    if let Err(unasked) = is_there(host) {
        return conclude(host, None, Err(unasked));
    }
    let path = host.answer("The path of the copy of the sink's file, on this host: ")?;
    let mut file = opened(&path)?;
    let (log, head) = match found(host, None) {
        Ok(AuditFinding::Whole { log, head }) => (log, head),
        broken => return conclude(host, None, broken),
    };
    let compared = Compared::of(host, &mut file, log)?;
    let compared = Compared {
        head: head.sequence,
        ..compared
    };
    if compared.furthest.is_none() && compared.differing.first.is_none() {
        // Of the chain alone the operator has another command, whose result says no more than it found.
        return Err(Failure::Nothing(
            "the file has no record of this instance that names a place of its log, so nothing was compared. Look whether it is the file of \
             the sink, a line for each record: the time, a space and the record in hexadecimal. Records of an instance \
             whose key is lost do not open either.",
        ));
    }
    let (shown, unexplained) = (compared.shown(), compared.unexplained());
    if let Some(first) = compared.differing.first {
        let AuditReceipt { log, position } = first.place;
        let sequence = position.sequence;
        let kept = kept(host, AdminRequest::AuditSinkDiffers { log, sequence });
        return Err(Failure::NotAsSent {
            found: compared.told(&first) + &unexplained + &shown,
            unkept: kept.err().map(Box::new),
        });
    }
    if unexplained.is_empty() {
        let shown = host.say(&(compared.whole() + &shown));
        let end = AuditReceipt {
            log,
            position: head,
        };
        let waits = compared.hold(host, end)?;
        shown?;
        return waits.map_or(Ok(()), |waits| host.say(&still_differs(&waits)));
    }
    // What the Core keeps is how the chain stands. Whether a hole has a reason is for the operator to say.
    let kept = keep(host, Some(AuditFinding::Whole { log, head }));
    Err(Failure::Unexplained {
        found: compared.unsure() + &unexplained + &shown,
        unkept: kept.err().map(Box::new),
    })
}

/// Said beside a file that holds: the Core does not forget what an earlier file showed for one that begins later or ends
/// before.
fn still_differs(waits: &SinkDifference) -> String {
    format!(
        "\nAN EARLIER COMPARISON, {}, FOUND THAT THE LOG IS NOT WHAT THE SINK WAS SENT, from entry {} on. This file says \
         nothing of that entry, so the Core still holds it against the log. Compare the whole file, or say with \
         `vilicus audit acknowledge` that you know why.\n",
        waits.found_at, waits.sequence
    )
}

/// The file at `path`, if it can be one.
fn opened(path: &str) -> Result<impl BufRead + use<>, Failure> {
    const UNREAD: &str = "there is no file at that path that can be read. Nothing was checked.";
    // A pipe or a device would have no end.
    let about = std::fs::metadata(path).map_err(|_| Failure::Nothing(UNREAD))?;
    if !about.is_file() {
        return Err(Failure::Nothing(UNREAD));
    }
    if about.len() > FILE_MAX {
        return Err(Failure::Nothing(
            "the file is larger than any that this command reads. Nothing was checked.",
        ));
    }
    let file = File::open(path).map_err(|_| Failure::Nothing(UNREAD))?;
    Ok(BufReader::new(file.take(FILE_MAX)))
}

/// A record of the file, as far as the line goes.
struct Line {
    /// Its number, from 1.
    number: u64,
    taken_at: UtcMillis,
    record: Vec<u8>,
}

/// Reads one line. `None` at the end of the file, and `Some(None)` for a line that is no record.
fn next_line(file: &mut impl BufRead, number: u64) -> io::Result<Option<Option<Line>>> {
    let mut line = Vec::new();
    let most = LINE_MAX as u64 + 1;
    if file.by_ref().take(most).read_until(b'\n', &mut line)? == 0 {
        return Ok(None);
    }
    if line.last() != Some(&b'\n') && line.len() > LINE_MAX {
        file.skip_until(b'\n')?;
        return Ok(Some(None));
    }
    let text = std::str::from_utf8(&line).ok().map(str::trim_ascii_end);
    let line = text.and_then(|text| {
        let (time, record) = text.split_once(' ')?;
        Some(Line {
            number,
            taken_at: UtcMillis::parse_rfc3339(time).ok()?,
            record: from_hex(record).filter(|record| is_sink_record(record))?,
        })
    });
    Ok(Some(line))
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    let digit = |byte: &u8| char::from(*byte).to_digit(16);
    let bytes = text.as_bytes().chunks(2).map(|two| match two {
        [high, low] => u8::try_from(digit(high)? << 4 | digit(low)?).ok(),
        _ => None,
    });
    bytes.collect()
}

/// A place that a record of the file names, and when the sink took that record.
#[derive(Clone, Copy)]
struct Taken {
    /// The number of the line.
    line: u64,
    at: UtcMillis,
    place: AuditReceipt,
}

/// The records whose place is not in the log.
#[derive(Default)]
struct Differing {
    count: u64,
    /// How many of them name another log.
    of_other_logs: u64,
    first: Option<Taken>,
    last: Option<Taken>,
}

/// A record that opened, as the sink has it.
#[derive(Clone, Copy)]
struct Seen {
    line: u64,
    at: UtcMillis,
    place: Option<AuditReceipt>,
}

impl Seen {
    fn until(&self, later: &Self) -> i64 {
        later.at.as_millis() - self.at.as_millis()
    }
}

impl fmt::Display for Seen {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { line, at, place } = self;
        write!(formatter, "line {line}, taken {at}, ")?;
        match place {
            Some(place) => write!(formatter, "of entry {}", place.position.sequence),
            None => formatter.write_str("without a place"),
        }
    }
}

/// Two records and the time between them.
type Span = (Seen, Seen);

/// The most of one kind that are told one by one. `[ASSUMPTION]`.
const TOLD_MAX: usize = 10;

/// Times that were too long: how many, and the longest of them in the order of the file.
#[derive(Default)]
struct TooLong {
    count: u64,
    longest: Vec<Span>,
}

impl TooLong {
    fn add(&mut self, span: Span) {
        self.count += 1;
        self.longest.push(span);
        if self.longest.len() > TOLD_MAX {
            let lasts = |at: &usize| self.longest[*at].0.until(&self.longest[*at].1);
            // Of two that are as long, the first one stays.
            let shortest = (0..self.longest.len()).rev().min_by_key(lasts);
            shortest.map(|shortest| self.longest.remove(shortest));
        }
    }

    fn tell(&self, what: &str, to: &mut String) {
        if self.count == 0 {
            return;
        }
        let more = if self.count > self.longest.len() as u64 {
            format!("; the {TOLD_MAX} longest")
        } else {
            String::new()
        };
        let _ = writeln!(to, "  {what}, {} times{more}:", self.count);
        for span in &self.longest {
            let (from, until) = span;
            let _ = writeln!(to, "    {}, from {from}\n      to {until}", lasted(span));
        }
    }
}

fn longer(before: Option<Span>, other: Span) -> Option<Span> {
    let lasts = |(from, to): &Span| from.until(to);
    before
        .filter(|before| lasts(before) >= lasts(&other))
        .or(Some(other))
}

fn is_beyond((from, to): &Span, most: Duration) -> bool {
    u64::try_from(from.until(to)).is_ok_and(|lasted| u128::from(lasted) > most.as_millis())
}

/// Records of one kind: how many, and the first of them.
#[derive(Default)]
struct Odd {
    count: u64,
    first: Vec<Seen>,
}

impl Odd {
    fn add(&mut self, one: Seen) {
        self.count += 1;
        if self.first.len() < TOLD_MAX {
            self.first.push(one);
        }
    }

    fn tell(&self, what: &str, to: &mut String) {
        if self.count == 0 {
            return;
        }
        let more = if self.count > self.first.len() as u64 {
            format!("; the first {TOLD_MAX}")
        } else {
            String::new()
        };
        let _ = writeln!(to, "  {what}, {} times{more}:", self.count);
        for one in &self.first {
            let _ = writeln!(to, "    {one}");
        }
    }
}

/// How the records follow each other.
#[derive(Default)]
struct Trace {
    before: Option<Seen>,
    /// The last one with a place, and the first one from which on the place is the same.
    placed: Option<Span>,
    longest_hole: Option<Span>,
    longest_standing: Option<Span>,
    holes: TooLong,
    standing: TooLong,
    back_in_time: Odd,
    back_in_log: Odd,
    place_lost: Odd,
}

impl Trace {
    fn add(&mut self, one: Seen) {
        if let Some(before) = self.before.replace(one) {
            let span = (before, one);
            self.longest_hole = longer(self.longest_hole, span);
            if is_beyond(&span, HOLE_MAX) {
                self.holes.add(span);
            }
            if before.until(&one) < 0 {
                self.back_in_time.add(one);
            }
        }
        let Some(place) = one.place else {
            if self.placed.is_some() {
                self.place_lost.add(one);
            }
            return;
        };
        let mut since = one;
        if let Some((first, Some(last))) = self.placed.map(|(first, last)| (first, last.place)) {
            if last == place {
                since = first;
            } else {
                self.stood();
                if last.log == place.log && last.position.sequence > place.position.sequence {
                    self.back_in_log.add(one);
                }
            }
        }
        self.placed = Some((since, one));
    }

    /// The place that the last records named is over, or the file is.
    fn stood(&mut self) {
        if let Some(span) = self.placed.take() {
            self.longest_standing = longer(self.longest_standing, span);
            if is_beyond(&span, STANDING_MAX) {
                self.standing.add(span);
            }
        }
    }
}

/// What the records of the file say beside the log.
#[derive(Default)]
struct Compared {
    /// The log that there is.
    log: Option<Id>,
    /// Lines that are no record.
    unread: u64,
    /// Records that this instance did not make, or that were changed.
    unopened: u64,
    opened: u64,
    /// Of them, those that were made before the Core knew the log.
    placeless: u64,
    /// Times at which the sink took the first and the last record that opened.
    since: Option<UtcMillis>,
    until: Option<UtcMillis>,
    /// Of the places that are in the log, the one furthest on.
    furthest: Option<Taken>,
    /// The same, of the records before the first one that differs.
    before: Option<Taken>,
    differing: Differing,
    records: HashSet<Id>,
    /// Those that records name as taken.
    named: HashSet<Id>,
    repeated: u64,
    trace: Trace,
    /// Whether the audit log has the entry of this comparison.
    is_recorded: bool,
    /// The last one that the Core knows was taken.
    last_taken: Option<Id>,
    /// The earliest entry that a record names, of those that are in the log.
    earliest: Option<u64>,
    /// The number of the last entry of the log.
    head: u64,
    /// The clock of the Core when it opened the last records.
    now: Option<UtcMillis>,
}

impl Compared {
    fn of(host: &mut dyn Host, file: &mut impl BufRead, log: Id) -> Result<Self, Failure> {
        let mut compared = Self {
            log: Some(log),
            ..Self::default()
        };
        let mut lines = Vec::new();
        for number in 1.. {
            let read = next_line(file, number).map_err(|_| {
                Failure::Nothing("the file could not be read to its end. Nothing was compared.")
            })?;
            let is_over = read.is_none();
            match read {
                Some(Some(line)) => lines.push(line),
                Some(None) => compared.unread += 1,
                None => {}
            }
            if lines.len() == SINK_BATCH_MAX || (is_over && !lines.is_empty()) {
                compared.add(host, std::mem::take(&mut lines))?;
            }
            if is_over {
                break;
            }
        }
        compared.trace.stood();
        Ok(compared)
    }

    /// Has the Core keep that the log, which ends at `end`, has every place. It gives an earlier difference that the file
    /// says nothing of.
    fn hold(
        &self,
        host: &mut dyn Host,
        end: AuditReceipt,
    ) -> Result<Option<SinkDifference>, Failure> {
        let last = self.furthest.map(|one| one.place.position.sequence);
        let request = AdminRequest::AuditSinkHolds {
            end,
            first: self.earliest.unwrap_or_default(),
            last: last.unwrap_or_default(),
        };
        match host.ask(request) {
            Ok(AdminReply::AuditSinkHeld { waits }) => Ok(waits),
            Ok(_) => Err(Failure::NotKept(
                None,
                Box::new(Failure::OtherAnswer(Server::Core)),
            )),
            Err(unkept) => Err(Failure::NotKept(None, Box::new(unkept))),
        }
    }

    /// How many entries the log has after the last place of the file.
    fn after(&self) -> Option<u64> {
        let last = self.furthest?.place.position.sequence;
        Some(self.head.saturating_sub(last))
    }

    /// Whether the log goes on long after the file ends.
    fn ends_early(&self) -> bool {
        let is_long_ago = self.until.zip(self.now).is_some_and(|(until, now)| {
            let since = u64::try_from(now.as_millis() - until.as_millis());
            since.is_ok_and(|since| u128::from(since) > HOLE_MAX.as_millis())
        });
        self.after()
            .is_some_and(|after| after > AFTER_MAX || (after > 0 && is_long_ago))
    }

    /// Compares `lines`, which are not more than one request may have.
    fn add(&mut self, host: &mut dyn Host, mut lines: Vec<Line>) -> Result<(), Failure> {
        let records = lines.iter_mut();
        let records = records.map(|line| ByteString(std::mem::take(&mut line.record)));
        let request = AdminRequest::OpenSinkRecords {
            goes_on: std::mem::replace(&mut self.is_recorded, true),
            records: records.collect(),
        };
        let AdminReply::SinkRecordsOpened {
            opened,
            last_taken,
            now,
        } = host.ask(request)?
        else {
            return Err(Failure::OtherAnswer(Server::Core));
        };
        self.now = Some(now);
        let is_in_order = opened.is_sorted_by(|one, next| one.number < next.number);
        let of_lines = opened.iter().map(|one| {
            let line = lines.get(usize::from(one.number))?;
            Some((line, one.note))
        });
        let opened: Option<Vec<(&Line, SinkNote)>> = of_lines.collect();
        let opened = opened.filter(|_| is_in_order);
        let opened = opened.ok_or(Failure::OtherAnswer(Server::Core))?;
        self.last_taken = last_taken;
        self.unopened += (lines.len() - opened.len()) as u64;
        let mut taken = Vec::new();
        for (line, note) in opened {
            self.opened += 1;
            self.since = self.since.or(Some(line.taken_at));
            self.until = Some(line.taken_at);
            self.repeated += u64::from(!self.records.insert(note.record));
            self.named.extend(note.taken);
            self.trace.add(Seen {
                line: line.number,
                at: line.taken_at,
                place: note.end,
            });
            match note.end {
                Some(place) => taken.push(Taken {
                    line: line.number,
                    at: line.taken_at,
                    place,
                }),
                None => self.placeless += 1,
            }
        }
        if taken.is_empty() {
            return Ok(());
        }
        let places = taken.iter().map(|one| one.place.position).collect();
        let answer = host.ask_audit_writer(AuditAdminRequest::Has(places))?;
        let AuditAdminReply::Has { log, has } = answer else {
            return Err(Failure::OtherAnswer(Server::AuditWriter));
        };
        if Some(log) != self.log || has.len() != taken.len() {
            return Err(Failure::OtherAnswer(Server::AuditWriter));
        }
        for (one, has) in taken.into_iter().zip(has) {
            self.look_at(one, has && one.place.log == log);
        }
        Ok(())
    }

    fn look_at(&mut self, one: Taken, is_there: bool) {
        if is_there {
            let sequence = one.place.position.sequence;
            let is_further = |before: Option<Taken>| {
                before.is_none_or(|before| before.place.position.sequence <= sequence)
            };
            if is_further(self.furthest) {
                self.furthest = Some(one);
            }
            self.earliest = self
                .earliest
                .map_or(Some(sequence), |before| Some(before.min(sequence)));
            if self.differing.first.is_none() && is_further(self.before) {
                self.before = Some(one);
            }
        } else {
            let differing = &mut self.differing;
            differing.count += 1;
            differing.of_other_logs += u64::from(Some(one.place.log) != self.log);
            differing.first = differing.first.or(Some(one));
            differing.last = Some(one);
        }
    }

    /// What it means that `first` is not in the log.
    fn told(&self, first: &Taken) -> String {
        let mut told = format!(
            "THE AUDIT LOG IS NOT WHAT THE SINK WAS SENT. Its chain is whole, and {} of the records that the sink took \
             name a place that it does not have.\n",
            self.differing.count
        );
        let entry = |one: &Taken| one.place.position.sequence;
        let _ = writeln!(
            told,
            "  The first one:  line {}, taken {}, of entry {}",
            first.line,
            first.at,
            entry(first)
        );
        if let Some(last) = &self.differing.last {
            let _ = writeln!(
                told,
                "  The last one:   line {}, taken {}, of entry {}",
                last.line,
                last.at,
                entry(last)
            );
        }
        let _ = match &self.before {
            Some(before) => writeln!(
                told,
                "The entries up to {} are as they were when the sink took line {}, {}. What came after them was \
                 changed, cut off or replaced, and that was done after {}.",
                entry(before),
                before.line,
                before.at,
                first.at
            ),
            None => writeln!(
                told,
                "No record before it names a place that the log has: the log was changed from its beginning on, or \
                 another one was put in its place, after {}.",
                first.at
            ),
        };
        if let Some(last) = self.differing.last.filter(|last| last.line != first.line) {
            let _ = writeln!(
                told,
                "If nobody but Vilicus made the records up to the last of them, it was done after that one, {}. Whoever \
                 was root by then could make such records too.",
                last.at
            );
        }
        if self.differing.of_other_logs > 0 {
            let _ = writeln!(
                told,
                "{} of them name another log. That is so too when the log was lost and root had a new one begun: \
                 compare the times with when that was.",
                self.differing.of_other_logs
            );
        }
        told + "Copy /var/lib/vilicus/audit away before anything else, and find out what changed it: see \"The remote \
                audit sink\" in /usr/share/doc/vilicus/README.md.\n"
    }

    fn whole(&self) -> String {
        self.furthest.map_or_else(String::new, |furthest| {
            format!(
                "The audit log has every place that the sink was sent, up to entry {}, which the sink took {}.\n",
                furthest.place.position.sequence, furthest.at
            )
        })
    }

    /// In the place of [`whole`](Self::whole) when there is something [`unexplained`](Self::unexplained).
    fn unsure(&self) -> String {
        let up_to = self.furthest.map_or_else(String::new, |furthest| {
            let sequence = furthest.place.position.sequence;
            format!(
                ", up to entry {sequence}, which the sink took {}",
                furthest.at
            )
        });
        format!(
            "THE FILE OF THE SINK NEEDS AN EXPLANATION. The audit log has the places that its records name{up_to}, but \
             the file is not what a host and a sink that always run leave behind.\n"
        )
    }

    /// What only somebody who knows the host can explain; empty when there is nothing.
    fn unexplained(&self) -> String {
        let mut lines = String::new();
        let trace = &self.trace;
        let minutes = |most: Duration| most.as_secs() / 60;
        let hole = format!("No record for more than {} min", minutes(HOLE_MAX));
        trace.holes.tell(&hole, &mut lines);
        let standing = minutes(STANDING_MAX) / 60;
        let standing = format!("The same entry for more than {standing} h");
        trace.standing.tell(&standing, &mut lines);
        for (odd, what) in [
            (
                &trace.back_in_log,
                "A record that names an earlier entry than the one before it",
            ),
            (
                &trace.back_in_time,
                "A record that was taken, by the sink's clock, before the one it follows",
            ),
            (
                &trace.place_lost,
                "A record that names no place, after one that did",
            ),
        ] {
            odd.tell(what, &mut lines);
        }
        if self.ends_early()
            && let (Some(after), Some(until), Some(now)) = (self.after(), self.until, self.now)
        {
            let _ = writeln!(
                lines,
                "  The file ends long before the log: {after} entries come after its last place. Its last record was \
                 taken {until}, and it is {now} here"
            );
        }
        let missing = self.named.difference(&self.records).count() as u64;
        for (count, what) in [
            (self.repeated, "records are in the file more than once"),
            (
                missing,
                "records that the sink said it took are not in the file: it lost them, or somebody took them out",
            ),
        ] {
            if count > 0 {
                let _ = writeln!(lines, "  {count} {what}");
            }
        }
        if lines.is_empty() {
            return lines;
        }
        lines
            + "A host, a sink or a connection that was off is an explanation, and so is a household that was away, or \
               data that was put back, or a copy that was made some time ago: compare each of the times with when that \
               was. Without one, take it that the log of that time may have been changed: this comparison says no more \
               of it than of what came after the last record.\n"
    }

    /// The counts, and what they do not show.
    fn shown(&self) -> String {
        let mut shown = format!("  Records of this instance:  {}\n", self.opened);
        if let (Some(since), Some(until)) = (self.since, self.until) {
            let _ = writeln!(
                shown,
                "  Taken, by the sink's clock: {since} for the first, {until} for the last"
            );
        }
        if let Some(longest) = &self.trace.longest_hole {
            let _ = writeln!(
                shown,
                "  Longest time without one:  {}, before line {}",
                lasted(longest),
                longest.1.line
            );
        }
        if let Some(longest) = &self.trace.longest_standing {
            let _ = writeln!(
                shown,
                "  Longest time at one entry: {}, up to line {}",
                lasted(longest),
                longest.1.line
            );
        }
        if let Some(after) = self.after() {
            let _ = writeln!(shown, "  Entries after the last one named: {after}");
        }
        for (count, what) in [
            (
                self.placeless,
                "name no place: the Core did not know where the log ended",
            ),
            (
                self.unopened,
                "records do not open: others made them, or they were changed at the sink",
            ),
            (
                self.unread,
                "lines are no record: a line that was cut short is one",
            ),
        ] {
            if count > 0 {
                let _ = writeln!(shown, "  {count} {what}");
            }
        }
        if self
            .last_taken
            .is_some_and(|last| !self.records.contains(&last))
        {
            shown += "  The last record that the sink said it took is not in the file: the file was copied before it, \
                      or its end is missing\n";
        }
        if let Some(furthest) = &self.furthest {
            let _ = writeln!(
                shown,
                "This says nothing of the entries after {}: no record is of them.",
                furthest.place.position.sequence
            );
        }
        shown
            + "Whoever was root on the host could send records of a changed log from then on, so only those that the \
                 sink took before count. A host that somebody else controls shows here what they want: make the \
                 comparison on a clean one.\n"
    }
}

/// How long `span` is, by the sink's clock.
fn lasted((from, to): &Span) -> String {
    let minutes = from.until(to) / 60_000;
    let (days, hours) = (minutes / 1440, minutes / 60 % 24);
    let minutes = minutes % 60;
    match (days, hours) {
        (0, 0) => format!("{minutes} min"),
        (0, _) => format!("{hours} h {minutes} min"),
        _ => format!("{days} d {hours} h {minutes} min"),
    }
}

#[cfg(test)]
mod tests;
