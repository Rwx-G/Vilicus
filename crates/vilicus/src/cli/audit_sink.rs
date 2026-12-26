//! `vilicus audit compare-sink` (PRD FR-32, D192; Story 11.6): compares the audit log with what the remote audit sink
//! was sent, from a copy of its file.
//!
//! The file has a line for each record, in the order the sink took them: the time it took it, a space, and the record in
//! hexadecimal. It was made by somebody else, so it is read within bounds, and nothing of it is shown as it came. The
//! Core opens the records, for which it has the key, and the audit writer says which places its log has.
//!
//! Whoever was root on the host could make records too, with any time in them and any place. So what is shown rests on
//! the order and the times of the sink, and on nothing that a record says of itself but the place it names.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};

use vilicus_core::host_cli::{
    AdminReply, AdminRequest, AuditAdminReply, AuditAdminRequest, AuditFinding, AuditReceipt,
    ByteString, Id, SINK_BATCH_MAX, SINK_RECORD_MAX, Server, SinkNote, UtcMillis,
};

use super::HostCommand;
use super::audit::{conclude, found, is_there, keep};
use super::host::{Failure, Host};

pub(crate) const COMPARE: HostCommand = HostCommand {
    noun: "audit",
    verb: Some("compare-sink"),
    summary: "the same, and that the log still has each place that the remote audit sink was sent",
    run: compare_sink,
};

/// The largest file that is read: at one record each quarter of an hour, more than fifty years. `[ASSUMPTION]`.
const FILE_MAX: u64 = 1 << 30;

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
    if compared.furthest.is_none() && compared.differing.first.is_none() {
        // Of the chain alone the operator has another command, whose result says no more than it found.
        return Err(Failure::Nothing(
            "the file has no record of this instance that names a place of its log, so nothing was compared. Look whether it is the file of \
             the sink, a line for each record: the time, a space and the record in hexadecimal. Records of an instance \
             whose key is lost do not open either.",
        ));
    }
    let (shown, first) = (compared.shown(), compared.differing.first);
    let Some(first) = first else {
        let shown = host.say(&shown);
        keep(host, Some(AuditFinding::Whole { log, head }))?;
        return shown;
    };
    let kept = keep(host, Some(AuditFinding::NotAsNoted { log, head }));
    Err(Failure::NotAsSent {
        found: compared.told(&first) + &shown,
        unkept: kept.err().map(Box::new),
    })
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
            record: from_hex(record).filter(|record| !record.is_empty())?,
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
    /// The last one that the Core knows was taken.
    last_taken: Option<Id>,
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
        Ok(compared)
    }

    /// Compares `lines`, which are not more than one request may have.
    fn add(&mut self, host: &mut dyn Host, mut lines: Vec<Line>) -> Result<(), Failure> {
        let records = lines.iter_mut();
        let records = records.map(|line| ByteString(std::mem::take(&mut line.record)));
        let request = AdminRequest::OpenSinkRecords {
            records: records.collect(),
        };
        let AdminReply::SinkRecordsOpened { opened, last_taken } = host.ask(request)? else {
            return Err(Failure::OtherAnswer(Server::Core));
        };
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

    /// The counts, and what they do not show.
    fn shown(&self) -> String {
        let mut shown = String::new();
        if let (0, Some(furthest)) = (self.differing.count, &self.furthest) {
            let _ = writeln!(
                shown,
                "The audit log has every place that the sink was sent, up to entry {}, which the sink took {}.",
                furthest.place.position.sequence, furthest.at
            );
        }
        let _ = writeln!(shown, "  Records of this instance:  {}", self.opened);
        if let (Some(since), Some(until)) = (self.since, self.until) {
            let _ = writeln!(
                shown,
                "  Taken, by the sink's clock: {since} for the first, {until} for the last"
            );
        }
        let missing = self.named.difference(&self.records).count() as u64;
        for (count, what) in [
            (
                self.placeless,
                "name no place: the Core did not know the log yet",
            ),
            (
                self.unopened,
                "records do not open: others made them, or they were changed at the sink",
            ),
            (
                self.unread,
                "lines are no record: a line that was cut short is one",
            ),
            (self.repeated, "records are in the file more than once"),
            (
                missing,
                "records that the sink said it took are not in the file: it lost them, or somebody took them out",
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

#[cfg(test)]
mod tests;
