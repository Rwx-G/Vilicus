use super::*;
use crate::wire::{decode, encode};

fn id(last: u8) -> Id {
    Id::new_v7(UtcMillis::UNIX_EPOCH, [last; 10]).expect("an id")
}

fn note() -> SinkNote {
    SinkNote {
        record: id(1),
        taken: Some(id(2)),
        at: UtcMillis::from_millis(1_700_000_000_123).expect("an instant"),
        end: Some(AuditReceipt {
            log: id(3),
            position: AuditPosition {
                sequence: 0x0102,
                hash: AuditHash([0xab; AUDIT_HASH_LEN]),
            },
        }),
    }
}

/// Each thing a note may lack, and the ends of its numbers.
fn notes() -> Vec<SinkNote> {
    let end = |sequence| {
        note().end.map(|receipt| AuditReceipt {
            position: AuditPosition {
                sequence,
                ..receipt.position
            },
            ..receipt
        })
    };
    let ends = [None, end(0), end(1), end(AUDIT_SEQUENCE_MAX)];
    let mut notes = Vec::new();
    for end in ends {
        for taken in [None, Some(id(2))] {
            for at in [UtcMillis::MIN, UtcMillis::UNIX_EPOCH, UtcMillis::MAX] {
                notes.push(SinkNote {
                    record: id(1),
                    taken,
                    at,
                    end,
                });
            }
        }
    }
    notes
}

fn backup() -> SinkBackup {
    SinkBackup {
        sequence: 3,
        manifest: [7; SHA256_LEN],
    }
}

#[test]
fn every_note_is_read_back_and_has_one_encoding() {
    for note in notes() {
        let bytes = note.to_bytes();
        assert_eq!(SinkNote::from_bytes(&bytes), Some(note));
        let wire = encode(&note).expect("encoded");
        assert_eq!(decode::<SinkNote>(&wire), Ok(note));
    }
    let bytes = note().to_bytes();
    assert_eq!(SinkNote::from_bytes(&bytes[1..]), None);
    assert_eq!(SinkNote::from_bytes(&[&bytes[..], &[0]].concat()), None);
}

/// The layout, written out by hand: a restore of a later version reads it too.
#[test]
fn the_layout_of_a_note_is_pinned() {
    let mut expected = vec![1];
    expected.extend(id(3).to_bytes());
    expected.extend([0, 0, 0, 0, 0, 0, 1, 2]);
    expected.extend([0xab; AUDIT_HASH_LEN]);
    expected.extend(id(1).to_bytes());
    expected.extend(id(2).to_bytes());
    expected.extend([0, 0, 0x01, 0x8b, 0xcf, 0xe5, 0x68, 0x7b]);
    assert_eq!(note().to_bytes().to_vec(), expected);
}

#[test]
fn a_note_nobody_writes_is_refused() {
    let without_end = SinkNote {
        end: None,
        ..note()
    }
    .to_bytes();
    let mut hidden = without_end;
    hidden[20] = 1;
    let mut flag = note().to_bytes();
    flag[0] = 2;
    let mut sequence = note().to_bytes();
    sequence[1 + ID_LEN] = 0x80;
    let mut time = note().to_bytes();
    time[SINK_NOTE_LEN - 8] = 0x7f;
    for (what, bytes) in [
        ("a place said to be absent", hidden),
        ("another flag", flag),
        ("a sequence number no log can have", sequence),
        ("a time out of range", time),
        ("zeros", [0; SINK_NOTE_LEN]),
    ] {
        assert_eq!(SinkNote::from_bytes(&bytes), None, "{what}");
    }
}

/// The length of a record says nothing: it depends on what is in clear, and on nothing that is sealed.
#[test]
fn records_with_the_same_clear_part_have_the_same_length() {
    for backup in [None, Some(backup())] {
        let mut lengths = notes().into_iter().map(|note| {
            let sealed = note.to_bytes().to_vec();
            encode(&SinkRecord { backup, sealed })
                .expect("encoded")
                .len()
        });
        let first = lengths.next().expect("a note");
        assert!(lengths.all(|length| length == first));
        assert!(first <= SINK_RECORD_MAX);
    }
}

#[test]
fn a_record_round_trips_and_says_in_clear_its_version_and_the_backup_alone() {
    for backup in [None, Some(backup())] {
        let record = SinkRecord {
            backup,
            sealed: vec![9; 32],
        };
        let bytes = encode(&record).expect("encoded");
        assert_eq!(decode::<SinkRecord>(&bytes).as_ref(), Ok(&record));
        let clear = clear_part(backup.as_ref()).expect("encoded");
        let Cbor::Map(clear) = profile::decode(&clear).expect("canonical") else {
            panic!("a record is a map");
        };
        let Cbor::Map(whole) = record.to_cbor() else {
            panic!("a record is a map");
        };
        let sealed = Cbor::from("sealed");
        let others: Vec<_> = whole.iter().filter(|(key, _)| **key != sealed).collect();
        assert_eq!(others, clear.iter().collect::<Vec<_>>());
        assert_eq!(clear.iter().count(), 1 + usize::from(backup.is_some()));
    }
}

#[test]
fn a_record_of_another_version_or_shape_is_refused() {
    let read = |fields: Vec<(&'static str, Cbor)>| SinkRecord::from_cbor(&wire::record(fields));
    let version = |version: u16| ("version", version.to_cbor());
    let sealed = || ("sealed", Cbor::Bytes(vec![1]));
    assert!(read(vec![version(SINK_RECORD_VERSION), sealed()]).is_ok());
    assert!(read(vec![version(SINK_RECORD_VERSION + 1), sealed()]).is_err());
    assert!(read(vec![version(SINK_RECORD_VERSION)]).is_err());
    let extra = ("sequence", 1_u64.to_cbor());
    assert!(read(vec![version(SINK_RECORD_VERSION), sealed(), extra]).is_err());
    let short = wire::record([
        ("sequence", 1_u64.to_cbor()),
        ("manifest", Cbor::Bytes(vec![1; SHA256_LEN - 1])),
    ]);
    assert!(SinkBackup::from_cbor(&short).is_err());
}
