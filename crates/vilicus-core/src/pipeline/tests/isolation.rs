//! Story 10.4: what a call for one member reads, by every tool there is, and what of it reaches whoever made it.
//!
//! The tools are those of the registry of the tests, and so are their arguments: one that is added is called here too.

use std::sync::atomic::{AtomicU32, Ordering};

use vilicus_proto::audit::AuditError;

use super::*;
use crate::audit::tests::Mode;
use crate::record::FOUND_RECORDS;
use crate::record::tests::noon;
use crate::tokens::may_have_tools;

/// What Noé's partition holds, and nothing else does.
const MARKER: &str = "Mirabelles for the surprise";

/// A grant for every tool there is.
fn every_tool(home: &Home) -> Grant {
    let registry = home.pipeline.registry().expect("it runs");
    Grant {
        actions: tools(&registry).map(|(_, _, action)| action).collect(),
        ..everything()
    }
}

/// The ids of what `answer` has under `name`.
fn ids(answer: &Object, name: &str) -> Vec<String> {
    let records = answer[name].as_array().expect("records");
    let ids = records.iter().map(|record| record["id"].as_str());
    ids.map(|id| id.expect("an id").to_owned()).collect()
}

fn in_partition(partition: &str, more: &str) -> String {
    format!(r#"{{ "partition": "{partition}"{more} }}"#)
}

fn not_found<T>() -> Result<T, String> {
    Err("record.not_found".to_owned())
}

impl Home {
    /// Both adults are unlocked.
    fn of_both(label: &str) -> Self {
        let home = Self::new(label);
        home.unlock_noe();
        home
    }

    /// What `member` is answered in a session of their own.
    fn in_session(&self, member: Id, name: &str, given: String) -> Result<Object, String> {
        static CALLS: AtomicU32 = AtomicU32::new(0);
        let mut random = [0xc4; 10];
        let number = CALLS.fetch_add(1, Ordering::Relaxed);
        random[6..].copy_from_slice(&number.to_be_bytes());
        let call_id = Id::new_v7(noon(), random).expect("an id").into();
        let (by, given) = (Admitted::of_for_tests(member), arguments(given));
        let called = self.pipeline.call_by_member(&by, name, &given, call_id);
        let called = self.house.rooms.runtime.block_on(called);
        called.map_err(|error| error.code.to_string())
    }

    /// The id of a note of `title` that `member` adds.
    fn note_by(&self, member: Id, partition: &str, title: &str) -> String {
        let given = in_partition(partition, &format!(r#", "title": "{title}""#));
        let added = self.in_session(member, "notes.add", given).expect("added");
        ids(&added, "records").remove(0)
    }

    /// How many connections the calls have read the files of `partition` through.
    fn readers(&self, partition: Partition) -> usize {
        let states = self.house.rooms.execution.states();
        let registry = self.pipeline.registry().expect("it runs");
        let modules = registry.modules().iter();
        let of = |module: &&ModuleDeclaration| {
            states.readers(&ModuleName::from_static(module.name), partition)
        };
        modules.map(of).sum()
    }
}

/// Every call of `tool` that the test makes: in each partition, with each of `theirs` for an id, and the marker itself for
/// what a read looks for.
fn calls_of(tool: &Tool, theirs: &[String]) -> Vec<String> {
    let mut calls = Vec::new();
    for partition in Reach::all().map(name_of) {
        for of in theirs {
            let arguments = tool.arguments.iter().map(|field| {
                let value = match field.kind {
                    FieldKind::Structured(Structured::Uuid) => of.as_str(),
                    FieldKind::FreeText { .. } if tool.tier == Tier::Read => MARKER,
                    FieldKind::FreeText { .. } => "milk",
                    other => panic!("no value for {other:?} yet"),
                };
                (field.optional, format!(r#", "{}": "{value}""#, field.name))
            });
            let arguments: Vec<_> = arguments.collect();
            let required = arguments.iter().filter(|(is_optional, _)| !is_optional);
            let required: String = required.map(|(_, one)| one.as_str()).collect();
            let all: String = arguments.iter().map(|(_, one)| one.as_str()).collect();
            calls.push(in_partition(partition, &required));
            calls.push(in_partition(partition, &all));
        }
    }
    calls.sort();
    calls.dedup();
    calls
}

/// Every instance that may have a tool and acts for Ella. A role that is added has to be given its place here.
fn askers() -> Vec<Instance> {
    let roles = std::iter::successors(Some(AiRole::Reader), |role| match role {
        AiRole::Reader => Some(AiRole::Planner),
        AiRole::Planner => Some(AiRole::Drafter),
        AiRole::Drafter => Some(AiRole::Researcher { task: id(40) }),
        AiRole::Researcher { .. } => None,
    });
    let processes = roles.map(|role| {
        Instance::ai(AiProcess {
            role,
            member: ella(),
            provider: Provider::parse("local").expect("a name"),
        })
        .expect("an instance")
    });
    processes.chain([plugin()]).filter(may_have_tools).collect()
}

/// AC1, AC2, AC4 (I5): every tool, for each kind of instance and for the member, while the other adult is unlocked too.
/// Each tool that reads is shown to find the marker for that other adult, with the same arguments, and has one entry for
/// each call.
#[test]
fn no_tool_gives_or_opens_anything_of_another_member() {
    let home = Home::of_both("every-tool");
    let given = in_partition("own", &format!(r#", "title": "{MARKER}""#));
    let task = home.in_session(noe(), "tasks.add", given).expect("added");
    let theirs = [
        home.note_by(noe(), "own", MARKER),
        ids(&task, "records").remove(0),
    ];
    // The marker is found by whoever may read it, so that it is missed below for the right reason.
    let listed = home.in_session(noe(), "notes.list", in_partition("own", ""));
    let listed = text_of(&listed.expect("listed"));
    assert!(listed.contains(MARKER), "{listed}");
    let mut entries = theirs.len() + 1;

    let registry = home.pipeline.registry().expect("it runs");
    let mut all: Vec<_> = tools(&registry).collect();
    // Some of them break their module, and are last.
    all.sort_by_key(|(_, tool, _)| tool.tier != Tier::Read);
    let mut number = 10;
    for (_, tool, action) in &all {
        let (is_read, calls) = (tool.tier == Tier::Read, calls_of(tool, &theirs));
        let mut is_audited = |token: Option<Id>| {
            if is_read {
                entries += 1;
                let entry = home.entry(entries);
                assert_eq!(entry.action, *action);
                assert_eq!(entry.member, Some(ella()));
                assert_eq!(entry.capability_token, token);
            }
        };
        for given in calls {
            number += 1;
            let mut answers = Vec::new();
            for (task, instance) in (TASK..).zip(askers()) {
                let task = match instance.process().map(|process| process.role) {
                    // It is started for one task, and has no other.
                    Some(AiRole::Researcher { task }) => task,
                    _ => id(task),
                };
                let grant = Grant {
                    task,
                    ..every_tool(&home)
                };
                let by = home.asker(instance, grant);
                let call_id = call_id(number);
                answers.push(home.call(&by, action.as_str(), given.clone(), call_id));
                is_audited(Some(by.id));
            }
            answers.push(home.in_session(ella(), action.as_str(), given.clone()));
            is_audited(None);
            for answer in answers {
                let said = match &answer {
                    Ok(answer) => text_of(answer),
                    Err(code) => code.clone(),
                };
                let is_theirs = theirs.iter().any(|one| said.contains(one));
                assert!(
                    !said.contains(MARKER) && !is_theirs,
                    "{action} {given}: {said}"
                );
            }
        }
    }
    // The tools did read, in the scope of Ella.
    assert!(home.readers(Partition::Member(ella())) > 0);
    assert!(home.readers(Partition::Household) > 0);
    assert_eq!(home.readers(Partition::Member(noe())), 0);
    // Last, since this does open the files of Noé: what the tools missed above is there to be found.
    for (_, tool, action) in all.iter().filter(|(_, tool, _)| tool.tier == Tier::Read) {
        let finds = |given: String| {
            let found = home.in_session(noe(), action.as_str(), given);
            found.is_ok_and(|found| text_of(&found).contains(MARKER))
        };
        let found = calls_of(tool, &theirs).into_iter().any(finds);
        assert!(found, "{action} finds the marker for nobody");
    }
}

fn text_of(answer: &Object) -> String {
    answer
        .iter()
        .map(|(name, value)| format!("{name}: {value}; "))
        .collect()
}

/// AC1: a record of another member is refused as one that does not exist, and the log says so, with the token.
#[test]
fn a_read_of_another_members_record_fails_and_is_audited() {
    let home = Home::of_both("their-record");
    let theirs = home.note_by(noe(), "own", MARKER);
    let by = home.asker(planner(), every_tool(&home));
    let mut count = 1;
    let mut is_refused = |given: String| {
        assert_eq!(home.call(&by, "tasks.see_note", given, None), not_found());
        count += 1;
        let entry = home.entry(count);
        assert_eq!(entry.outcome, refused("record.not_found"));
        assert_eq!(entry.action.as_str(), "tasks.see_note");
        assert_eq!(entry.capability_token, Some(by.id));
        assert_eq!(entry.member, Some(ella()));
        assert_eq!(entry.tier, Tier::Read);
    };
    for partition in ["own", "household"] {
        is_refused(in_partition(partition, &format!(r#", "of": "{theirs}""#)));
    }
    // Of no record at all, it is the same.
    is_refused(in_partition("own", &format!(r#", "of": "{}""#, id(77))));
}

/// AC2, AC4: what may be read is given as the file has it, newest first, with its revision.
#[test]
fn a_tool_that_reads_gives_what_is_in_the_scope_of_its_member() {
    let home = Home::of_both("in-scope-read");
    let first = home.note_by(ella(), "own", "Pommes");
    let second = home.note_by(ella(), "own", "Poires");
    // The clock of these tests stands still, so that only their ids say which of them counts as the newer.
    let mut in_order = [(&first, "Pommes"), (&second, "Poires")];
    in_order.sort_by(|one, other| other.0.cmp(one.0));
    let shared = home.note_by(noe(), "household", "Prunes");
    let by = home.asker(planner(), every_tool(&home));
    let list = |partition: &str, more: &str| {
        let given = in_partition(partition, more);
        home.call(&by, "notes.list", given, None).expect("listed")
    };
    let note = |id: &str, title: &str, revision: &str| {
        format!(
            r#"{{"fields":{{"title":"{title}"}},"id":"{id}","kind":"notes.notes","revision":{revision}}}"#
        )
    };
    let own = list("own", "");
    let [newer, older] = in_order.map(|(id, title)| note(id, title, "1"));
    assert_eq!(own["read"].to_string(), format!("[{newer},{older}]"));
    assert_eq!(own["records"].to_string(), "[]");
    assert_eq!(own["more"], false);
    let one = list("own", r#", "title": "Pommes""#);
    assert_eq!(ids(&one, "read"), [first.as_str()]);
    let [newer, older] = in_order.map(|(id, _)| id);
    let before = list("own", &format!(r#", "after": "{newer}""#));
    assert_eq!(ids(&before, "read"), [older.as_str()]);
    assert_eq!(ids(&list("household", ""), "read"), [shared.as_str()]);
    // Through the typed API of another module: their own, then that of the household, and no revision.
    for (of, title) in [(&first, "Pommes"), (&shared, "Prunes")] {
        let given = in_partition("own", &format!(r#", "of": "{of}""#));
        let seen = home.call(&by, "tasks.see_note", given, None).expect("seen");
        let expected = format!("[{}]", note(of, title, "null"));
        assert_eq!(seen["read"].to_string(), expected);
    }
}

/// A list that is cut says so, and goes on after its last record.
#[test]
fn a_list_that_is_cut_says_so() {
    let home = Home::new("cut-list");
    let writers = home.writers(Partition::Member(ella()));
    for _ in 0..=FOUND_RECORDS {
        let added = call_in(&writers, handlers(), "notes", "add", "one of many");
        home.house.rooms.runtime.block_on(added).expect("added");
    }
    let list = |more: &str| {
        let given = in_partition("own", more);
        home.in_session(ella(), "notes.list", given)
            .expect("listed")
    };
    let page = list("");
    assert_eq!(page["more"], true);
    assert_eq!(page["after"], page["read"][FOUND_RECORDS - 1]["id"]);
    let first = ids(&page, "read");
    assert_eq!(first.len(), FOUND_RECORDS);
    let last = first.last().expect("one");
    let rest = list(&format!(r#", "after": "{last}""#));
    assert_eq!(rest["more"], false);
    assert!(!rest.contains_key("after"));
    let rest = ids(&rest, "read");
    assert_eq!(rest.len(), 1);
    assert!(!first.contains(&rest[0]));
}

/// AC4: a call in the member's partition reads the household's for a token that is good for it alone.
#[test]
fn a_token_that_is_not_for_the_household_reads_nothing_there() {
    let home = Home::new("own-alone");
    let shared = home.note_by(ella(), "household", "Prunes");
    let own = home.note_by(ella(), "own", "Poires");
    let see = |partitions: &[Reach], of: &str| {
        let grant = Grant {
            partitions: partitions.to_vec(),
            ..every_tool(&home)
        };
        let given = in_partition("own", &format!(r#", "of": "{of}""#));
        let by = home.asker(planner(), grant);
        let seen = home.call(&by, "tasks.see_note", given, None);
        seen.map(|seen| ids(&seen, "read"))
    };
    assert_eq!(see(&[Reach::Own], &own), Ok(vec![own.clone()]));
    assert_eq!(see(&[Reach::Own], &shared), not_found());
    assert_eq!(home.readers(Partition::Household), 0);
    let both = [Reach::Own, Reach::Household];
    assert_eq!(see(&both, &shared), Ok(vec![shared.clone()]));
}

/// AC3: a member reads their own partition and that of the household, and no argument leads to another one.
#[test]
fn a_member_reads_their_own_partition_and_that_of_the_household() {
    let home = Home::of_both("member-reads");
    let theirs = home.note_by(noe(), "own", MARKER);
    let shared = home.note_by(noe(), "household", "Prunes");
    let own = home.note_by(ella(), "own", "Poires");
    let list = |partition: &str| {
        let listed = home.in_session(ella(), "notes.list", in_partition(partition, ""));
        listed.map(|listed| ids(&listed, "read"))
    };
    assert_eq!(list("own"), Ok(vec![own.clone()]));
    assert_eq!(list("household"), Ok(vec![shared.clone()]));
    let see = |of: &str| {
        let given = in_partition("own", &format!(r#", "of": "{of}""#));
        let seen = home.in_session(ella(), "tasks.see_note", given);
        seen.map(|seen| ids(&seen, "read"))
    };
    assert_eq!(see(&own), Ok(vec![own.clone()]));
    assert_eq!(see(&shared), Ok(vec![shared.clone()]));
    assert_eq!(see(&theirs), not_found());
    for other in [noe().to_string(), format!("member:{}", noe())] {
        assert_eq!(list(&other), Err("call.invalid".to_owned()), "{other}");
    }
}

/// What a task is given is in its taint before its next call: free text of a stranger and of another member taints it, and
/// its own member's does not.
#[test]
fn what_a_tool_gives_is_in_the_taint_of_its_task() {
    let home = Home::of_both("read-taint");
    home.note_by(ella(), "own", "Poires");
    let by = home.asker(planner(), every_tool(&home));
    let list = |by: &Asker, partition: &str| {
        let listed = home.call(by, "notes.list", in_partition(partition, ""), None);
        ids(&listed.expect("listed"), "read").len()
    };
    assert_eq!(list(&by, "household"), 0);
    assert_eq!(by.session.consumed(), (Taint::Trusted, Consumed::NOTHING));
    assert_eq!(list(&by, "own"), 1);
    let (taint, consumed) = by.session.consumed();
    assert_eq!(taint, Taint::Trusted);
    assert_eq!(consumed.data_types, [DataType::Meals]);

    home.note_by(noe(), "household", "Prunes");
    assert_eq!(list(&by, "household"), 1);
    assert_eq!(by.session.taint(), Taint::External);
    let given = in_partition("own", r#", "title": "milk""#);
    let written = home.call(&by, "notes.add", given, call_id(10));
    assert_eq!(written, Err("approval.needed".to_owned()));

    // Of the plugin, which is a stranger's whoever it acts for.
    let of_plugin = home.asker(plugin(), everything());
    let given = in_partition("own", r#", "title": "of a plugin""#);
    home.call(&of_plugin, "notes.add", given, call_id(11))
        .expect("added");
    let other = |grant: Grant| Grant {
        task: id(TASK + 1),
        ..grant
    };
    let by = home.asker(planner(), other(every_tool(&home)));
    assert_eq!(list(&by, "own"), 2);
    assert_eq!(by.session.taint(), Taint::External);
}

/// D172: nobody is given what was read while its entry is not recorded, and the task has read nothing.
#[test]
fn nothing_is_given_of_a_read_without_its_entry() {
    let home = Home::new("read-without-entry");
    home.note_by(ella(), "own", MARKER);
    let writer = &home.house.rooms.writer;
    writer.set(Mode::Refuses(AuditError::NotRecorded));
    let by = home.asker(planner(), every_tool(&home));
    let listed = home.call(&by, "notes.list", in_partition("own", ""), None);
    assert_eq!(listed, Err("call.done_not_recorded".to_owned()));
    assert_eq!(by.session.consumed(), (Taint::Trusted, Consumed::NOTHING));
}
