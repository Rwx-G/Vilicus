//! Story 10.13: what a plugin stores is under the key of its owner, in a file of its own, for as long as that owner is
//! unlocked.

use std::sync::atomic::{AtomicU8, Ordering};

use vilicus_types::{PLUGIN_STATE_VALUE_MAX_BYTES, UNLOCK_WINDOW_DEFAULT, UtcMillis};

use super::*;
use crate::audit::Authentication;
use crate::audit::tests::instance_key;
use crate::household::tests::{Home, ends, rekeying};
use crate::record::tests_call::{ella, noe};

type Done = Result<StateReply, StateRefused>;

fn new_plugin(owner: Option<Id>) -> OwnedPlugin {
    static MADE: AtomicU8 = AtomicU8::new(0);
    let random = [MADE.fetch_add(1, Ordering::Relaxed); 10];
    OwnedPlugin {
        id: Id::new_v7(UtcMillis::UNIX_EPOCH, random).expect("an id"),
        owner,
    }
}

fn states(home: &Home) -> PluginStates {
    let tokens = home.core.access.tokens();
    tokens.suspended_are([]);
    PluginStates::new(home.household.clone(), tokens.clone())
}

fn name(text: &str) -> StateName {
    StateName::parse(text).expect("a name")
}

fn value(bytes: &[u8]) -> StateValue {
    StateValue::new(bytes.to_vec()).expect("in bounds")
}

fn put_of(named: &str, bytes: &[u8]) -> StateRequest {
    StateRequest::Put {
        name: name(named),
        value: value(bytes),
    }
}

/// What a plugin asks that was given nothing.
fn ask(home: &Home, states: &PluginStates, plugin: OwnedPlugin, asked: StateRequest) -> Done {
    let done = states.act(plugin, asked, Consumed::NOTHING);
    home.core.wait(done).map(|(reply, _)| reply)
}

fn get(home: &Home, states: &PluginStates, plugin: OwnedPlugin, named: &str) -> Done {
    ask(home, states, plugin, StateRequest::Get(name(named)))
}

fn put(home: &Home, states: &PluginStates, plugin: OwnedPlugin, named: &str, bytes: &[u8]) -> Done {
    ask(home, states, plugin, put_of(named, bytes))
}

fn found(bytes: &[u8]) -> Done {
    Ok(StateReply::Found(value(bytes)))
}

/// Whether the file of `plugin` opens with the key that `root` gives it.
fn opens(home: &Home, plugin: OwnedPlugin, root: &PluginStateRoot) -> bool {
    let store = Store::of(&home.core.data, plugin);
    let key = StateKeying(root.store_key(plugin.id, FIRST_GENERATION).expect("a key"));
    vilicus_storage::open::<Write>(&store.file, &key).is_ok()
}

/// What is on the disk for `plugin`, all its files one after the other.
fn on_disk(home: &Home, plugin: OwnedPlugin) -> Vec<u8> {
    let directory = directory_of(&home.core.data, plugin);
    let files = std::fs::read_dir(directory).expect("a directory");
    let paths = files.map(|file| file.expect("read").path());
    paths
        .flat_map(|path| std::fs::read(path).expect("read"))
        .collect()
}

fn holds(content: &[u8], text: &[u8]) -> bool {
    content.windows(text.len()).any(|part| part == text)
}

/// AC1: the store of a plugin of the household has a directory of its own and a key under the instance key, and is there
/// while every member is locked and after the Core started again.
#[test]
fn the_state_of_a_household_plugin_is_under_the_instance_key() {
    let home = Home::new("state-household");
    let plugin = new_plugin(None);
    let first = states(&home);
    let secret = b"a-cursor-of-a-remote-service";
    assert_eq!(
        put(&home, &first, plugin, "cursor", secret),
        Ok(StateReply::Stored)
    );
    assert_eq!(get(&home, &states(&home), plugin, "cursor"), found(secret));

    let content = on_disk(&home, plugin);
    assert!(!holds(&content, secret) && !holds(&content, b"cursor"));
    let instance = instance_key();
    assert!(opens(
        &home,
        plugin,
        &instance.plugin_state_root().expect("a root")
    ));
    assert!(!opens(
        &home,
        plugin,
        &home.dek.plugin_state_root().expect("a root")
    ));
    let stores = std::fs::read_dir(home.core.data.join(DIRECTORY)).expect("read");
    let names: Vec<_> = stores.map(|one| one.expect("read").file_name()).collect();
    assert_eq!(names, [format!("{}.home", plugin.id).as_str()]);
}

/// AC2: no other key opens the store of a plugin of a member.
#[test]
fn the_state_of_a_plugin_of_a_member_is_under_their_key_alone() {
    let home = Home::new("state-member");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let (plugin, states) = (new_plugin(Some(ella())), states(&home));
    let secret = b"what-ella-has-there";
    assert_eq!(
        put(&home, &states, plugin, "a", secret),
        Ok(StateReply::Stored)
    );
    assert!(!holds(&on_disk(&home, plugin), secret));

    assert!(opens(
        &home,
        plugin,
        &home.dek.plugin_state_root().expect("a root")
    ));
    let instance = instance_key();
    assert!(!opens(
        &home,
        plugin,
        &instance.plugin_state_root().expect("a root")
    ));
    let other = MemberDek::generate(noe(), 1).expect("a key");
    assert!(!opens(
        &home,
        plugin,
        &other.plugin_state_root().expect("a root")
    ));
    let same_member = MemberDek::generate(ella(), 1).expect("a key");
    assert!(!opens(
        &home,
        plugin,
        &same_member.plugin_state_root().expect("a root")
    ));
    // Nor the key of the store of another plugin of the same member.
    let store = Store::of(&home.core.data, plugin);
    let root = home.dek.plugin_state_root().expect("a root");
    let of_another = root.store_key(new_plugin(Some(ella())).id, FIRST_GENERATION);
    let of_another = StateKeying(of_another.expect("a key"));
    assert!(vilicus_storage::open::<Write>(&store.file, &of_another).is_err());
}

/// AC3: nothing is read, written or made while the owner is locked, whatever locked them.
#[test]
fn nothing_is_read_or_written_while_the_owner_is_locked() {
    let home = Home::new("state-locked");
    let (plugin, states) = (new_plugin(Some(ella())), states(&home));
    let refused = || {
        for asked in [
            StateRequest::Get(name("a")),
            StateRequest::Names,
            StateRequest::Delete(name("a")),
            put_of("a", b"2"),
        ] {
            let done = ask(&home, &states, plugin, asked.clone());
            assert_eq!(done, Err(StateRefused::OwnerLocked), "{asked:?}");
        }
    };
    refused();
    assert!(!directory_of(&home.core.data, plugin).exists());

    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    assert_eq!(
        put(&home, &states, plugin, "a", b"1"),
        Ok(StateReply::Stored)
    );
    assert!(home.lock(ella()));
    refused();

    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    assert_eq!(get(&home, &states, plugin, "a"), found(b"1"));
    // The time is over at that moment, before any turn of the main loop sees it.
    home.core.clocks.pass(UNLOCK_WINDOW_DEFAULT);
    refused();
    home.turn();
    refused();

    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    assert_eq!(get(&home, &states, plugin, "a"), found(b"1"));
}

/// A plugin of the household goes on while its members are locked, and that of a member with their window alone.
#[test]
fn the_window_of_one_member_opens_nothing_for_another() {
    let home = Home::new("state-other-member");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let (of_noe, states) = (new_plugin(Some(noe())), states(&home));
    let locked = Err(StateRefused::OwnerLocked);
    assert_eq!(put(&home, &states, of_noe, "a", b"1"), locked);
    assert!(home.lock(ella()));
    let of_household = new_plugin(None);
    assert_eq!(
        put(&home, &states, of_household, "a", b"1"),
        Ok(StateReply::Stored)
    );
}

/// Runs `meanwhile` while a request of `plugin` waits for its turn at the files, and returns what the request gave.
fn waiting(
    home: &Home,
    states: &PluginStates,
    plugin: OwnedPlugin,
    asked: StateRequest,
    meanwhile: impl FnOnce(),
) -> Done {
    let files = Arc::clone(&states.of(plugin).is_removed);
    let held = home.core.wait(Arc::clone(&files).lock_owned());
    let waits = {
        let states = states.clone();
        let asks = async move { states.act(plugin, asked, Consumed::NOTHING).await };
        home.rooms.runtime.spawn(asks)
    };
    // It has a reference to the lock once it waits for it, beside those of `files`, of `held` and of the table.
    let deadline = std::time::Instant::now() + MINUTE;
    while Arc::strong_count(&files) < 4 {
        assert!(std::time::Instant::now() < deadline, "it does not wait");
        std::thread::yield_now();
    }
    meanwhile();
    drop(held);
    let done = home.core.wait(waits).expect("it ended");
    done.map(|(reply, _)| reply)
}

/// AC3: what counts is whether the owner is locked as the file is opened, not as the request came.
#[test]
fn a_request_that_waited_while_its_owner_was_locked_is_refused() {
    let home = Home::new("state-waited");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let (plugin, states) = (new_plugin(Some(ella())), states(&home));
    assert_eq!(
        put(&home, &states, plugin, "a", b"1"),
        Ok(StateReply::Stored)
    );
    let get = StateRequest::Get(name("a"));
    let done = waiting(&home, &states, plugin, get, || assert!(home.lock(ella())));
    assert_eq!(done, Err(StateRefused::OwnerLocked));
}

/// Story 10.9: while the kill switch holds nothing is read or stored, whoever owns the plugin, and a request that waited as
/// it was triggered does nothing, also when it was lifted meanwhile.
#[test]
fn nothing_is_read_or_stored_once_the_kill_switch_was_triggered() {
    let home = Home::new("state-kill-switch");
    let (plugin, states) = (new_plugin(None), states(&home));
    let tokens = home.core.access.tokens();
    let switch = Id::new_v7(UtcMillis::UNIX_EPOCH, [200; 10]).expect("an id");
    let stored = put(&home, &states, plugin, "a", b"1");
    assert_eq!(stored, Ok(StateReply::Stored));

    let done = waiting(&home, &states, plugin, put_of("a", b"2"), || {
        tokens.stop_all(switch);
        assert!(tokens.lift(switch));
    });
    assert_eq!(done, Err(StateRefused::KillSwitch));
    assert_eq!(get(&home, &states, plugin, "a"), found(b"1"));

    tokens.stop_all(switch);
    for asked in [StateRequest::Names, put_of("a", b"3")] {
        let done = ask(&home, &states, plugin, asked);
        assert_eq!(done, Err(StateRefused::KillSwitch));
    }
    assert!(tokens.lift(switch));
    assert_eq!(get(&home, &states, plugin, "a"), found(b"1"));
}

#[test]
fn a_plugin_sees_nothing_of_the_store_of_another() {
    let home = Home::new("state-others");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let states = states(&home);
    let (one, other) = (new_plugin(Some(ella())), new_plugin(Some(ella())));
    assert_eq!(put(&home, &states, one, "a", b"1"), Ok(StateReply::Stored));
    assert_eq!(get(&home, &states, other, "a"), Ok(StateReply::Absent));
    let none = Ok(StateReply::Names(Vec::new()));
    assert_eq!(ask(&home, &states, other, StateRequest::Names), none);
    let delete = StateRequest::Delete(name("a"));
    assert_eq!(ask(&home, &states, other, delete), Ok(StateReply::Deleted));
    assert_eq!(
        put(&home, &states, other, "a", b"2"),
        Ok(StateReply::Stored)
    );
    assert_eq!(get(&home, &states, one, "a"), found(b"1"));
}

#[test]
fn a_value_is_replaced_and_deleted() {
    let home = Home::new("state-values");
    let (plugin, states) = (new_plugin(None), states(&home));
    for bytes in [&b"first-of-them"[..], b"second"] {
        assert_eq!(
            put(&home, &states, plugin, "b", bytes),
            Ok(StateReply::Stored)
        );
        assert_eq!(get(&home, &states, plugin, "b"), found(bytes));
    }
    assert_eq!(
        put(&home, &states, plugin, "a", b""),
        Ok(StateReply::Stored)
    );
    let names = Ok(StateReply::Names(vec![name("a"), name("b")]));
    assert_eq!(ask(&home, &states, plugin, StateRequest::Names), names);
    for _ in 0..2 {
        let delete = StateRequest::Delete(name("b"));
        assert_eq!(ask(&home, &states, plugin, delete), Ok(StateReply::Deleted));
        assert_eq!(get(&home, &states, plugin, "b"), Ok(StateReply::Absent));
    }
    assert_eq!(get(&home, &states, plugin, "a"), found(b""));
}

/// Lets a minute pass, so that no limit on the rate is met.
fn a_minute_later(home: &Home) {
    home.core.clocks.pass(MINUTE);
}

#[test]
fn a_store_that_is_full_takes_no_other_value() {
    let home = Home::new("state-count");
    let (plugin, states) = (new_plugin(None), states(&home));
    for index in 0..PLUGIN_STATE_MAX_ENTRIES {
        if index % 100 == 0 {
            a_minute_later(&home);
        }
        let named = format!("n{index}");
        assert_eq!(
            put(&home, &states, plugin, &named, b"1"),
            Ok(StateReply::Stored)
        );
    }
    a_minute_later(&home);
    assert_eq!(
        put(&home, &states, plugin, "one-more", b"1"),
        Err(StateRefused::Full)
    );
    assert_eq!(
        get(&home, &states, plugin, "one-more"),
        Ok(StateReply::Absent)
    );
    // One that is there can be replaced, and one that goes makes room.
    assert_eq!(
        put(&home, &states, plugin, "n0", b"2"),
        Ok(StateReply::Stored)
    );
    let delete = StateRequest::Delete(name("n0"));
    assert_eq!(ask(&home, &states, plugin, delete), Ok(StateReply::Deleted));
    assert_eq!(
        put(&home, &states, plugin, "one-more", b"1"),
        Ok(StateReply::Stored)
    );
}

#[test]
fn a_store_holds_so_many_bytes_with_its_names() {
    let home = Home::new("state-bytes");
    let (plugin, states) = (new_plugin(None), states(&home));
    let longest = vec![7; PLUGIN_STATE_VALUE_MAX_BYTES];
    let whole = PLUGIN_STATE_MAX_BYTES / (PLUGIN_STATE_VALUE_MAX_BYTES + 2);
    for index in 0..whole {
        let named = format!("{index:02}");
        assert_eq!(
            put(&home, &states, plugin, &named, &longest),
            Ok(StateReply::Stored)
        );
    }
    let left = PLUGIN_STATE_MAX_BYTES - whole * (PLUGIN_STATE_VALUE_MAX_BYTES + 2);
    let just = vec![7; left - "last".len()];
    let too_long = vec![7; just.len() + 1];
    assert_eq!(
        put(&home, &states, plugin, "last", &too_long),
        Err(StateRefused::Full)
    );
    assert_eq!(
        put(&home, &states, plugin, "last", &just),
        Ok(StateReply::Stored)
    );
    assert_eq!(
        put(&home, &states, plugin, "last", &too_long),
        Err(StateRefused::Full)
    );
    assert_eq!(get(&home, &states, plugin, "last"), found(&just));
}

#[test]
fn a_plugin_asks_so_often_in_a_minute() {
    let home = Home::new("state-rate");
    let (plugin, states) = (new_plugin(None), states(&home));
    for _ in 0..PLUGIN_STATE_REQUESTS_PER_MINUTE {
        assert_eq!(get(&home, &states, plugin, "a"), Ok(StateReply::Absent));
    }
    assert_eq!(
        get(&home, &states, plugin, "a"),
        Err(StateRefused::TooOften)
    );
    // Each plugin has its own count.
    assert_eq!(
        get(&home, &states, new_plugin(None), "a"),
        Ok(StateReply::Absent)
    );
    home.core.clocks.pass(MINUTE - Duration::from_millis(1));
    assert_eq!(
        get(&home, &states, plugin, "a"),
        Err(StateRefused::TooOften)
    );
    // No wall clock that is moved gives it more.
    home.core.clocks.move_wall(3_600_000);
    assert_eq!(
        get(&home, &states, plugin, "a"),
        Err(StateRefused::TooOften)
    );
    home.core.clocks.pass(Duration::from_millis(1));
    assert_eq!(get(&home, &states, plugin, "a"), Ok(StateReply::Absent));
}

/// The store goes with its plugin, whether or not the owner is unlocked, and no request makes it anew.
#[test]
fn a_plugin_that_is_removed_leaves_no_store() {
    let home = Home::new("state-removed");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let states = states(&home);
    let (plugin, other) = (new_plugin(Some(ella())), new_plugin(Some(ella())));
    // The same plugin, of another owner.
    let shared = OwnedPlugin {
        owner: None,
        ..plugin
    };
    for one in [plugin, other, shared] {
        assert_eq!(put(&home, &states, one, "a", b"1"), Ok(StateReply::Stored));
    }
    assert!(home.lock(ella()));
    let directory = directory_of(&home.core.data, plugin);
    assert!(directory.exists());
    for _ in 0..2 {
        home.core.wait(states.remove(plugin)).expect("removed");
        assert!(!directory.exists());
    }
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    assert_eq!(
        put(&home, &states, plugin, "a", b"1"),
        Err(StateRefused::Removed)
    );
    assert!(!directory.exists());
    assert_eq!(get(&home, &states, other, "a"), found(b"1"));
    assert_eq!(get(&home, &states, shared, "a"), found(b"1"));
    // One that never stored anything.
    home.core
        .wait(states.remove(new_plugin(None)))
        .expect("removed");
}

/// A value has the origin of what its plugin had been given, and gives it back to whoever reads it.
#[test]
fn what_is_read_back_has_the_origin_it_was_stored_with() {
    let home = Home::new("state-origin");
    let (plugin, states) = (new_plugin(None), states(&home));
    let consumed = |data_types: &[DataType], taint| Consumed {
        data_types: data_types.to_vec(),
        taint,
    };
    let act = |asked, given: &Consumed| {
        let done = home.core.wait(states.act(plugin, asked, given.clone()));
        done.expect("done").1
    };
    let mail = consumed(&[DataType::MailRaw], EffectiveTaint::External);
    let meals = consumed(&[DataType::Meals], EffectiveTaint::Trusted);
    assert_eq!(act(put_of("mail", b"1"), &mail), Consumed::NOTHING);
    assert_eq!(act(put_of("meals", b"1"), &meals), Consumed::NOTHING);
    assert_eq!(
        act(put_of("nothing", b"1"), &Consumed::NOTHING),
        Consumed::NOTHING
    );
    let get = |named| act(StateRequest::Get(name(named)), &Consumed::NOTHING);
    assert_eq!(get("mail"), mail);
    assert_eq!(get("meals"), meals);
    assert_eq!(get("nothing"), Consumed::NOTHING);
    assert_eq!(get("absent"), Consumed::NOTHING);
    // The plugin chose the names, too.
    let all = act(StateRequest::Names, &Consumed::NOTHING);
    assert_eq!(all.taint, EffectiveTaint::External);
    assert_eq!(all.data_types, [DataType::MailRaw, DataType::Meals]);
    // What another member wrote is not stored as trusted, and another value has another origin.
    act(
        put_of("mail", b"2"),
        &consumed(&[DataType::Budget], EffectiveTaint::Member),
    );
    assert_eq!(
        get("mail"),
        consumed(&[DataType::Budget], EffectiveTaint::External)
    );
}

/// A crash right after the file was made leaves it without its table: the next request makes it.
#[test]
fn a_store_that_a_crash_left_without_its_table_is_finished() {
    let home = Home::new("state-crash");
    let (plugin, states) = (new_plugin(None), states(&home));
    let root = home.household.plugin_state_root(None).expect("a root");
    let store = Store::of(&home.core.data, plugin);
    make_directory(store.file.directory()).expect("made");
    let key = StateKeying(root.store_key(plugin.id, FIRST_GENERATION).expect("a key"));
    let made = vilicus_storage::create(&store.file, &key, key.epoch()).expect("made");
    made.close().expect("closed");
    assert_eq!(get(&home, &states, plugin, "a"), Ok(StateReply::Absent));
    assert_eq!(
        put(&home, &states, plugin, "a", b"1"),
        Ok(StateReply::Stored)
    );
}

/// A file that was taken away, or that another one took the place of, is no store that is empty.
#[test]
fn a_store_that_is_not_the_one_of_the_plugin_is_refused() {
    let home = Home::new("state-damaged");
    let states = states(&home);
    let (plugin, other) = (new_plugin(None), new_plugin(None));
    for one in [plugin, other] {
        assert_eq!(put(&home, &states, one, "a", b"1"), Ok(StateReply::Stored));
    }
    let path = |of| Store::of(&home.core.data, of).file.path();
    std::fs::copy(path(other), path(plugin)).expect("copied");
    for asked in [StateRequest::Get(name("a")), put_of("a", b"2")] {
        let done = ask(&home, &states, plugin, asked);
        assert_eq!(done, Err(StateRefused::Unavailable));
    }
    std::fs::remove_file(path(plugin)).expect("removed");
    for asked in [StateRequest::Get(name("a")), put_of("a", b"2")] {
        let done = ask(&home, &states, plugin, asked);
        assert_eq!(done, Err(StateRefused::Unavailable));
    }
}

/// A store that another version of the root opens is refused, and not with its own generation of another key.
#[test]
fn a_store_of_another_key_epoch_is_refused() {
    let home = Home::new("state-epoch");
    let plugin = new_plugin(Some(ella()));
    let store = Store::of(&home.core.data, plugin);
    let first = home.dek.plugin_state_root().expect("a root");
    let stored = store.act(&first, put_of("a", b"1"), &Consumed::NOTHING);
    assert_eq!(stored.map(|(reply, _)| reply), Ok(StateReply::Stored));
    let later = MemberDek::generate(ella(), 2).expect("a key");
    let later = later.plugin_state_root().expect("a root");
    let refused = store.tried(&later, StateRequest::Names, &Consumed::NOTHING);
    assert!(matches!(
        refused,
        Err(Failed::Key(KeyError::OtherEpoch { .. }))
    ));
    let of_household = home.household.plugin_state_root(None).expect("a root");
    let refused = store.tried(&of_household, StateRequest::Names, &Consumed::NOTHING);
    assert!(matches!(
        refused,
        Err(Failed::Key(KeyError::OtherPartition { .. }))
    ));
}

#[test]
fn the_frozen_hash_is_that_of_the_schema() {
    for migration in MIGRATIONS {
        assert_eq!(
            vilicus_crypto::sha256(migration.sql.as_bytes()),
            migration.sha256
        );
    }
}

/// The data types and the taint of what `plugin` stored as "token", and its value, if it can be read.
fn token_of(home: &Home, plugin: OwnedPlugin) -> Result<(StateReply, Consumed), StateRefused> {
    let states = states(home);
    let asked = StateRequest::Get(name("token"));
    home.core.wait(states.act(plugin, asked, Consumed::NOTHING))
}

/// A plugin of Ella, who is unlocked, with a value that came from her mail.
fn with_token(home: &Home) -> (OwnedPlugin, (StateReply, Consumed)) {
    let plugin = new_plugin(Some(ella()));
    let came_from = Consumed {
        data_types: vec![DataType::MailRaw],
        taint: EffectiveTaint::External,
    };
    let states = states(home);
    let stored = states.act(plugin, put_of("token", b"of a service"), came_from.clone());
    home.core.wait(stored).expect("stored");
    let value = StateReply::Found(value(b"of a service"));
    (plugin, (value, came_from))
}

/// D111 and D207: whoever gets another DEK has the state of each of their plugins with it, with what it came from, and
/// the key that is given up opens nothing that is left. The plugins of others are not touched.
#[test]
fn the_state_takes_the_next_key_of_its_owner() {
    let home = Home::new("state-rekeyed");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let ((one, kept), (other, _)) = (with_token(&home), with_token(&home));
    let of_household = new_plugin(None);
    put(&home, &states(&home), of_household, "a", b"1").expect("stored");

    let (rekeying, next) = rekeying(&home);
    assert_eq!(token_of(&home, one), Err(StateRefused::OwnerLocked));
    ends(&home, rekeying, &next);
    let (former, next) = (&home.dek, &next);
    let former = former.plugin_state_root().expect("a root");
    let next = next.plugin_state_root().expect("a root");
    for plugin in [one, other] {
        assert_eq!(token_of(&home, plugin), Ok(kept.clone()));
        assert!(opens(&home, plugin, &next) && !opens(&home, plugin, &former));
        only_the_store_is_left(&home, plugin);
    }
    assert_eq!(get(&home, &states(&home), of_household, "a"), found(b"1"));
    put(&home, &states(&home), one, "b", b"2").expect("stored");
}

/// Nothing but the store itself and its sidecar: a copy would be under the former key, or wait for an unlock.
fn only_the_store_is_left(home: &Home, plugin: OwnedPlugin) {
    let store = Store::of(&home.core.data, plugin).file;
    let directory = std::fs::read_dir(store.directory()).expect("read");
    let mut left: Vec<_> = directory.map(|one| one.expect("read").path()).collect();
    left.retain(|path| {
        // Both are empty once the store is closed.
        let is_empty = std::fs::metadata(path).is_ok_and(|one| one.is_file() && one.len() == 0);
        ![store.path(), store.epoch_path()].contains(path) && !is_empty
    });
    assert_eq!(left, Vec::<PathBuf>::new());
}

/// A Core that ends with the copies made leaves them to the next unlock, which has the one key that `wrappers.db` has: the
/// former one before it was written, and the next one after that.
#[test]
fn the_state_outlives_a_crash_as_the_keys_change() {
    for is_written in [false, true] {
        let home = Home::new(&format!("state-crash-{is_written}"));
        home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
        let (plugin, kept) = with_token(&home);
        home.household.leave_copies_for_tests();
        let (mut rekeying, next) = rekeying(&home);
        let copied = rekeying.copy(Arc::clone(&home.dek), Arc::clone(&next));
        home.core.wait(copied).expect("copied");
        home.core.wait(rekeying.are_copied()).expect("whole");
        home.core.wait(rekeying.settle(is_written, 2));
        let store = Store::of(&home.core.data, plugin).file;
        let copies = store.directory().join(format!("{}.rekeyed", ella()));
        assert!(copies.exists());

        let (has, other) = if is_written {
            (&next, &home.dek)
        } else {
            (&home.dek, &next)
        };
        home.unlock(has, UNLOCK_WINDOW_DEFAULT);
        assert_eq!(token_of(&home, plugin), Ok(kept), "{is_written}");
        let other = other.plugin_state_root().expect("a root");
        assert!(!opens(&home, plugin, &other));
        only_the_store_is_left(&home, plugin);
    }
}

/// N3 of the review: where an unlock could not put a copy in place, before or between its two parts, it is all there is of
/// the store. The next change of the keys leaves it, and is refused until the copy takes its place.
#[test]
fn a_copy_that_waits_is_kept_from_the_next_change() {
    for is_half_done in [false, true] {
        let home = Home::new(&format!("state-waits-{is_half_done}"));
        home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
        let (plugin, kept) = with_token(&home);
        home.household.leave_copies_for_tests();
        let (mut change, next) = rekeying(&home);
        let copied = change.copy(Arc::clone(&home.dek), Arc::clone(&next));
        home.core.wait(copied).expect("copied");
        home.core.wait(change.settle(true, 2));

        let store = Store::of(&home.core.data, plugin).file;
        let in_the_way = if is_half_done {
            store.epoch_path()
        } else {
            store.wal_path()
        };
        let _ = std::fs::remove_file(&in_the_way);
        std::fs::create_dir(&in_the_way).expect("made");
        home.unlock(&next, UNLOCK_WINDOW_DEFAULT);
        token_of(&home, plugin).expect_err("it waits");

        let (mut change, _) = rekeying(&home);
        let third = Arc::new(MemberDek::generate(ella(), 3).expect("a key"));
        let copied = change.copy(Arc::clone(&next), third);
        home.core.wait(copied).expect_err("one waits");
        home.core.wait(change.settle(false, 2));
        let copies = RekeyedCopies::of(store.directory(), ella());
        assert!(copies.is_begun().expect("read"), "{is_half_done}");

        std::fs::remove_dir(&in_the_way).expect("removed");
        home.unlock(&next, UNLOCK_WINDOW_DEFAULT);
        assert_eq!(token_of(&home, plugin), Ok(kept), "{is_half_done}");
        only_the_store_is_left(&home, plugin);
    }
}

/// The key is given up only while every store has its copy and is as it was, and there is room for all of them.
#[test]
fn a_store_without_its_copy_keeps_the_key() {
    let home = Home::new("state-lacking");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let (plugin, kept) = with_token(&home);
    home.lock(ella());
    let modules = RekeyedCopies::of(&home.core.data, ella());
    home.household
        .has_free_for_tests(modules.room().expect("read"));
    let has_room = home.household.has_room_to_rekey(ella());
    assert!(!home.core.wait(has_room).expect("read"));

    for is_new in [true, false] {
        home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
        let (mut rekeying, next) = rekeying(&home);
        let copied = rekeying.copy(Arc::clone(&home.dek), next);
        home.core.wait(copied).expect("copied");
        home.core.wait(rekeying.are_copied()).expect("whole");
        let store = Store::of(&home.core.data, plugin).file;
        let other = directory_of(&home.core.data, new_plugin(Some(ella())));
        if is_new {
            std::fs::create_dir(&other).expect("made");
        } else {
            let copies = store.directory().join(format!("{}.rekeyed", ella()));
            std::fs::remove_file(copies.join(store.file_name())).expect("removed");
        }
        home.core
            .wait(rekeying.are_copied())
            .expect_err("not every one");
        home.core.wait(rekeying.settle(false, 1));
        if is_new {
            std::fs::remove_dir(&other).expect("removed");
        }
        home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
        assert_eq!(token_of(&home, plugin), Ok(kept.clone()));
        home.lock(ella());
    }
}

/// A request that has the key still as its owner was locked may write the store after its copy was made.
#[test]
fn a_request_that_runs_at_the_lock_keeps_the_key() {
    let home = Home::new("state-running");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let lent = home.household.plugin_state_root(Some(ella()));
    let asked = home.household.asked(ella());
    let begun = home.household.begin_to_rekey(ella(), asked);
    let (closing, _rekeying) = begun.expect("unlocked");
    let closed = home.household.finish_locking(closing, Authentication::Lock);
    assert!(!home.core.wait(closed));
    drop(lent.expect("unlocked"));
}

/// A job that outlived the lock of an earlier window may write the store after its copy was made: the window of now does
/// not know of it, and the key stays.
#[test]
fn a_job_of_an_earlier_window_keeps_the_key() {
    let home = Home::new("state-earlier");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let (plugin, kept) = with_token(&home);
    let files = Arc::clone(&states(&home).of(plugin).is_removed);
    let job = home.core.wait(files.lock_owned());
    assert!(home.lock(ella()));
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let (mut rekeying, next) = rekeying(&home);
    let copied = rekeying.copy(Arc::clone(&home.dek), next);
    home.core.wait(copied).expect_err("in use");
    let store = Store::of(&home.core.data, plugin).file;
    let copies = RekeyedCopies::of(store.directory(), ella());
    assert!(!copies.is_begun().expect("read"));
    home.core.wait(rekeying.settle(false, 1));
    drop(job);
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    assert_eq!(token_of(&home, plugin), Ok(kept));
}

/// A plugin that is removed while its owner gets other keys waits for the exchange, and its store does not come back.
#[test]
fn a_plugin_that_is_removed_as_the_key_changes_leaves_no_store() {
    let home = Home::new("state-removed-beside");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let (plugin, _) = with_token(&home);
    let (mut rekeying, next) = rekeying(&home);
    let copied = rekeying.copy(Arc::clone(&home.dek), Arc::clone(&next));
    home.core.wait(copied).expect("copied");
    let removes = {
        let states = states(&home);
        home.rooms
            .runtime
            .spawn(async move { states.remove(plugin).await })
    };
    let files = Arc::clone(&states(&home).of(plugin).is_removed);
    // Those of `files`, of the table, of the change and of the removal that waits.
    let deadline = std::time::Instant::now() + MINUTE;
    while Arc::strong_count(&files) < 4 {
        assert!(std::time::Instant::now() < deadline, "it does not wait");
        std::thread::yield_now();
    }
    let directory = directory_of(&home.core.data, plugin);
    assert!(directory.exists());
    home.core.wait(rekeying.settle(true, 2));
    home.core.wait(removes).expect("it ended").expect("removed");
    assert!(!directory.exists());
    home.unlock(&next, UNLOCK_WINDOW_DEFAULT);
    assert!(!directory.exists());
}

/// The same between a crash and the unlock that would put the copy in place.
#[test]
fn a_plugin_that_is_removed_after_a_crash_leaves_no_copy() {
    let home = Home::new("state-removed-crash");
    home.unlock(&home.dek, UNLOCK_WINDOW_DEFAULT);
    let ((plugin, _), (other, kept)) = (with_token(&home), with_token(&home));
    home.household.leave_copies_for_tests();
    let (mut rekeying, next) = rekeying(&home);
    let copied = rekeying.copy(Arc::clone(&home.dek), Arc::clone(&next));
    home.core.wait(copied).expect("copied");
    home.core.wait(rekeying.settle(true, 2));
    home.core
        .wait(states(&home).remove(plugin))
        .expect("removed");
    home.unlock(&next, UNLOCK_WINDOW_DEFAULT);
    assert!(!directory_of(&home.core.data, plugin).exists());
    assert_eq!(token_of(&home, plugin), Err(StateRefused::Removed));
    assert_eq!(token_of(&home, other), Ok(kept));
}
