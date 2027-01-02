//! What the testbed's tests name of the storage layer, which no crate but the Core may depend on
//! (AD-3, D140): the files they create and bring up, the identity of a call's journal and outbox
//! rows, the states those rows stand in, and the key text of their test files. Compiled with the
//! `testing` feature, which ci/check_packaging.py refuses in a release artefact (D102), and in the
//! Core's own test builds.
//!
//! It opens no file: the testbed's tests reach a module file's handles through the Core's own
//! paths, a partition's bring-up ([`bring_up`](crate::startup::bring_up)), as the gates that run
//! against it need.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use vilicus_crypto::{
    FoundedHousehold, HouseholdKey, MemberDek, MemberKeyPairs, PartitionRoot, SecretText,
};
use vilicus_proto::admin::{AdminReply, AdminRequest, MemberToSuspend};
use vilicus_proto::client::NewMember;
use vilicus_types::{
    ClientFacingError, ErrorCode, Id, ModuleName, TimeZoneName, UNLOCK_WINDOW_DEFAULT,
};

use crate::alert::queue::{self, QueuedAlert};
use crate::audit::ParameterHashes;
use crate::clock::HostClocks;
use crate::core_db::{self, BesideNewCoreDb, CorePaths};
use crate::deadlines::UnlockWindowLength;
use crate::execution::ScopeFile;
use crate::keys::{HeldFileKey, KeyError, create_file};
use crate::passkeys::access::Access;
use crate::push::{Sent, Transport};
use crate::sockets::admin::AdminService;

pub use vilicus_storage::{
    CORE_SCHEMA_VERSION, CallKey, DeliveryState, EffectState, Error as StorageError, FileKeying,
    KEY_TEXT_LEN, KeyEpoch, MigrationTrack, ModuleFile, OutboxState, Partition, SqlValue,
};
use vilicus_storage::{PrivateDestinationRow, PushDestinationRow};

/// A push server that takes all it is sent, unless it is away, and keeps it: what a phone would show.
#[derive(Clone, Default)]
pub struct PushServer(Arc<Mutex<Vec<Pushed>>>, Arc<AtomicBool>);

/// A notification, and the topic it came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pushed {
    /// The topic.
    pub topic: String,
    /// The whole text.
    pub text: String,
}

impl PushServer {
    /// Whether it is away from now on, and takes nothing.
    pub fn set_away(&self, is_away: bool) {
        self.1.store(is_away, Ordering::Relaxed);
    }

    /// What came, the first one first.
    pub fn pushed(&self) -> Vec<Pushed> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Transport for PushServer {
    async fn allow(&self, _: &[PushDestinationRow], _: &[PrivateDestinationRow]) -> bool {
        true
    }

    async fn send(&self, destination: &PushDestinationRow, body: &str) -> Sent {
        if self.1.load(Ordering::Relaxed) {
            return Sent::Refused;
        }
        let pushed = Pushed {
            topic: destination.topic.clone(),
            text: body.to_owned(),
        };
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(pushed);
        Sent::Taken
    }
}

/// What root does at the host of a Core that a test runs, without the administration socket.
pub struct Host {
    service: AdminService,
    access: Access,
    phone: PushServer,
}

impl Host {
    pub(crate) fn new(service: AdminService, access: Access, phone: PushServer) -> Self {
        Self {
            service,
            access,
            phone,
        }
    }

    /// What the phone of the administrator shows.
    pub fn phone(&self) -> &PushServer {
        &self.phone
    }

    /// The logins, sessions and step-ups of this Core.
    pub fn access(&self) -> &Access {
        &self.access
    }

    /// Has the Core do `request` as it would for the host's CLI, with its entry in the audit log.
    pub async fn ask(&self, request: AdminRequest) -> Result<AdminReply, ErrorCode> {
        let answered = self.service.answer_to(request, None).await;
        answered.map_err(|refused| refused.code())
    }

    /// Has the Core look at `code`, which root types at `vilicus admin recover`.
    ///
    /// # Panics
    ///
    /// Without room in the key memory.
    pub async fn recover(&self, code: &str) -> Result<AdminReply, ErrorCode> {
        self.ask_with(AdminRequest::Recover, code).await
    }

    /// Has the Core look at `code`, which root types at `vilicus member enroll-first` for `new`.
    ///
    /// # Panics
    ///
    /// Without room in the key memory.
    pub async fn enroll_first(&self, new: NewMember, code: &str) -> Result<AdminReply, ErrorCode> {
        self.ask_with(AdminRequest::EnrollFirst(new), code).await
    }

    /// Has the Core look at `passphrase`, which `member` types at `vilicus device pair`.
    ///
    /// # Panics
    ///
    /// Without room in the key memory.
    pub async fn begin_pairing(
        &self,
        member: Id,
        passphrase: &str,
    ) -> Result<AdminReply, ErrorCode> {
        self.ask_with(AdminRequest::BeginPairing { member }, passphrase)
            .await
    }

    /// Has the Core look at `passphrase`, which `member` types at `vilicus member reenroll`.
    ///
    /// # Panics
    ///
    /// Without room in the key memory.
    pub async fn begin_reenrollment(
        &self,
        member: Id,
        passphrase: &str,
    ) -> Result<AdminReply, ErrorCode> {
        self.ask_with(AdminRequest::BeginReenrollment { member }, passphrase)
            .await
    }

    /// Has the member who was enrolled first suspend themselves with `passphrase`, which root types at `vilicus member suspend`.
    ///
    /// # Panics
    ///
    /// Without a member, or without room in the key memory.
    pub async fn suspend_first_member(&self, passphrase: &str) -> Result<AdminReply, ErrorCode> {
        let AdminReply::Members(members) = self.ask(AdminRequest::Members).await? else {
            panic!("no list of the members");
        };
        let first = members.first().expect("a member");
        let asked = MemberToSuspend {
            member: first.id,
            by: first.id,
            leaves_nobody: true,
        };
        self.ask_with(AdminRequest::SuspendMember(asked), passphrase)
            .await
    }

    /// Has the Core look at `passphrase`, which the adult `by` types at `vilicus member add` for `new`.
    ///
    /// # Panics
    ///
    /// Without room in the key memory.
    pub async fn add_adult(
        &self,
        by: Id,
        new: NewMember,
        passphrase: &str,
    ) -> Result<AdminReply, ErrorCode> {
        let request = AdminRequest::AddAdult { by, new };
        self.ask_with(request, passphrase).await
    }

    async fn ask_with(&self, request: AdminRequest, code: &str) -> Result<AdminReply, ErrorCode> {
        let mut incoming = SecretText::incoming(code.len()).expect("room for a secret");
        incoming.space().copy_from_slice(code.as_bytes());
        incoming.advance(code.len());
        let typed = incoming.finish().expect("a text");
        let answered = self.service.answer_to(request, Some(typed));
        answered.await.map_err(|refused| refused.code())
    }
}

/// Creates `file`, a new module file whose Core track is at the Core's version and whose module
/// track has run nothing, keyed with `key` at `epoch`, and closes it: what a partition's bring-up
/// then migrates to its module's versions.
pub fn create_module_file(
    file: &ModuleFile,
    key: &dyn FileKeying,
    epoch: KeyEpoch,
) -> Result<(), StorageError> {
    vilicus_storage::create(file, key, epoch)?.close()
}

/// Creates `module`'s file of `member`'s partition in `directory`, keyed as the product keys it, by a
/// file key of a new DEK, and returns it with that key, held in the locked pool.
pub fn create_keyed_file(
    directory: &Path,
    module: ModuleName,
    member: Id,
) -> Result<ScopeFile, KeyError> {
    let dek = MemberDek::generate(member, 1)?;
    let key = dek.file_key(&module, 0)?;
    let file = ModuleFile::new(directory, module, Partition::Member(member));
    create_file(&file, &key)?.close()?;
    let key = Arc::new(HeldFileKey::for_file(key, &file)?);
    Ok(ScopeFile { file, key })
}

/// The household key, as an unlock has it from what is stored.
pub(crate) fn key_of(
    founded: &FoundedHousehold,
    key_pairs: &MemberKeyPairs,
    dek: &MemberDek,
) -> HouseholdKey {
    let opened = key_pairs.member_key();
    let opened = opened.open_household_key(&founded.wrapped, &founded.permanent_mac);
    let confirmed = opened
        .expect("opened")
        .confirm_commitment(dek, &founded.commitment);
    confirmed.expect("confirmed")
}

/// Unlocks `member`, alone in a household that is founded here, as an unlock of the product does once it has the keys, and
/// returns once their files serve. Files that an earlier run left have keys that nobody has any more, and are removed.
pub(crate) async fn unlock_anew(access: &Access, member: Id) {
    let household = access.household();
    let data = household.data().expect("the directory is known");
    let execution = household.execution().expect("the Core runs");
    let modules = execution.handlers().registry().modules().iter();
    let names: Vec<String> = modules
        .flat_map(|module| {
            let name = ModuleName::from_static(module.name);
            [Partition::Household, Partition::Member(member)]
                .map(|partition| ModuleFile::new(data, name.clone(), partition).file_name())
        })
        .collect();
    // With each go its epoch and its copies, beside which no other is made under its name.
    for left in std::fs::read_dir(data).expect("read") {
        let left = left.expect("read");
        let is_of = |name: &String| left.file_name().to_string_lossy().starts_with(name);
        if names.iter().any(is_of) {
            std::fs::remove_file(left.path()).expect("removed");
        }
    }
    let now = household.stamper().now();
    let dek = Arc::new(MemberDek::generate(member, 1).expect("a key"));
    let key_pairs = MemberKeyPairs::generate(member).expect("keys");
    let founded = FoundedHousehold::create(1, &key_pairs, &dek, now).expect("founded");
    let key = key_of(&founded, &key_pairs, &dek);
    let length = UnlockWindowLength::new(UNLOCK_WINDOW_DEFAULT).expect("in bounds");
    let asked = household.asked(member);
    let openings = household
        .unlock(dek, Some(Arc::new(key)), length, asked)
        .await;
    let openings = openings.expect("unlocked").expect("locked before");
    assert!(household.open(openings).await, "the files serve");
}

/// Where a Core run by a test finds its instance key and its `core.db`: in `directory`.
pub fn core_paths(directory: &Path) -> CorePaths {
    CorePaths {
        instance_key: directory.join("instance-key"),
        data: directory.to_owned(),
    }
}

/// What stands for parameters in the entries of a Core that has no instance key.
pub fn unkeyed_parameter_hashes() -> ParameterHashes {
    ParameterHashes::unkeyed()
}

/// Creates the instance key and the `core.db` of [`core_paths`], in a process of its own.
pub fn create_core_db(directory: &Path) {
    vilicus_crypto::harden_process().expect("hardened");
    vilicus_crypto::lock_key_memory().expect("a pool");
    let paths = core_paths(directory);
    std::fs::write(&paths.instance_key, [0x42; 32]).expect("written");
    let zone = TimeZoneName::parse("UTC").expect("a name");
    let beside = BesideNewCoreDb::NewWrappers;
    core_db::create(&paths, &zone, beside, &HostClocks::default()).expect("created");
}

/// What is in the `core.db` of a Core that runs or ended.
pub struct InCoreDb {
    /// The alerts that are queued.
    pub alerts: Vec<QueuedAlert>,
    /// The accumulated uptime.
    pub uptime: Duration,
    /// How many audit entries wait in the spool.
    pub spooled: u64,
}

/// What is in the `core.db` of [`core_paths`], read in a process of its own.
pub fn read_core_db(directory: &Path) -> InCoreDb {
    vilicus_crypto::harden_process().expect("hardened");
    vilicus_crypto::lock_key_memory().expect("a pool");
    let mut store = core_db::store_of(&core_paths(directory));
    let left = store.transaction(|tables| {
        let uptime = Duration::from_millis(tables.clock()?.uptime);
        let spool = tables.audit_spool()?;
        Ok::<_, StorageError>(InCoreDb {
            alerts: queue::all(tables)?,
            uptime,
            spooled: spool.map_or(0, |row| row.next - row.first),
        })
    });
    left.expect("read")
}

/// A fixed SQLCipher key text that keys the test files of the Core and the testbed as the text
/// the Core lends from a file key does: test code only, the product's `FileKeying` being the
/// Core's file keys, whose text `vilicus-crypto` writes in its locked pool (D154).
pub struct TestKeyText(pub [u8; KEY_TEXT_LEN]);

impl FileKeying for TestKeyText {
    fn lend_key_text(
        &self,
        key_with: &mut dyn FnMut(&[u8]) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        key_with(&self.0)
    }
}

/// The key text of `key`, `x'`, its lowercase hex digits, then `'`, as a [`TestKeyText`].
pub const fn sqlcipher_key_text(key: [u8; 32]) -> TestKeyText {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = [b'\''; KEY_TEXT_LEN];
    text[0] = b'x';
    let mut index = 0;
    while index < key.len() {
        text[2 + 2 * index] = HEX[(key[index] >> 4) as usize];
        text[3 + 2 * index] = HEX[(key[index] & 0x0f) as usize];
        index += 1;
    }
    TestKeyText(text)
}
