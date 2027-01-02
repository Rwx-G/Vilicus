//! The subject process: sets the process up, plants keys, runs one path, and stops at each phase
//! so that the harness can read its memory. It talks over stdin and stdout, one line a message.
//!
//! Variants: `core` sets the process up as the Core does (`start_key_memory`: hardening, the
//! SIGTERM thread, the pool, the panic hook) and runs the path through `vilicus_crypto`; `asis`
//! runs the same operation the default way, on aws-lc-rs directly, with the keys in ordinary heap
//! memory and the aws-lc-rs objects kept until the drop; `unhardened` asks for the pool without
//! hardening first; `control` neither hardens nor locks, the dumpable process of the dump checks.
//!
//! The default shape reads each key once, straight into a heap copy it reports as `PLANTED
//! <pattern> <address>`, so that the harness can tell that planted input apart from the copies
//! the operation itself made, which alone count as the control of the product shape's absences.

use std::fs::File;
use std::io::{self, BufRead, Read, Write};
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
use vilicus_crypto::{
    AUDIT_SPOOL_ID_LEN, AuditKey, AuditSpoolPlace, CryptoError, InstanceKey, Kdf, KekDerivation,
    Label, PartitionRoot, PublicKeyWrapper, RecoverySecret, SecretText, SymmetricKey, WrapParams,
    Wrapper, label, testing,
};
use vilicus_types::{Id, ModuleName, UtcMillis};
use zeroize::Zeroize;

use crate::backup;
use crate::enrollment;
use crate::material::{
    self, ARGON2ID_COST, ARGON2ID_OVER_MEMLOCK, ARGON2ID_SALT, DEK, DERIVE_CONTEXT, DERIVE_LABEL,
    EPHEMERAL_SEED, Field, GENERATION, HOUSEHOLD, HOUSEHOLD_VERSION, KEK, KEY, MARKER, MEMBER_KEY,
    MODULE, PARENT, PASSPHRASE, RECOVERY, ROOT, ROOT_VERSION, SET_COUNTER, SET_RECORDS,
};

/// Exit status of a subject whose key memory was refused.
pub const EXIT_REFUSED: i32 = 3;
/// Exit status of any other failure.
pub const EXIT_ERROR: i32 = 2;

const PURPOSE: Label = label!("vilicus/v1/wrap/key-memory");
const CONTEXT: &[u8] = b"key-memory";
const OTHER_CONTEXT: &[u8] = b"another record";
pub const NONCE: [u8; 12] = *b"key-memory-n";

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn run(scenario: &str, variant: &str, material: &Path) -> i32 {
    match run_inner(scenario, variant, material) {
        Ok(()) => 0,
        Err(error) => {
            say(&format!("ERROR {error}"));
            EXIT_ERROR
        }
    }
}

pub fn say(line: &str) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

/// Announces `phase`, waits for the harness to answer, and returns the answer.
pub fn pause(phase: &str) -> String {
    say(phase);
    let mut answer = String::new();
    let _ = io::stdin().lock().read_line(&mut answer);
    answer.trim().to_string()
}

thread_local! {
    /// The harness's stand-in for the Core's mark of a module handler's boundary
    /// (`vilicus_core::boundary::in_module_code`).
    static IN_HANDLER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn in_handler() -> bool {
    IN_HANDLER.with(std::cell::Cell::get)
}

fn on_term() {
    if KEEPS_ROWS_KEY.load(Ordering::SeqCst) {
        // The subject's own thread reads the answers.
        return say("TERMWIPED");
    }
    pause("TERMWIPED");
    std::process::exit(0);
}

/// The scenario goes on after the wipe, as the writer of `core.db` does.
static KEEPS_ROWS_KEY: AtomicBool = AtomicBool::new(false);

/// Sets the process up for `variant`; `false` when the key memory was refused, which the subject
/// reports and ends on.
fn set_up(variant: &str) -> Result<bool> {
    let started = match variant {
        "core" => vilicus_crypto::start_key_memory(on_term, in_handler),
        "command" => vilicus_crypto::start_command_key_memory(),
        "unhardened" => vilicus_crypto::lock_key_memory(),
        "asis" | "control" => {
            say("POOL 0 0");
            say(&format!("STATUS dumpable={}", testing::dumpable()));
            return Ok(true);
        }
        other => return Err(format!("unknown variant {other}").into()),
    };
    if let Err(error) = started {
        let generate = match SymmetricKey::generate() {
            Ok(_) => "created".to_string(),
            Err(error) => format!("refused ({error})"),
        };
        say(&format!("REFUSED {error:?}: {error}; a key: {generate}"));
        return Ok(false);
    }
    let (start, len) = testing::key_pool().ok_or("no pool after the start")?;
    say(&format!("POOL {start:x} {len}"));
    say(&format!("STATUS dumpable={}", testing::dumpable()));
    Ok(true)
}

fn run_inner(scenario: &str, variant: &str, material: &Path) -> Result<()> {
    if !set_up(variant)? {
        std::process::exit(EXIT_REFUSED);
    }
    let file = File::open(material)?;
    let core = variant == "core";
    match scenario {
        "hold" | "sigterm" => hold(&file),
        "sigterm-core-rows" => sigterm_core_rows(material),
        "capacity" => capacity(),
        "copies" => copies(&file, core),
        "derive" => derive(&file, core),
        "wrap" => wrap(&file, core),
        "unwrap" => unwrap(&file, core, CONTEXT),
        "unwrap-wrong" => unwrap(&file, core, OTHER_CONTEXT),
        "key-text" => key_text(&file, core),
        "file-key" => file_key(&file, core),
        "instance-key" => instance_key(material, core),
        "new-credential" => new_credential(&file, core),
        "core-rows-mac" => core_rows_mac(material, core),
        "audit-parameters" => audit_parameters(material, core),
        "audit-spool" => audit_spool(material, core),
        "audit-sink" => audit_sink(material, core),
        "audit-chain" => audit_chain(material, core),
        "setup-certificate" => setup_certificate(&file, core),
        "login-challenge" => login_challenge(&file, core),
        "set-mac" => set_mac(&file, core),
        "hpke-wrap" => hpke_wrap(&file, material, core),
        "hpke-open" => hpke_open(&file, material, core),
        "enrollment" => enrollment::run(&file, core),
        "passphrase" => passphrase(&file, core),
        "received-passphrase" => received_passphrase(&file, core),
        "recovery" => recovery(&file, core),
        "backup-seal" => backup::seal_path_subject(&file, material, core),
        "backup-restore" => backup::restore_path_subject(&file, material, core),
        "passphrase-over-memlock" => passphrase_over_memlock(&file),
        "thread" => thread(&file, core),
        "panic-hook" => panic_hook(&file),
        "fork" => fork(&file),
        "dump" => dump(&file, core),
        "swap" => swap(&file),
        other => Err(format!("unknown scenario {other}").into()),
    }
}

/// The secret of `field`, read straight into a heap copy for the default shape and reported as
/// planted: at offset 32 of a 64-byte allocation, so that the allocator's free-list pointers,
/// written over the first 16 bytes of a freed chunk, do not hide it.
pub fn planted_plain(file: &File, field: Field, name: &str) -> Result<Vec<u8>> {
    let mut heap = vec![0_u8; 64];
    file.read_exact_at(&mut heap[32..], field.0)?;
    say(&format!("PLANTED {name} {:x}", heap[32..].as_ptr().addr()));
    Ok(heap)
}

/// Runs `operation`, a key operation of the crate, and reports how deep its guarded calls
/// reached, as `STACK <name> <bytes>`.
pub fn measured<T>(name: &str, operation: impl FnOnce() -> T) -> T {
    testing::take_deepest_stack_use();
    let result = operation();
    let depth =
        testing::take_deepest_stack_use().map_or_else(|| "none".to_string(), |d| d.to_string());
    say(&format!("STACK {name} {depth}"));
    result
}

fn params() -> Result<WrapParams> {
    let created_at = UtcMillis::from_millis(1_793_577_600_000)?;
    Ok(WrapParams::new(
        Kdf::None,
        KekDerivation::Direct,
        Vec::new(),
        created_at,
        Id::new_v7(created_at, [7; 10])?,
    )?)
}

fn hold(file: &File) -> Result<()> {
    let key = material::planted(file, KEY)?;
    pause("LIVE");
    drop(key);
    pause("DROPPED");
    Ok(())
}

/// Takes keys until the pool refuses one, and reports how many it gave and why it stopped.
fn capacity() -> Result<()> {
    let mut keys = Vec::new();
    let refusal = loop {
        match SymmetricKey::generate() {
            Ok(key) => keys.push(key),
            Err(error) => break error,
        }
    };
    say(&format!(
        "CAPACITY {} {}",
        keys.len(),
        matches!(
            refusal,
            CryptoError::KeyMemory(vilicus_crypto::KeyMemoryError::Exhausted)
        )
    ));
    drop(keys);
    pause("DROPPED");
    Ok(())
}

/// Copies `bytes` to the deep end of a 16 KiB frame, below what `pause` later uses, so the copy
/// is still there when the harness reads the stack.
#[inline(never)]
fn copy_to_deep_stack(bytes: &[u8]) {
    let mut frame = [0_u8; 16 * 1024];
    frame[..32].copy_from_slice(&bytes[..32]);
    std::hint::black_box(&mut frame);
}

/// A key copied to the stack inside the closure the crate lends its bytes to: scrubbed when the
/// closure's guarded call returns. The default shape makes the same copy with no guard.
fn copies(file: &File, core: bool) -> Result<()> {
    if core {
        let key = material::planted(file, KEY)?;
        measured("copies", || {
            testing::with_key(&key, |bytes| copy_to_deep_stack(bytes))
        })?;
        pause("LIVE");
        drop(key);
    } else {
        let key = planted_plain(file, KEY, "key")?;
        copy_to_deep_stack(&key[32..]);
        pause("LIVE");
        drop(key);
    }
    pause("DROPPED");
    Ok(())
}

/// The HKDF `info` of the derivation, as `vilicus_crypto::testing::derive_key` builds it: the label, its
/// 0x00 end byte, then the context with its length as a `u16` big-endian (D153).
fn derive_info() -> Result<Vec<u8>> {
    let len = u16::try_from(DERIVE_CONTEXT.len())?;
    Ok([
        DERIVE_LABEL.as_str().as_bytes(),
        &[0x00],
        &len.to_be_bytes(),
        DERIVE_CONTEXT,
    ]
    .concat())
}

fn derive(file: &File, core: bool) -> Result<()> {
    if core {
        let parent = material::planted(file, PARENT)?;
        let child = measured("derive", || {
            testing::derive_key(&parent, DERIVE_LABEL, &[DERIVE_CONTEXT])
        })?;
        pause("LIVE");
        drop((parent, child));
    } else {
        let parent = planted_plain(file, PARENT, "parent")?;
        let info = derive_info()?;
        let prk = Salt::new(HKDF_SHA256, &[]).extract(&parent[32..]);
        let mut child = vec![0_u8; 32];
        prk.expand(&[&info], HKDF_SHA256)
            .map_err(material::other)?
            .fill(&mut child)
            .map_err(material::other)?;
        pause("LIVE");
        drop((parent, prk, child));
    }
    pause("DROPPED");
    Ok(())
}

fn wrap(file: &File, core: bool) -> Result<()> {
    if core {
        let kek = material::planted(file, KEK)?;
        let dek = material::planted(file, DEK)?;
        let params = params()?;
        let wrapper = measured("wrap", || {
            Wrapper::wrap_key(&kek, &dek, PURPOSE, params, CONTEXT)
        })?;
        pause("LIVE");
        drop((kek, dek, wrapper));
    } else {
        let (key, sealed) = asis_seal(file)?;
        pause("LIVE");
        drop((key, sealed));
    }
    pause("DROPPED");
    Ok(())
}

/// The default shape's KEK: its planted heap copy, and the AES-256-GCM key object built from it.
type AsisKek = (Vec<u8>, LessSafeKey);

/// The default shape of a wrap: the KEK and the key in planted heap copies, an AES-256-GCM key
/// object kept, the key sealed in place in its copy.
fn asis_seal(file: &File) -> Result<(AsisKek, Vec<u8>)> {
    let kek = planted_plain(file, KEK, "kek")?;
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &kek[32..]).map_err(material::other)?);
    let mut sealed = planted_plain(file, DEK, "dek")?;
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(NONCE),
            Aad::from(CONTEXT),
            &mut sealed[32..],
        )
        .map_err(material::other)?;
    sealed.extend_from_slice(tag.as_ref());
    Ok(((kek, key), sealed))
}

/// The key is wrapped, its own slot dropped, then the wrapper opened with `context`: with the
/// context it was made for, the key comes back in a new slot; with another, the open fails and
/// the buffer it wrote into is wiped.
fn unwrap(file: &File, core: bool, context: &[u8]) -> Result<()> {
    if core {
        let kek = material::planted(file, KEK)?;
        let dek = material::planted(file, DEK)?;
        let wrapper = Wrapper::wrap_key(&kek, &dek, PURPOSE, params()?, CONTEXT)?;
        drop(dek);
        let opened = measured("unwrap", || wrapper.unwrap_key(&kek, PURPOSE, context));
        if let Err(error) = &opened {
            say(&format!("FAILED {error}"));
        }
        pause("LIVE");
        drop((kek, opened, wrapper));
    } else {
        let ((kek, key), mut sealed) = asis_seal(file)?;
        let opened = key
            .open_in_place(
                Nonce::assume_unique_for_key(NONCE),
                Aad::from(context),
                &mut sealed[32..],
            )
            .map(|plaintext| plaintext.to_vec());
        if let Err(error) = &opened {
            say(&format!("FAILED {error:?}"));
        }
        pause("LIVE");
        drop((kek, key, sealed, opened));
    }
    pause("DROPPED");
    Ok(())
}

/// SQLCipher's key text of a key: built in a text slot and lent to a closure in the product
/// shape; in the default shape, built in a heap buffer as `vilicus-storage` builds it today and
/// freed with no wipe.
fn key_text(file: &File, core: bool) -> Result<()> {
    if core {
        let key = material::planted(file, KEY)?;
        let len = measured("key-text", || {
            key.with_sqlcipher_key_text(|text| std::hint::black_box(text).len())
        })?;
        say(&format!("TEXT {len}"));
        pause("LIVE");
        drop(key);
    } else {
        let key = planted_plain(file, KEY, "key")?;
        let mut text = Vec::with_capacity(vilicus_crypto::SQLCIPHER_KEY_TEXT_LEN);
        text.extend_from_slice(b"x'");
        text.extend_from_slice(material::hex(&key[32..]).as_bytes());
        text.push(b'\'');
        std::hint::black_box(&text);
        pause("LIVE");
        drop((key, text));
    }
    pause("DROPPED");
    Ok(())
}

/// The default shape of an HKDF-SHA-256 derivation from `ikm` under `info`: the PRK object and the
/// child kept in heap memory until the drop.
pub fn asis_derive(ikm: &[u8], info: &[u8]) -> Result<(aws_lc_rs::hkdf::Prk, Vec<u8>)> {
    let prk = Salt::new(HKDF_SHA256, &[]).extract(ikm);
    let mut child = vec![0_u8; 32];
    prk.expand(&[info], HKDF_SHA256)
        .map_err(material::other)?
        .fill(&mut child)
        .map_err(material::other)?;
    Ok((prk, child))
}

/// SQLCipher's key text of `key` as a heap buffer, the default shape.
fn asis_key_text(key: &[u8]) -> Vec<u8> {
    let mut text = Vec::with_capacity(vilicus_crypto::SQLCIPHER_KEY_TEXT_LEN);
    text.extend_from_slice(b"x'");
    text.extend_from_slice(material::hex(key).as_bytes());
    text.push(b'\'');
    text
}

/// Story 4.3: a member DEK planted in a slot derives the key of one of its module files, whose
/// SQLCipher key text is then lent, as the Core keys a file with it. The default shape derives
/// the same key on aws-lc-rs directly and builds the text in a heap buffer.
fn file_key(file: &File, core: bool) -> Result<()> {
    if core {
        let dek = testing::member_dek_from_file(file, ROOT.0, material::member(), ROOT_VERSION)?;
        let key = measured("file-key", || {
            dek.file_key(&ModuleName::from_static(MODULE), GENERATION)
        })?;
        let len = measured("file-key-text", || {
            key.with_sqlcipher_key_text(|text| std::hint::black_box(text).len())
        })?;
        say(&format!("TEXT {len}"));
        pause("LIVE");
        drop((dek, key));
    } else {
        let root = planted_plain(file, ROOT, "root")?;
        let (prk, child) = asis_derive(&root[32..], &material::file_key_info())?;
        let text = asis_key_text(&child);
        std::hint::black_box(&text);
        pause("LIVE");
        drop((root, prk, child, text));
    }
    pause("DROPPED");
    Ok(())
}

/// Story 4.3: the instance key read from its credential straight into a slot, then the home
/// partition root and the `core.db` key derived from it. The default shape reads the credential
/// into a heap buffer, reported as its planted input, and derives on aws-lc-rs directly.
fn instance_key(material_path: &Path, core: bool) -> Result<()> {
    let credential = material::credential_path(material_path);
    if core {
        let instance = measured("instance-key", || {
            InstanceKey::from_credential(&credential, 1)
        })?;
        let home = measured("home-root", || instance.home_partition_root())?;
        let core_db = measured("core-db-key", || instance.core_metadata_key())?;
        pause("LIVE");
        drop((instance, home, core_db));
    } else {
        let read = std::fs::read(&credential)?;
        let mut instance = vec![0_u8; 64];
        instance[32..].copy_from_slice(&read);
        drop(read);
        say(&format!(
            "PLANTED instance {:x}",
            instance[32..].as_ptr().addr()
        ));
        let home = asis_derive(
            &instance[32..],
            &material::hkdf_info("vilicus/v1/partition/home", &[]),
        )?;
        let core_db = asis_derive(
            &instance[32..],
            &material::hkdf_info("vilicus/v1/core/db", &[]),
        )?;
        pause("LIVE");
        drop((instance, home, core_db));
    }
    pause("DROPPED");
    Ok(())
}

/// A new key handed to what seals it through a pipe, then read back from one (D170). The default shape
/// reads it into heap memory.
fn new_credential(file: &File, core: bool) -> Result<()> {
    let (mut opened, mut sealer) = io::pipe()?;
    if core {
        let key = vilicus_crypto::testing::new_credential_key(material::planted(file, KEY)?);
        measured("hand-to-sealer", || key.hand_to(&mut sealer))?;
        drop(sealer);
        let instance = measured("open-credential", || {
            InstanceKey::from_opened_credential(&mut opened, 1)
        })?;
        pause("LIVE");
        drop(instance);
    } else {
        let key = planted_plain(file, KEY, "key")?;
        sealer.write_all(&key[32..])?;
        drop(sealer);
        // At an offset the allocator does not write over once it is freed.
        let mut read = vec![0; 32];
        opened.read_to_end(&mut read)?;
        pause("LIVE");
        drop((key, read));
    }
    pause("DROPPED");
    Ok(())
}

/// Story 5.2: the instance key read from its credential derives the MAC key of the `core.db` rows,
/// which seals rows and verifies them. The default shape derives the same key on aws-lc-rs directly
/// and keeps its HMAC key object until the drop.
fn core_rows_mac(material_path: &Path, core: bool) -> Result<()> {
    let credential = material::credential_path(material_path);
    if core {
        let instance = InstanceKey::from_credential(&credential, 1)?;
        let rows_key = measured("rows-key", || instance.core_rows_key())?;
        let mac = measured("rows-mac-seal", || rows_key.seal(&SET_RECORDS))?;
        measured("rows-mac-verify", || rows_key.verify(&mac, &SET_RECORDS))?;
        pause("LIVE");
        drop((instance, rows_key));
    } else {
        let read = std::fs::read(&credential)?;
        let mut instance = vec![0_u8; 64];
        instance[32..].copy_from_slice(&read);
        drop(read);
        say(&format!(
            "PLANTED instance {:x}",
            instance[32..].as_ptr().addr()
        ));
        let (prk, rows_key) = asis_derive(
            &instance[32..],
            &material::hkdf_info("vilicus/v1/core/rows-mac", &[]),
        )?;
        let mac_key = hmac::Key::new(hmac::HMAC_SHA256, &rows_key);
        let mut context = hmac::Context::with_key(&mac_key);
        for record in SET_RECORDS {
            context.update(record);
        }
        let tag = context.sign();
        std::hint::black_box(&tag);
        pause("LIVE");
        drop((instance, prk, rows_key, mac_key, tag));
    }
    pause("DROPPED");
    Ok(())
}

/// D176: the instance key read from its credential derives the key of the parameters in audit entries, which
/// hashes some. The default shape is as in [`core_rows_mac`].
fn audit_parameters(material_path: &Path, core: bool) -> Result<()> {
    let credential = material::credential_path(material_path);
    if core {
        let instance = InstanceKey::from_credential(&credential, 1)?;
        let parameters_key = measured("parameters-key", || instance.audit_parameters_key())?;
        measured("parameters-hash", || {
            parameters_key.hash(material::member(), &[7; 32])
        })?;
        pause("LIVE");
        drop((instance, parameters_key));
    } else {
        let read = std::fs::read(&credential)?;
        let mut instance = vec![0_u8; 64];
        instance[32..].copy_from_slice(&read);
        drop(read);
        say(&format!(
            "PLANTED instance {:x}",
            instance[32..].as_ptr().addr()
        ));
        let info = material::hkdf_info("vilicus/v1/audit/parameters-mac", &[]);
        let (prk, parameters_key) = asis_derive(&instance[32..], &info)?;
        let mac_key = hmac::Key::new(hmac::HMAC_SHA256, &parameters_key);
        let tag = hmac::sign(&mac_key, &[7; 32]);
        std::hint::black_box(&tag);
        pause("LIVE");
        drop((instance, prk, parameters_key, mac_key, tag));
    }
    pause("DROPPED");
    Ok(())
}

/// Story 6.3: the instance key read from its credential derives the key of the audit spool, which seals an
/// entry and opens it. The default shape derives the same key on aws-lc-rs directly and keeps its
/// AES-256-GCM key object until the drop.
fn audit_spool(material_path: &Path, core: bool) -> Result<()> {
    let credential = material::credential_path(material_path);
    let [entry, _] = SET_RECORDS;
    if core {
        let instance = InstanceKey::from_credential(&credential, 1)?;
        let spool_key = measured("spool-key", || instance.audit_spool_key())?;
        let place = AuditSpoolPlace {
            spool: [1; AUDIT_SPOOL_ID_LEN],
            sequence: 1,
        };
        let sealed = measured("spool-seal", || spool_key.seal(place, entry))?;
        measured("spool-open", || spool_key.open(place, &sealed))?;
        pause("LIVE");
        drop((instance, spool_key));
    } else {
        asis_instance_seal(&credential, "vilicus/v1/core/audit-spool", entry)?;
    }
    pause("DROPPED");
    Ok(())
}

/// D192: the same credential derives the key of the records for the audit sink, which seals one and opens it. The default
/// shape is as in [`audit_spool`].
fn audit_sink(material_path: &Path, core: bool) -> Result<()> {
    let credential = material::credential_path(material_path);
    let [entry, clear] = SET_RECORDS;
    if core {
        let instance = InstanceKey::from_credential(&credential, 1)?;
        let sink_key = measured("sink-key", || instance.audit_sink_key())?;
        let sealed = measured("sink-seal", || sink_key.seal(clear, entry))?;
        measured("sink-open", || sink_key.open(clear, &sealed))?;
        pause("LIVE");
        drop((instance, sink_key));
    } else {
        asis_instance_seal(&credential, "vilicus/v1/core/audit-sink", entry)?;
    }
    pause("DROPPED");
    Ok(())
}

/// The default shape of a key derived from the instance key under `label` that seals `content`: the same key on
/// aws-lc-rs directly, with its AES-256-GCM key object kept until the drop.
fn asis_instance_seal(credential: &Path, label: &str, content: &[u8]) -> Result<()> {
    let read = std::fs::read(credential)?;
    let mut instance = vec![0_u8; 64];
    instance[32..].copy_from_slice(&read);
    drop(read);
    say(&format!(
        "PLANTED instance {:x}",
        instance[32..].as_ptr().addr()
    ));
    let info = material::hkdf_info(label, &[]);
    let (prk, sealing_key) = asis_derive(&instance[32..], &info)?;
    let unbound = UnboundKey::new(&AES_256_GCM, &sealing_key).map_err(material::other)?;
    let key = LessSafeKey::new(unbound);
    let mut sealed = content.to_vec();
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(NONCE),
            Aad::from(CONTEXT),
            &mut sealed,
        )
        .map_err(material::other)?;
    std::hint::black_box(&tag);
    pause("LIVE");
    drop((instance, prk, sealing_key, key, sealed));
    Ok(())
}

/// Story 6.1: the audit key read from its credential, here the file of [`core_rows_mac`], derives the key of
/// the audit log's chain, which hashes an entry and verifies it. The default shape is as there.
fn audit_chain(material_path: &Path, core: bool) -> Result<()> {
    let credential = material::credential_path(material_path);
    let [previous, entry] = SET_RECORDS;
    if core {
        let audit = AuditKey::from_credential(&credential)?;
        let chain_key = measured("chain-key", || audit.chain_key())?;
        let hash = measured("chain-link", || chain_key.link(1, previous, entry))?;
        measured("chain-verify", || {
            chain_key.verify(&hash, 1, previous, entry)
        })?;
        pause("LIVE");
        drop((audit, chain_key));
    } else {
        let read = std::fs::read(&credential)?;
        let mut audit = vec![0_u8; 64];
        audit[32..].copy_from_slice(&read);
        drop(read);
        say(&format!("PLANTED audit {:x}", audit[32..].as_ptr().addr()));
        let info = material::hkdf_info("vilicus/v1/audit/chain-mac", &[]);
        let (prk, chain_key) = asis_derive(&audit[32..], &info)?;
        let mac_key = hmac::Key::new(hmac::HMAC_SHA256, &chain_key);
        let tag = hmac::sign(&mac_key, entry);
        std::hint::black_box(&tag);
        pause("LIVE");
        drop((audit, prk, chain_key, mac_key, tag));
    }
    pause("DROPPED");
    Ok(())
}

/// Story 7.1: a temporary certificate is made with a planted key, whose private key is then lent as the Core
/// lends it to encode it for the Gateway. The default shape builds the aws-lc-rs key pair from the same bytes
/// and keeps it until the drop.
fn setup_certificate(file: &File, core: bool) -> Result<()> {
    let now = UtcMillis::from_millis(1_793_577_600_000)?;
    if core {
        let key = material::planted(file, material::SETUP_KEY)?;
        let made = measured("setup-certificate", || {
            testing::setup_certificate(key, &[[127, 0, 0, 1].into()], now)
        })?;
        measured("setup-key-lent", || made.with_private_key(<[u8]>::len))?;
        pause("LIVE");
        drop(made);
    } else {
        let key = planted_plain(file, material::SETUP_KEY, "setup-key")?;
        let encoded = [
            &[0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20][..],
            &key[32..],
            &[
                0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ],
        ]
        .concat();
        let pair = EcdsaKeyPair::from_private_key_der(&ECDSA_P256_SHA256_ASN1_SIGNING, &encoded)?;
        let signature = pair
            .sign(&SystemRandom::new(), b"a certificate")
            .map_err(|_| "no signature")?;
        std::hint::black_box(&signature);
        pause("LIVE");
        drop((key, encoded, pair));
    }
    pause("DROPPED");
    Ok(())
}

/// Story 7.6: a planted key gives the challenge of a login. The default shape is as in [`core_rows_mac`].
fn login_challenge(file: &File, core: bool) -> Result<()> {
    if core {
        let key = testing::login_challenge_key(material::planted(file, material::LOGIN_KEY)?);
        measured("login-challenge", || key.challenge(&[7; 16], 1))?;
        pause("LIVE");
        drop(key);
    } else {
        let key = planted_plain(file, material::LOGIN_KEY, "login-key")?;
        let mac_key = hmac::Key::new(hmac::HMAC_SHA256, &key[32..]);
        let tag = hmac::sign(&mac_key, &[7; 32]);
        std::hint::black_box(&tag);
        pause("LIVE");
        drop((key, mac_key, tag));
    }
    pause("DROPPED");
    Ok(())
}

/// Story 5.2, N1, and D176: the instance key, the key of `core.db`, the MAC key of its rows, the key of the
/// parameters in audit entries and that of the records for the audit sink are held as SIGTERM arrives. The last
/// three still work after the wipe, then are dropped as their holders do; a second one of each never is, as when a
/// holder is stuck, and goes with the wipe before an abort.
fn sigterm_core_rows(material_path: &Path) -> Result<()> {
    let instance = InstanceKey::from_credential(&material::credential_path(material_path), 1)?;
    let file_key = instance.core_metadata_key()?;
    let (rows_key, stuck) = (instance.core_rows_key()?, instance.core_rows_key()?);
    let parameters_key = instance.audit_parameters_key()?;
    let sink_key = instance.audit_sink_key()?;
    let stuck = (
        stuck,
        instance.audit_parameters_key()?,
        instance.audit_sink_key()?,
    );
    KEEPS_ROWS_KEY.store(true, Ordering::SeqCst);
    // The answer comes once the harness saw the wipe.
    pause("LIVE");
    let seals = rows_key.seal(&SET_RECORDS).is_ok();
    let hashes = parameters_key.hash(material::member(), &[7; 32]).is_ok();
    let hides = sink_key.seal(b"", SET_RECORDS[0]).is_ok();
    let opens = file_key.with_sqlcipher_key_text(|_| ()).is_ok();
    say(&format!(
        "AFTER seals={seals} hashes={hashes} hides={hides} opens={opens}"
    ));
    drop((rows_key, parameters_key, sink_key));
    pause("DROPPED");
    vilicus_crypto::wipe_key_memory_before_abort();
    pause("ABORTING");
    drop((instance, file_key, stuck));
    Ok(())
}

/// Story 4.3, gate AD36-1: a household key planted in a slot derives the `wrappers.db` set MAC
/// key, which seals a record set and verifies it. The default shape derives the same key on
/// aws-lc-rs directly and keeps its HMAC key object until the drop.
fn set_mac(file: &File, core: bool) -> Result<()> {
    if core {
        let hk = testing::household_key_from_file(file, HOUSEHOLD.0, HOUSEHOLD_VERSION)?;
        let set_key = measured("set-key", || hk.wrapper_set_key())?;
        let mac = measured("set-mac-seal", || set_key.seal(SET_COUNTER, &SET_RECORDS))?;
        measured("set-mac-verify", || {
            set_key.verify(&mac, SET_COUNTER, &SET_RECORDS)
        })?;
        pause("LIVE");
        drop((hk, set_key, mac));
    } else {
        let hk = planted_plain(file, HOUSEHOLD, "hk")?;
        let (prk, set_key) = asis_derive(&hk[32..], &material::set_key_info())?;
        let mac_key = hmac::Key::new(hmac::HMAC_SHA256, &set_key);
        let mut context = hmac::Context::with_key(&mac_key);
        for record in SET_RECORDS {
            context.update(record);
        }
        let tag = context.sign();
        std::hint::black_box(&tag);
        pause("LIVE");
        drop((hk, prk, set_key, mac_key, tag));
    }
    pause("DROPPED");
    Ok(())
}

/// Story 4.6: a household key planted in a slot wrapped to a member's public key with HPKE, its
/// ephemeral seed read straight into the buffer the seal draws it into. The default shape runs the
/// same seal on heap keys with no guard, so what `hpke` leaves on the stack stays there.
fn hpke_wrap(file: &File, material_path: &Path, core: bool) -> Result<()> {
    let (public_keys, permanent_mac) = material::recipient(material_path)?;
    let (created_at, id) = material::wrap_identity();
    if core {
        let hk = testing::household_key_from_file(file, HOUSEHOLD.0, HOUSEHOLD_VERSION)?;
        let recipient = measured("authenticate", || {
            hk.authenticate(&public_keys, &permanent_mac)
        })?;
        let wrapper = measured("hpke-wrap", || {
            testing::wrap_with_seed_from_file(&recipient, created_at, id, file, EPHEMERAL_SEED.0)
        })?;
        pause("LIVE");
        drop((hk, wrapper));
    } else {
        let mut hk = planted_plain(file, HOUSEHOLD, "hk")?;
        let mut seed = [0_u8; 32];
        file.read_exact_at(&mut seed, EPHEMERAL_SEED.0)?;
        let stored = public_keys.member_key.to_bytes();
        let public_key = stored.last_chunk().ok_or("a public key")?;
        let info = material::household_wrap_info(&material::wrap_header());
        let tag = &permanent_mac.to_bytes()[8..];
        let sealed = testing::hpke_buffers::seal(public_key, &info, tag, &mut hk[32..], seed)
            .ok_or("the seal was refused")?;
        pause("LIVE");
        drop((hk, sealed));
    }
    pause("DROPPED");
    Ok(())
}

/// Story 4.6: a member's private key planted in a slot opens the wrap the harness made, into a slot.
/// The default shape opens it on heap keys with no guard.
fn hpke_open(file: &File, material_path: &Path, core: bool) -> Result<()> {
    let stored = std::fs::read(material::wrapper_path(material_path))?;
    let (_, permanent_mac) = material::recipient(material_path)?;
    if core {
        let wrapper = PublicKeyWrapper::from_bytes(&stored)?;
        let member_key =
            testing::member_private_key_from_file(file, MEMBER_KEY.0, material::member())?;
        measured("hpke-public-key", || member_key.public_key())?;
        let opened = measured("hpke-open", || {
            member_key.open_household_key(&wrapper, &permanent_mac)
        })?;
        pause("LIVE");
        drop((member_key, opened));
    } else {
        let member_key = planted_plain(file, MEMBER_KEY, "member-key")?;
        let private_key = member_key.last_chunk().ok_or("a private key")?;
        let info = material::household_wrap_info(&stored[..32]);
        let sealed = (stored[32..64].try_into()?, stored[96..].try_into()?);
        let mut opened = stored[64..96].to_vec();
        std::hint::black_box(testing::hpke_buffers::public_key_of(private_key));
        let tag = &permanent_mac.to_bytes()[8..];
        testing::hpke_buffers::open(private_key, &sealed, &info, tag, &mut opened)
            .ok_or("the open was refused")?;
        pause("LIVE");
        drop((member_key, opened));
    }
    pause("DROPPED");
    Ok(())
}

/// The passphrase of the material, as the Core receives it: its text in one heap allocation,
/// reported as planted, since the copy the Core is handed is not the derivation's to wipe.
fn planted_passphrase(file: &File) -> Result<String> {
    let mut secret = [0_u8; 32];
    file.read_exact_at(&mut secret, PASSPHRASE.0)?;
    let text = material::passphrase_text(&secret);
    secret.zeroize();
    say(&format!("PLANTED passphrase {:x}", text.as_ptr().addr()));
    Ok(text)
}

/// Story 4.4: the passphrase KEK derived by Argon2id through the Core's derivation, its working
/// memory locked and wiped, the KEK in a slot; the subject then wipes its own copy of the
/// passphrase, as the Core wipes what it received. The default shape encodes the passphrase's
/// characters into an ordinary `String`, as the product encodes them into its working memory, and
/// runs the argon2 crate directly on it, into heap blocks and a heap KEK, all kept until the drop
/// and never wiped.
fn passphrase(file: &File, core: bool) -> Result<()> {
    let mut text = planted_passphrase(file)?;
    if core {
        let kek = measured("argon2id", || {
            testing::argon2id_below_the_floor(ARGON2ID_COST, &text, &ARGON2ID_SALT)
        })?;
        text.zeroize();
        pause("LIVE");
        drop(kek);
    } else {
        let encoded: String = text.chars().collect();
        let params = material::argon2id_params(ARGON2ID_COST)?;
        let mut blocks = vec![argon2::Block::new(); params.block_count()];
        let mut kek = vec![0_u8; 32];
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into_with_memory(
                encoded.as_bytes(),
                &ARGON2ID_SALT,
                &mut kek,
                &mut blocks,
            )
            .map_err(|error| format!("{error:?}"))?;
        pause("LIVE");
        drop((encoded, blocks, kek));
    }
    drop(text);
    pause("DROPPED");
    Ok(())
}

/// Story 5.6: the passphrase as the host's CLI sends it and the Core receives it, through a socket into
/// the locked buffer of a [`SecretText`], from which the KEK is derived. The subject wipes the text it
/// sent, which the CLI has in such a buffer too. The default shape is that of [`passphrase`]: the text in
/// ordinary memory.
fn received_passphrase(file: &File, core: bool) -> Result<()> {
    if !core {
        return passphrase(file, core);
    }
    let mut text = planted_passphrase(file)?;
    let (mut cli, mut socket) = UnixStream::pair()?;
    cli.write_all(text.as_bytes())?;
    let mut incoming = SecretText::incoming(text.len())?;
    text.zeroize();
    while !incoming.space().is_empty() {
        let count = socket.read(incoming.space())?;
        incoming.advance(count);
    }
    let received = incoming
        .finish()
        .ok_or("the text that was sent is no text")?;
    let kek = measured("received-argon2id", || {
        testing::argon2id_below_the_floor(ARGON2ID_COST, received.as_ref(), &ARGON2ID_SALT)
    })?;
    drop(received);
    pause("LIVE");
    drop(kek);
    pause("DROPPED");
    Ok(())
}

/// The recovery secret of the material as the member types it, in one heap allocation reported as
/// planted, as [`planted_passphrase`] does.
fn planted_recovery(file: &File) -> Result<String> {
    let mut secret = [0_u8; 32];
    file.read_exact_at(&mut secret, RECOVERY.0)?;
    let text = material::recovery_text(&secret);
    secret.zeroize();
    say(&format!("PLANTED printed {:x}", text.as_ptr().addr()));
    Ok(text)
}

/// Story 4.5: a new recovery secret is shown, confirmed by the groups it asks for, stretched into a
/// KEK, then typed back and stretched again; the subject wipes its own copy of the text, and holds
/// the typed secret and its KEK. The default shape makes the same texts as ordinary strings and
/// runs the argon2 crate on them, everything kept until the drop and never wiped.
fn recovery(file: &File, core: bool) -> Result<()> {
    let mut text = planted_recovery(file)?;
    if core {
        let new = testing::new_recovery_secret(&text)?;
        let (shown, same) = measured("recovery-show", || {
            new.show(|printed| printed == text.as_bytes())
        })?;
        if !same {
            return Err("the secret shown is not the one planted".into());
        }
        let typed = shown
            .asked_groups()
            .map(|group| text.split('-').nth(group - 1).unwrap_or(""));
        let confirmed = measured("recovery-confirm", || shown.confirm(typed))
            .map_err(|refused| refused.error)?;
        drop(measured("recovery-argon2id-new", || {
            testing::derive_new_recovery_below_the_floor(ARGON2ID_COST, &confirmed, &ARGON2ID_SALT)
        })?);
        drop(confirmed);
        let secret = measured("recovery-read", || RecoverySecret::read(&text))?;
        let kek = measured("recovery-argon2id", || {
            testing::derive_recovery_below_the_floor(ARGON2ID_COST, &secret, &ARGON2ID_SALT)
        })?;
        text.zeroize();
        pause("LIVE");
        drop((secret, kek));
    } else {
        let printed: String = text.chars().collect();
        let symbols = printed.replace('-', "");
        let params = material::argon2id_params(ARGON2ID_COST)?;
        let mut blocks = vec![argon2::Block::new(); params.block_count()];
        let mut kek = vec![0_u8; 32];
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into_with_memory(
                symbols.as_bytes(),
                &ARGON2ID_SALT,
                &mut kek,
                &mut blocks,
            )
            .map_err(|error| format!("{error:?}"))?;
        pause("LIVE");
        drop((printed, symbols, blocks, kek));
    }
    drop(text);
    pause("DROPPED");
    Ok(())
}

/// Story 4.4: a derivation whose working memory `mlock` refuses, above the group's
/// `RLIMIT_MEMLOCK`, is refused with its typed error, and no KEK is made.
fn passphrase_over_memlock(file: &File) -> Result<()> {
    let text = planted_passphrase(file)?;
    match testing::argon2id_below_the_floor(ARGON2ID_OVER_MEMLOCK, &text, &ARGON2ID_SALT) {
        Ok(_) => say("DERIVED"),
        Err(error) => say(&format!("REFUSED {error:?}: {error}")),
    }
    Ok(())
}

/// A wrap and an unwrap on a spawned thread, as the Core's blocking pool would run them; the
/// thread reports an address inside its stack, then ends, and the harness looks for residue in
/// that stack's mapping, which the C library keeps cached after the join.
fn thread(file: &File, core: bool) -> Result<()> {
    let file = file.try_clone()?;
    let worker = std::thread::spawn(move || -> std::result::Result<(), String> {
        let marker = 0_u8;
        say(&format!(
            "THREADSTACK {:x}",
            std::ptr::addr_of!(marker).addr()
        ));
        std::hint::black_box(&marker);
        if core {
            let kek = material::planted(&file, KEK).map_err(|e| e.to_string())?;
            let dek = material::planted(&file, DEK).map_err(|e| e.to_string())?;
            let params = params().map_err(|e| e.to_string())?;
            let wrapper = measured("thread-wrap", || {
                Wrapper::wrap_key(&kek, &dek, PURPOSE, params, CONTEXT)
            })
            .map_err(|e| e.to_string())?;
            let opened = measured("thread-unwrap", || {
                wrapper.unwrap_key(&kek, PURPOSE, CONTEXT)
            })
            .map_err(|e| e.to_string())?;
            drop((kek, dek, opened));
        } else {
            let ((kek, key), mut sealed) = asis_seal(&file).map_err(|e| e.to_string())?;
            let opened = key
                .open_in_place(
                    Nonce::assume_unique_for_key(NONCE),
                    Aad::from(CONTEXT),
                    &mut sealed[32..],
                )
                .map(|plaintext| plaintext.to_vec());
            drop((kek, key, sealed, opened));
        }
        Ok(())
    });
    worker
        .join()
        .map_err(|_| "the worker panicked")?
        .map_err(|error| format!("worker: {error}"))?;
    pause("DROPPED");
    Ok(())
}

fn observe_panic() {
    pause("PANICKED");
}

/// The Core's panic shape: a panic inside a handler's boundary unwinds to it and the keys stay;
/// a panic outside one wipes the pool and aborts. `start_key_memory` installed the hook.
fn panic_hook(file: &File) -> Result<()> {
    testing::set_panic_observer(observe_panic);
    let key = material::planted(file, KEY)?;
    let dek = material::planted(file, DEK)?;
    pause("LIVE");
    let caught = std::panic::catch_unwind(|| {
        IN_HANDLER.with(|mark| mark.set(true));
        panic!("a panic inside a handler's boundary");
    });
    IN_HANDLER.with(|mark| mark.set(false));
    if caught.is_ok() {
        return Err("the handler did not panic".into());
    }
    pause("CAUGHT");
    std::hint::black_box((&key, &dek));
    panic!("a panic outside any handler's boundary");
}

fn fork(file: &File) -> Result<()> {
    let key = material::planted(file, KEY)?;
    let mut control = vec![0_u8; 32];
    file.read_exact_at(&mut control, MARKER.0)?;
    let view = testing::fork_and_read(&key, &control)?;
    say(&format!(
        "FORK slot_zero={} control_kept={}",
        view.slot_zero, view.control_kept
    ));
    drop(key);
    Ok(())
}

/// Holds a key (the `core` variant) and the marker in heap memory, then faults on request or
/// waits to be signalled.
fn dump(file: &File, core: bool) -> Result<()> {
    let key = if core {
        Some(material::planted(file, KEY)?)
    } else {
        None
    };
    let marker = planted_plain(file, MARKER, "marker")?;
    if pause("LIVE") == "fault" {
        testing::fault()?;
    }
    std::hint::black_box((&key, &marker));
    pause("DROPPED");
    Ok(())
}

/// Holds a key in a slot and a copy in an unlocked page, then fills memory until the cgroup
/// limit pushes pages out, and reports from `/proc/self/pagemap` whether each copy's page is
/// resident or swapped.
fn swap(file: &File) -> Result<()> {
    const PRESSURE_MIB: usize = 384;
    let key = material::planted(file, KEY)?;
    let mut plain = vec![0_u8; 1 << 20];
    file.read_exact_at(&mut plain[..32], KEY.0)?;
    let mut pressure: Vec<Vec<u8>> = Vec::new();
    for index in 0..PRESSURE_MIB {
        pressure.push(vec![u8::try_from(index % 251).unwrap_or(1) | 1; 1 << 20]);
    }
    std::hint::black_box(&pressure);
    let (pool_start, _) = testing::key_pool().ok_or("no pool")?;
    let pool = page_state(pool_start)?;
    let unlocked = page_state(plain.as_ptr().addr())?;
    say(&format!(
        "SWAP pool_present={} pool_swapped={} plain_present={} plain_swapped={} pressure_mib={PRESSURE_MIB}",
        pool.0, pool.1, unlocked.0, unlocked.1
    ));
    drop((key, plain, pressure));
    Ok(())
}

/// Whether the page holding `address` is resident and whether it is swapped out: bits 63 and 62
/// of its `/proc/self/pagemap` entry, readable without privilege.
fn page_state(address: usize) -> io::Result<(bool, bool)> {
    let pagemap = File::open("/proc/self/pagemap")?;
    let mut entry = [0_u8; 8];
    pagemap.read_exact_at(&mut entry, (address / 4096 * 8) as u64)?;
    let entry = u64::from_ne_bytes(entry);
    Ok((entry >> 63 == 1, (entry >> 62) & 1 == 1))
}
