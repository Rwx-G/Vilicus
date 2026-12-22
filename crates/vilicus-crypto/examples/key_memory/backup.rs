//! The two paths of Story 4.8. `backup-seal`: the instance key planted in a slot is sealed for a
//! backup, its commitment key derived on the way. `backup-restore`: a new backup secret gives its
//! public key, then the same secret, typed back, gives the private key, which opens that seal's
//! instance key. The patterns are recomputed from the planted secrets by the harness, the subject's
//! two shapes are the last functions.

use std::fs::{self, File};
use std::future::{Pending, pending};
use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aws_lc_rs::hmac;
use vilicus_crypto::{
    Argon2idParams, BackupPublicKey, BackupRun, BackupSeal, BackupSecret, CheckedCost,
    admit_derivation, derive_backup_private_key, derive_new_backup_public_key, testing,
};
use zeroize::Zeroize;

use crate::material::{
    self, ARGON2ID_COST, EPHEMERAL_SEED, INSTANCE, Material, Pattern, RECOVERY, hkdf_info,
    hmac_state_patterns, other, pattern,
};
use crate::subject::{Result, asis_derive, measured, pause, planted_plain, say};

/// The value of the backup mark, `K`.
const MARK_VALUE: usize = 18;
/// The salt of the stretch: its label and end byte.
const SALT: &[u8] = b"vilicus/v1/backup-secret\x00";
const INSTANCE_VERSION: u32 = 1;
/// Bytes of a seal before its commitment.
const HEADER_LEN: usize = 68;

/// The cost the subject derives with, whose working memory the main group's `RLIMIT_MEMLOCK` covers.
fn derived_cost() -> CheckedCost {
    CheckedCost::below_the_floor(ARGON2ID_COST).expect("the harness's cost")
}

/// The cost the public key and the seal state: one their readers accept, which nothing derives with.
fn stated_cost() -> CheckedCost {
    CheckedCost::new(Argon2idParams::PASSPHRASE_V1).expect("the version 1 cost")
}

fn run() -> BackupRun {
    BackupRun {
        sequence_number: 7,
        created_at: material::wrap_identity().0,
    }
}

/// The backup secret the bytes of [`RECOVERY`] give, which no other path of the same subject uses.
fn secret_text(secret: &[u8; 32]) -> String {
    material::written_text(MARK_VALUE, secret)
}

/// The stored backup public key, beside the material file: the seal path must not hold the
/// private key.
fn public_key_path(material: &Path) -> PathBuf {
    material.with_file_name("backup-public-key.bin")
}

/// The stored seal of the instance key.
fn seal_path(material: &Path) -> PathBuf {
    material.with_file_name("backup-seal.bin")
}

/// Every value from the secret's symbols to the private key, computed by the harness.
struct Chain {
    printed: String,
    argon2id: Vec<Pattern>,
    stretched: [u8; 32],
    prk: Vec<u8>,
    private_key: [u8; 32],
}

fn chain(m: &Material) -> io::Result<Chain> {
    let printed = secret_text(&m.get(RECOVERY));
    let symbols = printed.replace('-', "");
    let argon2id = material::argon2id_patterns("symbols", symbols.as_bytes(), SALT)?;
    let (stretched, _) = material::argon2id_blocks(ARGON2ID_COST, symbols.as_bytes(), SALT)?;
    let (prk, private_key) = material::derive_key_pair(&stretched)?;
    Ok(Chain {
        printed,
        argon2id,
        stretched,
        prk,
        private_key,
    })
}

/// Whether the backup private key of `m` differs from its clamped form.
pub fn clamping_changes_the_private_key(m: &Material) -> io::Result<bool> {
    let key = chain(m)?.private_key;
    Ok(material::scalar_forms("", &key)[0].bytes != key)
}

/// The commitment key derived from the instance key, by HKDF-SHA-256.
fn commitment_key(instance: &[u8; 32]) -> Vec<u8> {
    let info = hkdf_info("vilicus/v1/backup/commitment-key", &[]);
    let prk = hmac::Key::new(hmac::HMAC_SHA256, &material::hkdf_prk(instance));
    hmac::sign(&prk, &[info.as_slice(), &[1]].concat())
        .as_ref()
        .to_vec()
}

/// The commitment of an instance key's seal and its HPKE `info`.
fn commitment_and_info(key: &hmac::Key, header: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let message = hkdf_info("vilicus/v1/backup/commitment", &[header]);
    let commitment = hmac::sign(key, &message).as_ref().to_vec();
    let info = hkdf_info("vilicus/v1/backup/seal", &[header, &commitment]);
    (commitment, info)
}

/// Writes what the two paths read beside the material file at `path`: the backup public key, and the
/// seal of the instance key by the crate, in the harness's own pool, under the planted seed.
pub fn write_files(m: &Material, path: &Path) -> io::Result<()> {
    let private_path = path.with_file_name("backup-private-key.bin");
    fs::write(&private_path, chain(m)?.private_key)?;
    let private_file = File::open(&private_path)?;
    let private_key = testing::backup_private_key_from_file(&private_file, 0, stated_cost())?;
    let to = testing::planted_backup_public_key(&private_key);
    fs::remove_file(&private_path)?;
    fs::write(public_key_path(path), to.to_bytes())?;
    let file = File::open(path)?;
    let instance = testing::instance_key_from_file(&file, INSTANCE.0, INSTANCE_VERSION)?;
    let id = material::wrap_identity().1;
    let (seal, _) =
        testing::seal_instance_key_with(&instance, &to, run(), id, &file, EPHEMERAL_SEED.0)
            .map_err(other)?;
    fs::write(seal_path(path), seal.to_bytes())
}

/// The patterns of the seal path.
pub fn seal_patterns(m: &Material, path: &Path) -> io::Result<Vec<Pattern>> {
    let stored = fs::read(seal_path(path))?;
    let instance = m.get(INSTANCE);
    let commitment_key = commitment_key(&instance);
    let recipient = material::x25519_public(&chain(m)?.private_key)?;
    let (_, info) = commitment_and_info(
        &hmac::Key::new(hmac::HMAC_SHA256, &commitment_key),
        &stored[..HEADER_LEN],
    );
    Ok([
        vec![
            pattern("instance", instance),
            pattern("commitment-key", &commitment_key),
        ],
        hmac_state_patterns("commitment-key", &commitment_key),
        material::hkdf_intermediates("instance", &instance),
        m.hpke_seal_to(&recipient, &info)?,
    ]
    .concat())
}

/// The patterns of the restore path.
pub fn restore_patterns(m: &Material, path: &Path) -> io::Result<Vec<Pattern>> {
    let stored = fs::read(seal_path(path))?;
    let chain = chain(m)?;
    let (commitment, rest) = stored[HEADER_LEN..].split_at(32);
    let info = hkdf_info(
        "vilicus/v1/backup/seal",
        &[&stored[..HEADER_LEN], commitment],
    );
    let encapsulated_key = rest[..32].try_into().map_err(other)?;
    let mut argon2id = chain.argon2id;
    argon2id.retain(|p| p.name != "kek");
    Ok([
        argon2id,
        vec![
            pattern("printed", chain.printed.as_bytes()),
            pattern("stretched", chain.stretched),
            pattern("key-pair-prk", &chain.prk),
            pattern("backup-key", chain.private_key),
            pattern("instance", m.get(INSTANCE)),
        ],
        hmac_state_patterns("key-pair-prk", &chain.prk),
        material::scalar_forms("backup-key", &chain.private_key),
        material::hpke_schedule(
            &material::x25519(&chain.private_key, &encapsulated_key)?,
            &encapsulated_key,
            &material::x25519_public(&chain.private_key)?,
            &info,
        )?,
    ]
    .concat())
}

/// The default shape of the seal path: the instance key and its commitment key in heap copies, the
/// HMAC key object kept, the same seal with no guard.
fn seal_asis(file: &File, material_path: &Path) -> Result<()> {
    let mut instance = planted_plain(file, INSTANCE, "instance")?;
    let mut seed = [0_u8; 32];
    file.read_exact_at(&mut seed, EPHEMERAL_SEED.0)?;
    let stored = fs::read(public_key_path(material_path))?;
    let to = stored.last_chunk().ok_or("a public key")?;
    let label = hkdf_info("vilicus/v1/backup/commitment-key", &[]);
    let (prk, key) = asis_derive(&instance[32..], &label)?;
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, &key);
    let header = fs::read(seal_path(material_path))?[..HEADER_LEN].to_vec();
    let (_, info) = commitment_and_info(&hmac_key, &header);
    let sealed = testing::hpke_buffers::seal(to, &info, &[], &mut instance[32..], seed)
        .ok_or("the seal was refused")?;
    pause("LIVE");
    drop((instance, prk, key, hmac_key, sealed));
    Ok(())
}

/// The seal path, in the product shape or in the default one ([`seal_asis`]).
pub fn seal_path_subject(file: &File, material_path: &Path, core: bool) -> Result<()> {
    if core {
        let to = BackupPublicKey::from_bytes(&fs::read(public_key_path(material_path))?)?;
        let instance = testing::instance_key_from_file(file, INSTANCE.0, INSTANCE_VERSION)?;
        let id = material::wrap_identity().1;
        let sealed = measured("backup-seal", || {
            testing::seal_instance_key_with(&instance, &to, run(), id, file, EPHEMERAL_SEED.0)
        })?;
        pause("LIVE");
        drop(sealed);
        drop(instance);
    } else {
        seal_asis(file, material_path)?;
    }
    pause("DROPPED");
    Ok(())
}

/// The backup secret as the instance admin types it, in one heap allocation reported as planted.
fn planted_secret(file: &File) -> Result<String> {
    let mut secret = [0_u8; 32];
    file.read_exact_at(&mut secret, RECOVERY.0)?;
    let text = secret_text(&secret);
    secret.zeroize();
    say(&format!("PLANTED printed {:x}", text.as_ptr().addr()));
    Ok(text)
}

/// The timer of an admission nothing competes with. `testing::sleep` would run a thread that ends
/// during a scan, and the mappings freed with it could no longer be read.
fn no_timer(_wait: Duration) -> Pending<()> {
    pending()
}

/// The restore path. The default shape keeps the texts, the Argon2id blocks, the stretched secret and
/// the key pair in heap memory until the drop, and opens the seal with no guard.
pub fn restore_path_subject(file: &File, material_path: &Path, core: bool) -> Result<()> {
    let mut text = planted_secret(file)?;
    let stored = fs::read(seal_path(material_path))?;
    if core {
        let cost = derived_cost();
        let new = testing::new_backup_secret(&text)?;
        let (shown, ()) = new.show(|_| ())?;
        let typed = shown
            .asked_groups()
            .map(|group| text.split('-').nth(group - 1).unwrap_or(""));
        let confirmed = shown.confirm(typed).map_err(|refused| refused.error)?;
        let permit = testing::block_on(admit_derivation(&cost, no_timer))?;
        let public_key = measured("backup-public-key", || {
            derive_new_backup_public_key(permit, &cost, &confirmed)
        })?;
        drop(confirmed);
        let secret = BackupSecret::read(&text)?;
        let cost = public_key.derivation_cost();
        let permit = testing::block_on(cost.admit_derivation(no_timer))?;
        let private_key = measured("backup-private-key", || {
            derive_backup_private_key(permit, &cost, &secret)
        })?;
        if !private_key.matches(&public_key) {
            return Err("the typed secret gives another key pair".into());
        }
        let private_key = testing::backup_private_key_stating(private_key, stated_cost());
        let seal = BackupSeal::from_bytes(&stored)?;
        let opened = measured("backup-open", || {
            private_key.open_instance_key(&seal, run())
        })?;
        text.zeroize();
        pause("LIVE");
        drop((secret, private_key, opened));
    } else {
        let printed: String = text.chars().collect();
        let symbols = printed.replace('-', "");
        let params = material::argon2id_params(ARGON2ID_COST)?;
        let mut blocks = vec![argon2::Block::new(); params.block_count()];
        let mut stretched = vec![0_u8; 32];
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into_with_memory(symbols.as_bytes(), SALT, &mut stretched, &mut blocks)
            .map_err(|error| format!("{error:?}"))?;
        let ikm = stretched.first_chunk().ok_or("32 bytes")?;
        let pair = Box::new(testing::hpke_buffers::derive_key_pair(ikm));
        let (header, rest) = stored.split_at(HEADER_LEN);
        let info = hkdf_info("vilicus/v1/backup/seal", &[header, &rest[..32]]);
        let sealed = (rest[32..64].try_into()?, rest[96..].try_into()?);
        let mut opened = rest[64..96].to_vec();
        testing::hpke_buffers::open(&pair.0, &sealed, &info, &[], &mut opened)
            .ok_or("the open was refused")?;
        pause("LIVE");
        drop((printed, symbols, blocks, stretched, pair, opened));
    }
    drop(text);
    pause("DROPPED");
    Ok(())
}
