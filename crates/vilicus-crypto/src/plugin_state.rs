//! The keys of the state stores of plugins (D95, D111; Story 10.13).
//!
//! A store has the key of whoever owns its plugin: the household, through the instance key, or a member, through their
//! DEK. The Core keeps neither of the two while plugins run. It keeps what this module derives from it, a
//! [`PluginStateRoot`], which opens the stores of the plugins of that owner and nothing else, and derives the key of
//! each store from that.

use vilicus_types::{Id, Partition};

use crate::error::CryptoError;
use crate::hierarchy::sealed::{HoldsKey, Token};
use crate::hierarchy::{PLUGIN_STATE_KEY, Role, derive_child, file_key_context};
use crate::key::SymmetricKey;

/// What the keys of the state stores of one owner's plugins derive from
/// ([`InstanceKey::plugin_state_root`](crate::InstanceKey::plugin_state_root),
/// [`MemberDek::plugin_state_root`](crate::MemberDek::plugin_state_root)). Not `Clone`, `Debug` or `Display`; its slot
/// is wiped when it is dropped.
pub struct PluginStateRoot {
    key: SymmetricKey,
    partition: Partition,
    version: u32,
}

impl HoldsKey for PluginStateRoot {
    const ROLE: Option<Role> = Some(Role::PluginStateRoot);

    fn symmetric(&self, _: Token) -> &SymmetricKey {
        &self.key
    }
}

impl PluginStateRoot {
    pub(crate) fn from_key(key: SymmetricKey, partition: Partition, version: u32) -> Self {
        Self {
            key,
            partition,
            version,
        }
    }

    /// Whose plugins: a member's partition, or the home partition for the household, whose root is the instance key too.
    pub fn partition(&self) -> Partition {
        self.partition
    }

    /// The version of the key it derives from, the first half of a store's key epoch.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The SQLCipher key of the store of `plugin` at `generation`, `vilicus/v1/plugin/state/`, with the id of the
    /// plugin, its owner, the version of the root and the generation in the context, as those of a module file are.
    pub fn store_key(&self, plugin: Id, generation: u32) -> Result<PluginStateKey, CryptoError> {
        let (owner, len, version, file) =
            file_key_context(self.partition, self.version, generation);
        let context = [&plugin.to_bytes()[..], &owner[..len], &version, &file];
        let key = derive_child!(self, Self, PLUGIN_STATE_KEY, &context)?;
        Ok(PluginStateKey {
            key,
            plugin,
            partition: self.partition,
            root_version: self.version,
            generation,
        })
    }
}

/// The SQLCipher key of the state store of one plugin, at one key epoch. Not `Clone`, `Debug` or `Display`; its slot is
/// wiped when it is dropped.
pub struct PluginStateKey {
    key: SymmetricKey,
    plugin: Id,
    partition: Partition,
    root_version: u32,
    generation: u32,
}

impl HoldsKey for PluginStateKey {
    const ROLE: Option<Role> = Some(Role::PluginStateKey);

    fn symmetric(&self, _: Token) -> &SymmetricKey {
        &self.key
    }
}

impl PluginStateKey {
    /// The plugin whose store this key opens.
    pub fn plugin(&self) -> Id {
        self.plugin
    }

    /// Whose plugin it is, as [`PluginStateRoot::partition`] says it.
    pub fn partition(&self) -> Partition {
        self.partition
    }

    /// The version of the root it derives from: the first half of its key epoch.
    pub fn root_version(&self) -> u32 {
        self.root_version
    }

    /// The generation of the store it derives for: the second half of its key epoch.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// Lends SQLCipher's raw key text of this key to `operation`, as
    /// [`SymmetricKey::with_sqlcipher_key_text`] does.
    pub fn with_sqlcipher_key_text<R>(
        &self,
        operation: impl FnOnce(&[u8]) -> R,
    ) -> Result<R, CryptoError> {
        self.key.with_sqlcipher_key_text(operation)
    }
}

#[cfg(test)]
mod tests;
