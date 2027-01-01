//! A re-key of every file of a member that is done whole or not at all, whatever ends in between (D207).
//!
//! [`Handle::rekey`] changes a file where it is, and a crash leaves it for whoever has both keys. The rotation of a member's
//! DEK has nobody of that kind: once `wrappers.db` has the new one, the one before is gone. So the files are copied and
//! the copies are re-keyed, in a directory of their own beside the files ([`RekeyedCopies::add`]); then `wrappers.db`
//! commits; then each copy takes the place of its file ([`RekeyedCopies::settle`]). The version of the DEK decides alone,
//! for whoever comes later and has one DEK:
//!
//! | The Core ends | What is there then | The next unlock |
//! | --- | --- | --- |
//! | while the copies are made | copies of a version that `wrappers.db` has not | removes them |
//! | after the commit, before a copy took its place | whole copies of the version it has | puts them in place |
//! | between a database and its sidecar | the sidecar alone among the copies | puts it in place |
//! | after that | nothing | does nothing |
//!
//! The caller has closed every connection to the files, and opens none before the copies are settled. A copy is begun for a
//! version that `wrappers.db` has not, after [`RekeyedCopies::begin`] removed what was there: no copy of a try that failed is
//! ever taken for one of a later try. Right before `wrappers.db` is written the caller asks whether all of it is still so
//! ([`RekeyedCopies::are_whole`]): a file without its copy would be lost with its key.

use std::fs;
use std::path::{Path, PathBuf};

use vilicus_types::{Id, ModuleName, Partition};

use crate::error::{Error, Result};
use crate::file::{self, KeyEpoch, ModuleFile};
use crate::handle::{self, FileKeying, Write};
use crate::maintenance::{Snapshot, copy_file, snapshot};
use crate::migration_copy::remove_cold_copies;

/// A file that has its copy, as it was before it was copied.
#[derive(Debug)]
pub struct CopiedFile {
    file: ModuleFile,
    was: Snapshot,
    /// That of the copy.
    epoch: KeyEpoch,
}

/// The copies of the files of one member.
#[derive(Debug)]
pub struct RekeyedCopies {
    /// Where the files are.
    data: PathBuf,
    member: Id,
}

impl RekeyedCopies {
    /// Those of the files of `member` in `data`.
    pub fn of(data: &Path, member: Id) -> Self {
        Self {
            data: data.to_owned(),
            member,
        }
    }

    fn directory(&self) -> PathBuf {
        self.data.join(format!("{}.rekeyed", self.member))
    }

    /// The files of the member in `directory` whose name is that of a module file with `suffix` behind it.
    fn files_in(&self, directory: &Path, suffix: &str) -> Result<Vec<ModuleFile>> {
        let partition = Partition::Member(self.member);
        let mut files = Vec::new();
        for entry in fs::read_dir(directory)? {
            let name = entry?.file_name();
            let of_module = name.to_str().and_then(|name| {
                let (module, _) = name.split_once('.')?;
                let file = ModuleFile::new(directory, ModuleName::parse(module).ok()?, partition);
                (format!("{}{suffix}", file.file_name()) == name).then_some(file)
            });
            files.extend(of_module);
        }
        files.sort_by_key(ModuleFile::file_name);
        Ok(files)
    }

    /// Every file of the member, also of a module that this version has not: a key that is given up opens none of them
    /// afterwards.
    pub fn files(&self) -> Result<Vec<ModuleFile>> {
        self.files_in(&self.data, "")
    }

    /// How many bytes the copies may need while they are made: every file, and twice the largest for what its re-key
    /// writes beside it.
    pub fn room(&self) -> Result<u64> {
        let (mut all, mut largest) = (0_u64, 0);
        for file in self.files()? {
            let length = |path: &Path| match fs::metadata(path) {
                Ok(metadata) => Ok(metadata.len()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
                Err(error) => Err(Error::from(error)),
            };
            let bytes = length(&file.path())?.saturating_add(length(&file.wal_path())?);
            all = all.saturating_add(bytes);
            largest = bytes.max(largest);
        }
        Ok(all.saturating_add(largest.saturating_mul(2)))
    }

    /// Whether there is a place with copies, of whatever version.
    pub fn is_begun(&self) -> Result<bool> {
        Ok(self.directory().try_exists()?)
    }

    /// An empty place for the copies, whatever an earlier try left there.
    pub fn begin(&self) -> Result<()> {
        self.discard()?;
        fs::create_dir(self.directory())?;
        file::sync_parent(&self.directory())
    }

    /// Copies `file`, which `from` opens, and re-keys the copy under `to` at `epoch`. The file is not touched.
    pub fn add(
        &self,
        file: &ModuleFile,
        from: &dyn FileKeying,
        to: &dyn FileKeying,
        epoch: KeyEpoch,
    ) -> Result<CopiedFile> {
        // Before the copy is begun: whatever changes the file from here on is seen.
        let was = snapshot(file)?;
        let copy = self.copy_of(file);
        copy_file(file, &copy.path())?;
        let mut open = handle::open::<Write>(&copy, from)?;
        open.rekey(to, epoch)?;
        open.close()?;
        if !handle::wal_of_is_empty(&copy.wal_path())? {
            return Err(Error::WalNotEmpty(copy.wal_path()));
        }
        fs::File::open(copy.path())?.sync_all()?;
        file::sync_parent(&copy.path())?;
        Ok(CopiedFile {
            file: file.clone(),
            was,
            epoch,
        })
    }

    fn copy_of(&self, file: &ModuleFile) -> ModuleFile {
        ModuleFile::new(self.directory(), file.module().clone(), file.partition())
    }

    /// Whether `copied` is every file of the member, each as it was when it was copied, with its copy there under the next
    /// key.
    pub fn are_whole(&self, copied: &[CopiedFile]) -> Result<bool> {
        let files = self.files()?;
        if !files.iter().eq(copied.iter().map(|one| &one.file)) {
            return Ok(false);
        }
        for one in copied {
            let copy = self.copy_of(&one.file);
            let is_there = copy.path().try_exists()? && copy.epoch_path().try_exists()?;
            if !is_there || file::read_epoch(&copy)? != one.epoch || snapshot(&one.file)? != one.was
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Removes the copies.
    pub fn discard(&self) -> Result<()> {
        match fs::remove_dir_all(self.directory()) {
            Ok(()) => file::sync_parent(&self.directory()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Puts the copies of `version`, that of the DEK that `wrappers.db` has, in the place of their files, and removes any
    /// other. A pre-migration copy of such a file goes with the key it was under. Gives how many took their place.
    pub fn settle(&self, version: u32) -> Result<usize> {
        let directory = self.directory();
        if !directory.try_exists()? {
            return Ok(0);
        }
        let mut settled = 0;
        for copy in self.files_in(&directory, ".epoch")? {
            match file::read_epoch(&copy) {
                Ok(epoch) if epoch.partition_root_version == version => {
                    settled += usize::from(self.put_in_place(&copy, version)?);
                }
                // The copies are all whole before `wrappers.db` is written: nothing that may be the only one under the key
                // there is goes for a half of it.
                Err(Error::EpochTransitionPending { current, pending })
                    if pending.partition_root_version == version =>
                {
                    return Err(Error::EpochTransitionPending { current, pending });
                }
                // Of a try that wrote nothing.
                Ok(_) | Err(Error::EpochTransitionPending { .. }) => {}
                Err(error) => return Err(error),
            }
        }
        self.discard()?;
        Ok(settled)
    }

    /// False for a copy that was never re-keyed: its file is under that very key, and nothing of it is given up.
    fn put_in_place(&self, copy: &ModuleFile, version: u32) -> Result<bool> {
        let file = ModuleFile::new(&self.data, copy.module().clone(), copy.partition());
        if copy.path().try_exists()? {
            if file::read_epoch(&file).is_ok_and(|epoch| epoch.partition_root_version == version) {
                return Ok(false);
            }
            if !handle::wal_of_is_empty(&copy.wal_path())? {
                return Err(Error::WalNotEmpty(copy.wal_path()));
            }
            // What a connection left there is under the key that is gone: nobody can read it any more, and its pages would
            // be read into the new file.
            handle::remove_if_present(&file.wal_path())?;
            fs::rename(copy.path(), file.path())?;
            file::sync_parent(&file.path())?;
        }
        remove_cold_copies(&file)?;
        fs::rename(copy.epoch_path(), file.epoch_path())?;
        file::sync_parent(&file.epoch_path())?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
