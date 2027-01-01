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
//! ever taken for one of a later try.

use std::fs;
use std::path::{Path, PathBuf};

use vilicus_types::{Id, ModuleName, Partition};

use crate::error::{Error, Result};
use crate::file::{self, KeyEpoch, ModuleFile};
use crate::handle::{self, FileKeying, Write};
use crate::maintenance::copy_file;
use crate::migration_copy::remove_cold_copies;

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
    ) -> Result<()> {
        let copy = ModuleFile::new(self.directory(), file.module().clone(), file.partition());
        copy_file(file, &copy.path())?;
        let mut open = handle::open::<Write>(&copy, from)?;
        open.rekey(to, epoch)?;
        open.close()?;
        fs::File::open(copy.path())?.sync_all()?;
        file::sync_parent(&copy.path())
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
                    self.put_in_place(&copy)?;
                    settled += 1;
                }
                // Of a try that wrote nothing: the copies are all whole before `wrappers.db` is written.
                Ok(_) | Err(Error::EpochTransitionPending { .. }) => {}
                Err(error) => return Err(error),
            }
        }
        self.discard()?;
        Ok(settled)
    }

    fn put_in_place(&self, copy: &ModuleFile) -> Result<()> {
        let file = ModuleFile::new(&self.data, copy.module().clone(), copy.partition());
        if copy.path().try_exists()? {
            // Pages under the key that is gone would be read into the new file.
            for wal in [file.wal_path(), copy.wal_path()] {
                if !handle::wal_of_is_empty(&wal)? {
                    return Err(Error::WalNotEmpty(wal));
                }
            }
            handle::remove_if_present(&file.wal_path())?;
            fs::rename(copy.path(), file.path())?;
            file::sync_parent(&file.path())?;
        }
        remove_cold_copies(&file)?;
        fs::rename(copy.epoch_path(), file.epoch_path())?;
        file::sync_parent(&file.epoch_path())
    }
}

#[cfg(test)]
mod tests;
