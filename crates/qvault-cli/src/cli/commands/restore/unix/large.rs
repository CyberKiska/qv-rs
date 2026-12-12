//! Descriptor-relative ciphertext stores for the explicit large recovery profile.
use super::*;

pub(crate) struct SpoolPool {
    directory: File,
    explicit_scratch: Option<PathBuf>,
    admission: LargeRecoveryAdmission,
    stores: Cell<usize>,
    bytes: Cell<u64>,
}

impl SpoolPool {
    pub(crate) fn preflight(
        directory: File,
        admission: LargeRecoveryAdmission,
        restore: bool,
    ) -> Result<Rc<Self>> {
        Self::with_space_check(
            directory,
            admission,
            restore,
            None,
            qvault_directory::available_bytes,
        )
    }

    pub(super) fn for_verify(
        admission: LargeRecoveryAdmission,
        scratch: Option<&Path>,
    ) -> Result<Rc<Self>> {
        let Some(path) = scratch else {
            return Self::preflight(
                qvault_directory::user_scratch_directory()?,
                admission,
                false,
            );
        };
        if !path.is_absolute() {
            return Err(refuse("scratch directory must be an absolute path"));
        }
        let invalid = || refuse("resource-limit: unusable verification scratch directory");
        let directory = qvault_directory::directory_path(path).map_err(|_| invalid())?;
        Self::with_space_check(
            directory,
            admission,
            false,
            Some(path),
            qvault_directory::available_bytes,
        )
        .map_err(|_| invalid())
    }

    // Resolve the name only to detect substitution. All writes use the held directory.
    pub(super) fn check_scratch_name(&self) -> Result<()> {
        let Some(path) = &self.explicit_scratch else {
            return Ok(());
        };
        let held = self.directory.metadata()?;
        let named = qvault_directory::directory_path(path)?.metadata()?;
        if (held.dev(), held.ino()) != (named.dev(), named.ino())
            || held.uid() != qvault_directory::effective_user_id()
            || held.mode() & 0o7777 != 0o700
        {
            return Err(refuse(
                "resource-limit: verification scratch directory changed",
            ));
        }
        qvault_directory::no_extended_acl(&self.directory)?;
        Ok(())
    }

    pub(super) fn with_space_check(
        directory: File,
        admission: LargeRecoveryAdmission,
        restore: bool,
        explicit_scratch: Option<&Path>,
        available: impl FnOnce(&File) -> std::io::Result<u64>,
    ) -> Result<Rc<Self>> {
        let meta = directory.metadata()?;
        if !meta.is_dir()
            || meta.uid() != qvault_directory::effective_user_id()
            || meta.mode() & 0o777 != 0o700
        {
            return Err(refuse(
                "resource-limit: large recovery requires a private scratch directory",
            ));
        }
        qvault_directory::no_extended_acl(&directory)?;
        if available(&directory)? < admission.required_free_bytes(restore) {
            return Err(refuse("resource-limit: insufficient scratch space"));
        }
        directory.try_lock_shared()?;
        let pool = Rc::new(Self {
            directory,
            explicit_scratch: explicit_scratch.map(Path::to_owned),
            admission,
            stores: Cell::new(0),
            bytes: Cell::new(0),
        });
        pool.check_scratch_name()?;
        Ok(pool)
    }

    pub(crate) fn empty(&self) -> bool {
        self.bytes.get() == 0 && self.stores.get() == 0
    }

    pub(crate) fn create(self: &Rc<Self>) -> SpoolOperationResult<DiskStore> {
        if self.stores.get() >= self.admission.maximum_store_count() {
            return Err(SpoolOperationError);
        }
        self.check_scratch_name().map_err(|_| SpoolOperationError)?;
        let file = anonymous_file(&self.directory)?;
        self.stores.set(self.stores.get() + 1);
        Ok(DiskStore {
            pool: Rc::clone(self),
            file: Some(file),
            length: 0,
            finished: false,
        })
    }
}

pub(crate) struct DiskStore {
    pool: Rc<SpoolPool>,
    file: Option<File>,
    length: u64,
    finished: bool,
}

impl DiskStore {
    fn close(&mut self) {
        if self.file.take().is_some() {
            self.pool.stores.set(self.pool.stores.get() - 1);
            self.pool.bytes.set(self.pool.bytes.get() - self.length);
            self.length = 0;
        }
    }
}

impl Drop for DiskStore {
    fn drop(&mut self) {
        self.close();
    }
}

impl TransactionalStore for DiskStore {
    fn append(&mut self, bytes: &[u8]) -> SpoolOperationResult<bool> {
        let size = bytes.len() as u64;
        let file = self.file.as_ref().ok_or(SpoolOperationError)?;
        let next = self.length.checked_add(size).ok_or(SpoolOperationError)?;
        let total = self
            .pool
            .bytes
            .get()
            .checked_add(size)
            .ok_or(SpoolOperationError)?;
        if self.finished
            || size > CHUNK as u64
            || next > self.pool.admission.maximum_store_bytes()
            || total > self.pool.admission.maximum_spool_bytes()
        {
            return Err(SpoolOperationError);
        }
        if file.write_all_at(bytes, self.length).is_err() {
            self.close();
            return Err(SpoolOperationError);
        }
        self.length = next;
        self.pool.bytes.set(total);
        Ok(true)
    }
    fn finish(&mut self, expected: u64) -> SpoolOperationResult<bool> {
        let file = self.file.as_ref().ok_or(SpoolOperationError)?;
        if self.finished
            || self.length != expected
            || file.metadata().map_err(|_| SpoolOperationError)?.len() != expected
        {
            return Ok(false);
        }
        file.sync_all().map_err(|_| SpoolOperationError)?;
        self.finished = true;
        Ok(true)
    }
    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> SpoolOperationResult<usize> {
        let file = self.file.as_ref().ok_or(SpoolOperationError)?;
        if !self.finished || offset > self.length || output.len() > CHUNK {
            return Err(SpoolOperationError);
        }
        let read = u64::min(self.length - offset, output.len() as u64) as usize;
        file.read_exact_at(&mut output[..read], offset)
            .map_err(|_| SpoolOperationError)?;
        Ok(read)
    }
    fn remove(&mut self) -> SpoolOperationResult<bool> {
        self.close();
        Ok(true)
    }
    fn quarantine(&mut self) -> SpoolOperationResult<bool> {
        self.remove()
    }
}

/// Return an unlinked, empty private file. The caller holds the shared parent lock.
pub(crate) fn anonymous_file(directory: &File) -> SpoolOperationResult<File> {
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| SpoolOperationError)?;
    let name = format!("{STAGING_PREFIX}{}", to_hex(&nonce));
    let stage = qvault_directory::make_directory(directory, name.as_ref())
        .map_err(|_| SpoolOperationError)?;
    let filename = "output.stage".as_ref();
    let setup = || -> std::io::Result<File> {
        qvault_directory::no_extended_acl(&stage)?;
        let file = qvault_directory::make_file(&stage, filename)?;
        let stat = file.metadata()?;
        let named = qvault_directory::regular(&stage, filename)?.metadata()?;
        if !stat.is_file()
            || stat.nlink() != 1
            || stat.len() != 0
            || (named.dev(), named.ino()) != (stat.dev(), stat.ino())
            || stat.uid() != qvault_directory::effective_user_id()
            || stat.mode() & 0o777 != 0o600
        {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        qvault_directory::no_extended_acl(&file)?;
        qvault_directory::remove(&stage, filename, false)?;
        if file.metadata()?.nlink() != 0 {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        Ok(file)
    };
    let file = setup();
    // No data has been written. The existing clean-orphan protocol can recognize
    // an interrupted setup by its exact single-file restore namespace and ancestry.
    let clean = || -> std::io::Result<()> {
        let named = qvault_directory::directory(directory, name.as_ref())?.metadata()?;
        let held = stage.metadata()?;
        if (named.dev(), named.ino()) != (held.dev(), held.ino()) {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        stage.sync_all()?;
        qvault_directory::remove(directory, name.as_ref(), true)?;
        directory.sync_all()
    };
    clean().map_err(|_| SpoolOperationError)?;
    file.map_err(|_| SpoolOperationError)
}
