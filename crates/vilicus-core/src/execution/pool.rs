//! The bounded blocking pool (AD-9, D136): work that takes the processor for long, on threads of
//! its own, never more jobs at once than the pool has permits.
//!
//! # Two bounds, one order
//!
//! An Argon2id derivation needs an admission of the limiter (D128) and a permit of the pool, always
//! asked for in that order by [`BlockingPool::derive`]. This cannot deadlock: a job of the pool
//! is a synchronous function, which can only end, never wait for the limiter, so whoever holds a
//! pool permit gives it back, and whoever holds an admission and waits for a permit gets one.
//!
//! While an admitted derivation waits for a pool permit it holds its admission, which counts one of
//! the limiter's places and its share of the memory budget, and what its caller put in the job,
//! such as the member's passphrase in the buffer it came in. It holds no Argon2id memory: that is
//! mapped, locked and wiped inside the derivation, on the pool's thread. So on a host with a single
//! permit, two derivations are admitted, one runs, and the second starts when the first ends.

use std::fmt;
use std::future::Future;
use std::num::NonZeroUsize;
use std::sync::Arc;

use tokio::runtime::Handle;
use tokio::sync::Semaphore;
use vilicus_crypto::{Admission, CryptoError, DerivationPermit};

/// Why a job of the pool gave no result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PoolError {
    /// The Core is stopping: the job did not run.
    Stopping,
    /// The job panicked. The Core process aborts before this is returned (D131).
    Panicked,
}

impl fmt::Display for PoolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Stopping => "the Core is stopping",
            Self::Panicked => "a job of the blocking pool panicked",
        })
    }
}

impl std::error::Error for PoolError {}

/// Why a derivation did not run.
#[derive(Debug)]
#[non_exhaustive]
pub enum DeriveError {
    /// The limiter refused it: retryable when it is [`CryptoError::Argon2idBusy`].
    NotAdmitted(CryptoError),
    /// The pool did not run it.
    Pool(PoolError),
}

impl fmt::Display for DeriveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAdmitted(error) => write!(formatter, "{error}"),
            Self::Pool(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for DeriveError {}

/// The blocking pool of the Core.
#[derive(Clone, Debug)]
pub struct BlockingPool {
    runtime: Handle,
    permits: Arc<Semaphore>,
    size: NonZeroUsize,
}

impl BlockingPool {
    /// A pool of `size` permits over `runtime`'s blocking threads.
    pub(crate) fn new(runtime: Handle, size: NonZeroUsize) -> Self {
        Self {
            runtime,
            permits: Arc::new(Semaphore::new(size.get())),
            size,
        }
    }

    /// How many jobs run at once at most.
    pub fn size(&self) -> NonZeroUsize {
        self.size
    }

    /// Runs `job` on a thread of the pool once a permit is free, in arrival order. The job holds the
    /// permit until it ends, also when the caller stopped waiting for it.
    pub async fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, PoolError> {
        let permit = Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .map_err(|_| PoolError::Stopping)?;
        self.runtime
            .spawn_blocking(move || {
                let _permit = permit;
                job()
            })
            .await
            .map_err(|error| {
                if error.is_panic() {
                    PoolError::Panicked
                } else {
                    PoolError::Stopping
                }
            })
    }

    /// Runs `job`, which makes one Argon2id derivation, once `admission` admits it and then a permit
    /// of the pool is free (the module documentation). `job` spends the admission's permit.
    pub async fn derive<T: Send + 'static, S: Future<Output = ()>>(
        &self,
        admission: Admission<'static, S>,
        job: impl FnOnce(DerivationPermit<'static>) -> T + Send + 'static,
    ) -> Result<T, DeriveError> {
        let admitted = admission.await.map_err(DeriveError::NotAdmitted)?;
        self.run(move || job(admitted))
            .await
            .map_err(DeriveError::Pool)
    }

    /// Refuses every job that has no permit yet. The jobs running go on to their end.
    pub(crate) fn stop(&self) {
        self.permits.close();
    }
}
