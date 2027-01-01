//! The bounded blocking pool (AD-9, D136): work that takes the processor for long, on threads of
//! its own, never more jobs at once than the pool has permits.
//!
//! # Two bounds, one order
//!
//! An Argon2id derivation needs an admission of the limiter (D128) and a permit of the pool, always
//! asked for in that order by [`BlockingPool::derive`]. This cannot deadlock: a job of the pool is
//! the Core's own synchronous code, never a module's, so it ends, and it never waits for the
//! limiter. Whoever holds a pool permit gives it back.
//!
//! One bound of time covers both waits: a derivation that has no permit
//! [`ARGON2ID_QUEUE_WAIT`] after it was asked for is refused as retryable (D128), and gives its
//! admission up.
//!
//! While an admitted derivation waits for a pool permit it holds its admission, which counts one of
//! the limiter's places and its share of the memory budget, and what its caller put in the job,
//! such as the member's passphrase in the buffer it came in. It holds no Argon2id memory: that is
//! mapped, locked and wiped inside the derivation, on the pool's thread. So on a host with a single
//! permit, two derivations are admitted, one runs, and the second starts when the first ends.

use std::fmt;
use std::num::NonZeroUsize;
use std::sync::Arc;

use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout_at};
use vilicus_crypto::{Admission, CryptoError, DerivationPermit};
use vilicus_types::ARGON2ID_QUEUE_WAIT;

use super::threads::Threads;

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
    /// It could not start in time, retryable as [`CryptoError::Argon2idBusy`] says, or the limiter
    /// refused it.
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
    /// The jobs running are counted here.
    threads: Threads,
}

impl BlockingPool {
    /// A pool of `size` permits over `runtime`'s blocking threads, its jobs counted in `threads`.
    pub(super) fn new(runtime: Handle, size: NonZeroUsize, threads: Threads) -> Self {
        Self {
            runtime,
            permits: Arc::new(Semaphore::new(size.get())),
            size,
            threads,
        }
    }

    /// One with a permit for each derivation that the limiter admits, on a runtime that lasts as long as the tests. With
    /// fewer, a derivation waits for another, and is refused on a host where that takes longer than it may wait.
    #[cfg(test)]
    pub(crate) fn for_tests() -> Self {
        static RUNTIME: std::sync::LazyLock<tokio::runtime::Runtime> =
            std::sync::LazyLock::new(|| tokio::runtime::Runtime::new().expect("a runtime"));
        let size =
            NonZeroUsize::new(vilicus_types::ARGON2ID_CONCURRENCY_LIMIT).expect("one at least");
        Self::new(RUNTIME.handle().clone(), size, Threads::new())
    }

    /// How many jobs run at once at most.
    pub fn size(&self) -> NonZeroUsize {
        self.size
    }

    /// Runs `job` on a thread of the pool once a permit is free, in arrival order. The job holds the
    /// permit until it ends, also when the caller stopped waiting for it. `job` is the Core's own
    /// code: a module's may never return.
    pub async fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, PoolError> {
        let permit = self.permit().await?;
        self.run_with(permit, job).await
    }

    async fn permit(&self) -> Result<OwnedSemaphorePermit, PoolError> {
        Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .map_err(|_| PoolError::Stopping)
    }

    async fn run_with<T: Send + 'static>(
        &self,
        permit: OwnedSemaphorePermit,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, PoolError> {
        let running = self.threads.begin_job();
        self.runtime
            .spawn_blocking(move || {
                let _permit = permit;
                // The result goes first when nobody waits for it: it may hold a file.
                (job(), running)
            })
            .await
            .map(|(result, _running)| result)
            .map_err(|error| {
                if error.is_panic() {
                    PoolError::Panicked
                } else {
                    PoolError::Stopping
                }
            })
    }

    /// Runs `job`, which makes one Argon2id derivation, once `admission` admits it and then a permit
    /// of the pool is free (the module documentation), or refuses it when either is still missing
    /// [`ARGON2ID_QUEUE_WAIT`] after this call. `job` spends the admission's permit. An admission is
    /// awaited as soon as it is asked for, so its own bound runs from the same moment.
    pub async fn derive<T: Send + 'static, S: Future<Output = ()>>(
        &self,
        admission: Admission<'static, S>,
        job: impl FnOnce(DerivationPermit<'static>) -> T + Send + 'static,
    ) -> Result<T, DeriveError> {
        let deadline = Instant::now() + ARGON2ID_QUEUE_WAIT;
        let admitted = admission.await.map_err(DeriveError::NotAdmitted)?;
        let permit = timeout_at(deadline, self.permit())
            .await
            .map_err(|_| DeriveError::NotAdmitted(CryptoError::Argon2idBusy))?
            .map_err(DeriveError::Pool)?;
        self.run_with(permit, move || job(admitted))
            .await
            .map_err(DeriveError::Pool)
    }

    /// Refuses every job that has no permit yet. The jobs running go on to their end.
    pub(crate) fn stop(&self) {
        self.permits.close();
    }
}
