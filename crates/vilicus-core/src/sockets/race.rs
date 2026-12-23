//! Two futures awaited together, and the word that the Core stops.

use std::future::poll_fn;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;

use tokio::sync::watch;

/// Which of two futures ended first.
pub(super) enum First<A, B> {
    /// The first one given, also when both had ended.
    A(A),
    /// The second one.
    B(B),
}

/// Awaits `a` and `b` until one ends, looking at `a` first each time. The other is dropped.
pub(super) async fn first<A: Future, B: Future>(a: A, b: B) -> First<A::Output, B::Output> {
    let mut a = pin!(a);
    let mut b = pin!(b);
    poll_fn(|context| {
        if let Poll::Ready(output) = a.as_mut().poll(context) {
            return Poll::Ready(First::A(output));
        }
        b.as_mut().poll(context).map(First::B)
    })
    .await
}

/// The word that the Core stops: said once, from any thread, and never taken back. Nobody is accepted
/// and no request is served after it.
#[derive(Clone, Debug)]
pub struct Stop(Arc<watch::Sender<bool>>);

impl Default for Stop {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(false)))
    }
}

impl Stop {
    /// Says that the Core stops.
    pub fn begin(&self) {
        self.0.send_replace(true);
    }

    /// Whether it was said.
    pub fn has_begun(&self) -> bool {
        *self.0.borrow()
    }

    /// Returns once it was said.
    pub(super) async fn begun(&self) {
        // The sender lives as long as `self`, so the wait ends with the word only.
        let _ = self.0.subscribe().wait_for(|begun| *begun).await;
    }
}
