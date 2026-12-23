//! Futures awaited together.

use std::future::poll_fn;
use std::pin::pin;
use std::task::Poll;

/// Which of two futures ended first.
pub(crate) enum First<A, B> {
    /// The first one given, also when both had ended.
    A(A),
    /// The second one.
    B(B),
}

/// Awaits `a` and `b` until one ends, looking at `a` first each time. The other is dropped.
pub(crate) async fn first<A: Future, B: Future>(a: A, b: B) -> First<A::Output, B::Output> {
    let (mut a, mut b) = (pin!(a), pin!(b));
    poll_fn(|context| {
        if let Poll::Ready(output) = a.as_mut().poll(context) {
            return Poll::Ready(First::A(output));
        }
        b.as_mut().poll(context).map(First::B)
    })
    .await
}

/// Awaits `a` and `b` until both ended well or one did not.
pub(crate) async fn both<T, U, E>(
    a: impl Future<Output = Result<T, E>>,
    b: impl Future<Output = Result<U, E>>,
) -> Result<(T, U), E> {
    let (mut a, mut b) = (pin!(a), pin!(b));
    let (mut of_a, mut of_b) = (None, None);
    poll_fn(|context| {
        if of_a.is_none()
            && let Poll::Ready(output) = a.as_mut().poll(context)
        {
            of_a = Some(output?);
        }
        if of_b.is_none()
            && let Poll::Ready(output) = b.as_mut().poll(context)
        {
            of_b = Some(output?);
        }
        match (of_a.take(), of_b.take()) {
            (Some(a), Some(b)) => Poll::Ready(Ok((a, b))),
            (a, b) => {
                (of_a, of_b) = (a, b);
                Poll::Pending
            }
        }
    })
    .await
}
