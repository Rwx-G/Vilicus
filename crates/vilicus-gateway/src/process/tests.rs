//! Story 11.1: what systemd is told, and when it is told nothing.

use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::time::timeout;

use super::*;
use crate::test_support::one_loop_hangs;

/// It is told often within its time while the loops answer, and never again once one hangs or has ended.
#[test]
fn systemd_is_told_while_the_loops_answer() {
    const WATCHDOG: Duration = Duration::from_millis(200);
    let told = AtomicUsize::new(0);
    let tell = || {
        told.fetch_add(1, Ordering::SeqCst);
    };
    let runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        // Without a listener there is no loop that could hang.
        let answers = keep_alive(server::Pulse::of(Vec::new()), WATCHDOG, tell);
        assert!(timeout(WATCHDOG * 2, answers).await.is_err());
        assert!(told.swap(0, Ordering::SeqCst) > 1);

        for hanging in 0..2 {
            let (hangs, asked) = one_loop_hangs(hanging);
            let hangs = keep_alive(hangs, WATCHDOG, tell);
            assert!(timeout(WATCHDOG * 2, hangs).await.is_err());
            drop(asked);
            // One that has ended takes nobody either.
            let (ended, _) = one_loop_hangs(hanging);
            let ended = keep_alive(ended, WATCHDOG, tell);
            assert!(timeout(WATCHDOG * 2, ended).await.is_err());
        }
    });
    assert_eq!(told.into_inner(), 0);
}
