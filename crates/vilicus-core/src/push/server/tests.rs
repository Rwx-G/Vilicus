//! Story 8.1: what the log says of a server that is not reached.

use super::*;
use crate::https::tests::{PATIENT, Way, certificate, pem, server};
use crate::push::tests::destination;
use crate::record::tests_call::ella;
use crate::sockets::Stop;

/// A failure is said once, without where the destination is, nor a name in the certificate that its server shows.
#[test]
fn a_failure_is_said_once_and_says_no_place() {
    let other = certificate();
    let (serve, _asked) = server(&other, b"");
    let way = Way::new(&pem(&other), PATIENT, serve);
    let handle = way.runtime.handle();
    let trail = crate::audit::tests::recording(handle);
    let proxy = EgressProxy::watch(
        crate::egress::CONTROL_SOCKET.into(),
        handle,
        Arc::default(),
        trail,
        Stop::default(),
        Stop::default(),
    );
    let proxy = Arc::new(proxy.expect("a thread"));
    let servers = PushServers::through(proxy, Arc::clone(&way.servers));
    let host = "said-once.example.org";
    let mut to = PushDestinationRow {
        host: host.to_owned(),
        topic: "said-once-topic".to_owned(),
        // No other test has the server of a member fail.
        ..destination(AlertRecipient::Member(ella()), false)
    };
    let said = || {
        let lines = log::captured::lines();
        for place in ["said-once", "192.0.2.10"] {
            assert!(!lines.iter().any(|line| line.contains(place)), "{place}");
        }
        let expected = "push: the server of a destination of a member cannot be reached, and is tried again: \
                        its certificate is for another name";
        lines.iter().filter(|line| line.contains(expected)).count()
    };
    assert_eq!(
        way.runtime.block_on(servers.send(&to, "text")),
        Sent::Refused
    );
    assert_eq!(said(), 1);
    to.failing_since = Some(crate::push::tests::at_once(to.confirmed_at));
    assert_eq!(
        way.runtime.block_on(servers.send(&to, "text")),
        Sent::Refused
    );
    assert_eq!(said(), 1);
}
