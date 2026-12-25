//! Story 7.1, AC3, AC4, AC7 and AC8: which sockets the Gateway takes, and which peers.

use std::os::unix::net::UnixListener;

use super::*;
use crate::address::tests::ip;
use crate::test_support::{loopback, scratch, unit};

fn passed(name: &str) -> (String, OwnedFd) {
    (name.to_owned(), loopback().0.into())
}

/// AC8: started without its sockets, the Gateway has nothing to serve on and opens none.
#[test]
fn no_socket_is_refused() {
    assert!(matches!(take(Vec::new()), Err(Refused::None)));
}

#[test]
fn sockets_are_taken_by_their_names() {
    // Loopback is where every kind may listen.
    let all = Kind::ALL.map(|kind| passed(kind.name()));
    let listeners = take(all.into()).expect("taken");
    let kinds: Vec<Kind> = listeners.iter().map(|listener| listener.kind).collect();
    assert_eq!(kinds, Kind::ALL);
}

/// One wrong socket refuses them all.
#[test]
fn a_socket_of_another_name_or_family_is_refused() {
    for name in ["", "unknown", "HTTPS", "https "] {
        let refused = take(vec![passed("https"), passed(name)]).expect_err("refused");
        assert!(matches!(refused, Refused::Name(given) if given == name));
    }
    let unix = UnixListener::bind(scratch().join("a.sock")).expect("bound");
    let refused = take(vec![("https".to_owned(), unix.into())]).expect_err("refused");
    assert!(matches!(refused, Refused::NotTcp(Kind::Https, _)));
}

/// `(kind, address, may listen on it, serves such a peer before the bootstrap, and after)`.
const RULES: [(Kind, &str, bool, bool, bool); 24] = [
    (Kind::Https, "127.0.0.1", true, true, true),
    (Kind::Https, "10.0.0.10", true, true, true),
    (Kind::Https, "fd00::10", true, true, true),
    (Kind::Https, "::ffff:10.0.0.10", true, true, true),
    (Kind::Https, "192.0.2.10", true, false, true),
    (Kind::Https, "2001:db8::10", true, false, true),
    (Kind::Https, "::ffff:192.0.2.10", true, false, true),
    (Kind::Https, "100.64.0.7", false, false, false),
    (Kind::Https, "::ffff:100.64.0.7", false, false, false),
    (Kind::Setup, "127.0.0.1", true, true, true),
    (Kind::Setup, "10.0.0.10", true, true, true),
    (Kind::Setup, "fe80::10", true, true, true),
    (Kind::Setup, "192.0.2.10", false, false, false),
    (Kind::Setup, "100.64.0.7", false, false, false),
    (Kind::Setup, "0.0.0.0", false, false, false),
    (Kind::Overlay, "100.64.0.7", true, true, true),
    (Kind::Overlay, "fd00::10", true, true, true),
    (Kind::Overlay, "192.0.2.10", false, false, false),
    (Kind::Overlay, "::", false, false, false),
    (Kind::Proxy, "127.0.0.1", true, true, true),
    (Kind::Proxy, "::1", true, true, true),
    (Kind::Proxy, "10.0.0.10", false, false, false),
    (Kind::Proxy, "192.0.2.10", false, false, false),
    (Kind::Proxy, "100.64.0.7", false, false, false),
];

/// The listener of external content beside one of `kind`, which has the same addresses and peers (Story 7.5). The
/// setup has none.
fn of_content(kind: Kind) -> Option<Kind> {
    match kind {
        Kind::Https => Some(Kind::Content),
        Kind::Overlay => Some(Kind::OverlayContent),
        Kind::Proxy => Some(Kind::ProxyContent),
        _ => None,
    }
}

#[test]
fn each_listener_of_clients_has_one_of_content_beside_it() {
    let beside: Vec<Kind> = Kind::ALL.into_iter().filter_map(of_content).collect();
    let of_content = Kind::ALL.into_iter().filter(|kind| kind.is_of_content());
    assert_eq!(beside, of_content.collect::<Vec<_>>());
}

/// AC4 and AC7: before the bootstrap completed a public peer is refused on every listener; an address of the
/// shared space is refused on every one but the overlay's.
#[test]
fn each_kind_has_its_addresses_and_its_peers() {
    for (kind, address, listens, before, after) in RULES {
        let address = ip(address);
        for kind in [Some(kind), of_content(kind)].into_iter().flatten() {
            assert_eq!(kind.may_listen_on(address), listens, "{kind:?} {address}");
            assert_eq!(kind.takes(address, false), before, "{kind:?} {address}");
            assert_eq!(kind.takes(address, true), after, "{kind:?} {address}");
        }
    }
}

/// Only the overlay's listener takes a peer of the shared address space, at any time.
#[test]
fn the_shared_address_space_is_for_the_overlay_alone() {
    for kind in Kind::ALL {
        for bootstrap_complete in [false, true] {
            assert_eq!(
                kind.takes(ip("100.64.0.7"), bootstrap_complete),
                matches!(kind, Kind::Overlay | Kind::OverlayContent),
                "{kind:?}"
            );
        }
    }
}

/// A setup or a proxy socket on every address of the host is refused as it is taken.
#[test]
fn a_listener_where_its_kind_never_is_is_refused() {
    for kind in [
        Kind::Setup,
        Kind::Proxy,
        Kind::Overlay,
        Kind::ProxyContent,
        Kind::OverlayContent,
    ] {
        let everywhere = TcpListener::bind("0.0.0.0:0").expect("bound");
        let refused = take(vec![(kind.name().to_owned(), everywhere.into())]).expect_err("refused");
        assert!(matches!(refused, Refused::Address(of, _) if of == kind));
        assert!(refused.to_string().contains("0.0.0.0"), "{refused}");
    }
}

/// AC6: systemd holds the socket too, and the port refuses connections for it as well.
#[test]
fn an_ended_listener_refuses_connections_though_another_holds_it() {
    let (socket, address) = loopback();
    let of_systemd = socket.try_clone().expect("cloned");
    TcpStream::connect(address).expect("it listens");
    // Closing it is not enough.
    let again = socket.try_clone().expect("cloned");
    drop(socket);
    TcpStream::connect(address).expect("it still listens");
    end(&again).expect("ended");
    let refused = TcpStream::connect(address).expect_err("refused");
    assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused);
    drop(of_systemd);
}

/// The names of the package's sockets are those of the kinds they are for.
#[test]
fn the_units_of_the_package_name_their_kind() {
    for (kind, name) in [
        (Kind::Https, "vilicus-gateway.socket"),
        (Kind::Setup, "vilicus-gateway-setup.socket"),
        (Kind::Content, "vilicus-gateway-content.socket"),
    ] {
        let line = format!("FileDescriptorName={}", kind.name());
        assert!(unit(name).lines().any(|one| one == line), "{line}");
    }
}
