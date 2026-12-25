//! Story 7.1, AC1 and AC2: the groups and the version of TLS, and the credentials that are the certificate.
//!
//! The handshakes are between the configuration the Gateway serves and a client of rustls, as those of
//! `spikes/hybrid-kex/tests/handshake.rs`.

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::thread::JoinHandle;

use rustls::crypto::aws_lc_rs::kx_group;
use rustls::crypto::{SupportedKxGroup, aws_lc_rs};
use rustls::{NamedGroup, ServerConnection};

use super::*;
use crate::test_support::{Certificate, Offer, connect, loopback, pem, private_key, scratch};

/// A server of one connection with `config`, which gives the group it agreed on.
fn serve_one(
    config: Arc<ServerConfig>,
) -> (SocketAddr, JoinHandle<io::Result<Option<NamedGroup>>>) {
    let (listener, address) = loopback();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept()?;
        let mut connection = ServerConnection::new(config).map_err(io::Error::other)?;
        while connection.is_handshaking() {
            connection.complete_io(&mut stream)?;
        }
        Ok(connection
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name))
    });
    (address, server)
}

/// Why the pair in `directory` is refused.
fn refusal(directory: &Path) -> CertificateError {
    of_instance(directory).err().expect("refused")
}

/// The group the Gateway's configuration and a client that offers `groups` agree on.
fn agreed(groups: Vec<&'static dyn SupportedKxGroup>) -> Option<NamedGroup> {
    let certificate = Certificate::of_loopback();
    let (address, server) = serve_one(certificate.config());
    let offer = Offer {
        groups,
        ..Offer::default()
    };
    let client = connect(address, &certificate, offer).expect("connected");
    let of_server = server.join().expect("served").expect("a handshake");
    let of_client = client.conn.negotiated_key_exchange_group();
    assert_eq!(of_server, of_client.map(SupportedKxGroup::name));
    assert_eq!(
        client.conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    of_server
}

#[test]
fn a_client_of_rustls_as_it_comes_gets_the_hybrid_group() {
    assert_eq!(
        agreed(aws_lc_rs::default_provider().kx_groups),
        Some(NamedGroup::X25519MLKEM768)
    );
}

#[test]
fn clients_without_the_hybrid_group_connect() {
    for group in &GROUPS[1..] {
        assert_eq!(agreed(vec![*group]), Some(group.name()));
    }
}

#[test]
fn the_groups_are_those_of_d27_in_its_order() {
    let groups: Vec<NamedGroup> = provider().kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(
        groups,
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1
        ]
    );
}

/// rustls 0.23.49 ranks the groups both sides have, where 0.23.45 took the first of the client (the spike of
/// E3): the hybrid one before all, and X25519 and secp256r1 alike. The order of the client counts between equals. Another
/// version may choose otherwise, and this says so.
#[test]
fn the_group_is_chosen_by_rank_and_then_by_the_order_of_the_client() {
    let (hybrid, x25519) = (kx_group::X25519MLKEM768, kx_group::X25519);
    let p256 = kx_group::SECP256R1;
    for (offered, expected) in [
        (vec![x25519, hybrid], hybrid),
        (vec![x25519, p256], x25519),
        (vec![p256, x25519], p256),
    ] {
        let names: Vec<NamedGroup> = offered.iter().map(|group| group.name()).collect();
        assert_eq!(agreed(offered), Some(expected.name()), "{names:?}");
    }
}

#[test]
fn a_client_that_has_p384_alone_is_refused() {
    let certificate = Certificate::of_loopback();
    let (address, server) = serve_one(certificate.config());
    let offer = Offer {
        groups: vec![kx_group::SECP384R1],
        ..Offer::default()
    };
    assert!(connect(address, &certificate, offer).is_err());
    let refused = server.join().expect("served").expect_err("no handshake");
    let refused = refused.downcast::<rustls::Error>().expect("of rustls");
    assert_eq!(
        refused,
        rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoKxGroupsInCommon)
    );
}

/// A client sends its share for the first group it lists. The Gateway takes that one of the three such a client
/// has, and asks for no other with a second round trip.
#[test]
fn a_classical_client_that_has_p384_too_needs_one_round_trip() {
    let certificate = Certificate::of_loopback();
    let (address, server) = serve_one(certificate.config());
    let offer = Offer {
        groups: vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
        ..Offer::default()
    };
    let client = connect(address, &certificate, offer).expect("connected");
    assert_eq!(
        client.conn.handshake_kind(),
        Some(rustls::HandshakeKind::Full)
    );
    let agreed = server.join().expect("served").expect("a handshake");
    assert_eq!(agreed, Some(NamedGroup::X25519));
}

/// The Gateway speaks HTTP/1.1 alone, and says so to a client that asks.
#[test]
fn a_client_is_told_http_1_1_and_one_that_has_none_is_refused() {
    let certificate = Certificate::of_loopback();
    for (offered, agreed) in [
        (vec![&b"h2"[..], HTTP_1_1], Some(HTTP_1_1)),
        (vec![b"h2"], None),
    ] {
        let (address, server) = serve_one(certificate.config());
        let offer = Offer {
            protocols: offered.into_iter().map(<[u8]>::to_vec).collect(),
            ..Offer::default()
        };
        let client = connect(address, &certificate, offer);
        assert_eq!(client.is_ok(), agreed.is_some());
        if let Ok(client) = client {
            assert_eq!(client.conn.alpn_protocol(), agreed);
        }
        assert_eq!(server.join().expect("served").is_ok(), agreed.is_some());
    }
}

/// A client that knows TLS 1.2 at most: rustls is compiled without it here, so its first message is written
/// out. It has no `supported_versions`, which is how TLS 1.3 is asked for.
#[test]
fn a_client_of_tls_1_2_is_refused() {
    let mut hello = vec![0x03, 0x03];
    hello.extend([7; 32]);
    // No session, one suite (ECDHE-ECDSA-AES128-GCM-SHA256), no compression, then the extensions: the group
    // secp256r1, its uncompressed points and one signature scheme.
    hello.extend([0, 0, 2, 0xc0, 0x2b, 1, 0]);
    let extensions = [
        &[0x00, 0x0a, 0, 4, 0, 2, 0x00, 0x17][..],
        &[0x00, 0x0b, 0, 2, 1, 0],
        &[0x00, 0x0d, 0, 4, 0, 2, 0x04, 0x03],
    ]
    .concat();
    let len = |bytes: &[u8]| u16::try_from(bytes.len()).expect("short").to_be_bytes();
    hello.extend(len(&extensions));
    hello.extend(extensions);
    let mut handshake = vec![1, 0];
    handshake.extend(len(&hello));
    handshake.extend(hello);
    let mut record = vec![22, 3, 1];
    record.extend(len(&handshake));
    record.extend(handshake);

    let mut server = ServerConnection::new(Certificate::of_loopback().config()).expect("a server");
    server.read_tls(&mut record.as_slice()).expect("read");
    let refused = server.process_new_packets().expect_err("refused");
    assert_eq!(
        refused,
        rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::SupportedVersionsExtensionRequired
        )
    );
}

/// AC2: the pair among the credentials is what is served.
#[test]
fn the_instance_certificate_is_read_from_the_credentials() {
    let directory = scratch();
    let first = Certificate::of_loopback();
    first.install(&directory);
    let config = of_instance(&directory).expect("read").expect("there").tls;
    let (address, server) = serve_one(config);
    connect(address, &first, Offer::default()).expect("the certificate of the credentials");
    assert!(server.join().expect("served").is_ok());

    // Renewed, and read by the process that starts next: the old one is served no more.
    let renewed = Certificate::of_loopback();
    renewed.install(&directory);
    let config = of_instance(&directory).expect("read").expect("there").tls;
    let (address, _server) = serve_one(Arc::clone(&config));
    connect(address, &renewed, Offer::default()).expect("the renewed certificate");
    let (address, _server) = serve_one(config);
    assert!(connect(address, &first, Offer::default()).is_err());
}

#[test]
fn a_certificate_with_its_chain_is_read() {
    let directory = scratch();
    let leaf = Certificate::of_loopback();
    leaf.install(&directory);
    let issuer = pem("CERTIFICATE", &Certificate::of_loopback().der);
    let path = directory.join(CERTIFICATE);
    let chain = fs::read_to_string(&path).expect("read") + &issuer;
    fs::write(path, chain).expect("written");
    let read = of_instance(&directory).expect("read").expect("there");
    assert_eq!(read.chain.len(), 2);
}

#[test]
fn an_instance_without_a_certificate_has_none() {
    assert!(of_instance(&scratch()).expect("read").is_none());
}

/// A renewal that went wrong is seen by the hook that asked for the reload, since the Gateway does not start.
#[test]
fn half_a_pair_or_a_wrong_one_is_refused() {
    let refused = |change: &dyn Fn(&Path)| {
        let directory = scratch();
        Certificate::of_loopback().install(&directory);
        change(&directory);
        refusal(&directory).to_string()
    };
    for name in [CERTIFICATE, PRIVATE_KEY] {
        let missing = refused(&|directory| {
            fs::remove_file(directory.join(name)).expect("removed");
        });
        assert!(missing.contains(&format!("{name} is missing")), "{missing}");
        let empty = refused(&|directory| fs::write(directory.join(name), "").expect("written"));
        assert!(empty.contains(&format!("{name} holds no")), "{empty}");
        let unreadable = refused(&|directory| {
            fs::remove_file(directory.join(name)).expect("removed");
            fs::create_dir(directory.join(name)).expect("made");
        });
        assert!(unreadable.contains("cannot be read"), "{unreadable}");
    }
    let of_another = refused(&|directory| {
        let key = pem("EC PRIVATE KEY", &Certificate::of_loopback().key);
        fs::write(directory.join(PRIVATE_KEY), key).expect("written");
    });
    assert!(of_another.contains("are refused"), "{of_another}");
}

/// No text of an error has the key in it.
#[test]
fn an_error_says_nothing_of_the_key() {
    let directory = scratch();
    Certificate::of_loopback().install(&directory);
    fs::write(directory.join(PRIVATE_KEY), "a-secret-in-a-wrong-file").expect("written");
    let error = refusal(&directory);
    assert!(!format!("{error} {error:?}").contains("a-secret"));
}

/// The key of the temporary certificate has no public key in it, and is refused with another certificate.
#[test]
fn the_temporary_certificate_goes_with_its_key() {
    let certificate = Certificate::of_loopback();
    assert!(
        config(
            vec![certificate.der.clone().into()],
            private_key(&certificate)
        )
        .is_ok()
    );
    let mut mixed = certificate.temporary();
    mixed.private_key = Certificate::of_loopback().key;
    assert!(of_setup(mixed).is_err());
}
