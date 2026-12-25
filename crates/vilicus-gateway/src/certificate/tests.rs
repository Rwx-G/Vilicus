//! AC2 of Story 8.3 and D186: what the operator is told of the files they gave.

use super::*;
use crate::test_support::{Certificate, Says};

const NAME: &str = "home.example.org";

/// The first of January 2030, in seconds.
const NOW: u64 = 1_893_456_000;

fn authority() -> Certificate {
    Certificate::that(&Says {
        subject: "an authority",
        is_authority: true,
        ..Says::default()
    })
}

/// One for the name by `by`.
fn leaf(by: &Certificate) -> Certificate {
    Certificate::that(&Says {
        names: &[NAME],
        by: Some(by),
        ..Says::default()
    })
}

fn finding(chain: &[&Certificate]) -> CertificateFinding {
    let given = Given::Pair(Instance {
        chain: chain.iter().map(|one| one.der.clone().into()).collect(),
        tls: chain[0].config(),
    });
    let name = InstanceName::new(NAME).expect("a name");
    let now = UnixTime::since_unix_epoch(Duration::from_secs(NOW));
    let found = given.finding(&name, now);
    let expected = match &found.finding {
        CertificateFinding::Ready(ready) => Some(ready.valid_until),
        // The last second of 2029: one that is over still says when that was, for the alert.
        CertificateFinding::Expired => {
            Some(UtcMillis::parse_rfc3339("2029-12-31T23:59:59Z").expect("valid"))
        }
        _ => None,
    };
    assert_eq!(found.ends, expected);
    let is_ready = matches!(found.finding, CertificateFinding::Ready(_));
    assert_eq!(found.problem.is_none(), is_ready, "{:?}", found.problem);
    found.finding
}

fn ready(has_own_authority: bool) -> CertificateFinding {
    CertificateFinding::Ready(ReadyCertificate {
        // The last of December 2049.
        valid_until: UtcMillis::from_millis(2_524_607_999_000).expect("in range"),
        has_own_authority,
    })
}

/// A file has the certificate of the name and what leads to its authority. The last one may be one that others vouch
/// for, as public authorities have it, or the authority of a household.
#[test]
fn a_whole_chain_is_ready() {
    let root = authority();
    let between = Certificate::that(&Says {
        subject: "between",
        is_authority: true,
        by: Some(&root),
        ..Says::default()
    });
    let own = leaf(&between);
    assert_eq!(finding(&[&own, &between]), ready(false));
    assert_eq!(finding(&[&own, &between, &root]), ready(true));
    // One that vouches for itself: a device takes it once it was told to.
    let alone = Certificate::that(&Says {
        names: &[NAME],
        ..Says::default()
    });
    assert_eq!(finding(&[&alone]), ready(true));
    let wide = Certificate::that(&Says {
        names: &["*.example.org"],
        by: Some(&root),
        ..Says::default()
    });
    assert_eq!(finding(&[&wide, &root]), ready(true));
    // The end that comes first is told, whichever certificate that is needed has it.
    let early = Certificate::that(&Says {
        subject: "an authority",
        is_authority: true,
        valid: [b"200101000000Z", b"310101000000Z"],
        ..Says::default()
    });
    let CertificateFinding::Ready(told) = finding(&[&leaf(&early), &early]) else {
        panic!("it is good");
    };
    let expected = UtcMillis::parse_rfc3339("2031-01-01T00:00:00Z").expect("valid");
    assert_eq!(told.valid_until, expected);
}

/// A certificate that nothing needs says nothing of the end: one that is over, or that ends before the others. One that
/// is needed does.
#[test]
fn the_end_is_of_what_the_chain_needs() {
    let root = authority();
    let ending = |subject, end| {
        Certificate::that(&Says {
            subject,
            is_authority: true,
            valid: [b"100101000000Z", end],
            by: Some(&root),
            ..Says::default()
        })
    };
    let own = leaf(&root);
    // The first is over since before the others began.
    for end in [b"150101000000Z", b"291231235959Z", b"310101000000Z"] {
        let unneeded = ending("between", end);
        assert_eq!(finding(&[&own, &unneeded, &root]), ready(true));
    }
    let between = ending("between", b"310101000000Z");
    let over = ending("another", b"291231235959Z");
    let CertificateFinding::Ready(told) = finding(&[&leaf(&between), &over, &between, &root])
    else {
        panic!("it is good");
    };
    let expected = UtcMillis::parse_rfc3339("2031-01-01T00:00:00Z").expect("valid");
    assert_eq!(told.valid_until, expected);
}

#[test]
fn what_is_wrong_with_a_certificate_is_told() {
    let root = authority();
    let own = leaf(&root);
    assert_eq!(finding(&[&own]), CertificateFinding::ChainIncomplete);
    let other = Certificate::that(&Says {
        subject: "another authority",
        is_authority: true,
        ..Says::default()
    });
    assert_eq!(
        finding(&[&own, &other]),
        CertificateFinding::ChainIncomplete
    );
    let elsewhere = Certificate::that(&Says {
        names: &["other.example.org", "example.org", "*.home.example.org"],
        by: Some(&root),
        ..Says::default()
    });
    assert_eq!(finding(&[&elsewhere, &root]), CertificateFinding::OtherName);
    for (valid, expected) in [
        (
            [b"200101000000Z", b"291231235959Z"],
            CertificateFinding::Expired,
        ),
        (
            [b"300101000001Z", b"491231235959Z"],
            CertificateFinding::NotYetValid,
        ),
    ] {
        let one = Certificate::that(&Says {
            names: &[NAME],
            valid,
            by: Some(&root),
            ..Says::default()
        });
        assert_eq!(finding(&[&one, &root]), expected);
    }
    // An authority that is over, or not there yet, under a certificate that is good.
    for (valid, expected) in [
        (
            [b"200101000000Z", b"291231235959Z"],
            CertificateFinding::Expired,
        ),
        (
            [b"300101000001Z", b"491231235959Z"],
            CertificateFinding::NotYetValid,
        ),
    ] {
        let authority = Certificate::that(&Says {
            subject: "an authority",
            is_authority: true,
            valid,
            ..Says::default()
        });
        assert_eq!(finding(&[&leaf(&authority), &authority]), expected);
    }
    // An authority that signs with the name of the right one and another key.
    let forged = authority();
    assert_eq!(finding(&[&own, &forged]), CertificateFinding::Refused);
}

/// What cannot be served has no TLS, and is told by what is wrong with the files.
#[test]
fn files_that_make_no_pair_are_told_apart() {
    use crate::tls::{CERTIFICATE, PRIVATE_KEY, of_instance};
    let name = InstanceName::new(NAME).expect("a name");
    let of = |change: &dyn Fn(&std::path::Path)| {
        let directory = crate::test_support::scratch();
        Certificate::of_loopback().install(&directory);
        change(&directory);
        let given = match of_instance(&directory) {
            Ok(instance) => instance.map_or(Given::Nothing, Given::Pair),
            Err(error) => Given::Refused(error),
        };
        assert!(given.tls().is_none());
        given.finding(&name, UnixTime::now()).finding
    };
    let remove = |directory: &std::path::Path, name| {
        std::fs::remove_file(directory.join(name)).expect("removed");
    };
    for one in [CERTIFICATE, PRIVATE_KEY] {
        assert_eq!(of(&|at| remove(at, one)), CertificateFinding::Incomplete);
        let garbled = of(&|at| std::fs::write(at.join(one), "none").expect("written"));
        assert_eq!(garbled, CertificateFinding::Unreadable);
    }
    let nothing = of(&|at| {
        remove(at, CERTIFICATE);
        remove(at, PRIVATE_KEY);
    });
    assert_eq!(nothing, CertificateFinding::Missing);
    let other_key = of(&|at| {
        let other = crate::test_support::scratch();
        Certificate::of_loopback().install(&other);
        std::fs::copy(other.join(PRIVATE_KEY), at.join(PRIVATE_KEY)).expect("copied");
    });
    assert_eq!(other_key, CertificateFinding::OtherKey);
}
