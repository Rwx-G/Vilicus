//! The temporary certificate (Story 7.1, AC4 and AC6): what it signs against OpenSSL, the names it has and
//! those it does not. That a TLS client takes it for the addresses in it is a test of the Gateway.

use super::*;
use crate::key::Slot;
use crate::test_support::{hex, key_memory};

/// The P-256 private key of RFC 6979, appendix A.2.5.
pub(crate) const SCALAR: &str = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";

fn at(text: &str) -> UtcMillis {
    UtcMillis::parse_rfc3339(text).expect("a date")
}

fn planted(scalar: [u8; KEY_LEN]) -> SymmetricKey {
    key_memory();
    let mut slot = Slot::new().expect("slot");
    slot.with_key_mut(|key| *key = scalar).expect("planted");
    SymmetricKey::from_slot(slot)
}

fn issue(scalar: [u8; KEY_LEN], addresses: &[&str]) -> Result<SetupCertificate, CryptoError> {
    let addresses: Vec<IpAddr> = addresses
        .iter()
        .map(|address| address.parse().expect("an address"))
        .collect();
    let serial = core::array::from_fn(|index| 0x40 + u8::try_from(index).expect("small"));
    SetupCertificate::with_key(
        planted(scalar),
        &serial,
        &addresses,
        at("2026-12-24T10:00:00Z"),
    )
}

fn scalar() -> [u8; KEY_LEN] {
    hex(SCALAR).try_into().expect("32 bytes")
}

/// Pinned against OpenSSL 3.5.7: the `TBSCertificate` of `openssl req -x509` with the key of RFC 6979, the
/// same serial number, validity, subject and extensions, and no key identifiers.
#[test]
fn what_is_signed_is_what_openssl_signs() {
    let made = issue(scalar(), &["127.0.0.1", "192.0.2.10", "2001:db8::10"]).expect("issued");
    let expected = hex(concat!(
        "30820132a0030201020210404142434445464748494a4b4c4d4e4f300a06082a8648ce3d040302301831163014060355",
        "04030c0d56696c69637573207365747570301e170d3236313232333130303030305a170d323730313233313030303030",
        "5a30183116301406035504030c0d56696c696375732073657475703059301306072a8648ce3d020106082a8648ce3d03",
        "01070342000460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41a",
        "e9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299a35e305c300c0603551d130101ff04023000300e0603551d0f01",
        "01ff04040302078030130603551d25040c300a06082b0601050507030130270603551d110420301e87047f0000018704",
        "c000020a871020010db8000000000000000000000010",
    ));
    // The outer sequence has a length of two bytes.
    assert_eq!(made.certificate()[4..4 + expected.len()], expected);
    assert_eq!(made.fingerprint(), aws_lc::sha256(made.certificate()));
}

/// D138: IP addresses alone. A `dNSName` has the tag 0x82, and the only text is the subject's.
#[test]
fn it_names_the_addresses_given_and_no_host() {
    let addresses = ["127.0.0.1", "::1", "10.0.0.10"];
    let made = issue(scalar(), &addresses).expect("issued");
    let id = der(tag::OBJECT_IDENTIFIER, &[oid::SUBJECT_ALT_NAME]);
    let certificate = made.certificate();
    let start = certificate
        .windows(id.len())
        .position(|window| window == id)
        .expect("the names");
    // The octet string and the sequence, each with a length of one byte.
    let names = &certificate[start + id.len() + 4..];
    let mut expected = Vec::new();
    for address in addresses {
        match address.parse().expect("an address") {
            IpAddr::V4(address) => expected.extend(der(0x87, &[&address.octets()])),
            IpAddr::V6(address) => expected.extend(der(0x87, &[&address.octets()])),
        }
    }
    assert!(names.starts_with(&expected));
    let names_len = usize::from(certificate[start + id.len() + 3]);
    assert_eq!(names_len, expected.len(), "nothing after them");
}

#[test]
fn two_certificates_share_neither_key_nor_serial() {
    key_memory();
    let now = at("2026-12-24T10:00:00Z");
    let issue = || SetupCertificate::issue(&[IpAddr::from([127, 0, 0, 1])], now).expect("issued");
    let (one, other) = (issue(), issue());
    let serial = |made: &SetupCertificate| made.certificate()[15..15 + SERIAL_LEN].to_vec();
    assert_ne!(serial(&one), serial(&other));
    for made in [&one, &other] {
        let first = serial(made)[0];
        assert!((0x40..0x80).contains(&first), "{first:#x}");
    }
    let key = |made: &SetupCertificate| made.with_private_key(<[u8]>::to_vec).expect("lent");
    assert_ne!(key(&one), key(&other));
    assert_ne!(one.fingerprint(), other.fingerprint());
}

#[test]
fn a_scalar_out_of_range_is_refused() {
    let order = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    for refused in [
        [0; KEY_LEN],
        order.try_into().expect("32 bytes"),
        [0xff; KEY_LEN],
    ] {
        let made = issue(refused, &["127.0.0.1"]);
        assert_eq!(made.err(), Some(CryptoError::Derive));
    }
}

#[test]
fn it_is_valid_from_the_day_before_to_the_end_of_its_life() {
    let made = issue(scalar(), &["127.0.0.1"]).expect("issued");
    for (now, is_valid) in [
        ("2026-12-23T09:59:59Z", false),
        ("2026-12-23T10:00:00Z", true),
        ("2027-01-22T09:59:59Z", true),
        ("2027-01-22T10:00:00Z", false),
    ] {
        assert_eq!(made.is_valid_for_a_day(at(now)), is_valid, "{now}");
    }
    let last = SetupCertificate::issue(&[], UtcMillis::MAX);
    assert_eq!(last.err(), Some(CryptoError::CreationTime));
}

/// RFC 5280, section 4.1.2.5: the form changes with the year 2050. And X.690: a length from 128 on says how
/// many bytes it takes.
#[test]
fn der_changes_form_where_the_standards_say() {
    assert_eq!(time(at("2049-12-31T23:59:59Z")), b"\x17\x0d491231235959Z");
    assert_eq!(time(at("2050-01-01T00:00:00Z")), b"\x18\x0f20500101000000Z");
    assert_eq!(time(at("1949-12-31T23:59:59Z")), b"\x18\x0f19491231235959Z");
    for (len, start) in [
        (0, &[0x04, 0x00][..]),
        (127, &[0x04, 0x7f]),
        (128, &[0x04, 0x81, 0x80]),
        (255, &[0x04, 0x81, 0xff]),
        (256, &[0x04, 0x82, 0x01, 0x00]),
    ] {
        let value = der(tag::OCTET_STRING, &[&vec![0xaa; len]]);
        assert!(value.starts_with(start), "{len}");
        assert_eq!(value.len(), start.len() + len);
    }
}
