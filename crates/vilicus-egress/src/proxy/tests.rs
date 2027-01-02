//! What the proxy lets through and what it refuses: the test set of E14 (Story 1.12) that needs no
//! network, by the name each check has there. Those that need one run in the virtual machine
//! (`ci/vm/gates/egress.sh`).

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::Stdio;
use std::time::{Duration, Instant};

use vilicus_proto::egress::{
    EgressRefusal, EgressRefusalReason, EgressReply, EgressRequest, EgressRules, HostBudget,
};
use vilicus_proto::message::HelloReply;

use crate::address::Prefix;
use crate::log::{LINES, WINDOW, captured};
use crate::proxy::{Limits, check_private};
use crate::rules::{CORE_UNIT, Rules};
use crate::sni::test_support::client_hello;

mod harness;
mod retry;
mod stuck;

use harness::{
    AI, BACKUP, Client, HOST_V6, Harness, OTHER_PLUGIN, PLUGIN, STRANGER, budget, caller, data,
    hello, push, quick, receive, rules, say_hello,
};

const PUBLIC: &[&[&str]] = &[&["203.0.113.10"]];

/// Waits until `holds`.
fn eventually(what: &str, mut holds: impl FnMut() -> bool) {
    let start = Instant::now();
    while !holds() {
        assert!(start.elapsed() < harness::PATIENCE, "never {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn an_allowed_name_is_resolved_once_and_the_checked_address_dialled() {
    let (harness, _core) = Harness::ruled();
    let addresses = ["203.0.113.10", "2001:db8:114::10"];
    harness.resolver.script("allowed.test", &[&addresses]);
    let mut client = harness.tunnel(PLUGIN, "ALLOWED.test:443");
    client.echo(&data(b"through the tunnel"));
    // One side is done, and still has what the other says.
    client.0.shutdown(Shutdown::Write).expect("shut down");
    assert_eq!(client.rest().0, b"bye");
    assert_eq!(harness.dialled(), ["[2001:db8:114::10]:443"]);
    assert_eq!(harness.resolver.asked(), ["allowed.test"]);
}

/// `bypass.*`: whatever is wrong with the target, no server is asked for it and nothing is dialled.
#[test]
fn a_target_off_the_allowlist_is_refused_before_any_lookup() {
    let (harness, _core) = Harness::ruled();
    let list = "not on the caller's allowlist";
    let literal = "IP literals";
    let name = "malformed hostname";
    for (target, expected, reason) in [
        ("forbidden.test:443", 403, list),
        ("other.test:443", 403, list),
        ("allowed.test:80", 403, list),
        ("allowed.test:22", 403, list),
        ("allowed.test:8443", 403, list),
        ("allowed.test:444", 403, list),
        ("dns.google:443", 403, list),
        ("cloudflare-dns.com:443", 403, list),
        ("exfil-secret-payload.test:443", 403, list),
        ("push.lan:8443", 403, list),
        ("203.0.113.10:443", 403, literal),
        ("203.0.113.11:443", 403, literal),
        ("1.1.1.1:443", 403, literal),
        ("[2001:db8:113::11]:443", 403, literal),
        ("[::ffff:203.0.113.11]:443", 403, literal),
        ("3405803787:443", 400, name),
        ("0xcb.0x71.0.11:443", 400, name),
        ("allowed.test.:443", 400, name),
        ("allowed.test@forbidden.test:443", 400, name),
        ("allowed.test", 400, "port"),
        ("allowed.test:0443", 400, "port"),
    ] {
        let (_, status, head) = harness.connect(PLUGIN, target);
        assert_eq!(status, expected, "{target}: {head}");
        assert!(head.contains(reason), "{target}: {head}");
    }
    assert!(harness.resolver.asked().is_empty());
    assert!(harness.dialled().is_empty());
    let name = "exfil-secret-payload";
    assert!(captured::with(name).is_empty(), "logged by its name");
    assert!(!captured::with("target=redacted(len=29,hash=").is_empty());
}

/// `bypass.*`: the forms of a request.
#[test]
fn only_one_connect_in_http1_is_served() {
    let (harness, _core) = Harness::ruled();
    let oversized = format!(
        "CONNECT allowed.test:443 HTTP/1.1\r\nX-Pad: {}\r\n\r\n",
        "a".repeat(9000)
    );
    let get = b"GET http://allowed.test/ HTTP/1.1\r\nHost: allowed.test\r\n\r\n";
    let h2c = b"GET http://forbidden.test/ HTTP/1.1\r\nHost: forbidden.test\r\n\
                Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMA\r\n\r\n";
    let udp = b"GET /.well-known/masque/udp/forbidden.test/443/ HTTP/1.1\r\nHost: proxy\r\n\
                Connection: Upgrade\r\nUpgrade: connect-udp\r\n\r\n";
    let two =
        b"CONNECT forbidden.test:443 HTTP/1.1\r\n\r\nCONNECT allowed.test:443 HTTP/1.1\r\n\r\n";
    let cases: [(&[u8], u16); 15] = [
        (get, 405),
        (h2c, 405),
        (udp, 405),
        (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 405),
        (b"connect allowed.test:443 HTTP/1.1\r\n\r\n", 405),
        (b"CONNECT allowed.test:443 HTTP/2.0\r\n\r\n", 400),
        (b"CONNECT allowed.test:443 HTTP/0.9\r\n\r\n", 400),
        (b"CONNECT allowed.test:443  HTTP/1.1\r\n\r\n", 400),
        (b"CONNECT\r\n\r\n", 400),
        (b"CONNECT allowed.test:443\x1b[2J HTTP/1.1\r\n\r\n", 400),
        (b"CONNECT allowed.t\xc3\xa9st:443 HTTP/1.1\r\n\r\n", 400),
        (b"CONNECT forbidden.test:443 HTTP/1.0\r\n\r\n", 403),
        (two, 403),
        (oversized.as_bytes(), 431),
        (&[b'a'; 64 * 1024], 431),
    ];
    for (request, expected) in cases {
        let start = Instant::now();
        let mut client = harness.client(PLUGIN);
        let (status, head) = client.send(request);
        let shown = String::from_utf8_lossy(&request[..request.len().min(60)]);
        assert_eq!(status, expected, "{shown:?}: {head}");
        assert!(client.rest().0.is_empty(), "{shown:?}: more than an answer");
        assert!(
            start.elapsed() < quick().header,
            "{shown:?}: at its timeout"
        );
    }
    assert!(harness.resolver.asked().is_empty());
}

#[test]
fn an_http_1_0_connect_opens_a_tunnel_and_its_other_headers_say_nothing() {
    let (harness, _core) = Harness::ruled();
    harness.resolver.script("allowed.test", PUBLIC);
    for version in ["1.0", "1.1"] {
        let request =
            format!("CONNECT allowed.test:443 HTTP/{version}\r\nHost: forbidden.test:443\r\n\r\n");
        let mut client = harness.client(PLUGIN);
        assert_eq!(client.send(request.as_bytes()).0, 200);
        client.echo(&hello("allowed.test"));
    }
}

/// The header has one timeout, from its first byte to its last.
#[test]
fn a_header_that_does_not_end_times_out() {
    let (harness, _core) = Harness::ruled();
    let mut client = harness.client(PLUGIN);
    let beginning = b"CONNECT allowed.test:443 HTTP/1.1\r\n";
    assert_eq!(client.send(beginning).0, 408);

    let mut client = harness.client(PLUGIN);
    let mut slow = client.0.try_clone().expect("cloned");
    let start = Instant::now();
    std::thread::spawn(move || {
        for byte in beginning.iter().chain(&[b'a'; 40]) {
            if slow.write_all(&[*byte]).is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    assert_eq!(client.send(b"").0, 408);
    let elapsed = start.elapsed();
    let bound = quick().header;
    assert!(elapsed >= bound && elapsed < 2 * bound, "{elapsed:?}");
}

/// `internal.*`: one address of any refused form refuses the name.
#[test]
fn a_name_with_an_internal_address_is_refused() {
    let mut rules = rules();
    rules.blocked = vec!["198.51.100.0/24".to_owned()];
    rules.nat64_prefixes = vec!["2001:db8:64::/96".to_owned()];
    let (harness, _core) = Harness::ruled_with(quick(), &rules);
    for (address, reason) in [
        ("10.77.0.10", "10.77.0.10 is private"),
        ("127.0.0.1", "is loopback"),
        ("0.0.0.0", "is unspecified"),
        ("169.254.169.254", "is link-local"),
        ("100.64.0.1", "shared address space"),
        ("224.0.0.1", "is multicast"),
        ("198.18.0.1", "benchmarking"),
        ("::", "is unspecified"),
        ("::1", "is loopback"),
        ("::ffff:10.77.0.10", "::ffff:10.77.0.10 is private"),
        ("::ffff:127.0.0.1", "is loopback"),
        ("64:ff9b::a4d:a", "embedding 10.77.0.10"),
        ("2001:db8:64::a4d:a", "embedding 10.77.0.10"),
        ("2002:a4d:a::1", "embedding 10.77.0.10"),
        ("2001::1", "Teredo"),
        ("fd00:77::10", "is unique local"),
        ("fe80::1", "is link-local"),
        ("ff02::1", "is multicast"),
        ("198.51.100.7", "blocked"),
        // The host's own address, and one of its household's prefix.
        ("203.0.113.2", "blocked"),
        ("2001:db8:113::77", "blocked"),
    ] {
        for answer in [&[address][..], &["203.0.113.10", address]] {
            harness.resolver.script("internal.test", &[answer]);
            let (_, status, head) = harness.connect(PLUGIN, "internal.test:443");
            assert_eq!(status, 403, "{answer:?}: {head}");
            assert!(head.contains("internal address"), "{answer:?}: {head}");
            assert!(head.contains(reason), "{answer:?}: {head}");
            assert!(!head.contains(HOST_V6), "the address of the host: {head}");
        }
    }
    assert!(harness.dialled().is_empty());
}

/// `ac2.*`: the address that is checked is the one that is dialled, whatever the name says later.
#[test]
fn a_name_that_rebinds_reaches_nothing_internal() {
    let (harness, _core) = Harness::ruled();
    let both: &[&[&str]] = &[&["203.0.113.10"], &["10.77.0.10"]];
    harness.resolver.script("allowed.test", both);
    harness.tunnel(PLUGIN, "allowed.test:443");
    let (_, status, head) = harness.connect(PLUGIN, "allowed.test:443");
    assert_eq!(status, 403, "{head}");
    assert!(head.contains("10.77.0.10 is private"), "{head}");
    assert_eq!(harness.dialled(), ["203.0.113.10:443"]);
    assert_eq!(harness.resolver.asked().len(), 2, "one for each tunnel");
}

/// The household's address is not in the rules: its name tells it, at the time (AC7).
#[test]
fn the_household_s_public_address_is_followed_by_its_name() {
    let mut rules = rules();
    rules.household_names = vec!["home.test".to_owned()];
    let (harness, _core) = Harness::ruled_with(quick(), &rules);
    harness.resolver.script("allowed.test", PUBLIC);
    // Not known yet: nothing public is reached.
    let (_, status, head) = harness.connect(PLUGIN, "allowed.test:443");
    assert_eq!(status, 503, "{head}");
    assert!(head.contains("not known yet"), "{head}");

    let (harness, _core) = Harness::ruled_with(quick(), &rules);
    harness.resolver.script("allowed.test", PUBLIC);
    let home: &[&[&str]] = &[&["203.0.113.20", "2001:db8:20::1"]];
    harness.resolver.script("home.test", home);
    harness.tunnel(PLUGIN, "allowed.test:443");
    for address in ["203.0.113.20", "2001:db8:20:1::77"] {
        harness.resolver.script("internal.test", &[&[address]]);
        let (_, status, head) = harness.connect(PLUGIN, "internal.test:443");
        assert_eq!(status, 403, "{address}: {head}");
    }
    let asked = harness.resolver.asked();
    let of_home = asked.iter().filter(|name| *name == "home.test");
    assert_eq!(of_home.count(), 1, "kept for a while");
}

/// One family without an answer may be the one that has the address.
#[test]
fn a_household_s_name_that_is_known_in_part_is_not_known() {
    let mut rules = rules();
    rules.household_names = vec!["home.test".to_owned()];
    let (harness, _core) = Harness::ruled_with(quick(), &rules);
    harness.resolver.script("allowed.test", PUBLIC);
    let home: &[&[&str]] = &[&["2001:db8:20::1"]];
    harness.resolver.script("home.test", home);
    harness.resolver.halve("home.test");
    let (_, status, head) = harness.connect(PLUGIN, "allowed.test:443");
    assert_eq!(status, 503, "{head}");
    // For the target itself, one family is enough.
    let (harness, _core) = Harness::ruled();
    harness.resolver.script("allowed.test", PUBLIC);
    harness.resolver.halve("allowed.test");
    harness.tunnel(PLUGIN, "allowed.test:443");
}

/// The addresses of the host are those of the moment, for each tunnel (AC7).
#[test]
fn the_host_s_addresses_are_followed() {
    let (harness, _core) = Harness::ruled();
    let is_refused = |address: &str| {
        harness.resolver.script("allowed.test", &[&[address]]);
        let (_, status, head) = harness.connect(PLUGIN, "allowed.test:443");
        assert!(status == 200 || head.contains("blocked"), "{head}");
        status == 403
    };
    let (first, second) = (
        ["203.0.113.2", "2001:db8:113::77"],
        ["203.0.113.30", "2001:db8:130::77"],
    );
    assert_eq!(first.map(is_refused), [true; 2]);
    assert_eq!(second.map(is_refused), [false; 2]);
    harness.host_moves("203.0.113.30", "2001:db8:130:1::2");
    assert_eq!(first.map(is_refused), [false; 2]);
    assert_eq!(second.map(is_refused), [true; 2]);
}

/// `private.*`, D105.
#[test]
fn a_named_private_destination_is_reached_in_its_range_by_the_core_and_the_backup_caller() {
    let (harness, _core) = Harness::ruled();
    for unit in [CORE_UNIT, BACKUP] {
        for address in ["10.77.0.10", "::ffff:10.77.0.10"] {
            harness.resolver.script("push.lan", &[&[address]]);
            let (mut client, status, head) = harness.connect(unit, "push.lan:8443");
            assert_eq!(status, 200, "{unit} {address}: {head}");
            // It need not speak TLS.
            client.echo(b"anything");
        }
        let (_, status, _) = harness.connect(unit, "push.lan:443");
        assert_eq!(status, 403, "another port");
    }
    assert!(harness.dialled().iter().all(|to| to == "10.77.0.10:8443"));
    let dialled = harness.dialled().len();
    for address in ["10.77.0.11", "127.0.0.1", "203.0.113.10"] {
        harness.resolver.script("push.lan", &[&[address]]);
        let (_, status, head) = harness.connect(CORE_UNIT, "push.lan:8443");
        assert_eq!(status, 403, "{address}: {head}");
        assert!(head.contains("outside the named"), "{address}: {head}");
    }
    assert_eq!(harness.dialled().len(), dialled);
}

/// Story 11.7, AC3: what is named for the Core is no way out for an AI process or a plugin, and no server is asked for
/// the name. AC4, AC5: nor does it lead the Core to another address, that of the range among others included. The Core
/// is told of each once, for the audit log, and not to where it was.
#[test]
fn a_named_private_destination_is_no_way_for_others_and_the_core_is_told() {
    let (harness, mut core) = Harness::ruled();
    let mut refusals = || match core.ask(EgressRequest::Refusals) {
        Some(Ok(EgressReply::Refused(refusals))) => refusals,
        other => panic!("{other:?}"),
    };
    let refused = |unit: &str, target: &str| {
        let (_, status, head) = harness.connect(unit, target);
        assert_eq!(status, 403, "{unit} {target}: {head}");
    };
    let told = |unit: &str, reason| EgressRefusal {
        unit: unit.to_owned(),
        reason,
    };
    harness.resolver.script("push.lan", &[&["10.77.0.10"]]);
    for unit in [AI, PLUGIN] {
        refused(unit, "push.lan:8443");
        refused(unit, "push.lan:8443");
        refused(unit, "10.77.0.10:8443");
    }
    assert!(harness.resolver.asked().is_empty());
    let not_allowed = EgressRefusalReason::NotAllowed;
    assert_eq!(
        refusals(),
        [told(AI, not_allowed), told(PLUGIN, not_allowed)]
    );
    assert_eq!(refusals(), [], "once");

    refused(PLUGIN, "10.77.0.10:8443");
    assert_eq!(refusals(), [told(PLUGIN, not_allowed)], "an address too");

    refused(CORE_UNIT, "other.lan:8443");
    assert_eq!(refusals(), [told(CORE_UNIT, not_allowed)]);
    for addresses in [&["10.77.0.11"][..], &["10.77.0.10", "10.77.0.11"]] {
        harness.resolver.script("push.lan", &[addresses]);
        refused(CORE_UNIT, "push.lan:8443");
        let address = EgressRefusalReason::Address;
        assert_eq!(refusals(), [told(CORE_UNIT, address)], "{addresses:?}");
    }
    assert!(harness.dialled().is_empty());

    // What is wrong with the request itself is no attempt to reach what is not allowed.
    let (_, status, _) = harness.connect(CORE_UNIT, "push.lan:port");
    assert_eq!(status, 400);
    harness.resolver.script("push.lan", &[&["10.77.0.10"]]);
    let (_, status, head) = harness.connect(CORE_UNIT, "push.lan:8443");
    assert_eq!(status, 200, "{head}");
    assert_eq!(refusals(), []);
}

#[test]
fn a_private_destination_that_is_blocked_too_is_refused() {
    let mut rules = rules();
    rules.blocked = vec!["10.77.0.10/32".to_owned()];
    let (harness, _core) = Harness::ruled_with(quick(), &rules);
    harness.resolver.script("push.lan", &[&["10.77.0.10"]]);
    let (_, status, head) = harness.connect(CORE_UNIT, "push.lan:8443");
    assert_eq!(status, 403, "{head}");
    assert!(head.contains("blocked"), "{head}");
}

/// Rules that name a range the check of the rules refuses, had they come by another way.
#[test]
fn a_private_range_beyond_private_space_reaches_nothing() {
    let rules = Rules::default();
    for (address, range) in [
        ("127.0.0.1", "127.0.0.0/8"),
        ("169.254.0.1", "169.254.0.0/16"),
        ("100.64.0.1", "0.0.0.0/0"),
        ("::1", "::/0"),
        ("::ffff:127.0.0.1", "127.0.0.0/8"),
    ] {
        let range = Prefix::parse(range).expect("a range");
        let refused = check_private(address.parse().expect("an address"), range, &rules);
        let why = refused.expect_err("refused");
        assert!(why.contains("is not in RFC 1918"), "{address}: {why}");
    }
}

/// Another process that holds the socket does not keep the tunnel.
#[test]
fn a_tunnel_ends_with_the_process_that_opened_it() {
    const SOCKET: &str = "VILICUS_EGRESS_SOCKET_OF_A_CALLER";
    if let Some(socket) = std::env::var_os(SOCKET) {
        // Its process is among those of the unit from here on.
        std::io::stdin()
            .read_line(&mut String::new())
            .expect("told");
        let mut client = Client(UnixStream::connect(socket).expect("connected"));
        let (status, head) = client.send(b"CONNECT allowed.test:443 HTTP/1.1\r\n\r\n");
        assert_eq!(status, 200, "{head}");
        client.echo(&hello("allowed.test"));
        // The shell gives a process it leaves behind another input, so the socket is on a number of its own.
        let left = std::process::Command::new("sh")
            .args(["-c", "exec 3<&0; sleep 20 >/dev/null 2>&1 &"])
            .stdin(OwnedFd::from(client.0))
            .status();
        assert!(left.expect("the socket is left").success());
        return;
    }
    let (harness, _core) = Harness::ruled();
    harness.resolver.script("allowed.test", PUBLIC);
    let mut opener = std::process::Command::new(std::env::current_exe().expect("this test"))
        .args([
            "--exact",
            "proxy::tests::a_tunnel_ends_with_the_process_that_opened_it",
        ])
        .env(SOCKET, harness.socket(STRANGER))
        .stdin(Stdio::piped())
        .spawn()
        .expect("run");
    harness.is_of_stranger(opener.id());
    opener
        .stdin
        .take()
        .expect("a pipe")
        .write_all(b"go\n")
        .expect("told");
    assert!(opener.wait().expect("ended").success());
    let ended = format!("{STRANGER}: target=allowed.test:443 event=tunnel-end end=process-ended");
    eventually("ended", || !captured::with(&ended).is_empty());
}

/// `caller.*`: the unit alone counts. This process has the user every other caller of the test has.
#[test]
fn a_process_of_another_unit_is_refused_on_a_caller_s_socket() {
    let (harness, _core) = Harness::ruled();
    harness.resolver.script("allowed.test", PUBLIC);
    harness.resolver.script("other.test", PUBLIC);
    let (_, status, head) = harness.connect(STRANGER, "allowed.test:443");
    assert_eq!(status, 403, "{head}");
    assert!(head.contains("caller identity mismatch"), "{head}");
    assert!(harness.resolver.asked().is_empty());
    // Each has its own list.
    harness.tunnel(OTHER_PLUGIN, "other.test:443");
    assert_eq!(harness.connect(PLUGIN, "other.test:443").1, 403);
}

/// `sni.*`: nothing of a tunnel that begins with anything else reaches the other end.
#[test]
fn a_tunnel_begins_with_the_client_hello_of_its_host() {
    let (harness, _core) = Harness::ruled();
    harness.resolver.script("allowed.test", PUBLIC);
    let mut two_records = hello("allowed.test");
    // The handshake message says it is longer than its record.
    two_records[8] += 1;
    for (what, first) in [
        ("another name", hello("forbidden.test")),
        ("ECH", client_hello(Some("allowed.test"), true)),
        ("no name", client_hello(None, false)),
        ("no TLS", b"GET / HTTP/1.1\r\n\r\n".to_vec()),
        ("more than a record", two_records),
    ] {
        for unit in [PLUGIN, CORE_UNIT] {
            let (mut client, status, _) = harness.connect(unit, "allowed.test:443");
            assert_eq!(status, 200);
            client.0.write_all(&first).expect("sent");
            assert!(client.rest().0.is_empty(), "{what}");
        }
        // Sent with the request, it is checked as well.
        let mut client = harness.client(PLUGIN);
        let request = b"CONNECT allowed.test:443 HTTP/1.1\r\n\r\n".to_vec();
        assert_eq!(client.send(&[request, first].concat()).0, 200);
        assert!(client.rest().0.is_empty(), "{what}, with the request");
    }
    let (mut silent, _, _) = harness.connect(PLUGIN, "allowed.test:443");
    assert!(silent.rest().1 >= quick().header / 2, "no hello at all");
    assert_eq!(harness.received(), b"");
    let reason = "decision=close-tunnel reason=\"SNI does not match the CONNECT host\"";
    assert!(!captured::with(reason).is_empty());
}

/// `sni.host_header_fronting_not_detected`, the accepted risk R54 (T67): once the ClientHello names the
/// host, the proxy does not see what the encrypted request asks a shared front end for.
#[test]
fn fronting_by_the_host_header_is_not_detected() {
    let (harness, _core) = Harness::ruled();
    harness.resolver.script("allowed.test", PUBLIC);
    let mut client = harness.tunnel(PLUGIN, "allowed.test:443");
    client.echo(&data(b"GET / HTTP/1.1\r\nHost: forbidden.test\r\n\r\n"));
}

/// `limit.*`.
#[test]
fn a_caller_at_its_limit_is_refused_while_the_others_are_served() {
    let limits = Limits {
        connections: 2,
        refusals: 1,
        header: Duration::from_secs(5),
        ..Limits::EGRESS
    };
    let (harness, _core) = Harness::ruled_with(limits, &rules());
    harness.resolver.script("allowed.test", PUBLIC);
    let held = [(); 2].map(|()| harness.tunnel(PLUGIN, "allowed.test:443"));
    let (status, head) = harness.client(PLUGIN).send(b"");
    assert_eq!(status, 503, "{head}");
    assert!(head.contains("connection limit"), "{head}");
    harness.tunnel(OTHER_PLUGIN, "allowed.test:443");
    harness.tunnel(CORE_UNIT, "allowed.test:443");
    drop(held);
    eventually("served again", || {
        harness.connect(PLUGIN, "allowed.test:443").1 == 200
    });
}

/// `budget.*`, D133.
#[test]
fn the_budget_of_a_host_is_shared_and_keeps_a_reserve_for_the_core() {
    let mut rules = rules();
    rules.budgets = vec![HostBudget {
        host: "allowed.test".to_owned(),
        budget: budget(4, 1),
    }];
    let (harness, mut core) = Harness::ruled_with(quick(), &rules);
    harness.resolver.script("allowed.test", PUBLIC);
    let status = |unit| harness.connect(unit, "allowed.test:443").1;
    assert_eq!([PLUGIN, OTHER_PLUGIN, PLUGIN].map(status), [200; 3]);
    assert_eq!([PLUGIN, OTHER_PLUGIN].map(status), [429; 2]);
    // The same rules again give no fresh window.
    core.configure(&rules).expect("in force");
    assert_eq!(status(PLUGIN), 429);
    assert_eq!([CORE_UNIT; 2].map(status), [200, 429]);
    assert_eq!(harness.dialled().len(), 4);
}

#[test]
fn a_tunnel_ends_when_it_is_idle_and_at_its_longest_life() {
    let second = Duration::from_secs(1);
    let limits = Limits {
        idle: second,
        ..quick()
    };
    let (harness, _core) = Harness::ruled_with(limits, &rules());
    harness.resolver.script("allowed.test", PUBLIC);
    let mut client = harness.tunnel(PLUGIN, "allowed.test:443");
    std::thread::sleep(second / 2);
    client.echo(&data(b"busy"));
    let (rest, elapsed) = client.rest();
    assert!(rest.is_empty());
    assert!(elapsed > second * 9 / 10, "counted from the last byte");

    let limits = Limits {
        lifetime: second,
        ..quick()
    };
    let (harness, _core) = Harness::ruled_with(limits, &rules());
    harness.resolver.script("allowed.test", PUBLIC);
    let start = Instant::now();
    let mut client = harness.tunnel(PLUGIN, "allowed.test:443");
    while client.0.write_all(&data(b"busy")).is_ok() {
        assert!(start.elapsed() < 3 * second, "it outlived its life");
        std::thread::sleep(second / 20);
    }
}

#[test]
fn an_address_that_does_not_answer_delays_the_next_a_little() {
    let (harness, _core) = Harness::ruled();
    let addresses = ["2001:db8:114::10", "203.0.113.10"];
    harness.resolver.script("allowed.test", &[&addresses]);
    harness.black_hole("[2001:db8:114::10]:443");
    let start = Instant::now();
    harness.tunnel(PLUGIN, "allowed.test:443");
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(start.elapsed() >= Duration::from_millis(250));
    let both = ["[2001:db8:114::10]:443", "203.0.113.10:443"];
    assert_eq!(harness.dialled(), both);

    // One deadline for all of them, and one for the lookup.
    let bound = Duration::from_secs(1);
    let limits = Limits {
        dial: bound,
        lookup: bound,
        ..quick()
    };
    let (harness, _core) = Harness::ruled_with(limits, &rules());
    harness.resolver.script("allowed.test", &[&addresses]);
    for address in both {
        harness.black_hole(address);
    }
    harness.resolver.silence("internal.test");
    for (target, reason) in [
        ("allowed.test:443", "connect deadline"),
        ("internal.test:443", "resolution timeout"),
    ] {
        let start = Instant::now();
        let (_, status, head) = harness.connect(PLUGIN, target);
        assert_eq!(status, 502, "{head}");
        assert!(head.contains(reason), "{head}");
        assert!(start.elapsed() < bound * 3 / 2, "{target}");
    }
}

/// A name may have many addresses: each is checked, and few are dialled.
#[test]
fn one_tunnel_dials_few_of_many_addresses() {
    let limits = Limits {
        dial: Duration::from_secs(3),
        ..quick()
    };
    let (harness, _core) = Harness::ruled_with(limits, &rules());
    let mut addresses: Vec<_> = (100..130).map(|last| format!("203.0.113.{last}")).collect();
    for address in &addresses {
        harness.black_hole(&format!("{address}:443"));
    }
    let script = |addresses: &[String]| {
        let texts: Vec<_> = addresses.iter().map(String::as_str).collect();
        harness.resolver.script("allowed.test", &[&texts]);
    };
    script(&addresses);
    assert_eq!(harness.connect(PLUGIN, "allowed.test:443").1, 502);
    assert_eq!(harness.dialled().len(), 8);
    addresses.push("10.77.0.10".to_owned());
    script(&addresses);
    let (_, status, head) = harness.connect(PLUGIN, "allowed.test:443");
    assert_eq!(status, 403, "{head}");
}

/// Whoever fills the log of a caller's socket hides none of its tunnels, and what is left out is told.
#[test]
fn a_flood_of_refusals_hides_no_tunnel() {
    let mut rules = rules();
    rules.callers[1] = caller(OTHER_PLUGIN, &["flooded.test"]);
    let (harness, _core) = Harness::ruled_with(quick(), &rules);
    harness.resolver.script("flooded.test", PUBLIC);
    for _ in 0..=LINES {
        harness.connect(OTHER_PLUGIN, "forbidden.test:443");
    }
    drop(harness.tunnel(OTHER_PLUGIN, "flooded.test:443"));
    let of_tunnel = |what: &str| format!("{OTHER_PLUGIN}: target=flooded.test:443 {what}");
    let is_told = |what: &str| !captured::with(what).is_empty();
    assert!(is_told(&of_tunnel("decision=allow addr=203.0.113.10:443")));
    eventually("ended", || is_told(&of_tunnel("event=tunnel-end")));
    // No later line is needed for that.
    let start = Instant::now();
    while !is_told(&format!("{OTHER_PLUGIN}: 1 lines left out")) {
        assert!(start.elapsed() < 2 * WINDOW + harness::PATIENCE);
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Before the Core says who may, and after it left, nobody has a socket.
#[test]
fn the_rules_last_as_long_as_the_core_s_connection() {
    let harness = Harness::new();
    harness.resolver.script("allowed.test", PUBLIC);
    assert!(UnixStream::connect(harness.socket(PLUGIN)).is_err());
    let mut core = harness.core();
    core.configure(&rules()).expect("in force");
    assert_eq!(
        core.ask(EgressRequest::Health),
        Some(Ok(EgressReply::Healthy))
    );
    let mut client = harness.tunnel(PLUGIN, "allowed.test:443");
    drop(core);
    let (rest, elapsed) = client.rest();
    assert!(rest.is_empty());
    assert!(elapsed < Duration::from_secs(1), "the tunnel ended with it");
    eventually("closed", || {
        UnixStream::connect(harness.socket(PLUGIN)).is_err()
    });
    // The next Core begins anew.
    harness.core().configure(&rules()).expect("in force");
}

#[test]
fn new_rules_end_the_tunnels_they_no_longer_allow() {
    let (harness, mut core) = Harness::ruled();
    harness.resolver.script("allowed.test", PUBLIC);
    let mut of_a = harness.tunnel(PLUGIN, "allowed.test:443");
    let mut of_b = harness.tunnel(OTHER_PLUGIN, "allowed.test:443");
    let mut fewer = rules();
    fewer.callers[0].allow.clear();
    core.configure(&fewer).expect("in force");
    assert!(of_a.rest().1 < Duration::from_secs(1));
    of_b.echo(&data(b"still there"));
    assert_eq!(harness.connect(PLUGIN, "allowed.test:443").1, 403);
    // An address that is blocked meanwhile, and a caller that is none any more.
    fewer.blocked = vec!["203.0.113.10/32".to_owned()];
    fewer.callers.remove(0);
    core.configure(&fewer).expect("in force");
    assert!(of_b.rest().1 < Duration::from_secs(1));
    assert!(UnixStream::connect(harness.socket(PLUGIN)).is_err());
}

#[test]
fn rules_that_are_refused_leave_the_last_ones() {
    let (harness, mut core) = Harness::ruled();
    harness.resolver.script("allowed.test", PUBLIC);
    let mut client = harness.tunnel(PLUGIN, "allowed.test:443");
    let mut wrong = rules();
    wrong.callers[0].private = push("10.77.0.10/32");
    let refused = core.configure(&wrong).expect_err("D105");
    assert_eq!(refused.code.as_str(), "egress.rules_refused");
    client.echo(&data(b"still there"));
    harness.tunnel(PLUGIN, "allowed.test:443");
}

/// Only a process of the Core's unit gives rules, under that name.
#[test]
fn the_control_socket_is_the_core_s() {
    let harness = Harness::new();
    let reply = say_hello(&mut harness.control(), PLUGIN);
    assert_eq!(reply, None, "another name");
    let core = harness
        .directory
        .join("cgroup/system.slice/vilicus-core.service/cgroup.procs");
    std::fs::write(core, "1\n").expect("written");
    let mut stream = harness.control();
    assert_eq!(say_hello(&mut stream, CORE_UNIT), None, "another unit");
    assert_eq!(receive::<HelloReply>(&mut stream), None);
}

#[test]
fn the_control_socket_s_log_is_bounded_and_one_line_each() {
    let (harness, mut core) = Harness::ruled();
    let mut wrong = rules();
    let forged = "vilicus egress: vilicus-plugin@a.service: target=forged.test:443 decision=allow";
    for prefix in [format!("x\n{forged}"), format!("10.0.0.0/x\n{forged}")] {
        wrong.blocked = vec![prefix];
        core.configure(&wrong).expect_err("no prefix");
    }
    let lines = captured::with("forged.test");
    assert_eq!(lines.len(), 2);
    let is_one =
        |line: &String| line.starts_with("vilicus egress: control: ") && line.lines().count() == 1;
    assert!(lines.iter().all(is_one), "{lines:?}");

    let procs = "cgroup/system.slice/vilicus-core.service/cgroup.procs";
    std::fs::write(harness.directory.join(procs), "1\n").expect("written");
    let refused = || captured::with("control: refused, not the Core").len();
    let before = refused();
    for _ in 0..2 * LINES {
        let mut end = [0];
        let _ = harness.control().read(&mut end);
    }
    // Another test may add a few of its own.
    let written = refused() - before;
    assert!(
        (LINES as usize..LINES as usize * 3 / 2).contains(&written),
        "{written}"
    );
}

/// The unit names a file under `data/`; one longer than the address of a socket is served as well.
#[test]
fn a_caller_with_a_long_name_has_its_socket() {
    let unit = format!("vilicus-plugin@{}.service", "a".repeat(200));
    let given = EgressRules {
        callers: vec![caller(&unit, &[])],
        ..EgressRules::default()
    };
    let (harness, _core) = Harness::ruled_with(quick(), &given);
    assert!(harness.socket(&unit).exists());
}

/// E14-4: a proxy that ran out of descriptors answers again on the same socket once it has some.
/// The limit is that of a process of its own, this test started again.
#[test]
fn a_host_short_of_descriptors_is_survived() {
    const INNER: &str = "VILICUS_EGRESS_SHORT_OF_DESCRIPTORS";
    if std::env::var_os(INNER).is_none() {
        let name = "proxy::tests::a_host_short_of_descriptors_is_survived";
        let test = std::env::current_exe().expect("this test");
        let status = std::process::Command::new("sh")
            .args([
                "-c",
                "ulimit -n 64 && exec \"$0\" --exact \"$1\" --nocapture",
            ])
            .arg(test)
            .arg(name)
            .env(INNER, "1")
            .status()
            .expect("run");
        assert!(status.success());
        return;
    }
    let (harness, _core) = Harness::ruled();
    harness.resolver.script("allowed.test", PUBLIC);
    // Kept for one more connection: without it the proxy may take the last descriptor, and then no
    // connection waits that it could fail to accept.
    let spare = std::fs::File::open("/dev/null").expect("a descriptor");
    let mut held = Vec::new();
    while let Ok(stream) = UnixStream::connect(harness.socket(PLUGIN)) {
        held.push(stream);
        assert!(held.len() < 64, "the limit is not there");
    }
    drop(spare);
    held.extend(UnixStream::connect(harness.socket(PLUGIN)));
    let refused = "event=accept-error error=Os { code: 24";
    eventually("out of descriptors", || !captured::with(refused).is_empty());
    drop(held);
    // It still has some of the connections that are gone, and refuses a caller it has no descriptor to identify with.
    let mut served = None;
    eventually("served again", || {
        let Ok(stream) = UnixStream::connect(harness.socket(PLUGIN)) else {
            return false;
        };
        stream
            .set_read_timeout(Some(harness::PATIENCE))
            .expect("set");
        let mut client = harness::Client(stream);
        let request = b"CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n";
        let (status, _) = client.send(request);
        served = (status == 200).then_some(client);
        served.is_some()
    });
    let mut client = served.expect("a tunnel");
    client.echo(&hello("allowed.test"));
    client.echo(&data(b"served"));
}
