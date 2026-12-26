//! Story 11.6: which addresses a sink may have.

use super::*;

#[test]
fn the_address_of_a_sink_has_one_text() {
    for (good, host, port, path) in [
        ("https://sink.example.org/", "sink.example.org", 443, "/"),
        (
            "https://sink.home.arpa:8443/vilicus/a-b_c.d~1",
            "sink.home.arpa",
            8443,
            "/vilicus/a-b_c.d~1",
        ),
    ] {
        let read = SinkUrl::parse(good).expect(good);
        assert_eq!(
            (read.host.as_str(), read.port, read.path.as_str()),
            (host, port, path)
        );
    }
    let longest = format!("https://sink.example.org/{}", "a".repeat(PATH_MAX - 1));
    assert!(SinkUrl::parse(&longest).is_some());
    let too_long = longest + "a";
    for bad in [
        "",
        "http://sink.example.org/",
        "HTTPS://sink.example.org/",
        "https://sink.example.org",
        "https:///a",
        "https://192.0.2.10/",
        "https://[2001:db8::1]/",
        "https://SINK.example.org/",
        "https://user:secret@sink.example.org/",
        "https://user@sink.example.org/",
        "https://sink.example.org:443/",
        "https://sink.example.org:0/",
        "https://sink.example.org:08443/",
        "https://sink.example.org:+8443/",
        "https://sink.example.org:65536/",
        "https://sink.example.org:/",
        "https://sink.example.org:8443:1/",
        "https://sink.example.org/a?token=b",
        "https://sink.example.org/a?b",
        "https://sink.example.org/a#b",
        "https://sink.example.org/a b",
        "https://sink.example.org/%0d",
        "https://sink.example.org/a\r\nHost: b",
        "https://sink.example.org/\u{e9}",
        " https://sink.example.org/",
        &too_long,
    ] {
        assert_eq!(SinkUrl::parse(bad), None, "{bad}");
    }
}
