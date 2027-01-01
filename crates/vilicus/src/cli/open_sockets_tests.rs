//! Story 11.2: what the kernel has open for the Gateway, and nothing that was only written.

use super::*;

fn at(address: &str) -> SocketAddr {
    address.parse().expect("an address")
}

/// Sockets of which the one at `place` runs with `addresses`.
fn sockets(running: &[(usize, &[&str])]) -> [SocketState; SOCKETS.len()] {
    let mut sockets = SOCKETS.map(|_| SocketState::MISSING);
    for (place, addresses) in running {
        let socket = &mut sockets[*place];
        socket.state = UnitState::Runs;
        socket.addresses = addresses.iter().map(|one| at(one)).collect();
        socket.is_bound = *place >= OF_THE_HOST;
    }
    sockets
}

/// The four bytes at `text`, as the kernel's table has them.
fn word(bytes: [u8; 4]) -> String {
    format!("{:08X}", u32::from_ne_bytes(bytes))
}

fn line(address: &str, state: &str, socket: u64) -> String {
    let address = at(address);
    let ip = match address.ip() {
        IpAddr::V4(ip) => word(ip.octets()),
        IpAddr::V6(ip) => {
            let octets = ip.octets();
            let words = octets.as_chunks::<4>().0.iter().map(|four| word(*four));
            words.collect()
        }
    };
    format!(
        "   0: {ip}:{:04X} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000     0        0 {socket} 1 0 100\n",
        address.port()
    )
}

/// A `/proc` with these sockets, held by the process 1 or 42.
struct Proc(PathBuf);

impl Proc {
    fn new(label: &str, open: &[(&str, &str, u64)], held: &[(u32, &[u64])]) -> Self {
        let root =
            std::env::temp_dir().join(format!("vilicus-proc-{label}-{}", std::process::id()));
        fs::create_dir_all(root.join("self/net")).expect("made");
        let table = |of_ipv6: bool| {
            let of_it = open
                .iter()
                .filter(|(address, ..)| at(address).is_ipv6() == of_ipv6);
            let lines = of_it.map(|(address, state, socket)| line(address, state, *socket));
            format!("  sl  local_address\n{}", lines.collect::<String>())
        };
        fs::write(root.join("self/net/tcp"), table(false)).expect("written");
        fs::write(root.join("self/net/tcp6"), table(true)).expect("written");
        for (process, sockets) in held {
            let files = root.join(process.to_string()).join("fd");
            fs::create_dir_all(&files).expect("made");
            std::os::unix::fs::symlink("/dev/null", files.join("0")).expect("made");
            for (place, socket) in sockets.iter().enumerate() {
                let file = files.join((place + 3).to_string());
                std::os::unix::fs::symlink(format!("socket:[{socket}]"), file).expect("made");
            }
        }
        Self(root)
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("removed");
    }
}

/// Whatever the units say, those of the Gateway's own sockets that listen are told.
#[test]
fn what_the_gateway_has_open_is_told() {
    let open = [
        ("10.0.0.10:443", "0A", 7),
        ("[2001:db8::10]:443", "0A", 8),
        ("[::ffff:198.51.100.7]:8443", "0A", 9),
        // A connection, a socket of somebody else, and one that the Gateway has on a port of no unit.
        ("10.0.0.10:443", "01", 10),
        ("198.51.100.8:443", "0A", 11),
        ("127.0.0.1:9000", "0A", 12),
    ];
    let proc = Proc::new("gateway", &open, &[(42, &[7, 8, 9, 10, 12]), (1, &[7, 11])]);
    let written = sockets(&[(0, &["10.0.0.11:443"])]);
    let told = look_in(&proc.0, Some(42), &written).expect("told");
    let mut expected = [
        "10.0.0.10:443",
        "[2001:db8::10]:443",
        "198.51.100.7:8443",
        "127.0.0.1:9000",
    ]
    .map(at);
    expected.sort_unstable();
    assert_eq!(told.to_all, expected);
    assert_eq!(
        told.public(),
        ["198.51.100.7", "2001:db8::10"].map(|ip| ip.parse::<IpAddr>().expect("one"))
    );
    // While the Gateway does not run, systemd has them, beside others.
    let told = look_in(&proc.0, None, &sockets(&[(0, &["10.0.0.10:443"])])).expect("told");
    assert_eq!(told.to_all, ["10.0.0.10:443", "198.51.100.8:443"].map(at));
}

/// What cannot be looked at is an error, and never an instance that listens nowhere.
#[test]
fn what_cannot_be_looked_at_is_not_known() {
    let proc = Proc::new("not-known", &[("10.0.0.10:443", "0A", 7)], &[(42, &[])]);
    let running = sockets(&[(0, &["10.0.0.10:443"])]);
    look_in(&proc.0, Some(42), &running).expect_err("a socket runs, and none was found");
    look_in(&proc.0, Some(43), &running).expect_err("there is no such process");
    let stopped = SOCKETS.map(|_| SocketState::MISSING);
    assert_eq!(
        look_in(&proc.0, Some(42), &stopped).expect("told"),
        Open::default()
    );
    fs::remove_file(proc.0.join("self/net/tcp6")).expect("removed");
    look_in(&proc.0, Some(42), &stopped).expect("a kernel without IPv6");
    fs::write(proc.0.join("self/net/tcp"), "  sl\n   0: 0A00000A:01BB\n").expect("written");
    look_in(&proc.0, Some(42), &stopped).expect_err("a table of another form");
}

/// AC5: an address of the shared space is private through its interface alone.
#[test]
fn an_overlay_is_one_while_its_socket_is_bound() {
    let shared = at("100.64.0.7:443");
    let of = |sockets: &[SocketState; SOCKETS.len()]| Open::told_apart(vec![shared], sockets);
    let mut bound = sockets(&[(OF_THE_HOST, &["100.64.0.7:443"])]);
    let open = of(&bound);
    assert_eq!(
        (&open.on_overlay[..], open.public().len()),
        (&[shared][..], 0)
    );
    let listening = open.listening().expect("known");
    assert!(listening.has_overlay && !listening.is_public);
    // Its interface went: who reaches it is not known.
    bound[OF_THE_HOST].state = UnitState::Stopped;
    let open = of(&bound);
    assert_eq!(
        (&open.not_known[..], open.listening()),
        (&[shared][..], None)
    );
    // systemd passed over the name of the interface, or root acknowledged the address as public.
    bound[OF_THE_HOST].state = UnitState::Runs;
    bound[OF_THE_HOST].is_bound = false;
    for sockets in [bound, sockets(&[(0, &["100.64.0.7:443"])])] {
        let listening = of(&sockets).listening().expect("known");
        assert!(listening.is_public && !listening.has_overlay);
    }
}

/// A file of the operator that opens or closes something is named, and one that does not is left alone.
#[test]
fn the_files_that_say_where_are_named() {
    let directory = std::env::temp_dir().join(format!("vilicus-files-{}", std::process::id()));
    fs::create_dir(&directory).expect("made");
    let file = |name: &str, text: &str| {
        let file = directory.join(name);
        fs::write(&file, text).expect("written");
        file
    };
    let others = [
        file("listen.conf", "[Socket]\nListenStream=198.51.100.7:443\n"),
        file("allow.conf", "[Socket]\n IPAddressAllow = any\n"),
        file("deny.conf", "[Socket]\nIPAddressDeny=\n"),
        file("bind.conf", "[Socket]\nBindToDevice=wan0\n"),
    ];
    let harmless = file(
        "interfaces.conf",
        "# ListenStream=\n[Socket]\nRestrictNetworkInterfaces=lo lan0\n",
    );
    let mut socket = SocketState::MISSING;
    socket.files = vec![
        "/usr/lib/systemd/system/vilicus-gateway.socket".into(),
        "/run/systemd/system/vilicus-gateway.socket.d/addresses.conf".into(),
        "/etc/systemd/system/vilicus-gateway.socket.d/addresses.conf".into(),
        harmless,
    ];
    socket.files.extend(others.clone());
    let both = [socket.clone(), socket];
    assert_eq!(files_of_others(&both).expect("read"), others);
    let mut socket = SocketState::MISSING;
    socket.files = vec![directory.join("none.conf")];
    files_of_others(&[socket]).expect_err("nobody knows what it says");
    fs::remove_dir_all(directory).expect("removed");
}
