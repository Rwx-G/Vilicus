---
title: 'Egress proxy with per-caller allowlists'
epic: 5
story: 5
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-55, AD-16, AD-55, E14, I4, D105, D125, D133, D134, T67]
---

# Story 5.5: Egress proxy with per-caller allowlists

As an operator,
I want all outbound traffic to go through one proxy that allows only listed hostnames per caller and refuses internal addresses,
So that no Vilicus process can reach the household network or an unlisted host on its own.

**Acceptance Criteria:**

**AC1 (AD-16, AD-55)**
**Given** the egress proxy unit
**When** it runs
**Then** it keeps no TCP listener and accepts callers only on one Unix data socket per caller (`egress/data/<caller>.sock`), identified by `SO_PEERPIDFD`, and takes allowlists from the Core only over `egress/control.sock`
**And** it accepts `CONNECT host:port` only, for a hostname on that caller's exact-hostname allowlist

**AC2 (AD-16, FR-55)**
**Given** an allowed hostname
**When** the proxy connects
**Then** it resolves the name itself, checks each resolved address at connect time and connects to that exact address
**And** it refuses loopback, RFC 1918, link-local and unique local addresses, 100.64.0.0/10, IPv4-mapped and NAT64 forms of all of these, multicast and unspecified addresses, and the host's own and the household's public addresses
**And** a test name that rebinds between two lookups to an internal address is refused
**And** the E14 test set of `spikes/egress-filter/run.sh` passes against the product proxy: the 34 `bypass.*` attempts, the `caller.*` checks, the `internal.*` matrix with its reachability controls (each refused address that has a host on the test network shown reachable from the proxy's own namespace, `0.0.0.0` included, which reaches the proxy host's own listeners), the `ac2.*` rebinding checks, the `sni.*` checks and the `limit.*` checks.

**AC3 (D105, I4, D133)**
**Given** a named private destination entry (host and port) set by the Core
**When** a caller requests it
**Then** the proxy allows it to the Core and backup callers only and refuses it to any other caller
**And** the entry also records the private range (RFC 1918 or unique local) its resolved addresses must fall in, and the proxy checks at connect time that each address lies in that range, in RFC 1918 or unique local space and outside the blocked list, so neither a rebinding name nor a configuration that bypassed the load check reaches loopback or another LAN host.

**AC4 (I4, FR-55, E14, D134)**
**Given** a sandboxed unit in the Debian 13 VM
**When** it opens a direct outbound connection
**Then** the connection fails, while the same request through its proxy socket to an allowlisted host succeeds; a connect that times out counts as enforcement, since `IPAddressDeny=any` drops rather than rejects
**And** the E14 direct-connection checks (`ac3.*` in `spikes/egress-filter/run.sh`, and the host matrix `host-e14-ac3.sh` that passed 22 of 22 under the guest's systemd, `doc/qa/epic-1-report.md` section 15) pass in the Debian 13 VM as a kept VM test (gate E14-2); E14 evaluated its fallback, per-caller IP ranges, and did not adopt it, because the tenants of a shared front end share its addresses (D134).

**AC5 (AD-16, D125)**
**Given** the Core
**When** it starts on a host that cannot enforce the IP filter
**Then** it refuses to start with a clear error, the check running as root before the Core and outside any IP filter: it owns a loopback UDP listener, sends a control datagram that must arrive, then has a transient unit with `IPAddressDeny=any` send one that must fail with `EPERM` and not arrive; anything else refuses startup, and TCP is not used because under the filter a connect times out instead of failing (Story 1.6, settled task 7)
**And** while running it checks the proxy's health every 30 seconds (assumption of `doc/architecture.md` section 17) and, after three failures, raises an alert in the Core alert queue

**AC6 (D134, T67, E14)**
**Given** a caller that reaches a shared front end
**When** it opens a tunnel
**Then** the first TLS ClientHello of the tunnel must be a single-record ClientHello whose SNI equals the CONNECT host and that offers no Encrypted Client Hello, and the proxy closes the tunnel before any byte reaches the upstream on a mismatching SNI, an ECH offer, a missing SNI or a non-TLS first record; plugin HTTP clients do not enable ECH
**And** an allowlist entry on a front end that does not refuse a Host differing from SNI carries a stated reason in the allowlist review; fronting by the HTTP Host header with a matching SNI stays the accepted risk R54 and T67, recorded by a test that shows it is not detected (`sni.host_header_fronting_not_detected`), and gate 1.12 stays FAIL against the spike's own criterion with that residual risk accepted.

**AC7 (D133, AD-16)**
**Given** a CONNECT request
**When** the proxy reads it
**Then** it accepts only one `CONNECT host:port` in HTTP/1.0 or 1.1 (HTTP/1.0 is in real use, `socat` sends it), with a request line in visible ASCII and a header of at most 8 KiB read within one header timeout, and a target that is a DNS hostname only: IP literals, a trailing dot, userinfo and any form the C library reads as an address are refused, and names compare in lowercase ASCII
**And** the allowlist decision is taken on the canonical hostname before any lookup, so a refused name never reaches the resolver, and the proxy logs an allowlisted target by name and any other target only as its length and a keyed hash
**And** the refused address set follows D133: IPv6 only inside global unicast (`2000::/3`), every IANA special-purpose range that is not globally reachable refused, 6to4 and NAT64 forms (network-specific NAT64 prefixes included) judged on the embedded IPv4 address, one refused address refusing the whole name, the household's whole delegated IPv6 prefix refused, and the host's own and the household's WAN addresses tracked at run time, not configured once.

**AC8 (D133, E14)**
**Given** the proxy's name resolution
**When** it resolves an allowlisted name
**Then** it uses an asynchronous resolver that queries only its configured DNS servers, with the absolute name and no search list, never the hosts file or other name service modules, and cancels a lookup in flight on timeout, because `getaddrinfo` consults both and keeps its blocking thread after a timeout (gate E14-3)
**And** it resolves the name once per tunnel and dials exactly the checked addresses, IPv6 and IPv4 interleaved, the next one started every 250 ms while earlier ones are pending, under one deadline.

**AC9 (D133, E14)**
**Given** a caller that holds many tunnels, or a host short of file descriptors
**When** the limits are reached
**Then** each caller socket has its own connection limit (the next connection gets 503 while other callers are served), a tunnel closes when idle and at its maximum lifetime, and the accept loop survives `EMFILE`, `ENFILE` and `ECONNABORTED`
**And** a test runs the proxy with `LimitNOFILE=64`, opens connections until `accept` fails with `EMFILE`, releases them, and checks that the same listener then answers a new connection (gate E14-4).

**AC10 (D125, AD-24)**
**Given** a caller socket
**When** a peer connects
**Then** the caller is identified by its unit with the method of Story 5.3 AC2, never by uid alone: every uid check of the spike becomes a unit identity check
**And** the spike's `documentation-ranges-public` switch, or any equivalent that unblocks documentation ranges for a test network, exists only behind a cargo feature absent from the release profile, and a release build refuses it at load.

**AC11 (E14)**
**Given** the proxy's network tests
**When** they read service logs
**Then** every read goes through one helper that strips the erase-line escape (`ESC [2K`) Debian's Compose 2.26 writes at the start of every `logs` line, because anchored log checks otherwise fail or pass vacuously (gate E14-5).

**AC12 (Story 5.3) (AD-24, AD-55, D166)**
**Given** the egress proxy, which must learn the `ControlGroup` of `vilicus-core.service` to identify the Core by its unit, while the units helper serves the Core's user alone
**When** it asks
**Then** it asks the same executable, `vilicus-units`, behind a socket unit of its own (`units/egress.sock`, mode 0600, of its own user), whose list holds `vilicus-core.service` and nothing else, and which knows no `start` and no `stop`
**And** the profile check of Story 5.4 AC4 covers those two units, and a caller of another user is refused (test in the Debian 13 VM)

**Dependencies:**
- Story 5.4 (units and profile)
- Story 5.3 (unit identity of a peer)
- Story 1.12 (E14 result; D133, D134)

**References:**
- `doc/prd.md` FR-55, FR-56
- `doc/architecture-spine.md` AD-16, AD-55
- `doc/architecture.md` sections 4, 17 and 20 (R54)
- `doc/threat-model.md` T67
- `doc/ai-safety.md` I4
- `doc/decisions.md` D105, D125, D133, D134
- `doc/research-notes.md` E14
- `spikes/egress-filter/` (`src/address.rs`, `src/target.rs`, `src/sni.rs`, `src/proxy.rs`, `run.sh`)
- `doc/qa/gates/1.12-e14-egress-proxy-domain-filtering.yml` (E14-1 to E14-5)

## Implementation Notes

**The proxy** (`crates/vilicus-egress`, `vilicus egress`). The modules of the spike moved in and lost their uid checks, their configuration file and `getaddrinfo`. In order, for each connection: a place among those of the caller, the peer's unit, one `CONNECT`, the allowlist, one lookup, the check of every address, the budget, the dial of the checked addresses, 8 at most, and for a public destination the ClientHello. `handshake.rs` then holds every ClientHello of the caller to the host until the server's ServerHello has come. `proxy.rs` states that order and is the place to read first. It lets nobody out until it has rules.

**The rules** (`vilicus_proto::egress`, protocol `vilicus.egress`). The Core sends all of them at each change over `egress/control.sock`; one entry that is wrong refuses them all and leaves the last ones, a cgroup that is not named after its caller's unit among them. They last as long as the Core's connection: when it ends, the callers' sockets and tunnels go. What a caller is follows from its unit's name, so no word of the rules makes a plugin the Core. New rules end the tunnels they no longer allow.

**Identity.** The method of Story 5.3 moved from the Core to a crate of its own, `vilicus-peer`, which both use. The Core's cgroup comes from the units helper, the others' from the rules. A tunnel ends when the process that opened it ends.

**The host's and the household's own addresses.** Those of the host are read from the kernel's tables at each public tunnel; those of the household are the addresses of the names in the rules, asked again every 5 minutes, and known once both families were answered. While either is not known, public tunnels get 503. For IPv6 the /48 around each is refused.

**The DNS client** (`dns.rs`, `dns/message.rs`), of our own by the owner's decision. The bounds are constants beside their reasons. The reader has a fuzz target, `dns_answer`.

**The Core's side** (`crates/vilicus-core/src/egress.rs`). It connects, gives the rules, checks the proxy's health every 30 seconds, which fails too while clients keep the thread of a caller's socket waiting, by one long wait or many short ones, and raises `egress_proxy_away` at the third failure in a row, once until a check passes. It gives the rules to nobody but the user that owns the directory of the socket. Later stories call `EgressProxy::set_rules`; until then the Core sends its own entry with an empty allowlist.

**The units.** `vilicus-egress.service` is no placeholder any more. `vilicus-units-egress.socket` and `vilicus-units-egress@.service` answer the proxy. `vilicus-filter-witness.service` and `vilicus-filter-probe.service` are the check of AC5, and the Core requires the second, which systemd starts again until it passes. The second only wants the first: without a witness it gets no verdict and fails.

**The gates.** `ci/vm/gates/egress.sh` builds a network in a namespace of the guest, on ordinary public addresses that are never routed out, since a release build refuses the documentation ranges. Every refused address with a host answers there from the proxy's own network, so what refuses it is the check. `egress_core.sh` runs the shipped Core with the shipped proxy.

**What is a double.** The Gateway, plugins, AI processes and the backup caller do not exist yet. In `egress.sh` a probe stands for the Core that gives rules, for two plugins and for an AI process, each under the shipped unit. In the crate's tests the callers are the test's own process, and the units a directory in the place of the cgroup tree.

## Findings

1. **The filter check could leave the Core down.** Its two units had systemd's default limit of five starts in ten seconds. A Core that failed quickly would have used it up and stayed down, against D167. Found by the gate; both units now have `StartLimitIntervalSec=0`, and the gate starts the Core eight times in a row.
2. **A filtered TCP connection times out and a filtered datagram gets `EPERM`**, as E10 and E14 saw: `egress.sh` counts either as enforcement.

## Deviations

- *AC5, two static units and not a transient one.* A transient unit needs somebody who commands systemd as root. Two units of the package need nobody, and `check_units.py` holds them to their lines like the others. The witness has no `IPAddressDeny=`; the probe has it, and may use everything else its datagram needs. They run at each start of the Core.
- *AC5, "refuses to start".* The Core never runs without a check that passed, but its start waits instead of failing: systemd makes the check again after 1, 2, 4, 8, 15, then every 30 seconds (`RestartMode=direct`). A start that failed would leave a Core that crashed down for good after one check that failed (D167, point 7). The owner decided on 2026-12-23 that it is repeated without end. The clear error is in the journal of the check's units.
- *AC1 and AD-55, "reachable only by that caller".* The sockets are open to the proxy's group, which the units of the callers have, the Core's and the two templates today, and to nobody else on the host. Within the group, the unit check on every connection keeps a caller off another's socket. A mode for each caller cannot: the user of an instance does not exist before the instance. Story 10.1 decides what an instance sees of the directory.
- *AC6, for every caller.* Every ClientHello until the ServerHello is checked, on every tunnel to a public destination, not only for a caller of a shared front end: the proxy cannot tell which front ends are shared. Nobody can speak plain HTTP to a public host through it, by the owner's decision of 2026-12-23. A named private destination may speak anything.
- *AC2 and AC4, the test set of E14.* It is ported, not run: `run.sh` drives the spike's image, its uids and its configuration file. Its checks are the crate's tests and `egress.sh`. The script of the host matrix, `host-e14-ac3.sh`, is not in the repository; `egress.sh` rebuilds the matrix from what the report says of it. `ac3.netns` is not taken up, since no shipped unit relies on it alone.
- *AC4 and `doc/architecture.md` section 4, `IPAddressDeny=any` for every service.* The egress proxy has `localhost link-local multicast` instead, and the witness none. A host whose only DNS server is on its loopback, or at a link-local address such as `fe80::1%eth0`, needs another one: the unit denies both, and an address with a zone is not read. For `systemd-resolved` the servers behind it are read.
- *AC7, the household's whole delegated prefix.* Nothing tells its length, so the /48 around each known address is refused, by the owner's decision of 2026-12-23. A provider that gives longer prefixes puts neighbours in it, who are refused too.
- *A tunnel ends with its process, and with the rule that allowed it.* No criterion asks for it; AD-24 does for the Core's connections.

## Open points

- **Story 10.1:** the rules of each instance, with its cgroup; the bind of the whole `egress/data` directory into the unit (a bind of one socket would not survive a restart of the proxy); an allowlist review with a stated reason for a front end that does not refuse a Host other than the SNI (AC6, second part), which has no list to work on yet.
- **The instance's own names.** The Core sends no `household_names` before an instance name exists. Until then a household behind a router with another public address than the host's is protected only by that router (R58).
- **The backup caller** is `vilicus-backup.service`, `[ASSUMPTION]` until the story that ships it; its unit needs `SupplementaryGroups=vilicus-egress`.
- **Named private destinations, budgets, NAT64 prefixes and the WireGuard subnet** have their place in the rules and no source in the Core: the H action of D105 and Story 5.7's settings.
- **Story 5.7:** the package scripts act on `vilicus.target` alone. A restart or a stop of `vilicus-filter-probe.service` by name restarts or stops the Core, which locks every partition; a stop of `vilicus-units-egress.socket` by name, before the proxy, meets R56.
- **A host's resolver changed after the proxy started**, with a directory that was not there, is seen after a restart of the proxy only (`packaging/README.md`).
- **`vilicus status`** shows the alert only (Story 5.6 or later).

## Decision

Drafted for `doc/decisions.md`:

> ## D168. The egress proxy, its DNS client and the check of the address filter
>
> Amends AD-3, AD-16, AD-24, AD-55, D125, D133, D134, D140, D142, D166 and D167. The owner decided on 2026-12-23 that the DNS client is our own (point 3), that the /48 around each IPv6 address is refused (point 4), that no plain HTTP goes to a public host (point 5) and that a check of the filter that fails is repeated without end (point 6).
>
> **1. The rules.** Decision: the Core gives the proxy all rules at once over `egress/control.sock`, and they last as long as its connection. The kind of a caller follows from its unit's name; the cgroup of each caller but the Core comes with the rules and must be named after that unit. Consequences: while the Core is away nobody goes out; a Core that restarts cuts the tunnels; a compromised Core decides who reaches what, but no rule gives a plugin a private destination.
>
> **2. Who may connect.** Decision: the sockets are open to the proxy's group (`vilicus-egress`), which the units of the callers have: the Core's and the two templates today; and the unit check decides which socket serves whom. The check moves to `vilicus-peer`, which takes the Core's place in the list of D140. A tunnel ends with the process that opened it and with the rule that allowed it. Consequences: no other user of the host can connect; a compromised caller to which another process hands a TCP socket can keep the socket of another waiting, which the health check tells (T70); the group opens nothing else, and a user added to it gains the same.
>
> **3. A DNS client of our own.** Context: `getaddrinfo` reads other sources and keeps its thread after a timeout; `hickory-resolver` brings about 80 crates. Decision: a small client, A and AAAA of an absolute name, to the host's configured servers beyond its loopback, over UDP with TCP on truncation, and a reader with a bound on everything. `vilicus-fuzz` depends on `vilicus-egress` for it. Consequences: we maintain it, and a flaw in it is ours; no DNSSEC, no DNS over TLS and no cache; an answer is never proof, so every address is checked and TLS authenticates the host; the servers are trusted for the household's own names too (R59). The unit sees `/run/systemd/resolve` for the addresses of the servers, so a compromised proxy can also have `systemd-resolved` ask for it, past `IPAddressDeny=localhost`.
>
> **4. Own addresses.** Decision: the host's are read from the kernel at each tunnel, the household's are the addresses of the names the Core gives, each known once both families were answered, and for IPv6 the /48 around each is refused. Consequences: public tunnels are refused while either is not known; a public address nobody named is not known, nor an IPv4 neighbour on the host's own public subnet (R58).
>
> **5. The ClientHello.** Decision: on every tunnel to a public destination, whoever the caller, each handshake record of the caller is a whole ClientHello for its host, without Encrypted Client Hello, until the server's ServerHello has come; a HelloRetryRequest is none, so the second ClientHello it asks for is held to the same. Consequences: no plain HTTP to a public host. After the ServerHello nothing is looked at: a renegotiation inside TLS 1.2 that names another host, and the Host header, are not seen; R54 stands.
>
> **6. The check of the filter.** Decision: two units of the package, one filtered and one not, exchange a loopback datagram before each start of the Core, which requires the first. A check that fails is made again, after 1 to 30 seconds, without end until it passes, and the start of the Core waits for it. Consequences: a host that does not enforce `IPAddressDeny=` runs no Core and raises no alert, only log lines; the Core starts by itself once the check passes, after a crash too; a restart or stop of the check by name restarts or stops the Core; a filter lost later is seen at the next start.
>
> **7. The proxy's question.** Decision: the units helper serves the proxy on a second socket, which knows `cgroup vilicus-core.service` only. Consequences: a compromised proxy learns one path and gives systemd no order. It can have about ten short processes of root started each second and, since it can make TCP sockets itself, have systemd wait for as long as it chooses when its helper socket stops (R56). A stop of the target ends the proxy before that socket; a stop of the socket by name does not.
>
> **8. The proxy's health.** Decision: every 30 seconds the Core asks whether every caller's socket is served; the third failure in a row raises one alert, and the rules stay while the proxy answers. Consequences: it tells a proxy that is away and a socket kept waiting for 5 seconds, by one client or by many in turn, not a DNS server that does not answer nor household addresses that are not known, which the proxy's log shows.

**Risks and threats**, for `doc/architecture.md` section 20 and `doc/threat-model.md`. R56 and T69 change too, in the edits below:

> | R58 | A public address of the household that nobody named, such as the router's when the host has a private one, is not known to the proxy: an allowlisted name that rebinds to it reaches what the router forwards or serves on its public side. Nor are the other hosts of a public IPv4 subnet the host is on | Open until the story that gives the instance its public name, from which the Core sets `household_names`; a subnet can be named in the blocked prefixes of the rules. It takes a compromised caller and an allowlisted name under hostile control |
>
> | R59 | The proxy trusts the household's DNS servers for which address a name has, the household's own names included: a forged answer sends a tunnel to another public host, to the household's public address, or for a named private destination to another host of its range | Accepted (D168): every other internal address is refused whoever answers; the caller's TLS check refuses the wrong host, where the caller uses TLS |
>
> | T70 | A process that is not the caller connects to a socket of the egress proxy, to go out under a caller's rules, to take its connections, or to block its thread with a descriptor it passes | A3, A8 | Sockets open to the proxy's group only, so to the Core and to instances; the unit check of AD-24 before a byte is read; 64 connections for each caller; the health check tells a thread that has not kept up for 5 seconds, and the Core alerts at the third failure (D168) | Low. A user of the host cannot connect. A compromised instance that sees the sockets of others can stop one caller for as long as it chooses, but only with a TCP socket another compromised process hands it, since its unit makes none; an operator who stops that instance and restarts the proxy ends it sooner |

**Not made unfreezable.** The wait is the kernel's, in `close`, and only a signal to the thread would end it: two more unsafe calls and a handler in `vilicus-peer`, for a caller that then still loses about a second for each connection. Closing the sockets to every other user removes the stranger; Story 10.1 can remove the other instances by what an instance sees of `data/`.

## Edits for documents this story does not touch

Each text to replace occurs once in its document; the edits were applied to a copy by a script, and this list is its output.

**New text**

- `doc/decisions.md`: the decision above after D167, and its row in the table: `| D168 | The egress proxy, its DNS client and the check of the address filter | Accepted |`. In the table, "amended by D168" on the rows of D125, D133, D134, D140, D142, D166 and D167.
- `doc/architecture.md`, section 20: the rows of R58 and R59 after that of R57.
- `doc/threat-model.md`: the row of T70 after that of T69.
- `doc/stories/sprint-status.yaml`: 5.5 to `review`.

**`doc/architecture-spine.md`**

- AD-3, the rule. Replace

  ````text
  `vilicus-fuzz` (`fuzz/`) is outside the graph: it depends on `vilicus-proto`, no crate
  ````

  by

  ````text
  `vilicus-fuzz` (`fuzz/`) is outside the graph: it depends on `vilicus-proto` and `vilicus-egress` (D168), no crate
  ````

- AD-3, the graph. Replace

  ````text
    proto[vilicus-proto] --> types
  ````

  by

  ````text
    proto[vilicus-proto] --> types
    peer[vilicus-peer]
  ````

- AD-3, the graph. Replace

  ````text
    core[vilicus-core] --> proto
  ````

  by

  ````text
    core[vilicus-core] --> proto
    core --> peer
  ````

- AD-3, the graph. Replace

  ````text
    egr[vilicus-egress] --> proto
  ````

  by

  ````text
    egr[vilicus-egress] --> proto
    egr --> peer
  ````

- AD-16. Replace

  ````text
  - **Rule:** every unit except the egress proxy, device adapters
  ````

  by

  ````text
  - **Rule:** every unit except the egress proxy, the two units of the filter check (D168), device adapters
  ````

- AD-16. Replace

  ````text
  and the egress proxy keeps no TCP listener: each caller
  ````

  by

  ````text
  and the egress proxy, whose unit has `IPAddressDeny=localhost link-local multicast` (D168), keeps no TCP listener: each caller
  ````

- AD-16. Replace

  ````text
  For a caller that reaches a shared front end, the first TLS ClientHello of each tunnel must name the CONNECT host in SNI and must not offer Encrypted Client Hello, and plugin HTTP clients
  ````

  by

  ````text
  In each tunnel to a public destination, whoever the caller, every TLS ClientHello until the server's ServerHello must name the CONNECT host in SNI and must not offer Encrypted Client Hello (D168), and plugin HTTP clients
  ````

- AD-16. Replace

  ````text
  The household's whole delegated IPv6 prefix is refused, and the host's own
  ````

  by

  ````text
  The household's whole delegated IPv6 prefix, taken as the /48 around each known address (D168), is refused, and the host's own
  ````

- AD-16. Replace

  ````text
  The Core refuses to start if the host cannot enforce the IP filter.
  ````

  by

  ````text
  The Core does not start while the host does not enforce the IP filter.
  ````

- AD-16. Replace

  ````text
  then has a transient unit with `IPAddressDeny=any` send one that must fail with `EPERM` and not arrive; anything else refuses startup [ADOPTED, D125].
  ````

  by

  ````text
  then has a second unit, with `IPAddressDeny=any`, send one that must fail with `EPERM` and not arrive; after anything else the check is made again, and the Core waits for one that passes [ADOPTED, D125, D168].
  ````

- AD-24. Replace

  ````text
  (the units helper of D166 alone runs as root, one short process for each question)
  ````

  by

  ````text
  (the units helper of D166 and the two units of the filter check of D168 alone run as root, each a short process)
  ````

- AD-24. Replace

  ````text
  except on the units helper's socket, which only the Core's user can open (D166),
  ````

  by

  ````text
  except on the units helper's sockets, one of which only the Core's user can open (D166) and the other only the egress proxy's (D168),
  ````

- AD-55, after the row of `units/units.sock`. Replace

  ````text
  | Socket of the Core's user, mode 0600, in a directory of root |
  ````

  by

  ````text
  | Socket of the Core's user, mode 0600, in a directory of root |
  | `units/egress.sock` | systemd, for the units helper | Egress proxy only | One line of text each way (D168) | uid of the egress proxy's user by `SO_PEERCRED` | Socket of the egress proxy's user, mode 0600, in a directory of root |
  | `filter/check.sock` | Witness of the filter check | Probe of the filter check only | Lines of text (D168) | None: only root enters the directory | Directory of root, mode 0700 |
  ````

- AD-55, `egress/control.sock`. Replace

  ````text
  | CBOR | Unit name by `SO_PEERPIDFD` | Egress proxy's directory |
  ````

  by

  ````text
  | CBOR | Unit name by `SO_PEERPIDFD` | Socket of the egress proxy's user and group, mode 0660; the Core's unit has the group (D168) |
  ````

- AD-55, `egress/data/<caller>.sock`. Replace

  ````text
  | Caller by `SO_PEERPIDFD` | Reachable only by that caller |
  ````

  by

  ````text
  | Caller by `SO_PEERPIDFD` | Socket of the egress proxy's user and group, mode 0660, in a directory of mode 0710; the units of the callers have the group, and each socket refuses every unit but its own (D168) |
  ````

- Conventions, Unsafe code. Replace

  ````text
  (`vilicus-crypto`, `vilicus-storage`, `vilicus-core`, `vilicus-gateway`)
  ````

  by

  ````text
  (`vilicus-crypto`, `vilicus-storage`, `vilicus-peer`, `vilicus-gateway`)
  ````

- Stack. Replace

  ````text
  | libfuzzer-sys (fuzz targets of `vilicus-proto`, never shipped, D142) |
  ````

  by

  ````text
  | libfuzzer-sys (fuzz targets of `vilicus-proto` and of the DNS reader of `vilicus-egress`, never shipped, D142, D168) |
  ````

- The diagram of the deployment. Replace

  ````text
    core -->|"one line"| units["units helper"] -->|"systemctl"| systemd["systemd"]
  ````

  by

  ````text
    core -->|"one line"| units["units helper"] -->|"systemctl"| systemd["systemd"]
    egr -->|"one line"| units
  ````

- The source tree. Replace

  ````text
    vilicus-units/           # units helper of root, no dependency, isolated (D166)
  ````

  by

  ````text
    vilicus-units/           # units helper of root and the filter check, no dependency, isolated (D166, D168)
    vilicus-peer/            # identity of a peer by its unit, for the Core and the egress proxy (D168)
  ````

**`doc/architecture.md`**

- section 3, Units helper. Replace

  ````text
  | **Units helper** | Tells the Core the cgroup of a peer's unit, and starts and stops AI process and plugin instances: one bounded line of a closed grammar in, one line out (D166) |
  ````

  by

  ````text
  | **Units helper** | Tells the Core the cgroup of a peer's unit and the egress proxy that of the Core, and starts and stops AI process and plugin instances for the Core: one bounded line of a closed grammar in, one line out (D166, D168) |
  ````

- section 4. Replace

  ````text
  A socket is never reachable by another service account, and
  ````

  by

  ````text
  A socket is never reachable by another service account, except those of the egress proxy, which are open to its group, the units of its callers, and each of which refuses every other unit (D168), and
  ````

- section 4. Replace

  ````text
  the units helper's socket belongs to the Core's user with mode 0600, in a directory of root (D166).
  ````

  by

  ````text
  the units helper's sockets belong to the Core's user and to the egress proxy's, each with mode 0600, in a directory of root (D166, D168).
  ````

- section 4. Replace

  ````text
  the egress proxy and the units helper's socket: it is what
  ````

  by

  ````text
  the egress proxy and the units helper's sockets: it is what
  ````

- section 4. Replace

  ````text
  `IPAddressDeny=any`, `ProtectProc=invisible`,
  ````

  by

  ````text
  `IPAddressDeny=any` (the egress proxy: `localhost link-local multicast`; the witness of the filter check: none, D168), `ProtectProc=invisible`,
  ````

- section 4. Replace

  ````text
  for a caller that reaches a shared front end, the proxy refuses a tunnel whose SNI differs from the CONNECT host or that offers Encrypted Client Hello (D134);
  ````

  by

  ````text
  the proxy refuses a tunnel to a public destination whose SNI differs from the CONNECT host or that offers Encrypted Client Hello, whoever the caller (D134, D168);
  ````

- section 17. Replace

  ````text
  | Egress proxy down | systemd restarts it; the Core checks it every `[ASSUMPTION]` 30 seconds and,
  ````

  by

  ````text
  | Egress proxy down, or one of its callers not served | systemd restarts a proxy that ended; the Core checks it every `[ASSUMPTION]` 30 seconds, which does not try DNS or a destination (D168), and,
  ````

- section 20, R56. Replace

  ````text
  can delay the stop of its socket unit | Accepted (D166):
  ````

  by

  ````text
  can delay the stop of its socket unit. The egress proxy's user is a caller too, on a socket that knows one question (D168); compromised, it needs no second process for the delay | Accepted (D166, D168):
  ````

- section 20, R56. Replace

  ````text
  no `unsafe`, the Core's user as the only caller; the delay
  ````

  by

  ````text
  no `unsafe`, one user as the only caller of each socket; the delay
  ````

**`doc/threat-model.md`**

- section 4, boundary 17. Replace

  ````text
  17. Core to the units helper: a process of root, started by systemd for one question. It treats the Core as compromised: one bounded line, a closed list of units, fixed arguments to `systemctl` (see D166).
  ````

  by

  ````text
  17. Core and egress proxy to the units helper: a process of root, started by systemd for one question. It treats its caller as compromised: one bounded line, a closed list of units, fixed arguments to `systemctl` (see D166); the egress proxy has a socket of its own, with one question (see D168).
  ````

- T67. Replace

  ````text
  for a caller that reaches a shared front end, the first ClientHello of each tunnel must name the CONNECT host in SNI and must not offer Encrypted Client Hello;
  ````

  by

  ````text
  in each tunnel to a public destination, every ClientHello until the server's ServerHello must name the CONNECT host in SNI and must not offer Encrypted Client Hello (D168);
  ````

- T69. Replace

  ````text
  | T69 | A compromised Core uses the units helper to become root, to act on a unit that is not a peer's, or to stop systemd from serving the host |
  ````

  by

  ````text
  | T69 | A compromised Core or egress proxy uses the units helper to become root, to act on a unit that is not a peer's, or to stop systemd from serving the host |
  ````

- T69. Replace

  ````text
  | Low; what remains is R56 |
  ````

  by

  ````text
  | Low; what remains is R56, for which the egress proxy, which can make TCP sockets, needs no second process |
  ````

**`doc/README.md`**

- Glossary, Units helper. Replace

  ````text
  it tells the Core which cgroup a unit has, and starts or stops AI process and plugin instances (D166) |
  ````

  by

  ````text
  it tells the Core which cgroup a unit has and the egress proxy which the Core has, and starts or stops AI process and plugin instances for the Core (D166, D168) |
  ````

**`doc/decisions.md`**

- D140. Replace

  ````text
  `unsafe` is allowed only in `vilicus-crypto`, `vilicus-storage`, `vilicus-core` and `vilicus-gateway`.
  ````

  by

  ````text
  `unsafe` is allowed only in `vilicus-crypto`, `vilicus-storage`, `vilicus-peer` (since D168, in the place of the Core) and `vilicus-gateway`.
  ````

- D142. Replace

  ````text
  It depends on `vilicus-proto`; the CI check of story 2.1
  ````

  by

  ````text
  It depends on `vilicus-proto` and, since D168, on `vilicus-egress`; the CI check of story 2.1
  ````

- D167, point 6. Replace

  ````text
  the egress proxy and the units helper's socket (`PartOf=`,
  ````

  by

  ````text
  the egress proxy and the units helper's sockets (`PartOf=`,
  ````


Until the edits of the graph and of D140 are made, three CI unit tests fail on this branch: `DecisionAgreementTest.test_allowed_crates_are_those_of_d140`, `SpineAgreementTest.test_same_nodes` and `test_same_edges`. With them they pass.

## Review

Two independent reviews of acd54c8e, on 2026-12-23, said not to merge. Every finding holds.

| Finding | Fate |
|---|---|
| Proxy F1, High: a second ClientHello after a HelloRetryRequest was not checked | Fixed. `handshake::tests`; `a_real_second_client_hello_passes_for_its_host_only` runs `openssl s_server` and `s_client` through the proxy. Early data does not end the check |
| F2: a household name counted as known when one family was answered | Fixed. `a_household_s_name_that_is_known_in_part_is_not_known` |
| F3: health called a proxy with a blocked caller's thread healthy | Fixed: told by the health check, and closed to every user outside the group |
| F4: the cap on log lines hid tunnels | Fixed: refusals only, and what is left out is told. `a_flood_of_refusals_hides_no_tunnel` |
| F5: no test changed the addresses or names between two tunnels | Tests added |
| F6: a range the host answers for counted as one address | Fixed; the neighbours on a public subnet are in R58 |
| F7: bytes left over in a ClientHello passed | Fixed |
| F8: a malformed prefix was logged as it came; the control socket's log had no bound | Fixed |
| F9: one tunnel dialled every address of a name | Fixed, 8 at most |
| F10: a refusal showed the host's whole IPv6 address | Fixed, the prefix only |
| F11: any /96 was taken for a NAT64 prefix | Fixed |
| Integration H1, High: a check that failed once left a Core that crashed down | Fixed. The gate kills the Core while the check fails, then mends it |
| H2, High: any user could freeze `control.sock`, and with it every caller | Fixed: mode 0660 and the group. The gate tries it as another user |
| M1: a compromised proxy can have systemd wait at the stop of its helper socket | Stated: D168 point 7, R56, T69. Nothing closes it before systemd 258 |
| M2: rules could give the backup caller's rights to a plugin's cgroup | Fixed. `the_cgroup_of_a_caller_is_that_of_its_unit` |
| M3, M4, L8: statements made false, R59, the deviation on DNS | Edits, risk and deviation above |
| L1: a resolver's directory made after the proxy | `After=network.target`, and `packaging/README.md` |
| L2: the proxy reaches the sockets of `systemd-resolved` | Stated in the unit and D168; the sandbox gate shows that no other unit does |
| L3: what the health check proves | D168 point 8 |
| L4: two log lines every 2 seconds for a proxy that comes and goes | Fixed. `a_proxy_that_comes_and_goes_is_told_once` |
| L5: acting on the check by name restarts the Core | `packaging/README.md`, open points |
| L6: a gate line that could not wait | Fixed |
| L7: an `EPERM` of the socket counted as the filter's | Fixed. `a_probe_that_gets_no_socket_proves_nothing` |

**Second round**, of acd54c8e..d921a3ab. The review of the proxy said to merge, with two low findings; the other found one path of H1 left. All hold.

| Finding | Fate |
|---|---|
| Integration R2-1, High: a witness that could not start ended the start of the Core for good | Fixed: `Wants=` in the place of `Requires=`. The gate kills the Core while the witness has no executable; it fails with `Requires=`. `a_probe_without_a_witness_proves_nothing` |
| Integration R2-2 and R2-3: T70, D168 point 2, the group of the backup caller | The reviewer's wording, above |
| Integration R2-4: D168 point 6 | True with R2-1 |
| Proxy R2-1: many short waits were not told | Fixed: the time runs since the thread last kept up, which means that a job waited a second at most for its turn, and not since it had nothing to do, since a socket with many busy clients may never be idle. `a_caller_cut_off_by_many_short_waits_is_told`; `waits_that_follow_one_another_are_one` and `a_thread_that_is_only_busy_keeps_up` of `vilicus-peer`, which the Core's sockets share |
| Proxy R2-2: a NAT64 prefix could lie in refused space | Fixed: 6to4, the refused global ranges and, in a release, the documentation ranges. `no_nat64_prefix_lies_in_refused_space` |

## Result

All commands ran on 2026-12-23, on LF exports in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a`, and in a fresh Debian 13 VM (Linux 6.12.111, systemd 257.13). Test names without a crate are of `vilicus-egress`.

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** (Deviations) | `only_one_connect_in_http1_is_served`, `the_control_socket_is_the_core_s`, `rules_that_are_refused_leave_the_last_ones`, `the_rules_last_as_long_as_the_core_s_connection`. Gate `package-egress-proxy`: no socket of the network waits, no caller has a socket before the rules or after the Core. |
| AC2 | **Pass** (Deviations) | `address::tests` go through every entry of the refused tables and its derived forms; `a_name_with_an_internal_address_is_refused`, `a_name_that_rebinds_reaches_nothing_internal`. In the gate, 20 names lead to refused addresses, and the 18 that can have a host answer from the proxy's own network, `0.0.0.0` included; one name rebinds before the proxy's lookup and is refused, another after it and the checked address is dialled. |
| AC3 | **Pass** | `a_private_destination_is_for_the_core_and_the_backup_caller`, `a_private_range_stays_in_private_space`, `a_named_private_destination_is_reached_in_its_range_by_the_core_and_the_backup_caller`, `a_private_range_beyond_private_space_reaches_nothing`, `a_private_destination_that_is_blocked_too_is_refused`; the gate, for a double of the Core and a plugin. No backup caller exists. |
| AC4 | **Pass** (Deviations) | The gate: six direct ways out, IPv4, IPv6, the LAN, the loopback and DNS, open to a unit without a sandbox and closed to one with `IPAddressDeny=any` alone, one with `AF_UNIX` alone, a plugin and an AI process; the plugin reaches an allowlisted host through its socket. |
| AC5 | **Pass** (Deviations) | Gate `package-core-and-egress-proxy`: the check passes at each start; the Core does not run, the log says why and the check is made again, when the probe has no filter, after a start by hand and after a crash, when another line refuses its socket, when the witness is deaf and, after a crash, when the witness cannot start; each time it starts by itself once the cause is gone. The check is repeated without end by the owner's decision (Deviations). One alert after three failed checks, none before. `filter::tests` of `vilicus-units`, `egress::tests` of `vilicus-core`. |
| AC6 | **Pass in part** | `a_tunnel_begins_with_the_client_hello_of_its_host`, `sni::tests`, `handshake::tests`, `a_real_second_client_hello_passes_for_its_host_only`, `fronting_by_the_host_header_is_not_detected`; the gate, where nothing of a fronting ClientHello reaches the host. The stated reason in an allowlist review has no allowlist yet: Story 10.1. |
| AC7 | **Pass** (Deviations) | `target::tests`, `an_http_1_0_connect_opens_a_tunnel_and_its_other_headers_say_nothing`, `a_header_that_does_not_end_times_out`, `a_target_off_the_allowlist_is_refused_before_any_lookup` (the log too), `the_household_s_public_address_is_followed_by_its_name`, `the_host_s_addresses_are_followed`, `the_household_s_names_are_asked_for_again`, `household::tests`; the gate reads the log and the queries the DNS server got. |
| AC8 | **Pass** | `dns::tests` and `dns::message::tests`, among them `a_lookup_given_up_closes_its_sockets`; `an_allowed_name_is_resolved_once_and_the_checked_address_dialled`, `families_are_interleaved_ipv6_first`, `an_address_that_does_not_answer_delays_the_next_a_little`. |
| AC9 | **Pass** | `a_caller_at_its_limit_is_refused_while_the_others_are_served`, `a_tunnel_ends_when_it_is_idle_and_at_its_longest_life`, `a_host_short_of_descriptors_is_survived`, which runs under `ulimit -n 64`. Every error of `accept` takes the same way; `ENFILE` and `ECONNABORTED` were not provoked. |
| AC10 | **Pass** | `a_process_of_another_unit_is_refused_on_a_caller_s_socket`, `a_release_refuses_the_documentation_ranges_as_public`; the gate: another plugin and a process of no caller are refused, a user outside the group cannot connect, and the shipped build refuses the switch. |
| AC11 | **Pass** | `ci/test_vm_gates.py` holds `said` and the egress gates to the one helper of `ci/vm/gates/logs.sh`. The older gates that read the journal themselves do not run Compose and were left. |
| AC12 | **Pass** | `the_egress_proxy_asks_for_the_cgroup_of_the_core_and_nothing_else` of `vilicus-units`; `check_units.py`; gate `package-core-and-egress-proxy`: one question answered, 23 refused, the Core's user and another refused by the mode and, with the mode opened, by the helper. |

**Gates.** On 6c116849, the last commit of code; all exit 0 but one: `cargo fmt`, `clippy -D warnings`, `cargo build` and `cargo test --workspace` (1357 passed, 7 ignored), the tests of `fuzz/`, `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check`; in the VM `vm_harness.py smoke` and 12 of the 17 release gates, those of the egress proxy, the Core, the units and the executables. The one is the CI unit tests: 351 of 354 pass, and all 354 once the edits above are applied to a copy.

On b6277fae, before the second round, and not run again: the other release gates (`package-sees-no-testbed-artefact`, `package-clock-is-bounded-and-waited-for`, `testbed-hung-core-is-restarted`, `testbed-endless-call-ends-in-an-abort`, `testbed-stop-keeps-alerts-and-uptime`); the `hpke` and `argon2id` oracles; `ci/key_memory.py` (142 `PASS`, one `SKIP`, the `coredumpctl` check); `cargo deny --locked check`, `cargo vet --locked`, and `cargo audit` on the three lockfiles. `Cargo.lock` gains `vilicus-peer` and no crate from outside.

**Mutations.** Before the reviews, 65 of the product code. A first run left 14 alive; tests were added for 13, one of them in the VM, and all 13 are refused now. One stays: the control socket calling a dead caller socket healthy, whose parts are tested (`a_socket_served_no_more_is_told_and_served_again_with_the_next_rules`) and whose wiring is not. After the reviews, 25 of the new checks, all refused by a test. After the second round, 6 more, all refused. The gate `package-core-and-egress-proxy` fails without the `Restart=` lines of the probe, and with `Requires=` in the place of `Wants=`.

**Fuzzing.** `dns_answer`, 600 seconds on `nightly-2026-10-01`, before the reviews, whose fixes do not touch the reader: 29 786 168 runs, no finding. The other targets were not run.

**Not run:** the jobs on GitHub's runners (nothing was pushed), `sqlcipher-regenerate`, any test against the real Internet, and a lookup on a host behind `systemd-resolved`. M1 and the group's effect on a lingering socket were not provoked again: the gate shows that a user outside the group cannot connect. No Compose ran in the network tests, so the erase sequence was only met in the helper's own test.
