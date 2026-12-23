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

**The proxy** (`crates/vilicus-egress`, `vilicus egress`). The modules of the spike moved in and lost their uid checks, their configuration file and `getaddrinfo`. In order, for each connection: a place among those of the caller, the peer's unit, one `CONNECT`, the allowlist, one lookup, the check of every address, the budget, the dial of the checked addresses, and for a public destination the ClientHello. `proxy.rs` states that order and is the place to read first. It lets nobody out until it has rules.

**The rules** (`vilicus_proto::egress`, protocol `vilicus.egress`). The Core sends all of them at each change over `egress/control.sock`; one entry that is wrong refuses them all and leaves the last ones. They last as long as the Core's connection: when it ends, the callers' sockets and tunnels go. What a caller is follows from its unit's name, so no word of the rules makes a plugin the Core. New rules end the tunnels they no longer allow.

**Identity.** The method of Story 5.3 moved from the Core to a crate of its own, `vilicus-peer`, which both use. The Core's cgroup comes from the units helper, the others' from the rules. A tunnel ends when the process that opened it ends.

**The host's and the household's own addresses.** Those of the host are read from the kernel's tables at each public tunnel; those of the household are the addresses of the names in the rules, asked again every 5 minutes. While either is not known, public tunnels get 503. For IPv6 the /48 around each is refused.

**The DNS client** (`dns.rs`, `dns/message.rs`), of our own by the owner's decision. The bounds are constants beside their reasons. The reader has a fuzz target, `dns_answer`.

**The Core's side** (`crates/vilicus-core/src/egress.rs`). It connects, gives the rules, checks the proxy's health every 30 seconds and raises `egress_proxy_away` at the third failure in a row, once until a check passes. It gives the rules to nobody but the user that owns the directory of the socket. Later stories call `EgressProxy::set_rules`; until then the Core sends its own entry with an empty allowlist.

**The units.** `vilicus-egress.service` is no placeholder any more. `vilicus-units-egress.socket` and `vilicus-units-egress@.service` answer the proxy. `vilicus-filter-witness.service` and `vilicus-filter-probe.service` are the check of AC5, and the Core requires the second.

**The gates.** `ci/vm/gates/egress.sh` builds a network in a namespace of the guest, on ordinary public addresses that are never routed out, since a release build refuses the documentation ranges. Every refused address with a host answers there from the proxy's own network, so what refuses it is the check. `egress_core.sh` runs the shipped Core with the shipped proxy.

**What is a double.** The Gateway, plugins, AI processes and the backup caller do not exist yet. In `egress.sh` a probe stands for the Core that gives rules, for two plugins and for an AI process, each under the shipped unit. In the crate's tests the callers are the test's own process, and the units a directory in the place of the cgroup tree.

## Findings

1. **The filter check could leave the Core down.** Its two units had systemd's default limit of five starts in ten seconds. A Core that failed quickly would have used it up and stayed down, against D167. Found by the gate; both units now have `StartLimitIntervalSec=0`, and the gate starts the Core eight times in a row.
2. **A filtered TCP connection times out and a filtered datagram gets `EPERM`**, as E10 and E14 saw: `egress.sh` counts either as enforcement.

## Deviations

- *AC5, two static units and not a transient one.* A transient unit needs somebody who commands systemd as root. Two units of the package need nobody, and `check_units.py` holds them to their lines like the others. The witness has no `IPAddressDeny=`; the probe has it, and may use everything else its datagram needs. They run at each start of the Core. When the check fails, systemd reports a failed dependency and does not start the Core again by itself.
- *AC1 and AD-55, "reachable only by that caller".* The callers' sockets have mode 0666 in a directory anybody may enter and nobody may list. What keeps others out is the unit check, on every connection. A mode cannot do it: the user of an instance does not exist before the instance. Story 10.1 decides what an instance sees of the directory.
- *AC6, for every caller.* The ClientHello is checked on every tunnel to a public destination, not only for a caller of a shared front end: the proxy cannot tell which front ends are shared. Nobody can speak plain HTTP to a public host through it. A named private destination may speak anything.
- *AC2 and AC4, the test set of E14.* It is ported, not run: `run.sh` drives the spike's image, its uids and its configuration file. Its checks are the crate's tests and `egress.sh`. The script of the host matrix, `host-e14-ac3.sh`, is not in the repository; `egress.sh` rebuilds the matrix from what the report says of it. `ac3.netns` is not taken up, since no shipped unit relies on it alone.
- *AC4 and `doc/architecture.md` section 4, `IPAddressDeny=any` for every service.* The egress proxy has `localhost link-local multicast` instead, and the witness none. A host whose only DNS server is on its loopback needs another one: `systemd-resolved` is read for the servers behind it.
- *AC7, the household's whole delegated prefix.* Nothing tells its length, so the /48 around each known address is refused, `[ASSUMPTION]`. A provider that gives longer prefixes puts neighbours in it, who are refused too.
- *A tunnel ends with its process, and with the rule that allowed it.* No criterion asks for it; AD-24 does for the Core's connections.

## Open points

- **Story 10.1:** the rules of each instance, with its cgroup; the bind of the whole `egress/data` directory into the unit (a bind of one socket would not survive a restart of the proxy); an allowlist review with a stated reason for a front end that does not refuse a Host other than the SNI (AC6, second part), which has no list to work on yet.
- **The instance's own names.** The Core sends no `household_names` before an instance name exists. Until then a household behind a router with another public address than the host's is protected only by that router (R58).
- **The backup caller** is `vilicus-backup.service`, `[ASSUMPTION]` until the story that ships it.
- **Named private destinations, budgets, NAT64 prefixes and the WireGuard subnet** have their place in the rules and no source in the Core: the H action of D105 and Story 5.7's settings.
- **`vilicus status`** shows the alert only (Story 5.6 or later).

## Decision

Drafted for `doc/decisions.md`:

> ## D168. The egress proxy, its DNS client and the check of the address filter
>
> Amends AD-3, AD-16, AD-24, AD-55, D125, D134, D140 and D166. The owner decided on 2026-12-23 that the DNS client is our own (point 3).
>
> **1. The rules.** Decision: the Core gives the proxy all rules at once over `egress/control.sock`, and they last as long as its connection. The kind of a caller follows from its unit's name; the cgroup of each caller but the Core comes with the rules. Consequences: while the Core is away nobody goes out; a Core that restarts cuts the tunnels; a compromised Core decides who reaches what, but no rule gives a plugin a private destination.
>
> **2. Who may connect.** Decision: the sockets of the callers are open to every local user, and the unit check alone decides. The check moves to `vilicus-peer`, which takes the Core's place in the list of D140. A tunnel ends with the process that opened it and with the rule that allowed it. Consequences: any local process can take places of a caller's 64 connections until it is refused (T70).
>
> **3. A DNS client of our own.** Context: `getaddrinfo` reads other sources and keeps its thread after a timeout; `hickory-resolver` brings about 80 crates. Decision: a small client, A and AAAA of an absolute name, to the host's configured servers beyond its loopback, over UDP with TCP on truncation, and a reader with a bound on everything. Consequences: we maintain it, and a flaw in it is ours; no DNSSEC, no DNS over TLS and no cache; an answer is never proof, so every address is checked and TLS authenticates the host.
>
> **4. Own addresses.** Decision: the host's are read from the kernel at each tunnel, the household's are the addresses of the names the Core gives, and for IPv6 the /48 around each is refused. Consequences: public tunnels are refused while either is not known; a public address nobody named is not known (R58).
>
> **5. The ClientHello.** Decision: every tunnel to a public destination begins with a ClientHello for its host without Encrypted Client Hello, whoever the caller. Consequences: no plain HTTP to a public host; R54 stands.
>
> **6. The check of the filter.** Decision: two units of the package, one filtered and one not, exchange a loopback datagram before each start of the Core, which requires the first. Consequences: a host that does not enforce `IPAddressDeny=` runs no Core; the operator starts it again by hand; a filter lost later is seen at the next start.
>
> **7. The proxy's question.** Decision: the units helper serves the proxy on a second socket, which knows `cgroup vilicus-core.service` only. Consequences: a compromised proxy learns one path and commands nothing.

**Risks and threats**, for `doc/architecture.md` section 20 and `doc/threat-model.md`:

> | R58 | A public address of the household that nobody named, such as the router's when the host has a private one, is not known to the proxy: an allowlisted name that rebinds to it reaches what the router forwards or serves on its public side | Open until the story that gives the instance its public name, from which the Core sets `household_names`. It takes a compromised caller and an allowlisted name under hostile control |
>
> | R59 | The proxy trusts the household's DNS servers for which address a name has: a forged answer sends a tunnel to another public host | Accepted (D168): internal addresses are refused whoever answers, and the caller's TLS check refuses the wrong host |
>
> | T70 | A local process that is no caller connects to a caller's socket, to go out under its rules or to take its connections | A3, A8 | The unit check of AD-24 on every connection, before a byte is read; 64 connections for each caller, and a refusal frees the place | Low: a local flood can delay one caller |

## Edits for documents this story does not touch

- `doc/decisions.md`: the text above, its row in the table, "amended by D168" on the rows of the decisions it names, and in D140: "`unsafe` is allowed only in `vilicus-crypto`, `vilicus-storage`, `vilicus-peer` (since D168, in the place of the Core) and `vilicus-gateway`."
- `doc/architecture-spine.md`, AD-3, the graph: `  peer[vilicus-peer]` after the line of `vilicus-proto`, `  core --> peer` after `core[vilicus-core] --> proto`, `  egr --> peer` after `egr[vilicus-egress] --> proto`.
- AD-16: "then has a transient unit with `IPAddressDeny=any` send one" becomes "then has a second unit, with `IPAddressDeny=any`, send one"; "For a caller that reaches a shared front end, the first TLS ClientHello of each tunnel" becomes "The first TLS ClientHello of each tunnel to a public destination"; after "keeps no TCP listener", add "and has `IPAddressDeny=localhost link-local multicast`".
- AD-24: "on the units helper's socket, which only the Core's user can open (D166)" becomes "on the units helper's sockets, which only the Core's user and the egress proxy's can open (D166, D168)".
- AD-55: a row `units/egress.sock`, "systemd, for the units helper", "Egress proxy only", "One line of text each way (D168)", "uid of the egress proxy's user by `SO_PEERCRED`", "Socket of the egress proxy's user, mode 0600, in a directory of root"; a row `filter/check.sock`, "Filter witness", "Filter probe", "Lines of text (D168)", "None: only root enters the directory", "Directory of root, mode 0700"; `egress/data/<caller>.sock`: "Reachable only by that caller" becomes "Open to every local user, refused to every other unit".
- The spine's row of `libfuzzer-sys`: "(fuzz targets of `vilicus-proto` and of the DNS reader of `vilicus-egress`, never shipped, D142)".
- `doc/architecture.md` section 4: after "`IPAddressDeny=any`", add "(the egress proxy: `localhost link-local multicast`; the witness of the filter check: none, D168)".
- `doc/stories/sprint-status.yaml`: 5.5 to `review`.

Until the edits of the graph and of D140 are made, three CI unit tests fail on this branch: `DecisionAgreementTest.test_allowed_crates_are_those_of_d140`, `SpineAgreementTest.test_same_nodes` and `test_same_edges`. With them they pass.

## Result

All commands ran on 2026-12-23, on LF exports in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a`, and in a fresh Debian 13 VM (Linux 6.12.111, systemd 257.13). Test names without a crate are of `vilicus-egress`.

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** (Deviations) | `only_one_connect_in_http1_is_served`, `the_control_socket_is_the_core_s`, `rules_that_are_refused_leave_the_last_ones`, `the_rules_last_as_long_as_the_core_s_connection`. Gate `package-egress-proxy`: no socket of the network waits, no caller has a socket before the rules or after the Core. |
| AC2 | **Pass** (Deviations) | `address::tests` go through every entry of the refused tables and its derived forms; `a_name_with_an_internal_address_is_refused`, `a_name_that_rebinds_reaches_nothing_internal`. In the gate, 20 names lead to refused addresses, and the 18 that can have a host answer from the proxy's own network, `0.0.0.0` included; one name rebinds before the proxy's lookup and is refused, another after it and the checked address is dialled. |
| AC3 | **Pass** | `a_private_destination_is_for_the_core_and_the_backup_caller`, `a_private_range_stays_in_private_space`, `a_named_private_destination_is_reached_in_its_range_by_the_core_and_the_backup_caller`, `a_private_range_beyond_private_space_reaches_nothing`, `a_private_destination_that_is_blocked_too_is_refused`; the gate, for a double of the Core and a plugin. No backup caller exists. |
| AC4 | **Pass** (Deviations) | The gate: six direct ways out, IPv4, IPv6, the LAN, the loopback and DNS, open to a unit without a sandbox and closed to one with `IPAddressDeny=any` alone, one with `AF_UNIX` alone, a plugin and an AI process; the plugin reaches an allowlisted host through its socket. |
| AC5 | **Pass** (Deviations) | Gate `package-core-and-egress-proxy`: the check passes at each start; the Core does not start, and the log says why, when the probe has no filter, when another line refuses its datagram and when the witness is deaf. One alert after three failed checks, none before. `filter::tests` of `vilicus-units`, `egress::tests` of `vilicus-core`. |
| AC6 | **Pass in part** | `a_tunnel_begins_with_the_client_hello_of_its_host`, `sni::tests`, `fronting_by_the_host_header_is_not_detected`; the gate, where nothing of a fronting ClientHello reaches the host. The stated reason in an allowlist review has no allowlist yet: Story 10.1. |
| AC7 | **Pass** (Deviations) | `target::tests`, `an_http_1_0_connect_opens_a_tunnel_and_its_other_headers_say_nothing`, `a_header_that_does_not_end_times_out`, `a_target_off_the_allowlist_is_refused_before_any_lookup` (the log too), `the_household_s_public_address_is_followed_by_its_name`, `household::tests`; the gate reads the log and the queries the DNS server got. |
| AC8 | **Pass** | `dns::tests` and `dns::message::tests`, among them `a_lookup_given_up_closes_its_sockets`; `an_allowed_name_is_resolved_once_and_the_checked_address_dialled`, `families_are_interleaved_ipv6_first`, `an_address_that_does_not_answer_delays_the_next_a_little`. |
| AC9 | **Pass** | `a_caller_at_its_limit_is_refused_while_the_others_are_served`, `a_tunnel_ends_when_it_is_idle_and_at_its_longest_life`, `a_host_short_of_descriptors_is_survived`, which runs under `ulimit -n 64`. Every error of `accept` takes the same way; `ENFILE` and `ECONNABORTED` were not provoked. |
| AC10 | **Pass** | `a_process_of_another_unit_is_refused_on_a_caller_s_socket`, `a_release_refuses_the_documentation_ranges_as_public`; the gate: another plugin and a process of no caller are refused, and the shipped build refuses the switch. |
| AC11 | **Pass** | `ci/test_vm_gates.py` holds `said` and the egress gates to the one helper of `ci/vm/gates/logs.sh`. The older gates that read the journal themselves do not run Compose and were left. |
| AC12 | **Pass** | `the_egress_proxy_asks_for_the_cgroup_of_the_core_and_nothing_else` of `vilicus-units`; `check_units.py`; gate `package-core-and-egress-proxy`: one question answered, 23 refused, the Core's user and another refused by the mode and, with the mode opened, by the helper. |

**Gates.** On f6a8bcda, all exit 0 but one: `cargo fmt`, `clippy -D warnings`, `cargo build` and `cargo test --workspace` (1328 passed, 7 ignored), the tests of `fuzz/`, `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check`. The one is the CI unit tests: 351 of 354 pass, and all 354 once the edits of the graph and of D140 above are applied to a copy.

On 8afd69a9, the commit before, from which only `dns/tests.rs` differs: in the VM `release_gates.py run`, its 17 gates, and `vm_harness.py smoke`; the `hpke` and `argon2id` oracles; `ci/key_memory.py` (142 `PASS`, one `SKIP`, the `coredumpctl` check); `cargo deny --locked check`, `cargo vet --locked`, and `cargo audit` on the three lockfiles. `Cargo.lock` gains `vilicus-peer` and no crate from outside.

**Mutations.** 65 of the product code: the address check, the unit checks, the allowlist and private ranges, the ClientHello, the limits, the DNS reader and client, the rules' life, the helper's grammar, the filter check and the Core's client. A first run left 14 alive; tests were added for 13, one of them in the VM, and all 13 are refused now. One stays: the control socket calling a dead caller socket healthy, whose parts are tested (`a_socket_served_no_more_is_told_and_served_again_with_the_next_rules`) and whose wiring is not.

**Fuzzing.** `dns_answer`, 600 seconds on `nightly-2026-10-01`: 29 786 168 runs, no finding. `check_fuzz_coverage.py` passed. The other targets were not run.

**Not run:** the jobs on GitHub's runners (nothing was pushed), `sqlcipher-regenerate`, and any test against the real Internet or a host behind `systemd-resolved`. No Compose ran in the network tests, so the erase sequence was only met in the helper's own test.
