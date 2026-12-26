---
title: 'Egress proxy with per-caller allowlists'
epic: 5
story: 5
status: done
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
- **Named private destinations** come from the list of Story 11.7 (D189), for the Core alone; for the backup caller, from the story that ships it.
- **Budgets, NAT64 prefixes and the WireGuard subnet** have their place in the rules and no source in the Core: Story 5.7's settings.
- **Story 5.7:** the package scripts act on `vilicus.target` alone. A restart or a stop of `vilicus-filter-probe.service` by name restarts or stops the Core, which locks every partition; a stop of `vilicus-units-egress.socket` by name, before the proxy, meets R56.
- **A host's resolver changed after the proxy started**, with a directory that was not there, is seen after a restart of the proxy only (`packaging/README.md`).
- **`vilicus status`** shows the alert only (Story 5.6 or later).

## Decision

**D168** is recorded in `doc/decisions.md`, approved by the owner on 2026-12-23, with its risks, its threats and the edits it asks of the other documents.

**Not made unfreezable.** The wait is the kernel's, in `close`, and only a signal to the thread would end it: two more unsafe calls and a handler in `vilicus-peer`, for a caller that then still loses about a second for each connection. Closing the sockets to every other user removes the stranger; Story 10.1 can remove the other instances by what an instance sees of `data/`.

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
