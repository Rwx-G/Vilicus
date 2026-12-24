---
title: 'Gateway HTTPS, certificate and private addresses'
epic: 7
story: 1
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-4, FR-6, FR-65, AD-14, AD-22, AD-55, D27, D51, E3, D137, D138, DC-78, DC-79]
---

# Story 7.1: Gateway HTTPS, certificate and private addresses

As an operator,
I want a socket-activated Gateway that terminates TLS with the instance certificate and listens only on private interfaces by default,
So that members reach the Core over HTTPS without the Gateway ever deciding anything, and nothing is exposed beyond the household network unless I choose it.

**Acceptance Criteria:**

**AC1 (AD-55, AD-22, D27)**
**Given** the package is installed and the Gateway unit is socket activated
**When** a browser connects over HTTPS
**Then** TLS 1.3 only is served by rustls with the aws-lc-rs provider, whose key exchange groups list X25519MLKEM768 first, then X25519, secp256r1 and secp384r1; rustls as a TLS 1.3 server takes the first group of the client's list that it supports, so the hybrid exchange is used when the client lists it first, and a client without it connects classically (E3, D27 clarified; the server does not force the hybrid group, which would need custom TLS code)
**And** a test, in the shape of `spikes/hybrid-kex/tests/handshake.rs`, shows a default rustls client getting X25519MLKEM768, X25519-only and P-256-only clients connecting, the server following the client's group order, and a TLS 1.2-only client refused
**And** the Gateway holds no address family of its own beyond the socket passed by systemd

**AC2 (FR-65, AD-22, D51)**
**Given** the certificate file option is configured
**When** the certificate and key are delivered as a systemd credential of the Gateway unit and the renewal hook runs `systemctl reload-or-restart vilicus-gateway`
**Then** the Gateway serves the renewed certificate without any other configuration change
**And** in reverse-proxy mode the Gateway accepts only the proxy's connection on its private listener and serves no certificate of its own to browsers

**AC3 (FR-6)**
**Given** a fresh installation with no exposure setting
**When** the Gateway socket unit is generated
**Then** it listens only on private interfaces: loopback, RFC 1918 addresses, IPv6 unique local addresses (fc00::/7) and link-local addresses

**AC4 (FR-4)**
**Given** bootstrap has not completed
**When** a peer whose address is not private connects
**Then** the Gateway refuses the connection
**And** private peers are served a temporary self-signed certificate whose fingerprint the Core prints with the bootstrap token

**AC5 (AD-14, AD-55)**
**Given** an HTTPS JSON request under the versioned API prefix
**When** the Gateway forwards it
**Then** it is translated into a typed CBOR request to the Core over the Gateway's peer socket, and the Core's response is returned
**And** no route of the Gateway serves MCP, verified by a route table test

**AC6 (D138, FR-4, DC-79)**
**Given** the temporary self-signed certificate of AC4
**When** it is generated
**Then** it carries IP SANs only, the host's IP addresses with loopback included, never a host name, because every browser refuses WebAuthn on an IP origin, and Chrome, once a person passed its warning for a host name, keeps refusing WebAuthn on that host for the rest of the browser session even after it serves a valid certificate (Story 1.4, finding 5)
**And** it and its listener are destroyed once the instance certificate is installed (Story 8.3 AC6).

**AC7 (D137, FR-6, FR-4, DC-78)**
**Given** the private interface list of AC3 and AC4
**When** an address in 100.64.0.0/10 is considered
**Then** it is never private by default, since that range is shared address space for carrier-grade NAT (RFC 6598) and other customers of the same provider may reach it
**And** when the operator has named one overlay interface (Story 11.2 AC5), an address of that interface in 100.64.0.0/10 is private for FR-6 and FR-4, the Gateway's socket for it is bound to that interface (`BindToDevice=`), and a peer on that address is accepted only on that socket; the overlay's IPv6 unique local addresses are already private under AC3.

**AC8 (Story 5.4) (AD-16, D167)**
**Given** `vilicus-gateway.socket` and its service
**When** the addresses of the Gateway are set
**Then** the address rules (`IPAddressDeny=`, `IPAddressAllow=`) are on the socket unit too, since those of the service do not cover a socket systemd made, and the service does not run without its socket

**Dependencies:**
- Story 5.7 (package installs the Gateway unit, users and credentials)
- Story 6.2 (Gateway-originated authentication events are audited)

**References:**
- `doc/prd.md` FR-4, FR-6, FR-65
- `doc/architecture-spine.md` AD-14, AD-16, AD-22, AD-55
- `doc/architecture.md` section 15
- `doc/decisions.md` D27, D51, D137, D138
- `doc/research-notes.md` E3; `doc/stories/story-1.16-e3-hybrid-key-exchange-negotiation.md` (per-client table)
- `doc/qa/gates/1.16-e3-hybrid-key-exchange-negotiation.yml` (E3-2), `doc/qa/gates/1.4-e24-passkeys-and-pwa-with-each-naming-option.yml` (E24-3)

## Implementation Notes

**What it is.** `vilicus gateway` takes its listeners from systemd, ends TLS, and turns each request of the client API into a typed request of the Core over its own socket. It has no key of the household, no file of the household and no address family but `AF_UNIX`.

| Module of `crates/vilicus-gateway` | What it holds |
|---|---|
| `activation` | The one `unsafe` block: a descriptor of systemd becomes an owned one |
| `listener` | What each listener is for, by its name, which addresses and peers it may have, and its end |
| `address` | The one list of private addresses, and those of the host from the kernel's tables |
| `socket_units` | The drop-ins of `vilicus-gateway-addresses.service`, and the unit of an overlay for Story 11.2 |
| `tls` | rustls, and the certificate among the credentials of the unit |
| `server` | Who is let in, the limits, and what the Core says of both |
| `http`, `api` | hyper with three small adapters, and the table of routes |
| `client` | The connection to the Core |

**Four listeners.** `https` (443) has the instance certificate and nothing else: without one it closes. `setup` (8444) has the temporary certificate and nothing else. `overlay` and `proxy` exist only where the operator adds a unit or a drop-in. They are apart, so that a browser never sees both certificates on one origin, and so that the setup can end by itself.

**The end of the setup listener.** systemd holds the same socket, so closing it in the Gateway changes nothing for a client. The Gateway shuts it down, which ends it for every holder: the port then refuses connections. The open connections of the setup end too.

**The temporary certificate** is written as DER in `vilicus-crypto` and signed by aws-lc-rs. What is signed was compared, byte for byte, with what `openssl req -x509` (OpenSSL 3.5.7) makes with the key of RFC 6979, A.2.5: this is the known answer of the test. curl and OpenSSL accept it in the VM for each address it names.

**`ring` is locked and never compiled.** Cargo locks it below rustls-webpki. `ci/check_supply_chain.py` asks Cargo what each build compiles, and fails if a package of `[never_compiled]` is among them. With the feature that enables it switched on by hand, it failed with "ring 0.17.14 is compiled by a build of the workspace".

**rustls chooses the group.** See Deviations: 0.23.49 does not follow the client's order any more.

## Deviations

- *AC1, "the server following the client's group order".* rustls 0.23.45, which the spike of E3 measured, did so; 0.23.49 does not. It ranks the groups both sides have: the hybrid one, then secp384r1, then the others in the client's order (`NamedGroup::rank`, `ServerConfig` has no setting for it). A client that lists X25519 before X25519MLKEM768 gets the hybrid group. The criterion also says that no custom TLS code is wanted, and following the client again would take some, for a weaker group. **The choice of rustls is kept**, a test pins it, and D177 with the edits of `doc/architecture.md` says it. For the owner to confirm.
- *AC4, "prints with the bootstrap token".* The token is Story 8.2's. The fingerprint is in the journal of the Core, with the addresses of the setup page.
- *AC4 and AC6, the end of the bootstrap and of the setup.* Nothing calls `Setup::bootstrap_completed` and `Setup::certificate_installed` before Stories 8.2 and 8.3, so on a host of this version the setup listener never ends. Both are driven by tests: in the Core for the certificate, and in the Gateway against a Core that says so, down to the port that refuses.
- *AC3 lists link-local addresses.* The IPv4 ones are listened on. The IPv6 ones are taken as peers and not listened on: no browser opens an address with the name of an interface in it.
- *AC2, "accepts only the proxy's connection".* It accepts the loopback alone, where the proxy is; another process of the host looks the same (R88). And since it sees the address of the proxy, it cannot refuse a public peer before the bootstrap (FR-4): the packaging README says to open the proxy only after it.
- *AC7.* The overlay's unit is made and tested here; the command that installs it is Story 11.2's. The release gate installs the same text by hand.
- *AC5, one route.* `GET /api/v1/instance` is all there is to relay yet. The types of the client API that generate TypeScript are Story 7.2's: the JSON is written by hand here, from the typed reply.

## Choices made without the owner

All are provisional until the owner has read them.

| Choice | Alternatives | What each costs |
|---|---|---|
| rustls 0.23.49 chooses the group, hybrid first whatever the client's order | Look at the client's message first and narrow the groups to its first one | One sentence of AC1 and D27 no longer holds. The other way is code of our own in the handshake, to get a weaker group |
| A listener of its own for the setup, on port 8444 | 443 with either certificate | A second port in the address the operator types. One port would show a browser two certificates for one origin, and could not end by itself |
| The private addresses are listed at each start of the target | A wildcard with the address rules alone; a systemd generator; once, by the package | A new address needs a restart of the target (R87). A wildcard is open to all the day a filter is lost; a generator runs before the network is up; an address found once is wrong after a move |
| `vilicus-gateway-addresses.service` waits for `network-online.target` | Not wait | The Gateway starts later on a host whose network is slow, by the bound of that wait; the Core does not wait for it |
| A wrong pair of certificate and key stops the Gateway | Go on with none, or with the old one | An outage at a bad renewal, which the hook reports. The old certificate would hide it until it expires; the Gateway keeps no copy of it |
| A renewal restarts the Gateway | Read the files again in place | Open connections are cut. systemd 257 gives a reloaded unit no new credentials |
| Until the Core says otherwise, "not bootstrapped" | Serve everyone while the Core is away | After a start of both, a public peer waits a few seconds more |
| The proxy comes by TCP on the loopback | A Unix socket with a group | Any process of the host can connect (R88). Few proxies are set up with a Unix socket |
| The state of the instance is told without a sign-in: `{"bootstrap_complete": false}` | Nothing before a sign-in | Whoever reaches the port learns that the instance is new; no version is told |
| The numbers of D177, point 9; 30 days for the temporary certificate | Others | Each is an `[ASSUMPTION]` with a test of its effect |

## Open points

- **For the owner:** the group order, above.
- **8.2 and 8.3** call `Setup::bootstrap_completed` and `Setup::certificate_installed`, and must tell the Core at each of its starts: neither is stored yet. 8.3 also checks on a host what systemd does with a socket unit whose socket was shut down.
- **11.2** writes `/etc/systemd/system/<socket>.d/addresses.conf` and `vilicus-gateway-overlay.socket` (`overlay_unit`). When the interface of an overlay is missing at the start, the Gateway waits for it for as long as systemd does. To end an overlay the socket must be stopped, not only disabled: a restart of the target restarts it.
- **7.3 or 7.5:** no `Host` is checked. A page of another site whose name leads to a private address can read `/api/v1/instance`. It must be closed before a route gives more.
- **7.2:** the types of the client API and their TypeScript. **7.6:** the static files; `base64ct` was not needed here. **7.8:** the life of a connection, 10 minutes, ends a stream.
- **An address that changes** after the start is not followed (R87).

## Decision

**D177** is drafted with its row, and with the edits it asks of D27, of the spine and of the sprint status, for whoever merges this branch. The risks R86 to R89 are in `doc/architecture.md`, and the threats T96 and T97 in `doc/threat-model.md`. The story stays in `review` until the owner has read it.

## Result

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** but for the group order (Deviations) | `tls/tests.rs`: `a_client_of_rustls_as_it_comes_gets_the_hybrid_group`, `clients_without_the_hybrid_group_connect`, `the_groups_are_those_of_d27_in_its_order`, `the_group_is_chosen_by_rank_and_then_by_the_order_of_the_client`, `a_client_of_tls_1_2_is_refused`. The unit allows `AF_UNIX` alone, which `check_units.py` holds. In the VM: OpenSSL gets the hybrid group, connects with each of the others alone, and is refused with TLS 1.2. |
| AC2 | **Pass** | `the_instance_certificate_is_read_from_the_credentials`, `half_a_pair_or_a_wrong_one_is_refused`, `the_listener_of_a_reverse_proxy_speaks_plain_http`, `the_gateway_serves_the_socket_it_is_given`. In the VM: the former certificate until the hook runs and the renewed one after it, a hook that fails on a pair that does not go together, and the proxy served in plain HTTP while nobody else is. |
| AC3 | **Pass** | `the_private_ranges_begin_and_end_where_their_standards_say`, `the_private_addresses_of_the_host_are_read_and_no_other`, `the_drop_ins_listen_on_the_addresses_and_nowhere_else`. In the VM: `ss` shows ports 443 and 8444 on each private address iproute2 has, and on no other. |
| AC4 | **Pass** but for the token (8.2) | `a_peer_the_listener_does_not_take_is_closed`, `a_new_instance_is_reached_with_the_temporary_certificate_alone`, `the_log_has_the_fingerprint_and_the_place_and_no_key`. In the VM: a peer of a public address is refused by the kernel, then by the Gateway where the operator's file lets it through, and the journal has the fingerprint OpenSSL computes. |
| AC5 | **Pass** | `a_request_over_https_is_answered_by_the_core`, `a_request_becomes_one_of_the_core_and_its_answer_json`, `no_route_serves_mcp_and_all_are_versioned`. |
| AC6 | **Pass** in tests; no command sets it off yet (8.3) | `it_names_the_addresses_given_and_no_host`, `what_is_signed_is_what_openssl_signs`, `the_temporary_certificate_ends_with_the_instance_certificate`, `the_setup_listener_ends_with_the_instance_certificate`, `an_ended_listener_refuses_connections_though_another_holds_it`. In the VM: curl trusts the certificate for each address, and each name is an address. What systemd does with the shut socket was not seen there. |
| AC7 | **Pass**; the command is Story 11.2's | `the_shared_address_space_is_not_private`, `the_shared_address_space_is_for_the_overlay_alone`, `the_unit_of_an_overlay_is_bound_to_its_interface`. In the VM: refused by default, then served on the socket bound to the interface; the same address through another interface is not, nor is that peer elsewhere. |
| AC8 | **Pass** | `the_address_rules_of_the_units_are_the_private_addresses`, `the_gateway_does_not_run_without_its_sockets`, and `check_units.py`, which refuses a socket without the rules. In the VM: systemd has the rules in force, and drops the public peer. |

**Gates**, on `a6837a9a`, the last commit before this file and the design documents, from an LF export, in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a`, all exit 0: `cargo fmt`, `clippy -D warnings`, `cargo build`, `cargo test --workspace` (1641 passed, 7 ignored), the CI unit tests, `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check`. On `349338dc`, from which only a script of the VM differs: `ci/key_memory.py` (169 checks passed; the one of `coredumpctl` skipped, for want of it on this host), the argon2id and HPKE oracles, `cargo deny`, `cargo vet` and `cargo audit` (no advisory for the locked crates).

**In the VM** (Debian 13, systemd 257, UEFI and a software TPM), with the release artefacts of `349338dc`: the smoke test and every release gate passed in one round on a freshly booted guest, the scripts being those of `a6837a9a`. The Gateway's own gate had failed twice before, each time by a fault of its script: how OpenSSL names a classical group, and a socket disabled but not stopped.

**Mutations.** 55, on the Gateway, the temporary certificate, the Core's service and the messages. Three survived at first: a connection used again after a late answer, sockets not taken from systemd, and a name twice in the certificate. One was not applied for want of its text. Each has a test now, or was applied, and all are refused. `ring` compiled by a feature is refused by `check_supply_chain.py`.

**Each commit** up to `349338dc` was linted, tested and checked alone. All pass, but `2aedb872` and `50b7d865`, whose workspace tests failed once each, on a busy machine; the logs were overwritten, so the test that failed is **not known**. Run three times more each, `2aedb872` passed, and `50b7d865` failed once more, in `a_caller_a_stranger_cuts_off_is_told_and_the_others_are_served` of `vilicus-egress`, which this branch does not touch: the proxy may close the stranger's connection before the test's script has written to it (`BrokenPipeError`). It is the likely cause of both. Under load, with several copies of each test program at once, two tests older than this branch failed once each: `a_caller_a_stranger_cuts_off_is_told_and_the_others_are_served` (`vilicus-egress`) and `a_derivation_past_the_wipe_bound_returns_no_kek` (`vilicus-crypto`, which compares two durations). The tests this story added ran 96 times that way without a failure.

**Not run:** the fuzz job and `check_fuzz_coverage.py`, which need a nightly toolchain; the jobs on GitHub's runners, since nothing was pushed; a guest without a TPM; a real browser; and an address that comes by DHCP or a prefix that changes.
