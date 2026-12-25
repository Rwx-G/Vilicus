---
title: 'Bootstrap token and pre-bootstrap mode'
epic: 8
story: 2
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-4, FR-3, AD-52, D32, D76]
---

# Story 8.2: Bootstrap token and pre-bootstrap mode

As an operator,
I want the first start to print a one-time bootstrap token and the temporary certificate fingerprint,
So that only someone with host access can start the wizard, over a connection I can check.

**Acceptance Criteria:**

**AC1 (FR-4, D32)**
**Given** a first start with no instance admin
**When** the Core starts
**Then** it creates a token of 128 random bits, single use, valid 15 minutes, with redemption rate limited
**And** writes the token and the temporary certificate fingerprint to the Core unit's journal and shows them in `vilicus status` while bootstrap is pending

**AC2 (FR-4, FR-3)**
**Given** bootstrap is pending
**When** root runs `vilicus bootstrap token`
**Then** a new token is issued and the previous one is invalidated
**And** the command is audited

**AC3 (FR-4, AD-52)**
**Given** bootstrap is pending
**When** a browser on a private address opens the wizard
**Then** the wizard answers only on loopback and private addresses, over the temporary self-signed certificate, and asks for the token

**AC4 (FR-4, D76)**
**Given** the temporary self-signed certificate
**When** the wizard routes are enumerated
**Then** no WebAuthn ceremony is offered on them

**AC5 (FR-4)**
**Given** an expired, already used or wrong token
**When** it is submitted
**Then** it is refused, the attempt is rate limited and audited

**Dependencies:**
- Story 7.1 (Gateway pre-bootstrap mode and temporary certificate)
- Story 6.2 (audit append path)

**References:**
- `doc/prd.md` FR-3, FR-4
- `doc/architecture-spine.md` AD-52
- `doc/architecture.md` section 7.1
- `doc/decisions.md` D32, D76

## Implementation Notes

| Where | What |
|---|---|
| `vilicus-proto`, `one_time_token` | The text of a token: 28 characters in groups of four, without the letters that look like digits. Its last characters are a check, so that a code that was mistyped is told as that and not as a wrong one. Story 8.5 can use the same text |
| `vilicus-core`, `bootstrap` | The token, the session of the setup, and how the bootstrap stands |
| `vilicus-storage`, `core_db` | The row that says that the bootstrap ended, authenticated with the others |
| `vilicus-core`, `sockets/admin` | What root asks: how it stands, and another token |
| `vilicus-gateway`, `api`, `cookie`, `tries` | The routes of the setup, which exist on its listener alone, its cookie and the limit for each address |
| `vilicus`, `cli/bootstrap` | `vilicus status` and `vilicus bootstrap token` |
| `web/`, `setup`, `setup-code` | The page that asks for the code |
| `ci/vm/gates/bootstrap.sh` | The gate `package-setup-is-opened-with-a-code` |

**What the next stories connect:**

| Story | What it needs |
|---|---|
| 8.3 | Its AC11 and AC12: a new code at the instance name, and each step asks `Bootstrap::hold`, checks `Hold::stands` as it stores, and prolongs the setup. What a step did goes into `core.db`. The Core tells `Setup::certificate_installed` and makes `/var/lib/vilicus/setup-ended` |
| 8.4 | Its AC9 to AC11: `Access::begin_first_registration` and `Access::finish_first_registration` for the first passkey, which end the setup themselves; `wrappers.db` after it and never before |
| 8.5 | `OneTimeToken` and `ONE_TIME_TOKEN_LIFETIME` for the token of `vilicus admin recover` |
| 11.1 | `vilicus status` shows the setup alone now: the rest is that story's |

## Deviations

- **AC1, "first start":** the Core makes a token at each start while the bootstrap is pending, not at the first alone. The token is in no file, so one that was made before a restart is gone.
- **AC1, the fingerprint in the journal:** the Core writes it once the Gateway asked for the certificate, on a line of its own (Story 7.1). `vilicus status` has both together.
- **AC5, "audited":** refusals have an entry each up to a bound, then one each minute, and the journal counts the rest, as for logins (R115). An attempt that the Gateway stops at its limit does not reach the Core and has no entry.
- The page goes no further than the code: it says that the next step comes with a later version.

## Choices made without the owner

All are in D185, Proposed. Those that somebody could want otherwise:

| Choice | Instead of | Why |
|---|---|---|
| The right code is always taken by the Core; the limit is for each address, at the Gateway: 10 tries, then one each 30 seconds | A limit for all, or a lock | Anybody on the network could shut the operator out |
| `vilicus bootstrap token` also ends a setup that is open | A new code beside it | It is how root takes the setup back from somebody else |
| A code whose time is over is not replaced by itself | A new one in the journal every 15 minutes | A household that waits a week would have hundreds of good moments for whoever reads the journal |
| The code that root had made is not in the journal | Both there | Root sees it, and nobody else has to |
| The file `bootstrap-ended` beside `core.db` | The row alone | A lost or older `core.db` would open a second setup |
| The first passkey has a call of its own, and any other is refused until there is one | One call, with the bootstrap ending by whichever came first | A route that forgot the setup would let a stranger in, or a second first administrator |
| An address that made too many tries is refused, and the page says the way out | It waits, one code at a time | It would hold connections that others need, and whoever floods the address would be first in that line too |

## Open points

- A copy of the whole data directory from before the end opens a setup again (R127). The restore of a backup makes `bootstrap-ended` (Story 12.4, AC9).
- Behind a reverse proxy that was set up first there is no setup page (R130). Story 8.3 has to say it to the operator.
- A Gateway that is compromised during the setup can make itself the administrator (R131). Story 8.4 finds a passkey that was put in the place of the operator's, by a sign-in through a Gateway that was started again (its AC11).
- No screen reader was tried on the page. Its field, its error and its focus are tested in browsers.

## Decision

D185, **Proposed**. New risks R126 to R131, new threats T131 to T135.

## Review

An independent review of the Core's part found no way in without the code, none twice and none after the end. Its findings, in new commits:

| Finding | What was done |
|---|---|
| M1: a passkey begun in a setup that root took back was still stored | A registration belongs to its setup. The setup is checked in the transaction that stores the passkey, and root's new code takes its place in a job of the same writer |
| M2: two registrations gave two first administrators | The first passkey is stored only while `core.db` has no end of the bootstrap, in one transaction |
| L1: the setup stayed open until somebody looked | Storing the first passkey ends it, also when whoever asked is gone |
| L2: who shares the operator's address takes their tries | Kept, and the page and `packaging/README.md` say the way out |
| L3: the table of addresses is emptied when it is full | Kept, and said in the comment |
| L4: a lost answer looked like a theft | The page asks how the setup is before it says that the code was used |
| L5: checks without a test | Each has one |
| L6: two tests failed at random | The way to the audit writer held the lock of the data for a moment after the Core of the test had ended. The test waits for that lock |

A second round found them closed, and asked for texts that an operator can follow:

- How to compare the fingerprint, in the command, on the page and in `packaging/README.md`. The certificate viewers of the browsers of the test image, Chrome 158 and 159 and Firefox 161 and 162, do not agree on a form: Chrome shows small letters without colons and the value of the public key too, Firefox shows capitals with colons, cut short until it is clicked. So the host keeps one form, and says what does not matter.
- Where to go when the tries of an address are used up, where to type the command, and what to do for somebody who did not install Vilicus.
- R131 with the backup secret, T132 with what helps, and one statement on who can read the code.

## Result

| Criterion | Result | Tests that can fail |
|---|---|---|
| AC1 | Met, with the deviations above | `each_start_has_its_token_in_the_log`, `a_token_is_good_once`, `of_two_browsers_at_once_one_has_the_setup`, `a_token_and_its_setup_end_with_their_time`, `an_address_has_so_many_tries_and_takes_none_of_another`, `the_operator_has_the_page_its_fingerprint_and_then_the_code`; the gate `package-setup-is-opened-with-a-code` |
| AC2 | Met | `root_reads_the_token_and_has_another_one_made`, `no_token_is_made_without_a_record`, `an_instance_that_is_set_up_has_no_token`; the same gate |
| AC3 | Met | `the_setup_is_on_the_setup_listener_alone`; the gates `package-gateway` and `package-setup-is-opened-with-a-code`; the browser tests named "Story 8.2" |
| AC4 | Met | `no_route_of_the_setup_leads_to_a_ceremony` |
| AC5 | Met, with the deviation above | `a_refusal_says_what_is_wrong_with_a_real_token_alone`, `wrong_tokens_shut_nobody_out`, `the_tries_of_an_address_are_limited` |
| The end is for good | Met | `the_first_passkey_ends_the_bootstrap`, `nothing_opens_the_setup_again_once_it_ended`, `a_household_that_lost_its_core_db_is_not_set_up_again`, `an_end_that_nobody_saw_yet_closes_the_setup`; the gate `package-installs-upgrades-and-goes` for a lost `core.db` |
| The first passkey (review, M1 and M2) | Met in the Core; no route leads there before Story 8.4 | `a_first_passkey_is_of_the_setup_it_was_begun_in`, `a_setup_is_checked_as_its_passkey_is_stored`, `root_takes_a_setup_back_whole_or_not_at_all`, `there_is_one_first_passkey`, `no_other_passkey_comes_before_the_first` |

Run on an export of the last commit that changes code or documents of the product: format, clippy, the tests of the workspace, the source checks of `ci/`, `web/check.sh`, the browser tests, and the two gates above with those of the purge, the start of the Core, the audit log and the host's CLI in the VM. The tests of the bootstrap, of the administration socket and of the tries ran 300 times under load without a failure, those of the first passkey 100 times. Each change of a list of mutations of the code is seen by a test.

Not run: a fuzz campaign (the regressions and the coverage of the targets are), the other VM gates, a real power cut, and a real phone.
