---
title: 'A second copy of the secret of the host'
epic: 12
story: 7
status: review
author: Rwx-G
created: 2026-12-26
implements: [FR-1, AD-22, D170]
---

# Story 12.7: A second copy of the secret of the host

As an operator of a host without a TPM,
I want Vilicus to survive that the machine id of the host changes,
So that a clone, a system that was installed again or a lost `/etc/machine-id` does not cost the household its keys.

## What is so today

Without a TPM both keys are sealed under `/var/lib/systemd/credential.secret`. The first 16 bytes of that file are a hash of the machine id under which systemd made it. When systemd reads the file under another machine id, it deletes it, and the keys are lost, also once the first id is back (R197).

What decides the shape, tried with systemd 257.13 in a guest of Debian 13 under a changed machine id:

| Where the check is | When it refuses | The secret |
|---|---|---|
| `ExecStartPre=` of the unit with the credential | It never runs: systemd reads the credential before it | Gone |
| `ExecCondition=` of the same unit | It runs, and the unit does not start | Still there |
| A unit of its own, without a credential, that the other one requires | The other one does not start | Still there |

So a check of ours can come first. `systemd-id128 machine-id --app-specific=` with the id that systemd uses for this gives the same 16 bytes as the head of the file, so the check needs no code for the hash.

Tried in a container with the same version:
- `systemd-creds` takes another file for the secret through the variable `SYSTEMD_CREDENTIAL_SECRET`. A copy whose head is that of today's machine id opens the keys, which can then be sealed under the secret that the host has now.
- The file of systemd, and what other services sealed under it, stay as they are.
- systemd deletes a file named by that variable too, if its head does not fit. It never gets the only copy.

The layout of the file and that id are the same in the source of versions 250, 252, 254, 257.13, 258 and 259.

The decision is D197.

## Acceptance criteria

**AC1, a new instance**
**Given** a host without a usable TPM
**When** `vilicus instance create` ends well
**Then** the copy is there, for root alone, and opens both keys
**And** with keys sealed to a TPM there is no copy, and nothing speaks of one

**AC2, an instance that is there**
**Given** an instance made before this version, whose keys open
**When** Vilicus starts for the first time after the upgrade
**Then** the copy is made once
**And** later starts do not write it again, and a secret that does not open the keys never takes its place
**And** a start with a copy that is the same as the file opens no key in the check

**AC3, our start deletes nothing**
**Given** a host whose machine id changed
**When** `vilicus.target` starts, and as often as it is tried again
**Then** neither the Core nor the audit writer starts, and `/var/lib/systemd/credential.secret` is still there
**And** the same holds for `vilicus instance create`, for the installation of the package and for every other command that has systemd open a key
**And** once the first machine id is back, Vilicus starts without any command
**And** with a head that fits, Vilicus starts whatever else is wrong with the check: a full disk, no directory for the copy, a file of another size (a test for each)

**AC4, the way back**
**Given** the copy, and one of: the first machine id with the secret gone; another machine id with the secret gone; another machine id with a new secret that another service uses
**When** root runs `vilicus host-secret restore` and confirms
**Then** Vilicus starts, the members unlock, and the audit log is whole and goes on
**And** under another machine id, what running two instances of one household means is shown before the question, and an answer other than yes changes nothing
**And** what another service sealed still opens
**And** the copy is now of the secret that the keys are sealed under
**And** a run that is cut off at any point leaves keys that open, or can be run again, also once the first machine id is back
**And** a secret that is still in its place and opens the keys serves as well as the copy, and each key takes the one that opens it
**And** no secret of before is lost: the former copy is kept beside the new one, and what opens no more is said before the question
**And** no key and no secret is on the disk in clear outside the two files, nor in an argument, the environment, the journal or the output

**AC5, nothing to put back**
**Given** no copy, or one that does not open the keys
**When** root runs the command
**Then** nothing changes, and it says what is missing and to keep every file

**AC6, what a start that fails says**
**Given** a key that does not open
**When** the operator reads the journal or runs `vilicus status`, which works without the Core
**Then** it names which it is: the machine id changed, the secret is gone, or the key is not of this secret
**And** it names the command when there is a copy that fits, and says so when there is none

**AC7, a copy that is missing or does not fit**
**Given** keys that open and no copy, or one that does not open them
**When** root runs `vilicus status`
**Then** it says so, and that the next start makes one

**AC8, the purge (D170)**
**Given** a purge at a terminal
**When** it shows what it erases
**Then** it names the copy with the two keys, erases it with them once both answers are given, and keeps it with everything else otherwise
**And** the guards of the purge against links and mounts hold for its directory too
**And** the secret of systemd stays, as today

**AC9, the guide**
**Then** "The machine id" in `packaging/README.md` leads to the command, and still says to keep a copy of both files away from the host, since a second copy on the same disk is lost with that disk

**AC10, systemd changed (R200)**
**Given** a version of systemd in which the head of the file, the id behind its hash or the variable is not what this story rests on
**When** the CI runs
**Then** a gate fails, names the version, and says which of the three no longer holds, each tried on its own

Each of AC1 to AC8 has a gate in a guest without a TPM. The gate of AC3 fails if a unit with a credential no longer requires the check.

New risks: R198 to R200 (`doc/architecture.md`). New threats: T200 to T202 (`doc/threat-model.md`).

## Not in this story

- A way from the file of the host to a TPM, or back.
- Keeping other services of the host from reading the secret under another machine id: they can still have it deleted. The copy is for that.

## Dependencies

- Story 5.7 (the package and `vilicus instance create`, D170)
- Story 11.6 (R197 and the guide)

Story 12.4 is to seal the keys through the same code, so that a restored host without a TPM has its copy too.

## Implementation Notes

- The rules are in `crates/vilicus-core/src/instance/host_secret.rs`: `judge` compares the head, `check` is what runs before a start, `Restoration` the way back, `tell` what `vilicus status` shows. systemd is behind the trait `HostSealer`, which `sealer.rs` of the CLI implements with `systemd-creds` and `systemd-id128`. The tests have a systemd of their own that deletes as the real one does.
- `vilicus-host-secret.service` runs `vilicus host-secret-check`. The Core, the audit writer and the Gateway require it. In its sandbox `/var/lib/systemd` cannot be written, so that not even systemd-creds could delete the secret there. `ci/check_units.py` fails for a unit with a credential that does not require it (`credential_violations`).
- systemd-creds is never given a secret whose head does not fit, but a copy of it in memory with the head of today. That is done with every secret the host has: the file of systemd if it does not fit, the copy, and those of before.
- A key is sealed beside the one in place (`.resealed`), opened again, compared with the one it was, and only then takes its place. The file of systemd is kept beside the copy before the first seal, which can have it deleted, and the copy is replaced last, once it is kept too (`set_aside`). So whenever a run is cut off, the next one finds a secret for each key.
- The bytes of the secret are copied by the kernel. The process reads them only to compare two files, and overwrites its buffers.

## Deviations

- **The Gateway requires the check too.** The draft named the Core and the audit writer. The operator can give the Gateway a key of the certificate that is sealed under the same secret, and its start would have deleted that secret as well.
- **There is a fourth piece of inside knowledge**: the id that a credential sealed under the secret of the host begins with. The check needs it to leave a host with a TPM alone. The gate of AC10 tries it with the other three.
- **On a version of systemd nobody tried a head that does not fit holds no start back** (`TRIED_SYSTEMD`). It can mean that the machine id changed or that systemd did. The secret is kept for the first case, and the version is told while all is well too.
- **The check keeps a secret that does not fit**, as `credential.secret.before-<n>`, also when it holds the start back: another service can have systemd delete it meanwhile. It does not become the copy, since no key was opened with it.
- **A credential of a kind that is not known is told.** The check knows the ids of the kinds that need a TPM as well, read in `libsystemd-shared` 257.13, so that a host with one stays silent.

## Open points

- The key of a certificate that the operator sealed under the lost secret is named and not sealed again.
- On a host with a TPM, such a key that the operator sealed with `systemd-creds encrypt` alone can be under the secret of the host and the TPM. The check leaves it alone: under another machine id systemd deletes that secret, with what other services sealed under it, and the operator seals the key again. The guide gives the whole command now, with `--with-key=`. Who sealed the key before will not read it again, so `vilicus status` should say it in one line: `SEALED_TO_A_TPM` has that kind among the others. Not built here. It is no reason to hold a start back. The two keys of the instance are under the TPM alone.
- While the command or `vilicus status` has systemd read the copy, it is in a file system in memory, which can reach a swap area (T200).
- **No gate has a member unlock after the way back.** It shows that the Core opens `core.db` with the instance key sealed again, that no file of the household changed before that, and that the audit log goes on. What a member unlocks with is not touched.

## Result

`host_secret.sh` stands for `package-secret-of-the-host-has-a-copy`, in a guest without a TPM and in one with it; `host_secret_systemd.sh` for `package-systemd-keeps-the-secret-as-known`.

| Criterion | Result | Test that can fail |
|---|---|---|
| AC1, a new instance | **Pass** | `host_secret.sh`, whose part for a TPM asks for no copy and no word of one |
| AC2, an instance that is there | **Pass** | `the_first_start_makes_the_copy_and_later_ones_open_nothing`, `a_copy_that_differs_in_one_byte_is_made_again`, `a_secret_that_does_not_open_both_keys_is_not_copied`; `host_secret.sh`, where the instance is one of this version whose copy was taken away |
| AC3, our start deletes nothing | **Pass** | `a_secret_of_another_machine_id_is_never_read`, `any_credential_of_vilicus_under_the_secret_counts`, `test_a_unit_with_a_credential_waits_for_the_check_of_the_host_secret`; `host_secret.sh`, which fails once the unit of the audit writer no longer requires the check |
| AC3, whatever else is wrong holds no start back | **Pass** | `a_fault_of_the_check_holds_no_start_back`, `only_a_secret_of_another_machine_holds_a_start_back`, `a_held_secret_that_could_not_be_kept_is_said`, `an_untried_systemd_does_not_take_the_only_secret`; `host_secret.sh` for a full disk, no directory and another size |
| AC4, the way back | **Pass**, but for the members (see "Open points") | `the_keys_are_sealed_again_from_the_copy`, `a_run_that_was_cut_off_is_ended_by_the_next`, `a_key_that_changed_as_it_was_sealed_is_not_put_in_place`, `a_secret_of_another_machine_is_as_good_as_its_copy`, `keys_under_two_secrets_are_both_sealed_again`, `a_run_that_fails_leaves_every_secret`, `what_is_set_aside_is_never_overwritten`, `the_check_keeps_the_copy_that_it_replaces`, `nothing_is_sealed_without_a_yes`; `host_secret.sh` for each of the three cases, for a host without a copy, and for what another service sealed, opened as the guide says |
| AC5, nothing to put back | **Pass** | `nothing_changes_without_a_copy_that_opens_the_keys`; `host_secret.sh` |
| AC6, AC7, what is said | **Pass** | `the_status_names_what_is_wrong_and_the_command_that_helps`, `the_status_tells_of_the_secret_of_the_host_without_the_core`, `a_start_that_is_held_back_says_what_to_do`, `the_question_says_what_it_means_on_this_host_and_no_more`, `what_stays_closed_and_a_copy_that_failed_are_said_once_the_keys_are_sealed`; `host_secret.sh` |
| AC8, the purge | **Pass** | `package-purge-erases-once-confirmed` in a guest without a TPM |
| AC9, the guide | **Pass** | `the_guide_has_the_section_and_the_versions` |
| AC10, systemd changed | **Pass** | `a_credential_of_a_kind_that_is_not_known_is_said`, `an_untried_systemd_is_told_before_it_matters`; `host_secret_systemd.sh`. With each piece spoiled in the gate it fails and names that one alone, and with a version that the guide does not name it says so |

The gate found what no unit test did: systemd reads a secret of mode 0400 alone, and the copy in memory had another. The systemd of the tests is as strict now.

`test_the_gates_that_differ_there_are_marked` fails when either gate loses its run without a TPM.

The CI had only ever booted a guest with a TPM, where nearly all of this is passed over. It boots a second one without, and runs in it the gates that `ci/release_gates.toml` marks `without_tpm`; `ci/release_gates.py run --without-tpm` refuses a guest that has a TPM.
