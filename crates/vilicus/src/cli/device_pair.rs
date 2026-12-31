//! `vilicus device pair` (PRD FR-3, FR-16; D77, D122, D206; Story 9.7): a member pairs one more browser, from the host.
//!
//! The member types their own passphrase at the terminal, where no Gateway sees it, and gets a code that the page of the
//! new browser takes. That page shows the number of the key it made, and the number is typed here. It is not a yes to a
//! number that is shown here: whoever runs the command would say it without looking, and what the Core was sent may be the
//! key of somebody else.
//!
//! The Gateway is started again before the page is opened: one that was taken over could serve a page that shows the
//! number of its own key (D190). The passphrase comes after, since the code is over in two minutes.

use vilicus_core::host_cli::{
    AdminReply, AdminRequest, FoundMember, InstanceName, PAIR_COMMAND, PAIRING_CODE_LIFETIME,
    PAIRING_NUMBER_WAIT, PAIRING_PAGE, PairingNumber, PendingPairing, Server, SetupStatus,
    shown_at_terminal,
};

use super::HostCommand;
use super::finish::is_refused;
use super::host::{Failure, Host};

pub(crate) const PAIR: HostCommand = HostCommand {
    noun: "device",
    verb: Some("pair"),
    summary: "pair one more browser with a member, who types their own passphrase here",
    run: pair,
};

/// How often the operator is asked for one thing.
const TRIES: usize = 3;

/// What the operator types to end the command before a browser is paired.
const STOP: &str = "stop";

/// The refusals of the Core for what was done all the same: its entry is late, or the audit log refused it.
const DONE: [&str; 2] = ["admin.done_unrecorded", "admin.done_conflict"];

const NUMBER: &str = "The number that the page shows, or stop: ";

fn pair(host: &mut dyn Host) -> Result<(), Failure> {
    // Before the terminal: root may look for what to do from a script.
    let name = instance(host)?;
    host.hold_finish()?;
    let member = member(host)?;
    let who = shown_at_terminal(&member.name);
    host.restart_gateway().map_err(|_| {
        Failure::NotPaired(
            "the Gateway could not be started again, so nothing was done. `systemctl status vilicus-gateway` says why. Then \
             run the command again."
                .to_owned(),
        )
    })?;
    host.answer(&format!(
        "\nVilicus restarted. Now {who} takes the new browser: one that never opened this instance if there is one, since \
         what somebody left in one that did could show a false page. Open this page there, and reload it with the browser's own \
         button, with the Shift key held if there is one:\n\n  {}{PAIRING_PAGE}\n\n\
         It says which passkey they will need there. Without one, stop here: a browser that is paired lets nobody in by \
         itself.\n\nPress Enter once the page asks for a code. ",
        name.origin()
    ))?;
    let pending = code(host, &member, &who)?;
    let ended = confirmed(host, &pending);
    if ended.is_err() {
        // Whatever it was: nobody is there to look at a number any more. A code that is left ends by itself.
        let _ = host.ask(AdminRequest::EndPairing);
    }
    let told = ended?;
    host.say(&format!(
        "The browser is paired with {who}, who signs in there now, with their passkey. {told}\n"
    ))
    .map_err(|failure| match failure {
        Failure::Output(error) => Failure::OutputAfter("the browser is paired", error),
        other => other,
    })
}

/// The name of the instance, under which a browser opens it.
fn instance(host: &mut dyn Host) -> Result<InstanceName, Failure> {
    let name = match host.ask(AdminRequest::Status)? {
        AdminReply::Status(SetupStatus::Done(administrator)) => administrator.name,
        AdminReply::Status(SetupStatus::Pending(_) | SetupStatus::Closed) => None,
        _ => return Err(Failure::OtherAnswer(Server::Core)),
    };
    name.ok_or(Failure::Nothing(
        "this instance is not set up, so it has no member yet. `sudo vilicus status` says what to do.",
    ))
}

/// The member whom the operator names.
fn member(host: &mut dyn Host) -> Result<FoundMember, Failure> {
    let mut question = "\
This pairs one more browser with a member of the household. You need:
  - the member, who types the passphrase they unlock with. Yours does not work for somebody else;
  - the new browser, in front of you both if you can.
Vilicus restarts for it: whoever uses it now waits a moment.

The name of the member, as the household sees it: ";
    for _ in 0..TRIES {
        let name = host.answer(question)?;
        match host.ask(AdminRequest::FindMember { name }) {
            Ok(AdminReply::MemberFound(member)) => return Ok(member),
            Ok(_) => return Err(Failure::OtherAnswer(Server::Core)),
            Err(failure) if is_refused(&failure, "admin.no_such_member") => {
                // What was typed is not repeated: it may be the passphrase, which came too early.
                question = "No member has that name. `sudo vilicus status` shows the names.\nThe name again: ";
            }
            Err(failure) => return Err(failure),
        }
    }
    Err(Failure::NotPaired(
        "no member was named. Nothing was changed.".to_owned(),
    ))
}

/// The code that the passphrase of `member` gives.
fn code(host: &mut dyn Host, member: &FoundMember, who: &str) -> Result<PendingPairing, Failure> {
    let request = AdminRequest::BeginPairing { member: member.id };
    let mut question = format!(
        "\nNow {who} types their own passphrase, the one they unlock with. It is not shown, and it goes into no page: the \
         page asks for the code alone. The code comes next, and is good for {} minutes: have the page ready.\n\
         Passphrase, or Enter alone to stop: ",
        PAIRING_CODE_LIFETIME.as_secs() / 60
    );
    for _ in 0..TRIES {
        let typed = host.secret(&question)?;
        if typed.as_ref().is_empty() {
            return Err(Failure::NotPaired(
                "nothing was typed. No browser was paired.".to_owned(),
            ));
        }
        match host.ask_with_secret(request.clone(), &typed) {
            Ok(AdminReply::PairingBegun(pending)) => return Ok(pending),
            Ok(_) => return Err(Failure::OtherAnswer(Server::Core)),
            Err(failure) if is_refused(&failure, "admin.wrong_passphrase") => {
                question = format!(
                    "That is not the passphrase of {who}. The next try waits a moment, longer each time.\nThe passphrase again: "
                );
            }
            Err(failure) if is_refused(&failure, "admin.passphrase_too_soon") => {
                question = "That came too soon, and was not looked at. Wait a few seconds.\nThe passphrase again: "
                    .to_owned();
            }
            Err(failure) => return Err(failure),
        }
    }
    Err(Failure::NotPaired(format!(
        "no right passphrase was given. No browser was paired. Run `sudo {PAIR_COMMAND}` again: nothing locks for good."
    )))
}

/// What to say of the ways in the member has, once the number of the browser was typed.
fn confirmed(host: &mut dyn Host, pending: &PendingPairing) -> Result<String, Failure> {
    let mut question = format!(
        "\nType this code into the page. It works once, for {} seconds:\n\n  {}\n\n\
         The page then shows a number. Read it from the screen of the new browser, and from nowhere else. It is waited for \
         {} minutes.\n{NUMBER}",
        pending.seconds_left,
        pending.code.to_text(),
        PAIRING_NUMBER_WAIT.as_secs() / 60,
    );
    loop {
        let typed = host.answer(&question)?;
        if typed.eq_ignore_ascii_case(STOP) {
            return Err(Failure::NotPaired(
                "it was stopped. No browser was paired, and the code is good for nothing."
                    .to_owned(),
            ));
        }
        let Some(number) = PairingNumber::from_text(&typed) else {
            question = format!(
                "That is not the number: it has 12 digits, in three groups. The code is typed into the page, not here.\n{NUMBER}"
            );
            continue;
        };
        match host.ask(AdminRequest::ConfirmPairing { number }) {
            Ok(AdminReply::DevicePaired(counts)) => {
                return Ok(format!(
                    "They have {} passkey(s) and {} paired device(s) now. If that is more than they know of, one is of somebody \
                     else. Every adult is told.",
                    counts.passkeys, counts.devices
                ));
            }
            Ok(_) => return Err(Failure::OtherAnswer(Server::Core)),
            // It is stored, and only its entry is not there.
            Err(failure) if DONE.iter().any(|done| is_refused(&failure, done)) => {
                return Ok(format!("Every adult is told.\n{failure}"));
            }
            Err(failure) if is_refused(&failure, "admin.no_browser_yet") => {
                question = format!(
                    "No browser brought the code yet. Type it into the page first. If the page shows a number already, it is \
                     false: type stop, and do not use that browser.\n{NUMBER}"
                );
            }
            Err(failure) if is_refused(&failure, "admin.other_pairing_number") => {
                question = format!(
                    "Another number belongs to the key that came with the code. Read it again, digit by digit. If you typed \
                     what the page shows, somebody else sent their key in its place: type stop, and see \"One more \
                     browser\" in /usr/share/doc/vilicus/README.md.\n{NUMBER}"
                );
            }
            Err(failure) => return Err(failure),
        }
    }
}

#[cfg(test)]
#[path = "device_pair_tests.rs"]
mod tests;
