//! `vilicus device pair` (PRD FR-3, FR-16; D77, D122, D206; Story 9.7): a member pairs one more browser, from the host.
//!
//! The member types their own passphrase at the terminal, where no Gateway sees it, and gets a code that the page of the
//! new browser takes. That page shows the number of the key it made, and the number is typed here. It is not a yes to a
//! number that is shown here: whoever runs the command would say it without looking, and what the Core was sent may be the
//! key of somebody else.
//!
//! The name of the member may be on the command line, as with `vilicus unlock`, and is asked for when it is not: a check
//! that is left needs no name, and a name that is typed here is in no history.
//!
//! The Gateway is started again before the page is opened: one that was taken over could serve a page that shows the
//! number of its own key (D190). The passphrase comes after, since the code is over in two minutes.
//!
//! At its end the member signs in in that browser, through a Gateway that was started again once more, as the first member
//! does (D200): after a false page the browser in front of them is not the one that was paired. If they cannot, the
//! command takes back the key it had paired. A command that was cut off before that goes on there when it is run again.

use std::ffi::OsString;

use vilicus_core::host_cli::{
    AdminReply, AdminRequest, AskError, FoundMember, Id, InstanceName, PAIR_COMMAND,
    PAIRING_CODE_LIFETIME, PAIRING_NUMBER_WAIT, PAIRING_PAGE, PairingNumber, PendingPairing,
    Server, SetupStatus, shown_at_terminal,
};

use super::HostCommand;
use super::enroll_first::{DONE, SignInCheck};
use super::finish::is_refused;
use super::host::{Failure, Host};
use super::unlock;

pub(crate) const PAIR: HostCommand = HostCommand {
    noun: "device",
    verb: Some("pair"),
    summary: "pair one more browser with a member, who types their own passphrase here",
    run: pair,
};

/// What is different where a browser was paired by another command than this one.
pub(super) struct Way {
    /// The command, which is run again for a check that was cut off.
    pub command: &'static str,
    /// Where the README of the package tells of it.
    pub section: &'static str,
    /// What is said to the first no of the check.
    pub once_more: &'static str,
    /// What to do once the browser was taken away.
    pub anew: &'static str,
}

const PAIRED: Way = Way {
    command: PAIR_COMMAND,
    section: "One more browser",
    once_more: "\
First make sure that it is the browser that showed the number, that it is no private window, and that the passkey can be used \
there: the page /pair says how. Then let them try once more. If the page says that Vilicus does not know this browser, another \
one was paired in its place: type no again.",
    anew: "\
If their passkey cannot be used there, or the browser kept nothing, that was all: run the command again once it can. If that \
browser came from `sudo vilicus member reenroll`, run that command again in its place, and keep nothing that is not theirs.",
};

/// What may stand after the name of the command.
pub(super) const WORDS: &str = "[<member>]";

/// Whether `words` are nobody or one name.
pub(super) fn takes(words: &[OsString]) -> bool {
    words.is_empty() || unlock::member(words).is_some()
}

/// How often the operator is asked for one thing.
const TRIES: usize = 3;

/// What the operator types to end the command before a browser is paired.
const STOP: &str = "stop";

const NUMBER: &str = "The number that the page shows, or stop: ";

fn pair(host: &mut dyn Host) -> Result<(), Failure> {
    // Before the terminal: root may look for what to do from a script.
    let name = instance(host)?;
    if let Some(member) = to_check(host)? {
        return check_again(host, &PAIRED, &name, &member);
    }
    host.hold_finish()?;
    let member = member(host, NEEDED)?;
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
         what somebody left in one that did could show a false page. It is no private window: that one forgets its key as it \
         is closed. Open this page there, and reload it with the browser's own \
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
    let waited = host.answer(&format!(
        "\nA browser is paired with {who}. {told}\n\n\
         One step is left: that it is the one in front of {who}. Wait until its page goes on by itself. Nobody signs in there \
         yet, and nobody types a passphrase into it before this command has ended well.\n\
         Press Enter once the page went on: "
    ));
    waited.map_err(|failure| unchecked(&PAIRED, &who, &failure))?;
    check(host, &PAIRED, &name, &member)
}

/// Whose browser was paired by a command that was cut off before the check, if one was.
pub(super) fn to_check(host: &mut dyn Host) -> Result<Option<FoundMember>, Failure> {
    match host.ask(AdminRequest::DeviceToCheck)? {
        AdminReply::DeviceToCheck { member } => Ok(member),
        _ => Err(Failure::OtherAnswer(Server::Core)),
    }
}

/// The check that a command before was cut off from, once the operator says so.
pub(super) fn check_again(
    host: &mut dyn Host,
    way: &Way,
    name: &InstanceName,
    member: &FoundMember,
) -> Result<(), Failure> {
    let who = shown_at_terminal(&member.name);
    let typed = host.answer(&format!(
        "A browser was paired with {who}, and nobody checked yet that it is theirs. No other one is paired before. It is \
         done now, with {who} and that browser beside you: Vilicus restarts, and they sign in there.\n\
         If that browser is not at hand, type yes, and then no when you are asked: it is taken away, and you can begin anew.\n\
         Type yes to go on: "
    ));
    match typed {
        Ok(typed) if typed.trim().eq_ignore_ascii_case("yes") => {}
        Ok(_) => {
            return Err(Failure::NotPaired(format!(
                "the browser that was paired with {who} is still not checked. Run `sudo {}` again for it.",
                way.command
            )));
        }
        Err(failure) => return Err(unchecked(way, &who, &failure)),
    }
    host.hold_finish()?;
    check(host, way, name, member)
}

/// What is left when the check of the browser of `who` did not come to its end.
pub(super) fn unchecked(way: &Way, who: &str, failure: &Failure) -> Failure {
    let Way {
        command, section, ..
    } = way;
    Failure::NotPaired(format!(
        "a browser was paired with {who}, and nobody checked that it is theirs: {failure}\n\
         Run `sudo {command}` again, which goes straight to that check. Until then {who} types no passphrase into that \
         browser. See \"{section}\" in /usr/share/doc/vilicus/README.md."
    ))
}

/// Has `who` sign in in the browser that was paired, through a Gateway that is started again, and takes the browser back
/// if they cannot.
pub(super) fn check(
    host: &mut dyn Host,
    way: &Way,
    name: &InstanceName,
    member: &FoundMember,
) -> Result<(), Failure> {
    let (who, member) = (shown_at_terminal(&member.name), member.id);
    let told = format!(
        "\nNow check that it is the browser of {who}: a false page could have paired one of somebody else, and shown the \
         same. Vilicus restarted.\n\n\
         In the new browser, {who} closes every tab of Vilicus, opens {}/ in a new one, and reloads it with the browser's own \
         button, with the Shift key held if there is one. Then they sign in with their passkey, and type no passphrase yet. \
         Look at their page yourself.\n\n",
        name.origin()
    );
    let unseen = format!(
        "Vilicus does not know of it: nobody signed in with the browser that was paired since it restarted. If the page of \
         {who} says that they are signed in all the same, it is false: type no. If not, let them close that page, and sign in \
         from a new tab."
    );
    let sign_in = SignInCheck {
        who: &who,
        sign_out: AdminRequest::PairedSignOut { member },
        signed_out: AdminReply::PairedSignedOut,
        signed_in: AdminRequest::PairedSignedIn { member },
        told,
        unseen,
        once_more: way.once_more,
    };
    let checked = sign_in
        .ask(host)
        .map_err(|failure| unchecked(way, &who, &failure))?;
    let Some(entry) = checked else {
        return Err(taken_back(host, way, member, &who));
    };
    host.say(&format!(
        "The browser of {who} is paired: they signed in there.\n{entry}"
    ))
    .map_err(|failure| match failure {
        Failure::Output(error) => Failure::OutputAfter("the browser is paired", error),
        other => other,
    })
}

/// Takes the browser of `member` back, with which `who` cannot sign in, and says what it may have been.
fn taken_back(host: &mut dyn Host, way: &Way, member: Id, who: &str) -> Failure {
    let Way { section, anew, .. } = way;
    let entry = match host.ask(AdminRequest::RemovePaired { member }) {
        Ok(AdminReply::PairedRemoved) => String::new(),
        Ok(_) => return unchecked(way, who, &Failure::OtherAnswer(Server::Core)),
        // It is done, and only its entry is not there.
        Err(failure) if DONE.iter().any(|done| is_refused(&failure, done)) => {
            format!("\n{failure}")
        }
        Err(failure) => return unchecked(way, who, &failure),
    };
    Failure::NotPaired(format!(
        "the browser that was paired is taken away again, and whoever has it cannot sign in any more. {who} could not sign in \
         with the one in front of them.\n\
         {anew} \
         If their page said that Vilicus does not know this browser, take it that somebody is between it and Vilicus: do not \
         use that browser, and if {who} typed their passphrase into it, they change it. See \"{section}\" in \
         /usr/share/doc/vilicus/README.md.{entry}"
    ))
}

/// The name of the instance, under which a browser opens it.
pub(super) fn instance(host: &mut dyn Host) -> Result<InstanceName, Failure> {
    let name = match host.ask(AdminRequest::Status)? {
        AdminReply::Status(SetupStatus::Done(administrator)) => administrator.name,
        AdminReply::Status(SetupStatus::Pending(_) | SetupStatus::Closed) => None,
        _ => return Err(Failure::OtherAnswer(Server::Core)),
    };
    name.ok_or(Failure::Nothing(
        "this instance is not set up, so it has no member yet. `sudo vilicus status` says what to do.",
    ))
}

/// What the operator needs, said before anything is asked.
const NEEDED: &str = "\
This pairs one more browser with a member of the household. You need:
  - the member, who types the passphrase they unlock with. Yours does not work for somebody else;
  - the new browser, in front of you both if you can.
Vilicus restarts for it: whoever uses it now waits a moment.
";

/// The member whom the operator names, on the command line or when asked. `needed` is said before.
pub(super) fn member(host: &mut dyn Host, needed: &str) -> Result<FoundMember, Failure> {
    if let Some(name) = unlock::member(host.words()) {
        let name = name.to_owned();
        let AdminReply::MemberFound(member) = host.ask(AdminRequest::FindMember { name })? else {
            return Err(Failure::OtherAnswer(Server::Core));
        };
        host.answer(&format!("{needed}\nPress Enter to go on. "))?;
        return Ok(member);
    }
    let mut question = format!("{needed}\nThe name of the member, as the household sees it: ");
    for _ in 0..TRIES {
        let name = host.answer(&question)?;
        match host.ask(AdminRequest::FindMember { name }) {
            Ok(AdminReply::MemberFound(member)) => return Ok(member),
            Ok(_) => return Err(Failure::OtherAnswer(Server::Core)),
            Err(failure) if is_refused(&failure, "admin.no_such_member") => {
                // What was typed is not repeated: it may be the passphrase, which came too early.
                question = "No member has that name. `sudo vilicus status` shows the names. If that was the passphrase, it can \
                            be read above: clear the screen.\nThe name again: "
                    .to_owned();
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
    let question = format!(
        "\nNow {who} types their own passphrase, the one they unlock with. It is not shown, and it goes into no page: the \
         page asks for the code alone. The code comes next, and is good for {} minutes: have the page ready.\n\
         Passphrase, or Enter alone to stop: ",
        PAIRING_CODE_LIFETIME.as_secs() / 60
    );
    let none = ("No browser was paired.", PAIR_COMMAND);
    match own_passphrase(host, &request, (who, question), none)? {
        AdminReply::PairingBegun(pending) => Ok(pending),
        _ => Err(Failure::OtherAnswer(Server::Core)),
    }
}

/// What the Core answers to `request` with the passphrase that `who` types at `question`, in a few tries. Without one the
/// command ends, which says that `nothing` was done, and which command begins anew.
pub(super) fn own_passphrase(
    host: &mut dyn Host,
    request: &AdminRequest,
    (who, mut question): (&str, String),
    (nothing, command): (&str, &str),
) -> Result<AdminReply, Failure> {
    for _ in 0..TRIES {
        let typed = host.secret(&question)?;
        if typed.as_ref().is_empty() {
            return Err(Failure::NotPaired(format!("nothing was typed. {nothing}")));
        }
        match host.ask_with_secret(request.clone(), &typed) {
            Ok(reply) => return Ok(reply),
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
        "no right passphrase was given. {nothing} Run `sudo {command}` again: nothing locks for good."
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
                    "They have {} passkey(s) and {} paired device(s) now, this one among them. If that is more than they know \
                     of, one is of somebody else: see \"One more browser\" in /usr/share/doc/vilicus/README.md. Every adult is \
                     told.",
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
                     what the page shows, the last four digits of the code were mistyped there, or somebody else sent their \
                     key in its place. Type stop, and run the command again. If it happens with a code that was typed right, \
                     do not use that browser, and see \"One more browser\" in /usr/share/doc/vilicus/README.md.\n{NUMBER}"
                );
            }
            Err(failure @ Failure::Asked(_, AskError::Refused(_))) => return Err(failure),
            // The answer is lost, and the browser may be paired all the same: the next command begins with its check then.
            Err(failure) => {
                return Err(Failure::NotPaired(format!(
                    "{failure}\nIf the page goes on by itself, its browser was paired all the same. Run `sudo {PAIR_COMMAND}` \
                     again: it says so, and begins with the check."
                )));
            }
        }
    }
}

#[cfg(test)]
#[path = "device_pair_tests.rs"]
mod tests;
