//! `vilicus member reenroll` (PRD FR-108; D77, D221; Story 9.12): a member who lost every passkey comes back.
//!
//! The member types their own passphrase at the terminal, with the echo off, and it goes to the Core alone: root gets no
//! token by themselves. The token goes into the page of the browser they come back in, with that passphrase once more:
//! whoever reads the token from the screen has not got it.
//!
//! That page is served by the Gateway, which is started again before it is opened. One that was taken over after that sees
//! both, and may have sent a passkey and a key of its own. So the end is that of [`super::device_pair`]: the member signs in
//! there through a Gateway that was started again once more, and the operator says that they saw it. If they cannot, the
//! browser is taken away, and the command is run again: it revokes what the one before made, as everything that the member
//! does not keep.

use vilicus_core::host_cli::{
    AdminReply, AdminRequest, AdminToken, FoundMember, HostEnrollment, InstanceName,
    REENROLL_COMMAND, REENROLLMENT_PAGE, Server, shown_at_terminal,
};

use super::HostCommand;
use super::device_pair::{
    Way, check, check_again, instance, member, own_passphrase, to_check, unchecked,
};
use super::enroll_first::STOP;
use super::finish::is_refused;
use super::host::{Failure, Host};

pub(crate) const REENROLL: HostCommand = HostCommand {
    noun: "member",
    verb: Some("reenroll"),
    summary: "let a member who lost every passkey make another, with their own passphrase",
    run: reenroll,
};

const REENROLLED: Way = Way {
    command: REENROLL_COMMAND,
    section: "A member who lost every passkey",
    once_more: "\
First make sure that it is the browser that made the passkey, and that it is no private window. Then let them try once more. \
If the page says that Vilicus does not know this browser, another one came back in its place: type no again.",
    anew: "\
What it made is still a passkey of theirs, and lets nobody in without a browser. Run the command again, which revokes it, and \
keep nothing that is not theirs.",
};

/// What the operator needs, said before anything is asked.
const NEEDED: &str = "\
This lets a member who lost every passkey make another one. You need:
  - the member, who types the passphrase they unlock with. Yours does not work for somebody else, and without it only
    their recovery secret helps;
  - the browser they want to use from now on, on a device on which a passkey can be made;
  - the phone that their notifications go to, or another one.
If one of their passkeys still works, stop: `sudo vilicus device pair` is for that. The administrator comes back another way:
`sudo vilicus admin recover`. Nothing of the member changes before the last step on their page.
Vilicus restarts for it: whoever uses it now waits a moment.
";

const WAIT: &str = "Press Enter once the page says that it is done, or type stop to end it: ";

/// What is said when it ends without a change.
const NOTHING: &str = "Nothing of the member was changed.";

fn reenroll(host: &mut dyn Host) -> Result<(), Failure> {
    // Before the terminal: root may look for what to do from a script.
    let name = instance(host)?;
    if let Some(member) = to_check(host)? {
        return check_again(host, &REENROLLED, &name, &member);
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
    let request = AdminRequest::BeginReenrollment { member: member.id };
    let question = format!(
        "\nNow {who} types their own passphrase, the one they unlock with. It is not shown.\n\
         Passphrase, or Enter alone to stop: "
    );
    let none = (NOTHING, REENROLL_COMMAND);
    let given = match own_passphrase(host, &request, (&who, question), none) {
        Ok(AdminReply::ReenrollmentBegun(given)) => given,
        Ok(_) => return Err(Failure::OtherAnswer(Server::Core)),
        Err(failure)
            if is_refused(&failure, "admin.done_unrecorded")
                || is_refused(&failure, "admin.done_conflict") =>
        {
            return Err(Failure::NotPaired(format!(
                "the passphrase is right, and no token is shown: {failure}\n{NOTHING} Run the command again once the audit \
                 log takes entries."
            )));
        }
        Err(failure) => return Err(failure),
    };
    let ended = completed(host, &name, (&member, &who), &given);
    if ended.is_err() {
        // Whatever it was: a token that is left ends by itself, and so does what a browser began with it.
        let _ = host.ask(AdminRequest::EndReenrollment);
        // It may have been completed just before.
        if let Ok(Some(waiting)) = to_check(host)
            && waiting.id == member.id
        {
            return ended.map_err(|failure| unchecked(&REENROLLED, &who, &failure));
        }
    }
    ended?;
    check(host, &REENROLLED, &name, &member)
}

const fn how_far(stands: HostEnrollment) -> &'static str {
    match stands {
        HostEnrollment::Nothing => "It is over.",
        HostEnrollment::Waiting => "The token still waits: no browser brought it.",
        HostEnrollment::InUse => "A browser brought the token, and no right passphrase yet.",
        HostEnrollment::Enrolling => "The passphrase was typed there, and the page goes on.",
    }
}

/// Shows the token, and waits until the member came back with it, as the operator says and the Core knows.
fn completed(
    host: &mut dyn Host,
    name: &InstanceName,
    (member, who): (&FoundMember, &str),
    given: &AdminToken,
) -> Result<(), Failure> {
    let mut question = format!(
        "\nThe passphrase is right. The next steps are in the browser that {who} wants to use, by themselves. If they can, they \
         take one that never opened this instance: what somebody left in one that did could show a false page. It is no \
         private window: that one forgets its key as it is closed.\n\n\
         Open this page there, and reload it with the browser's own button, with the Shift key held if there is one:\n\n  \
         {}{REENROLLMENT_PAGE}\n\n\
         Then type this token. It works once, and for {} minutes:\n\n  {}\n\n\
         The page then asks {who} for their passphrase, and for nothing of anybody else. It has them make a passkey, tests \
         where they are alerted, and shows what they had: all of it is revoked that they do not choose to keep.\n\n\
         The page is not the last word: once it says that it is done, one step is left here.\n{WAIT}",
        name.origin(),
        given.seconds_left / 60,
        given.token.to_text(),
    );
    loop {
        let typed = host.answer(&question)?;
        let AdminReply::Reenrollment(stands) = host.ask(AdminRequest::Reenrollment)? else {
            return Err(Failure::OtherAnswer(Server::Core));
        };
        if stands == HostEnrollment::Nothing {
            if to_check(host)?.is_some_and(|waiting| waiting.id == member.id) {
                return Ok(());
            }
            return Err(Failure::NotPaired(format!(
                "the time is over, or it was ended: by wrong passphrases in the page, by another passphrase, or by a \
                 suspension. {NOTHING} `sudo vilicus status` says who is suspended. Run `sudo {REENROLL_COMMAND}` again."
            )));
        }
        if typed.eq_ignore_ascii_case(STOP) {
            return Err(Failure::NotPaired(format!(
                "it was stopped. {NOTHING} The token is over, and the page can go on no more."
            )));
        }
        question = format!(
            "{who} did not come back yet. {} If their page is not that far, type stop, which ends it.\n{WAIT}",
            how_far(stands)
        );
    }
}

#[cfg(test)]
#[path = "member_reenroll_tests.rs"]
mod tests;
