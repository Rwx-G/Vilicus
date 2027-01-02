//! `vilicus member add` (PRD FR-3, FR-8; AD-36, D74, D204; Story 9.5): how an adult of the household has another one
//! enrolled.
//!
//! The adult who adds types their own passphrase at the terminal, with the echo off, and it goes to the Core alone: root
//! gets no token by themselves. What they get in its place is the token that the new adult types into their page, shown once
//! the Gateway was started again. It enrolls the one person who is named here, within minutes, and it is over as soon as the
//! adult who added them locks.
//!
//! The end is that of [`super::enroll_first`], for the same reason: a Gateway that was taken over sees the token as it is
//! typed, and could have enrolled somebody else with it. So the new adult signs in once more, through a Gateway that was
//! started again, and the operator says that it is they. Until then nobody else is added, and the new member is given nothing
//! of the household. Each is checked by their id, which the Core gave: a member whose suspension is lifted meanwhile may be
//! unchecked too, and a yes about one is never one about the other.

use vilicus_core::host_cli::{
    ADD_COMMAND, AdminReply, AdminRequest, Adult, AdultsWhoAdd, ENROLLMENT_PAGE, HostEnrollment,
    Id, InstanceName, Server, SetupStatus, shown_at_terminal,
};

use super::HostCommand;
use super::enroll_first::{STOP, ToCheck, WAIT, asked, language_name, member, signs_in};
use super::finish::{is_refused, without_administrator};
use super::host::{Failure, Host};
use super::member_suspend::SUSPEND;
use super::member_veto::VETO;

pub(crate) const ADD: HostCommand = HostCommand {
    noun: "member",
    verb: Some("add"),
    summary: "let another adult enroll, with the passphrase of an adult of the household",
    run: add,
};

/// What the operator types to end an addition that is under way.
const END: &str = "end";

/// The check of `member`, who was added.
const fn added(member: Id) -> ToCheck {
    ToCheck {
        called: "the member who was added",
        stands: "The new member is enrolled.",
        sign_out: AdminRequest::AddedMemberSignOut { member },
        signed_out: AdminReply::AddedMemberSignedOut,
        signed_in: AdminRequest::AddedMemberSignedIn { member },
    }
}

/// What the operator needs, and the question for the name.
const INTRODUCTION: &str = "\
This lets another adult enroll. You need:
  - an adult of the household, who types their own passphrase here and lets nobody see it;
  - the person to add, with the device they want to sign in with, on which a passkey can be made;
  - for them, pen and paper, a dictionary, and the phone that their notifications go to.
It has to be done within 15 minutes, and without the adult who adds them locking their data meanwhile.

The name of the new adult, as the household sees it: ";

fn who_adds(host: &mut dyn Host) -> Result<AdultsWhoAdd, Failure> {
    match host.ask(AdminRequest::MayAddAdult)? {
        AdminReply::AdultsWhoAdd(adults) => Ok(adults),
        _ => Err(Failure::OtherAnswer(Server::Core)),
    }
}

/// The name of the instance, for which a passkey is made.
fn instance_name(host: &mut dyn Host) -> Result<InstanceName, Failure> {
    let AdminReply::Status(status) = host.ask(AdminRequest::Status)? else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    match status {
        SetupStatus::Done(administrator) => administrator.name.ok_or(Failure::Nothing(
            "this instance has no name, and a passkey is made for one.",
        )),
        SetupStatus::Closed => Err(Failure::NoAdministrator(without_administrator())),
        SetupStatus::Pending(_) => Err(Failure::Nothing(
            "this instance has no administrator yet. `sudo vilicus status` says how to go on.",
        )),
    }
}

fn add(host: &mut dyn Host) -> Result<(), Failure> {
    // Before the terminal: root may look for what to do from a script.
    let name = instance_name(host)?;
    let adults = who_adds(host)?;
    if !adults.unchecked.is_empty() {
        return check_again(host, &name, &adults.unchecked);
    }
    host.hold_finish()?;
    if adults.stands != HostEnrollment::Nothing {
        end_the_one_before(host, adults.stands)?;
    }
    let new = member(host, INTRODUCTION, "passphrase")?;
    let by = who(host, &adults.adults, "Who adds them?")?;
    let passphrase = host.secret(&format!(
        "\n{} is to be added as an adult, with their pages in {}. Every adult gets a notification of it.\n\n\
         {} types their own passphrase now. It is not shown: ",
        new.name,
        language_name(new.language),
        by.name,
    ))?;
    let request = AdminRequest::AddAdult {
        by: by.id,
        new: new.clone(),
    };
    let answer = host.ask_with_secret(request, &passphrase);
    drop(passphrase);
    let (id, given) = match answer {
        Ok(AdminReply::AdditionBegun { member, token }) => (member, token),
        Ok(_) => return Err(Failure::OtherAnswer(Server::Core)),
        Err(failure)
            if is_refused(&failure, "admin.done_unrecorded")
                || is_refused(&failure, "admin.done_conflict") =>
        {
            return Err(Failure::NotEnrolled(format!(
                "the passphrase is right, and no token is shown: {failure}\nNobody was enrolled. Run the command again \
                 once the audit log takes entries: it ends what was begun."
            )));
        }
        Err(failure) => return Err(in_words(failure)),
    };
    if let Err(failure) = host.restart_gateway() {
        cancel(host)?;
        return Err(Failure::NotEnrolled(format!(
            "the passphrase is right, and nobody was added: {failure}"
        )));
    }
    let shown = format!(
        "\nThe passphrase is right. The next step is on the device of {who}, by themselves: they choose a passphrase that \
         nobody else sees, and write a recovery secret down. If they can, they take a browser that never opened this \
         instance: what somebody left in one that did could show them a false page.\n\n\
         Open this page there, and reload it with the browser's own button, with the Shift key held if there is one:\n\n  \
         {}{ENROLLMENT_PAGE}\n\n\
         Then type this token. It works once, and all of it has to be done within {} minutes:\n\n  {}\n\n\
         The page asks for this token alone. The passphrase of {by} is never typed there: a page that asks for it is not \
         this instance.\n\nThe page is not the last word: once it says that {who} is a member, one step is left here.\n{WAIT}",
        name.origin(),
        given.seconds_left / 60,
        given.token.to_text(),
        who = new.name,
        by = by.name,
    );
    is_stored(host, shown, (id, &new.name))?;
    check(host, (id, &new.name), &name)
}

/// Has the operator end the addition that is under way, or leaves it.
fn end_the_one_before(host: &mut dyn Host, stands: HostEnrollment) -> Result<(), Failure> {
    let typed = host.answer(&format!(
        "An adult is being added already. {}\nOne is added at a time. Type {END} to end that, so that its token enrolls \
         nobody, or press Enter to leave it: ",
        how_far(stands)
    ))?;
    if !typed.trim().eq_ignore_ascii_case(END) {
        return Err(Failure::Declined);
    }
    cancel(host)
}

/// Ends the addition, if it is not over already.
fn cancel(host: &mut dyn Host) -> Result<(), Failure> {
    match host.ask(AdminRequest::CancelAddition) {
        Ok(AdminReply::AdditionCancelled) => Ok(()),
        Err(failure) if is_refused(&failure, "admin.no_addition") => Ok(()),
        Ok(_) => Err(Failure::OtherAnswer(Server::Core)),
        Err(failure) => Err(failure),
    }
}

/// The refusals of a passphrase, which an unlock at the host has too, said of an addition.
const WORDS: [(&str, &str); 3] = [
    (
        "admin.wrong_passphrase",
        "that is not their passphrase. Nobody was added, and the audit log has the attempt. The next try at this host waits: \
         a second at first, twice as long each time, five minutes at most.",
    ),
    (
        "admin.passphrase_too_soon",
        "a wrong passphrase was typed for that member just before, or another one is looked at now, so this one was not \
         looked at: it may be right. Nobody was added. Wait, five minutes at most, and run the command again.",
    ),
    (
        "admin.keys_refused",
        "the keys of the household are not what the Core wrote, so nobody is added. Every adult is told. The journal of the \
         Core says more: `journalctl -u vilicus-core`.",
    ),
];

/// `failure` in the words of this command, where it has some.
fn in_words(failure: Failure) -> Failure {
    let words = WORDS.iter().find(|(code, _)| is_refused(&failure, code));
    words.map_or(failure, |(_, words)| Failure::Nothing(words))
}

const fn how_far(stands: HostEnrollment) -> &'static str {
    match stands {
        HostEnrollment::Nothing => "The addition is over.",
        HostEnrollment::Waiting => "The token still waits: no browser brought it.",
        HostEnrollment::InUse => "A browser brought the token, and made no passkey yet.",
        HostEnrollment::Enrolling => "A passkey was made with the token, and the page goes on.",
    }
}

/// Which of `adults` it is, as `asks` has it.
pub(super) fn who<'a>(
    host: &mut dyn Host,
    adults: &'a [Adult],
    asks: &str,
) -> Result<&'a Adult, Failure> {
    if let [only] = adults {
        return Ok(only);
    }
    let lines = (1..).zip(adults);
    let list: String = lines
        .map(|(number, adult)| format!("  {number}  {}\n", adult.name))
        .collect();
    let question = format!("\n{asks}\n{list}The number: ");
    let again = format!("That is none of these numbers.\n{list}The number: ");
    asked(host, &question, &again, |typed| {
        let number: usize = typed.parse().ok()?;
        adults.get(number.checked_sub(1)?)
    })
}

/// Waits until the new member, whom the Core knows by `id`, is enrolled, as the operator says at `question`.
fn is_stored(
    host: &mut dyn Host,
    mut question: String,
    (id, who): (Id, &str),
) -> Result<(), Failure> {
    loop {
        let typed = host.answer(&question)?;
        let AdultsWhoAdd {
            stands, unchecked, ..
        } = who_adds(host)?;
        if unchecked.iter().any(|one| one.id == id) {
            return Ok(());
        }
        if stands == HostEnrollment::Nothing && is_member(host, id)? {
            return Err(suspended_before(who));
        }
        if typed.trim().eq_ignore_ascii_case(STOP) {
            cancel(host)?;
            return Err(Failure::NotEnrolled(
                "nobody was added. The token is over, and the page can go on no more.".to_owned(),
            ));
        }
        if stands == HostEnrollment::Nothing {
            return Err(Failure::NotEnrolled(format!(
                "nobody was added: the time is over, or the adult who added them locked their data, or the token was \
                 refused. Nothing is stored of the new one, and what they wrote down opens nothing. Run \
                 `sudo {ADD_COMMAND}` again."
            )));
        }
        let theirs = match stands {
            HostEnrollment::InUse | HostEnrollment::Enrolling => {
                " If the page of the person is not that far, type stop, which ends it."
            }
            HostEnrollment::Nothing | HostEnrollment::Waiting => "",
        };
        question = format!(
            "They are not enrolled yet. {}{theirs}\n{WAIT}",
            how_far(stands)
        );
    }
}

/// Whether the Core has `id` as a member.
fn is_member(host: &mut dyn Host, id: Id) -> Result<bool, Failure> {
    match host.ask(AdminRequest::Members)? {
        AdminReply::Members(members) => Ok(members.iter().any(|one| one.id == id)),
        _ => Err(Failure::OtherAnswer(Server::Core)),
    }
}

fn suspended_before(who: &str) -> Failure {
    Failure::NotEnrolled(format!(
        "{who} was added, and is suspended since: nobody checked that it is they. They have none of the data of the household, \
         and can do nothing. Others can be added, and the name {who} stays taken. `sudo vilicus status` says who is suspended."
    ))
}

/// The check of each of `unchecked`, members who were added, which a command before was cut off from, once the operator says
/// so: one after the other.
fn check_again(
    host: &mut dyn Host,
    name: &InstanceName,
    unchecked: &[Adult],
) -> Result<(), Failure> {
    for one in unchecked {
        let who = shown_at_terminal(&one.name);
        let typed = host.answer(&format!(
            "{who} was added as an adult, and nobody checked yet that it is they. It is done now, with {who} beside you, and \
             before anybody else is added: Vilicus restarts, signs them out, and they sign in again.\n\
             Type yes to check it: "
        ));
        match typed {
            Ok(typed) if typed.trim().eq_ignore_ascii_case("yes") => {}
            _ => {
                return Err(Failure::NotEnrolled(format!(
                    "nobody checked yet that the member {who} is the person of that name, and nobody else is added before \
                     that. Run `sudo {ADD_COMMAND}` at a terminal with them beside you. If it is somebody else, keep them \
                     out: `sudo vilicus {SUSPEND}`."
                )));
            }
        }
        if one.id == unchecked[0].id {
            host.hold_finish()?;
        }
        check(host, (one.id, &who), name)?;
    }
    Ok(())
}

/// Has `who` sign in as the member `id`, who was added, through a Gateway that is started again, and says what became of
/// it.
fn check(host: &mut dyn Host, (id, who): (Id, &str), name: &InstanceName) -> Result<(), Failure> {
    let checked = signs_in(host, &added(id), who, name).map_err(|failure| {
        if is_refused(&failure, "admin.member_suspended") {
            return suspended_before(who);
        }
        Failure::NotEnrolled(format!(
            "{who} was added as an adult, and nobody checked that it is they: {failure}\n\
             Run `sudo {ADD_COMMAND}` again, which goes straight to that check. See \"Another adult\" in \
             /usr/share/doc/vilicus/README.md."
        ))
    })?;
    let Some(entry) = checked else {
        return Err(Failure::NotEnrolled(format!(
            "THE MEMBER WHO WAS ADDED MAY BE SOMEBODY ELSE THAN {who}. They could not sign in with the passkey they made, in \
             the browser they made it with. Take it that a false page used the token for the passkey of somebody else. A \
             private window that was closed looks the same, and nobody can tell the two apart. That member has none of the \
             data of the household, and gets none while nobody checked them.\n\
             Take the host off the network, and find out what changed it. Then `sudo vilicus {VETO}`, with the passphrase of \
             an adult, refuses them: they are gone for good with what they stored, and {who} can be added again. \
             `sudo vilicus {SUSPEND}` keeps them out at once and deletes nothing, until you know more. See \"Another \
             adult\" in /usr/share/doc/vilicus/README.md."
        )));
    };
    host.say(&format!(
        "{who} is a member: they signed in with the passkey they made. They have their own data, and none of the \
         household's yet: they get it once a day has passed since they enrolled and an adult unlocks after that. Until \
         then any adult may refuse them, in the browser or with `sudo vilicus {VETO}`. Every adult gets a notification \
         that something happened, which does not say what: tell them yourself.\n{entry}"
    ))
    .map_err(|failure| match failure {
        Failure::Output(error) => Failure::OutputAfter("the new adult is enrolled", error),
        other => other,
    })
}

#[cfg(test)]
#[path = "member_add_tests.rs"]
mod tests;
