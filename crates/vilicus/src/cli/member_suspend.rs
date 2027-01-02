//! `vilicus member suspend` (PRD FR-107; D77, D101, D208; Story 9.10): who has the server suspends a member with an adult.
//!
//! Who it is about, and whose passphrase is typed, is chosen from a list at the terminal and is no argument: other users
//! of the host read those, and a name that is mistyped would suspend somebody else (D208). The Core decides what is allowed; what is said
//! here before the passphrase is what the operator needs to know to go on.

use vilicus_core::host_cli::{
    AdminReply, AdminRequest, HostMember, MemberToSuspend, Server, shown_at_terminal,
};

use super::HostCommand;
use super::finish::is_refused;
use super::host::{Failure, Host};
use super::member_veto::VETO;

pub(crate) const SUSPEND: HostCommand = HostCommand {
    noun: "member",
    verb: Some("suspend"),
    summary: "sign a member out everywhere, lock their data and keep them out, with the passphrase of an adult",
    run: suspend,
};

/// How often the operator is asked for one thing.
const TRIES: usize = 3;

/// The refusals of the Core for what was done all the same: its entry is late, or the audit log refused it.
const DONE: [&str; 2] = ["admin.done_unrecorded", "admin.done_conflict"];

fn suspend(host: &mut dyn Host) -> Result<(), Failure> {
    let AdminReply::Members(members) = host.ask(AdminRequest::Members)? else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    let active: Vec<_> = members.iter().filter(|one| !one.is_suspended).collect();
    if active.is_empty() {
        return Err(Failure::Nothing(
            "there is no member to suspend. Nothing was changed.",
        ));
    }
    let member = chosen(host, "\nWho is to be suspended?\n", &active, |one| {
        shown_at_terminal(&one.name)
    })?;
    let who = shown_at_terminal(&member.name);
    let others = active
        .iter()
        .copied()
        .filter(|one| one.is_adult && one.id != member.id);
    // Another adult first: they are who can lift it.
    let mut may: Vec<_> = others.collect();
    let leaves_nobody = may.is_empty();
    // Whoever was added and is not admitted to the household yet can do it for nobody, nor for themselves (D204).
    if member.is_adult || leaves_nobody {
        may.push(member);
    }
    let by = if let [only] = *may {
        only
    } else {
        chosen(
            host,
            &format!(
                "\nWhose passphrase will be typed? It is that of another adult, or that of {who} for their own account. \
                 They type it themselves.\n"
            ),
            &may,
            |one| {
                let name = shown_at_terminal(&one.name);
                if one.id == member.id {
                    format!("{name}, who suspends their own account")
                } else {
                    name
                }
            },
        )?
    };
    host.confirm(&(what_it_does(&who) + &way_back(&who, leaves_nobody)))?;
    let typed = host.secret(&format!(
        "The passphrase of {}, which is not shown as it is typed: ",
        shown_at_terminal(&by.name)
    ))?;
    let asked = AdminRequest::SuspendMember(MemberToSuspend {
        member: member.id,
        by: by.id,
        leaves_nobody,
    });
    let late = match host.ask_with_secret(asked, &typed) {
        Ok(AdminReply::MemberSuspended) => String::new(),
        Ok(_) => return Err(Failure::OtherAnswer(Server::Core)),
        // It is done, and only its entry is not there.
        Err(failure) if DONE.iter().any(|done| is_refused(&failure, done)) => {
            format!("{failure}\n")
        }
        Err(failure) => return Err(in_words(failure)),
    };
    let for_good = if member.is_adult {
        String::new()
    } else {
        format!(
            "They were not admitted to the household yet, and are not while this lasts. To end their addition for good, \
             with what they stored: `sudo vilicus {VETO}`.\n"
        )
    };
    host.say(&format!(
        "{who} is suspended: signed out everywhere, their data locked. Every adult is told, {who} as well.\n{for_good}{late}"
    ))
    .map_err(|failure| match failure {
        Failure::Output(error) => Failure::OutputAfter("the member is suspended", error),
        other => other,
    })
}

/// The refusals of a passphrase and of a member, which an unlock at the host has too, said of a suspension.
const WORDS: [(&str, &str); 4] = [
    (
        "admin.no_such_member",
        "one of the two is no member any more, or the one whose passphrase was asked for is no adult who may do this. \
         Nothing was changed.",
    ),
    (
        "admin.wrong_passphrase",
        "that is not the passphrase of the member who was asked for it. Nothing was changed, and the audit log has the \
         attempt. The next try at this host waits: a second at first, twice as long each time, five minutes at most.",
    ),
    (
        "admin.passphrase_too_soon",
        "a wrong passphrase was typed for that member just before, so this one was not looked at: it may be right. Nothing \
         was changed. Wait, five minutes at most, and run the command again.",
    ),
    (
        "admin.keys_refused",
        "the keys of that member in wrappers.db are not what the Core wrote, so nothing shows whose passphrase it is. \
         Nothing was changed, and the adults are told. The passphrase of another adult may do. If somebody has to be kept \
         out now, stop vilicus.target.",
    ),
];

/// `failure` in the words of this command, where it has some.
fn in_words(failure: Failure) -> Failure {
    let words = WORDS.iter().find(|(code, _)| is_refused(&failure, code));
    words.map_or(failure, |(_, words)| Failure::Nothing(words))
}

/// What the operator is told that the suspension of `who` does, and does not.
fn what_it_does(who: &str) -> String {
    format!(
        "\nAt once, {who} is signed out of every browser, none of their browsers and devices is paired any more, their data \
         is locked, and they can neither sign in, nor pair, nor unlock.\n\
         Their data, their passkeys and their keys stay as they are. What they saw or copied before stays with them, and \
         their passphrase still opens a copy of the files of this server, a backup for example, that they can get at. Every \
         adult is told of this, {who} too.\n"
    )
}

/// How it is lifted, or that nobody can.
fn way_back(who: &str, leaves_nobody: bool) -> String {
    if leaves_nobody {
        format!(
            "\nNOBODY COULD LIFT IT: no other adult is left, and it takes one. The administrator cannot, and neither can root. \
             The household would stay closed, {who} included.\nSuspend {who} all the same?"
        )
    } else {
        format!(
            "\nThe way back: another adult lifts it in Vilicus with their passkey, and it takes effect after a delay in which \
             any adult can object. {who} then pairs their devices again. This version of Vilicus cannot do that yet: until \
             an update brings it, {who} stays suspended.\nSuspend {who}?"
        )
    }
}

/// The one of `among` whose number the operator types, each shown as `shows` says.
fn chosen<'a>(
    host: &mut dyn Host,
    question: &str,
    among: &[&'a HostMember],
    shows: impl Fn(&HostMember) -> String,
) -> Result<&'a HostMember, Failure> {
    let mut asked = question.to_owned();
    for (number, one) in (1..).zip(among) {
        asked += &format!("  {number}. {}\n", shows(one));
    }
    asked += "The number: ";
    for _ in 0..TRIES {
        let typed = host.answer(&asked)?;
        let place = typed
            .parse::<usize>()
            .ok()
            .and_then(|one| one.checked_sub(1));
        if let Some(one) = place.and_then(|place| among.get(place)) {
            return Ok(one);
        }
        asked = format!("Type a number from 1 to {}: ", among.len());
    }
    Err(Failure::Nothing("nobody was chosen. Nothing was changed."))
}

#[cfg(test)]
#[path = "member_suspend_tests.rs"]
mod tests;
