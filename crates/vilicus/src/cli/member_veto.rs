//! `vilicus member veto` (PRD FR-3, FR-8; D34, D212; Story 9.6): how an adult of the household refuses another one who was
//! added, before they are given anything of it.
//!
//! The adult types their own passphrase at the terminal, with the echo off. Root alone refuses nobody. An adult who has a
//! browser does the same there with their passkey. Here the key of the household is opened by the passphrase, so the keys of
//! whoever is refused are deleted at once, and not at the next unlock.

use vilicus_core::host_cli::{AdminReply, AdminRequest, AdultsWhoWait, Server};

use super::HostCommand;
use super::finish::is_refused;
use super::host::{Failure, Host};
use super::member_add::who;

pub(crate) const VETO: HostCommand = HostCommand {
    noun: "member",
    verb: Some("veto"),
    summary: "refuse an adult who was added, with the passphrase of an adult of the household",
    run: veto,
};

fn veto(host: &mut dyn Host) -> Result<(), Failure> {
    let AdminReply::AdultsWhoWait(AdultsWhoWait { waiting, adults }) =
        host.ask(AdminRequest::MayRefuseAdult)?
    else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    let member = who(host, &waiting, "Who is refused?")?;
    let typed = host.answer(&format!(
        "\n{} was added as an adult, and has nothing of the household yet. If you refuse them, they cannot sign in any \
         more, and what they stored since they enrolled is lost for good. Every adult is told who did it. They can be \
         added again later, from the beginning.\nType yes to refuse them: ",
        member.name
    ))?;
    if !typed.trim().eq_ignore_ascii_case("yes") {
        return Err(Failure::Declined);
    }
    let by = who(host, &adults, "Who refuses them?")?;
    let passphrase = host.secret(&format!(
        "\n{} types their own passphrase now. It is not shown: ",
        by.name
    ))?;
    let request = AdminRequest::RefuseAdult {
        by: by.id,
        member: member.id,
    };
    let answer = host.ask_with_secret(request, &passphrase);
    drop(passphrase);
    let AdminReply::AdultRefused { are_keys_gone } = answer.map_err(in_words)? else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    let keys = if are_keys_gone {
        "Their keys are deleted, so nobody can read what they stored."
    } else {
        "THEIR KEYS ARE THERE STILL, which the journal of the Core explains. They are deleted at the next unlock of an \
         adult, and `sudo vilicus status` says so until then."
    };
    let said = format!(
        "{} is refused, and cannot sign in any more. {keys}\n",
        member.name
    );
    host.say(&said).map_err(|failure| match failure {
        Failure::Output(error) => Failure::OutputAfter("the adult is refused", error),
        other => other,
    })
}

/// The refusals of a passphrase, which an unlock at the host has too, said of a veto.
const WORDS: [(&str, &str); 3] = [
    (
        "admin.wrong_passphrase",
        "that is not their passphrase. Nobody was refused, and the audit log has the attempt. The next try at this host \
         waits: a second at first, twice as long each time, five minutes at most.",
    ),
    (
        "admin.passphrase_too_soon",
        "a wrong passphrase was typed for that member just before, or another one is looked at now, so this one was not \
         looked at: it may be right. Nobody was refused. Wait, five minutes at most, and run the command again.",
    ),
    (
        "admin.keys_refused",
        "the keys of the household are not what the Core wrote, so nobody is refused here. Every adult is told. An adult can \
         still refuse them in Vilicus, with a passkey. The journal of the Core says more: `journalctl -u vilicus-core`.",
    ),
];

/// `failure` in the words of this command, where it has some.
fn in_words(failure: Failure) -> Failure {
    let words = WORDS.iter().find(|(code, _)| is_refused(&failure, code));
    words.map_or(failure, |(_, words)| Failure::Nothing(words))
}

#[cfg(test)]
#[path = "member_veto_tests.rs"]
mod tests;
