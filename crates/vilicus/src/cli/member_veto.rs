//! `vilicus member veto` (PRD FR-3, FR-8; D34, D212; Story 9.6): how an adult of the household refuses another one who was
//! added, before they are given anything of it.
//!
//! The adult types their own passphrase at the terminal, with the echo off. Root alone refuses nobody. An adult who has a
//! browser does the same there with their passkey. Here the key of the household is opened by the passphrase, so the keys of
//! whoever is refused are deleted at once, and not at the next unlock.

use vilicus_core::host_cli::{AdminReply, AdminRequest, AdultsWhoWait, Server};

use super::HostCommand;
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
    let AdminReply::AdultRefused { are_keys_gone } = answer? else {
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

#[cfg(test)]
#[path = "member_veto_tests.rs"]
mod tests;
