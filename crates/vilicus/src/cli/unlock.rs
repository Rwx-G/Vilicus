//! `vilicus unlock <member>` (PRD FR-57; D77, D203; Story 9.4): a member unlocks their data at the host, without a Gateway
//! or a browser between their passphrase and the Core.
//!
//! Root runs it and the member types: their own passphrase is what unlocks, and root has none that does. Their name is on
//! the command line, where a passphrase never is. It is looked for before anything is asked, and never repeated from
//! there, since somebody may type a passphrase in its place.

use std::ffi::OsString;

use vilicus_core::host_cli::{
    AdminReply, AdminRequest, FoundMember, Server, UNLOCK_WINDOW_MAX, shown_at_terminal,
};

use super::HostCommand;
use super::host::{Failure, Host};

pub(crate) const UNLOCK: HostCommand = HostCommand {
    noun: "unlock",
    verb: None,
    summary: "let this member unlock their data with their own passphrase, which they type here and no browser sees",
    run: unlock,
};

/// What stands after the name of the command.
pub(super) const WORDS: &str = "<member>";

/// How often a length that is none is asked for again.
const TRIES: usize = 3;

const MINUTES_PER_HOUR: u16 = 60;

/// The one name in `words`, if that is what they are.
pub(super) fn member(words: &[OsString]) -> Option<&str> {
    let [name] = words else {
        return None;
    };
    // Nobody is called like an option: `--help` asks for the usage.
    let is_name = |name: &&str| !name.trim().is_empty() && !name.starts_with("--");
    name.to_str().filter(is_name)
}

fn unlock(host: &mut dyn Host) -> Result<(), Failure> {
    let name = member(host.words()).ok_or(Failure::Nothing(
        "it takes the name of one member. Nothing was unlocked.",
    ))?;
    let name = name.to_owned();
    let AdminReply::MemberFound(member) = host.ask(AdminRequest::FindMember { name })? else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    let shown = shown_at_terminal(&member.name);
    let minutes = minutes(host, &member, &shown)?;
    let typed = host.secret(&format!(
        "\nNow {shown} types their own passphrase, the one they unlock with in the browser. No other one works, \
         and nobody else should see them type. It is not shown.\nPassphrase, or Enter alone to stop: "
    ))?;
    if typed.as_ref().is_empty() {
        return Err(Failure::Nothing("nothing was typed. Nothing was unlocked."));
    }
    let request = AdminRequest::Unlock {
        member: member.id,
        minutes,
    };
    let AdminReply::Unlocked { until } = host.ask_with_secret(request, &typed)? else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    drop(typed);
    let until = host.local_time(until);
    let said = host.say(&format!(
        "Unlocked until {until}. The member sees it in their browser, and can lock there before.\n"
    ));
    said.map_err(|failure| match failure {
        Failure::Output(error) => Failure::OutputAfter("the member is unlocked", error),
        other => other,
    })
}

/// For how long, as the operator says.
fn minutes(host: &mut dyn Host, member: &FoundMember, shown: &str) -> Result<u16, Failure> {
    let now = match member.unlocked_until {
        None => format!("{shown} is locked."),
        Some(until) => format!(
            "{shown} is unlocked until {}. What is chosen here replaces that.",
            host.local_time(until)
        ),
    };
    let proposed = length(member.proposed_minutes);
    let ask = format!(
        "For how many hours, 1 to {}? Enter alone for {proposed}: ",
        most_hours()
    );
    let mut question = format!("{now}\n{ask}");
    for _ in 0..TRIES {
        let typed = host.answer(&question)?;
        if typed.is_empty() {
            return Ok(member.proposed_minutes);
        }
        let hours = typed
            .parse()
            .ok()
            .filter(|hours| (1..=most_hours()).contains(hours));
        if let Some(hours) = hours {
            return Ok(hours * MINUTES_PER_HOUR);
        }
        // It may be the passphrase, which came too early: it is not repeated, but the terminal showed it.
        question = format!(
            "That is no number of hours from 1 to {}. If it was the passphrase, it can be read above: clear the \
             terminal, with what it keeps of earlier lines, before somebody else sees it.\n{ask}",
            most_hours()
        );
    }
    Err(Failure::Nothing(
        "no number of hours was given. Nothing was unlocked.",
    ))
}

/// The longest window, in whole hours.
fn most_hours() -> u16 {
    u16::try_from(UNLOCK_WINDOW_MAX.as_secs() / 3600).unwrap_or(u16::MAX / MINUTES_PER_HOUR)
}

fn length(minutes: u16) -> String {
    match (minutes / MINUTES_PER_HOUR, minutes % MINUTES_PER_HOUR) {
        (1, 0) => "1 hour".to_owned(),
        (hours, 0) => format!("{hours} hours"),
        (0, minutes) => format!("{minutes} min"),
        (hours, minutes) => format!("{hours} h {minutes} min"),
    }
}

#[cfg(test)]
#[path = "unlock_tests.rs"]
mod tests;
