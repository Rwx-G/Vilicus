//! `vilicus admin recover` (PRD FR-5; D5, D101, D128, D191; Story 8.5): what root does when the administrator lost their
//! passkey, with the admin recovery code they wrote down.
//!
//! The code is typed at the terminal, with the echo off, and goes to the Core alone. A right one gives a token that a
//! browser takes in its place, so that the code is in no page and passes no Gateway. The Gateway is started again before
//! the token is shown: one that was taken over could use it for a passkey of its own. That it may still have done so is
//! what `vilicus bootstrap finish` finds out, which has to come next. Neither cleans the browser: what a Gateway that was
//! taken over once left there can take the token, which shows as the passkey is checked in a private window (R165, D196).
//! So the command asks for a browser that never opened this instance, where there is one.
//!
//! The code shows that whoever is root has the paper too. Root can write what the Core compares it with, so it keeps
//! nobody out who is root and knows how.

use vilicus_core::host_cli::{
    AdminReply, AdminRequest, AdminToken, AdminTokenState, AdministratorStatus, FINISH_COMMAND,
    OpenStep, RECOVER_COMMAND, RECOVERY_PAGE, Server, SetupStatus, WrongCodes,
};

use super::HostCommand;
use super::finish::{begin_anew, is_refused, passkeys, without_administrator};
use super::host::{Failure, Host};

pub(crate) const RECOVER: HostCommand = HostCommand {
    noun: "admin",
    verb: Some("recover"),
    summary: "let the administrator make another passkey, with the admin recovery code, when theirs is lost",
    run: recover,
};

/// How often a code that is no code by its form is asked for again.
const TRIES: usize = 3;

/// The code was right, and the audit log does not have it yet.
const UNRECORDED: &str = "the code is right and is still good, and no token can be shown now: the audit log has no entry of \
     it yet, since the audit writer does not answer. Nothing was stored. Start the audit writer:\n  \
     sudo systemctl start vilicus-audit\n\n\
     If it does not start, `journalctl -u vilicus-audit` says why. Then run the command again, with the same code.";

/// The code was right, and the Gateway did not come back for the token.
pub(super) const NOT_RESTARTED: &str = "the code is right, and the Gateway could not be started again, so nothing more was \
     done. `systemctl status vilicus-gateway` says why. The code is still good: then run the command again.";

/// The code was right, and the audit log will not have its entry.
const REFUSED_ENTRY: &str = "the code is right and is still good, and no token was shown. Run the command again, with the \
     same code.\n\nThe audit log refused the entry of it, since it holds another one under the same id. Somebody may \
     have written to the log: `journalctl -u vilicus-core` names the entry.";

/// The administrator who has a code, or why none can be good here.
pub(super) fn to_recover(host: &mut dyn Host) -> Result<AdministratorStatus, Failure> {
    let AdminReply::Status(status) = host.ask(AdminRequest::Status)? else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    match status {
        SetupStatus::Done(administrator)
            if administrator.open == Some(OpenStep::RecoveryCode)
                && administrator.recovered_at.is_none()
                && administrator.replacing_at.is_none() =>
        {
            Err(Failure::NotRecovered(format!(
                "this instance made no admin recovery code yet, so none is good. If the passkey of the administrator is \
                 there, finish the setup:\n  sudo {FINISH_COMMAND}\n\nIf it is lost, set up a new instance. {}",
                begin_anew(administrator.name.as_ref())
            )))
        }
        SetupStatus::Done(administrator) => Ok(administrator),
        SetupStatus::Closed => Err(Failure::NoAdministrator(without_administrator())),
        SetupStatus::Pending(_) => Err(Failure::Nothing(
            "this instance has no administrator yet, so no code is good here. `sudo vilicus status` says how to set it up. \
             If it had one, its core.db is new, or one from before the setup was put back: put back the copy from after \
             it, with the Core stopped, and do not set it up again.",
        )),
    }
}

fn recover(host: &mut dyn Host) -> Result<(), Failure> {
    // Before the terminal: root may look for what to do from a script.
    let administrator = to_recover(host)?;
    let Some(name) = administrator.name.clone() else {
        return Err(Failure::Nothing(
            "this instance has no name, and a passkey is made for one.",
        ));
    };
    host.hold_finish()?;
    let given = token(host, &administrator)?;
    host.restart_gateway()
        .map_err(|_| Failure::NotRecovered(NOT_RESTARTED.to_owned()))?;
    host.answer(&format!(
        "\nThe code is right. The next step is on the device you want to sign in with. If you can, take a browser, \
         or a profile of one, that never opened this instance: what somebody left in one that did could show you a \
         false page. If you have no other, take the one you have, and close every tab of Vilicus first.\n\n\
         Open this page there, and reload it with the browser's own button, with the Shift key held if there is one:\n\n  \
         {}{RECOVERY_PAGE}\n\n\
         Then type this token. It works once, for {} minutes:\n\n  {}\n\n\
         The page asks for this token alone. The recovery code is never typed into a page: one that asks for it is not \
         this instance.\n\nPress Enter once the page says that your passkey is stored. ",
        name.origin(),
        given.seconds_left / 60,
        given.token.to_text(),
    ))?;
    let now = to_recover(host)?;
    if now.recovered_at.is_none() || now.recovered_at == administrator.recovered_at {
        return Err(not_stored(&now));
    }
    host.say(&format!(
        "A new passkey is stored. Every passkey, device and session the administrator had before is over, and every \
         adult is told.\n\n\
         They can do nothing with it yet. Check now that it is yours, and make the next recovery code:\n  \
         sudo {FINISH_COMMAND}\n\n\
         The code you typed is good until the next one is written down. Keep the paper until then.\n"
    ))
    .map_err(|failure| match failure {
        Failure::Output(error) => Failure::OutputAfter("a new passkey is stored", error),
        other => other,
    })
}

/// The token, once the operator typed the right code.
fn token(host: &mut dyn Host, administrator: &AdministratorStatus) -> Result<AdminToken, Failure> {
    let shown = passkeys(host, administrator);
    let question = format!(
        "\
This brings the administrator back who lost their passkey. You need:
  - the paper with the admin recovery code;
  - the device you want to sign in with, on which a passkey can be made.

{shown}
If one of these passkeys still works, you need none of this. Once a new one is stored, those above are good for
nothing, every browser of the administrator is signed out, and every adult of the household is told.

The admin recovery code, which is not shown as you type it: "
    );
    token_for(
        host,
        &AdminRequest::Recover,
        question,
        Failure::NotRecovered,
    )
}

/// The token that `request` gives for the code that is typed after `question`; what a code that gives none is told with
/// `fails`.
pub(super) fn token_for(
    host: &mut dyn Host,
    request: &AdminRequest,
    mut question: String,
    fails: fn(String) -> Failure,
) -> Result<AdminToken, Failure> {
    for _ in 0..TRIES {
        let typed = host.secret(&question)?;
        match host.ask_with_secret(request.clone(), &typed) {
            Ok(AdminReply::AdminToken(given)) => return Ok(given),
            Ok(AdminReply::AdminCodeRefused(wrong)) => {
                return Err(fails(refused(&wrong)));
            }
            Ok(_) => return Err(Failure::OtherAnswer(Server::Core)),
            Err(failure) if is_refused(&failure, "admin.code_mistyped") => {
                question = "That is not how a code is written: a character is missing, wrong or too many. It counts as \
                            no try.\nThe code again: "
                    .to_owned();
            }
            Err(failure) if is_refused(&failure, "admin.done_unrecorded") => {
                return Err(fails(UNRECORDED.to_owned()));
            }
            Err(failure) if is_refused(&failure, "admin.done_conflict") => {
                return Err(fails(REFUSED_ENTRY.to_owned()));
            }
            Err(failure) => return Err(failure),
        }
    }
    Err(fails(
        "no code was given. An admin recovery code begins with A and has 7 groups of 5 characters. A secret that begins \
         with another letter is for something else. Nothing was changed."
            .to_owned(),
    ))
}

/// What a code that was not right is told with.
fn refused(wrong: &WrongCodes) -> String {
    let WrongCodes {
        was_checked,
        count,
        seconds_to_wait,
    } = *wrong;
    let wait = seconds(seconds_to_wait);
    if !was_checked {
        return format!(
            "this came too soon after a wrong code, and was not looked at: it may be right. {count} wrong in a row. \
             The next one is looked at in {wait}. Nothing was changed."
        );
    }
    format!(
        "that is not the admin recovery code of this instance. {count} wrong in a row. The next one is looked at in \
         {wait}, and you can try as often as you need: nothing locks for good. Nothing was changed.\n\n\
         A code is over once `sudo {FINISH_COMMAND}` made another one. If an older core.db was put back on this host, the \
         code of that time is the good one."
    )
}

fn seconds(count: u64) -> String {
    match count {
        1 => "1 second".to_owned(),
        count => format!("{count} seconds"),
    }
}

/// That the operator went on before a passkey was stored.
fn not_stored(administrator: &AdministratorStatus) -> Failure {
    let state = administrator.token.as_ref().map(|token| token.state);
    let what = match state {
        Some(AdminTokenState::Waiting) => "The token still waits: no browser brought it.",
        Some(AdminTokenState::InUse) => {
            "A browser brought the token, and can still store one. If that browser is not yours, run the command again \
             now, which takes it back."
        }
        Some(AdminTokenState::Over) | None => "The token is over.",
    };
    Failure::NotRecovered(format!(
        "no new passkey is stored yet, and nothing changed. {what} `sudo vilicus status` says when there is one. For \
         another token, run `sudo {RECOVER_COMMAND}` again: the code is still good."
    ))
}

#[cfg(test)]
#[path = "admin_recover_tests.rs"]
mod tests;
