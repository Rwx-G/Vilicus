//! `vilicus bootstrap finish` (PRD FR-5; D101, D185, D190; Story 8.4, AC5, AC10, AC11): what root does once the instance
//! has its administrator, in one command that stays open.
//!
//! It starts the Gateway again, since one that was taken over as the passkey was made could have stored another. The
//! operator then uses their passkey in a window that the old Gateway never served, and types the number it shows (D196).
//! Then the admin recovery code is on the terminal of root, never on standard output, which may be a file or a pipe, and
//! what stands for it is stored once groups of it were typed back. At the end the operator signs in with the browser that
//! was stored beside the passkey, and the Core says whether they did.
//!
//! Where the passkey cannot be used in such a window, the command names the other clean ways, and then one that is not
//! checked. No page of the client names that one, so that a false page that does stands out.
//!
//! Until the last answer nothing is stored, so a command that was cut short is run again.

use vilicus_core::host_cli::{
    AdminReply, AdminRequest, AdminTokenState, AdministratorStatus, AskError, FINISH_COMMAND,
    InstanceName, OpenStep, RECOVER_COMMAND, RetypedGroups, Server, SetupStatus, ShownSecret,
    UtcMillis,
};

use super::HostCommand;
use super::host::{Failure, Host};

pub(crate) const FINISH: HostCommand = HostCommand {
    noun: "bootstrap",
    verb: Some("finish"),
    summary: "once the administrator has a passkey: check that it is yours, and make the admin recovery code",
    run: finish,
};

/// How often the operator is asked for one thing before the command takes it that they do not have it.
const TRIES: usize = 3;

/// What the operator types to have the check passed over: what they give up by it.
const PASSED_OVER: &str = "nobody checked that this passkey is mine";

/// What is left of a recovery: whoever came back may have lost the device they were alerted on.
const ALERTS_AGAIN: &str = "\nOne step is left, in that browser: your alerts still go where they went, which may be the \
     phone you lost. Send a test there, or choose another place. Until you did, `sudo vilicus status` says so.\n";

/// What the operator does when another one is the administrator, or their passkey is lost before there is a code.
/// `name` is the one the instance had.
pub(super) fn begin_anew(name: Option<&InstanceName>) -> String {
    let https_alone = name.map_or(String::new(), |name| {
        format!(
            "\nA browser that was at https://{name} since the passkey was made goes there over HTTPS alone. If you \
             give the new instance the same name, it needs a valid certificate again before that browser opens it.\n"
        )
    });
    format!(
        "There is no household in it yet, so nothing of yours is lost. At a terminal:\n  \
         sudo apt purge vilicus\n  \
         sudo apt install ./vilicus_<version>.deb\n  \
         sudo vilicus status\n\
         The first one asks twice before it erases the instance. The last one says how to set the new one up.\n\
         {https_alone}"
    )
}

/// What it means that the setup of an instance ended and that it has no administrator: `core.db` is not the one that had
/// them.
pub(super) fn without_administrator() -> String {
    format!(
        "THIS INSTANCE HAS NO ADMINISTRATOR, although its setup ended. Its core.db was lost or damaged, or an older copy \
         was put back. Nobody can sign in to administer it, and its setup does not open again.\n\n\
         If you put files back, put a copy of the whole of /var/lib/vilicus back that was made after the setup. If you \
         have none, set up a new instance. {}",
        begin_anew(None)
    )
}

/// The passkeys of `administrator`, with the times of the host.
pub(super) fn passkeys(host: &mut dyn Host, administrator: &AdministratorStatus) -> String {
    let count = administrator.passkeys.len();
    let mut said = format!("Passkeys of the administrator: {count}\n");
    for passkey in &administrator.passkeys {
        let registered = host.local_time(passkey.registered_at);
        let signed_in = passkey
            .signed_in_at
            .map_or("never used to sign in".to_owned(), |at| {
                format!("last used to sign in {}", host.local_time(at))
            });
        said += &format!("  registered {registered}, {signed_in}\n");
    }
    said
}

/// The setup of an instance whose code is open, or why there is nothing to finish.
fn to_finish(host: &mut dyn Host) -> Result<AdministratorStatus, Failure> {
    let AdminReply::Status(status) = host.ask(AdminRequest::Status)? else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    match status {
        SetupStatus::Done(administrator) if administrator.open == Some(OpenStep::RecoveryCode) => {
            Ok(administrator)
        }
        SetupStatus::Done(administrator) if administrator.open.is_none() => {
            Err(Failure::Nothing("the setup of this instance is finished."))
        }
        SetupStatus::Done(_) => Err(Failure::Nothing(
            "the admin recovery code was made. What is left is in the browser: `sudo vilicus status` says what.",
        )),
        SetupStatus::Closed => Err(Failure::NoAdministrator(without_administrator())),
        SetupStatus::Pending(_) => Err(Failure::Nothing(
            "this instance has no administrator yet. `sudo vilicus status` says how to go on.",
        )),
    }
}

/// That somebody else is the administrator, as far as the operator can tell.
fn not_yours(host: &mut dyn Host, administrator: &AdministratorStatus) -> Failure {
    let passkeys = passkeys(host, administrator);
    if administrator.recovered_at.is_some() {
        return Failure::NotYours(format!(
            "NO CODE WAS MADE. If the page refused the passkey you just made, or you see a time here that is not \
             yours, take it that somebody else has that passkey. It opens nothing before you finish here.\n\n{passkeys}\n\
             If you mistyped, or were not ready, run the command again. Otherwise bring the administrator back once more, \
             with the same recovery code, which is still good:\n  sudo {RECOVER_COMMAND}\n"
        ));
    }
    if administrator.replacing_at.is_some() {
        return Failure::NotYours(format!(
            "NO CODE WAS MADE, and the one before still works. If the page refused your passkey, or you see a passkey or a time here \
             that is not yours, take it that somebody else is signed in as the administrator.\n\n{passkeys}\n\
             If you mistyped, or were not ready, run the command again. Otherwise bring the administrator back with the \
             recovery code, which ends every passkey there is:\n  sudo {RECOVER_COMMAND}\n"
        ));
    }
    Failure::NotYours(format!(
        "NO CODE WAS MADE. If the page refused the passkey you made, or you see a passkey here that you did not \
         make, take it that somebody else made themselves the administrator of this instance.\n\n{passkeys}\n\
         If you mistyped, or were not ready, run the command again. Otherwise do not use this instance, and set up a \
         new one. {}",
        begin_anew(administrator.name.as_ref())
    ))
}

fn finish(host: &mut dyn Host) -> Result<(), Failure> {
    // Before the terminal: root may look for what to do from a script.
    let administrator = to_finish(host)?;
    host.hold_finish()?;
    let shown = passkeys(host, &administrator);
    let came_back = administrator.recovered_at.is_some();
    let has_code = came_back || administrator.replacing_at.is_some();
    let what = if came_back {
        "This checks the new passkey of the administrator, and makes the next recovery code."
    } else if has_code {
        "This makes another admin recovery code in the place of the one there is."
    } else {
        "This finishes the setup of this instance at the host."
    };
    host.confirm(&format!(
        "\
{what} It takes a few minutes, and you need:
  - the browser you made the passkey with, and that passkey;
  - paper and a pen, for a code that is shown here once.

{shown}
Vilicus starts its Gateway again now, and every browser is signed out."
    ))?;
    host.restart_gateway()?;
    let AdminReply::FinishBegun = host.ask(AdminRequest::FinishBegin)? else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    let given = code_for_the_operator(host, &administrator)?;
    let unrecorded = copied(host, &given.code)?;
    // The number of a session is that of somebody who is signed in.
    let signed_in = if given.is_checked {
        signed_in(host, &administrator)
    } else {
        Ok(())
    };
    let (before, next) = if has_code {
        (
            "The one before is good for nothing any more: destroy its paper, so that nobody takes it for this one. ",
            "The administrator can use this instance again, in the browser where you are signed in.",
        )
    } else {
        (
            "",
            "The setup goes on in the browser, where you are signed in.",
        )
    };
    let next = match &signed_in {
        Ok(()) if came_back && administrator.destination_again_at.is_some() => {
            format!("{next}\n{ALERTS_AGAIN}")
        }
        Ok(()) => format!("{next}\n"),
        Err(_) => String::new(),
    };
    let said = host.say(&format!(
        "The admin recovery code is good from now on, and is not shown again. {before}Keep the paper where you keep \
         papers that matter, away from this host. If you lose your passkey, this command takes the code, on this \
         host:\n  sudo {RECOVER_COMMAND}\n\n\
         This terminal still has the code, and so has the window you see it in, above what it shows. Clear both now:\n  \
         clear\n\
         and then close the window. Over SSH, it is the window of the device you sit at.\n\n\
         {next}"
    ))
    .map_err(|failure| match failure {
        Failure::Output(error) => {
            Failure::OutputAfter("the admin recovery code is good from now on", error)
        }
        other => other,
    });
    said.and(unrecorded.map_or(Ok(()), Err)).and(signed_in)
}

/// Whether the Core refused with `code`.
pub(super) fn is_refused(failure: &Failure, code: &str) -> bool {
    matches!(failure, Failure::Asked(Server::Core, AskError::Refused(refused)) if refused.code.as_str() == code)
}

/// Whether the service of the host's CLI refused, which it does with codes of its own.
fn is_refusal_of_service(failure: &Failure) -> bool {
    matches!(failure, Failure::Asked(Server::Core, AskError::Refused(refused)) if refused.code.as_str().starts_with("admin."))
}

/// Where the instance is, as the operator types it.
fn place_of(administrator: &AdministratorStatus) -> String {
    administrator
        .name
        .as_ref()
        .map_or("the page of this instance".to_owned(), |name| {
            format!("{}/", name.origin())
        })
}

/// A code, and whether it was given for a passkey that was checked.
struct Given {
    code: ShownSecret,
    is_checked: bool,
}

/// The code for the number the operator typed; `None` when nothing shows that one.
fn code_for(host: &mut dyn Host, number: String) -> Result<Option<ShownSecret>, Failure> {
    match host.ask(AdminRequest::FinishNumber { number }) {
        Ok(AdminReply::AdminCode(code)) => Ok(Some(code)),
        Ok(_) => Err(Failure::OtherAnswer(Server::Core)),
        Err(failure) if is_refused(&failure, "admin.other_number") => Ok(None),
        Err(failure) => Err(failure),
    }
}

/// The code, once the operator typed the number that their passkey gave in a window that has nothing of the old Gateway.
fn code_for_the_operator(
    host: &mut dyn Host,
    administrator: &AdministratorStatus,
) -> Result<Given, Failure> {
    let refused_before = administrator.check_refused_at.map(|at| {
        let at = host.local_time(at);
        format!(
            "\nIN AN EARLIER RUN of this command, {at}, somebody used a passkey on the check page that is not the \
             administrator's. If it was you, and you took the passkey you made, the one that is stored is somebody \
             else's: if the page refuses yours again, do not go on.\n"
        )
    });
    let window = format!(
        "{}\nNow show that the passkey is yours, in a private window (some browsers call it incognito). It has nothing \
         that your browser kept from before the Gateway was started again, which may be false.\n  \
         1. Close every private window first: they share what they keep.\n  \
         2. Open a new private window, not a guest window, and go to {}check\n  \
         3. Use the passkey you made there. The page shows a number of six digits.\n\
         Type the number you see in that window, and take it from nowhere else.\n\n",
        refused_before.unwrap_or_default(),
        place_of(administrator),
    );
    let ask = "The number, or Enter alone if your passkey cannot be used there: ";
    let mut question = format!("{window}{ask}");
    for _ in 0..TRIES {
        let number: String = host.answer(&question)?.split_whitespace().collect();
        if number.is_empty() {
            refuse_if_closed(host, administrator)?;
            if is_passed_over(host, administrator)? {
                return code_of_a_session(host, administrator);
            }
            question = format!("\n{ask}");
            continue;
        }
        if let Some(code) = code_for(host, number)? {
            return Ok(Given {
                code,
                is_checked: true,
            });
        }
        question = format!("The check page gave no such number. {ask}");
    }
    refuse_if_closed(host, administrator)?;
    let now = to_finish(host)?;
    Err(not_yours(host, &now))
}

/// Ends the command when a passkey was refused on the check page since it began: an operator whose own passkey is refused
/// is not led around the check.
fn refuse_if_closed(
    host: &mut dyn Host,
    administrator: &AdministratorStatus,
) -> Result<(), Failure> {
    let now = to_finish(host)?;
    if now.check_refused_at == administrator.check_refused_at {
        return Ok(());
    }
    Err(closed(host, &now))
}

/// That a passkey was refused on the check page in this run.
fn closed(host: &mut dyn Host, now: &AdministratorStatus) -> Failure {
    let at = now
        .check_refused_at
        .map_or(String::new(), |at| format!(", {}", host.local_time(at)));
    let Failure::NotYours(rest) = not_yours(host, now) else {
        return Failure::OtherAnswer(Server::Core);
    };
    Failure::NotYours(format!(
        "A PASSKEY THAT IS NOT THE ADMINISTRATOR'S WAS USED ON THE CHECK PAGE{at}. If it was you, and you took the \
         passkey you made, take it that the one that is stored is somebody else's.\n\n\
         If you took another one by mistake, or if it was none of you, run the command again: this run alone is closed by \
         it, and the next one begins anew.\n\n{rest}"
    ))
}

/// Whether the operator has the check passed over, once they read the ways that are as good as it.
fn is_passed_over(
    host: &mut dyn Host,
    administrator: &AdministratorStatus,
) -> Result<bool, Failure> {
    let come_back = if administrator.recovered_at.is_some() {
        format!(
            "\n  - Bring the administrator back once more, with a security key or the passkey of a phone this time. The \
             recovery code you have is still good:\n      sudo {RECOVER_COMMAND}"
        )
    } else {
        String::new()
    };
    let typed = host.answer(&format!(
        "\nIf the window offered no passkey, try these first. Each is as good:\n  \
         - If a password manager has your passkey, allow its extension in private windows, in the settings of the \
         browser, and open a new one.\n  \
         - Use any browser that never opened this instance and has the passkey: that of a phone it is synchronised to, or \
         of another computer with the same security key.{come_back}\n\n\
         If none of them can be, this command can go on without the check. It then takes the number of the browser you \
         made the passkey with. If somebody had the Gateway before, that browser may show you their number, and you would \
         not see it: they would be the administrator of this instance. Every adult is told that it was not checked, and \
         so are you, and `vilicus status` says it until it is.\n\n\
         NO PAGE OF VILICUS EVER TELLS YOU TO DO THIS. If a page told you to, it is false: do not go on.\n\n\
         To go on without the check, type: {PASSED_OVER}\n\
         Enter alone goes back to the number: "
    ))?;
    let typed: Vec<String> = typed.split_whitespace().map(str::to_lowercase).collect();
    if typed.join(" ") != PASSED_OVER {
        return Ok(false);
    }
    match host.ask(AdminRequest::FinishPassOver) {
        Ok(AdminReply::CheckPassedOver) => Ok(true),
        Ok(_) => Err(Failure::OtherAnswer(Server::Core)),
        // Since it was looked at above.
        Err(failure) if is_refused(&failure, "admin.check_refused") => {
            let now = to_finish(host)?;
            Err(closed(host, &now))
        }
        Err(failure) => Err(failure),
    }
}

/// How the operator gets past what their browser kept.
fn reloaded(place: &str) -> String {
    format!(
        "close every tab of Vilicus: what they show may be from before the Gateway was started again. Then open {place} \
         in a new tab, and reload it with the browser's own button, with the Shift key held if there is one: that gets \
         past an old page that the browser kept. Sign in with that passkey."
    )
}

/// The code, once the operator typed the number of the browser they made the passkey with.
fn code_of_a_session(
    host: &mut dyn Host,
    administrator: &AdministratorStatus,
) -> Result<Given, Failure> {
    let mut question = format!(
        "\nIn the browser you made the passkey with, {} The page then shows a number of six digits.\n\n\
         The number, or Enter alone if you cannot sign in or see none: ",
        reloaded(&place_of(administrator))
    );
    for _ in 0..TRIES {
        let number: String = host.answer(&question)?.split_whitespace().collect();
        if number.is_empty() {
            break;
        }
        if let Some(code) = code_for(host, number)? {
            return Ok(Given {
                code,
                is_checked: false,
            });
        }
        question = "No browser that is signed in shows that number. The number, or Enter alone: "
            .to_owned();
    }
    // With the times as they are now: a sign-in that was not theirs is among them.
    let now = to_finish(host)?;
    Err(not_yours(host, &now))
}

/// That the operator signed in with the browser that is stored beside their passkey. The number of the check says
/// nothing of that one: a Gateway that was taken over could have stored theirs with the key of a browser of its own.
fn signed_in(host: &mut dyn Host, administrator: &AdministratorStatus) -> Result<(), Failure> {
    let ask = "Press Enter once you are signed in, or type no if you cannot: ";
    let mut question = format!(
        "\nThe admin recovery code is good from now on. One thing is left to check: that the browser which is stored with \
         your passkey is yours. In the browser you made the passkey with, {}\n\n{ask}",
        reloaded(&place_of(administrator))
    );
    for _ in 0..TRIES {
        if host.answer(&question)?.trim().eq_ignore_ascii_case("no") {
            break;
        }
        match host.ask(AdminRequest::FinishSignedIn)? {
            AdminReply::SignedIn(true) => return Ok(()),
            AdminReply::SignedIn(false) => {
                question =
                    format!("The administrator did not sign in since this command began. {ask}");
            }
            _ => return Err(Failure::OtherAnswer(Server::Core)),
        }
    }
    Err(Failure::NotYours(format!(
        "THE CODE IS GOOD, AND THE ADMINISTRATOR DID NOT SIGN IN. The passkey is yours. The browser that is stored with it \
         may not be: if the page says that it does not know your browser, somebody may have put theirs in its place, or \
         the data of yours was cleared. Bring the administrator back with the code on your paper, which gives you \
         another passkey, stores your browser, and ends what is stored now:\n  sudo {RECOVER_COMMAND}\n\n\
         If you were only not ready, sign in now: `sudo vilicus status` shows when the passkey was last used.\n"
    )))
}

/// Shows `code` until the operator wrote it down, and has the Core keep what stands for it. It gives what is to be said
/// beside when the code is good all the same.
fn copied(host: &mut dyn Host, code: &ShownSecret) -> Result<Option<Failure>, Failure> {
    host.answer(&format!(
        "\nThis is the admin recovery code:\n\n  {}\n\n\
         Write it down on paper now. If you lose your passkey, this code and this host are the only way back. It is not \
         in the browser, and no file has it.\n\nPress Enter once you wrote it down. ",
        code.secret
    ))?;
    let mut why = "";
    loop {
        let mut groups = Vec::with_capacity(code.groups.len());
        for group in &code.groups {
            groups.push(host.answer(&format!(
                "{why}Read group {group} from your paper, and type it: "
            ))?);
            why = "";
        }
        let groups = RetypedGroups { groups };
        match host.ask(AdminRequest::FinishCopied { groups }) {
            Ok(AdminReply::AdminCodeKept) => return Ok(None),
            Err(failure) if is_refused(&failure, "admin.code_not_copied") => {
                why = "\nThat is not what the code has there. Look at the code above, and correct your paper.\n";
            }
            // It is stored, and only its entry is late.
            Err(failure)
                if ["admin.done_unrecorded", "admin.done_conflict"]
                    .iter()
                    .any(|code| is_refused(&failure, code)) =>
            {
                return Ok(Some(failure));
            }
            // Whoever has a paper has to know whether it is good. A refusal of the service itself says that nothing was
            // done, and one of the Core that it did not finish in time says nothing.
            Err(failure) if is_refusal_of_service(&failure) => {
                return Err(Failure::CodeIsVoid(Box::new(failure)));
            }
            Err(failure) => return Err(Failure::CodeInDoubt(Box::new(failure))),
            Ok(_) => {
                let other = Failure::OtherAnswer(Server::Core);
                return Err(Failure::CodeInDoubt(Box::new(other)));
            }
        }
    }
}

/// How long ago `then` was at `now`.
fn time_since(then: UtcMillis, now: UtcMillis) -> String {
    let minutes = now.as_millis().saturating_sub(then.as_millis()).max(0) / 60_000;
    let (count, unit) = match minutes {
        0 => return "less than a minute".to_owned(),
        1..60 => (minutes, "minute"),
        60..1440 => (minutes / 60, "hour"),
        _ => (minutes / 1440, "day"),
    };
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} {unit}{plural}")
}

/// That somebody had an admin token, and no passkey came of it: whoever did not ask for one has somebody else with their
/// recovery code on this host.
fn token_status(host: &mut dyn Host, administrator: &AdministratorStatus) -> String {
    let Some(token) = &administrator.token else {
        return String::new();
    };
    let made_at = host.local_time(token.made_at);
    let state = match token.state {
        AdminTokenState::Waiting => "It waits for a browser.",
        AdminTokenState::InUse => "A browser brought it, and may store a passkey still.",
        AdminTokenState::Over => "It is over.",
    };
    format!(
        "\nSomebody typed the admin recovery code on this host, {made_at}, and no passkey came of it. {state} If it was \
         none of you, somebody is root on this host and has the code.\n"
    )
}

/// That the passkey of the administrator was not checked as their code was made.
fn unchecked_status(host: &mut dyn Host, administrator: &AdministratorStatus) -> String {
    let Some(at) = administrator.check_passed_over_at else {
        return String::new();
    };
    let at = host.local_time(at);
    format!(
        "\nNOBODY CHECKED THAT THE PASSKEY OF THE ADMINISTRATOR IS THEIRS: it was passed over, {at}. It may be somebody \
         else's. To have it checked, sign in as the administrator, ask for another admin recovery code, and run this with \
         a private window:\n  sudo {FINISH_COMMAND}\n"
    )
}

/// What `vilicus status` says of an instance that has its administrator.
pub(super) fn status(host: &mut dyn Host, administrator: &AdministratorStatus) -> String {
    let passkeys = passkeys(host, administrator);
    let compare = "Compare these times with what you did. A passkey that is not yours, or a sign-in that was not you, \
                   says that somebody else has this instance.";
    let token = unchecked_status(host, administrator) + &token_status(host, administrator);
    if let (Some(at), Some(OpenStep::RecoveryCode)) =
        (administrator.recovered_at, administrator.open)
    {
        let at = host.local_time(at);
        return format!(
            "THE ADMINISTRATOR CAME BACK WITH THEIR RECOVERY CODE, AND IS NOT CHECKED YET. Their new passkey was stored \
             {at}, and opens nothing before.\n\n{passkeys}{compare}\n{token}\n\
             Next: the check that the passkey is yours, and the next recovery code. At a terminal of this host:\n  \
             sudo {FINISH_COMMAND}\n\n\
             If the passkey is not yours, or is lost already, the code before is still good:\n  \
             sudo {RECOVER_COMMAND}\n"
        );
    }
    if let (Some(at), Some(OpenStep::RecoveryCode)) =
        (administrator.replacing_at, administrator.open)
    {
        let at = host.local_time(at);
        return format!(
            "THE ADMIN RECOVERY CODE IS TO BE REPLACED, AND IS NOT YET. The administrator asked for it {at}. The code \
             before works until then, for whoever read it too: finish this now.\n\n{passkeys}{compare}\n{token}\n\
             Next, at a terminal of this host:\n  sudo {FINISH_COMMAND}\n\n\
             If you did not ask for it, bring the administrator back with the code there is:\n  \
             sudo {RECOVER_COMMAND}\n"
        );
    }
    let place = place_of(administrator);
    let if_lost = format!(
        "If you lost that passkey, or the data of the browser you use it in, come back with the admin recovery code:\n  \
         sudo {RECOVER_COMMAND}\n"
    );
    if let (Some(at), Some(OpenStep::DestinationAgain)) =
        (administrator.destination_again_at, administrator.open)
    {
        let at = host.local_time(at);
        return format!(
            "THE ADMINISTRATOR CAME BACK {at}, AND DID NOT CONFIRM YET WHERE THEY ARE ALERTED. The alerts go where they \
             went before, which may be the device that was lost. All else works.\n\n{passkeys}{compare}\n{token}\n\
             Next: a test of that place, or another one. Sign in at {place} and go on there.\n\n{if_lost}"
        );
    }
    let since = time_since(administrator.made_at, administrator.now);
    let open = match administrator.open {
        None => {
            return format!("This instance is set up.\n\n{passkeys}{compare}\n{token}\n{if_lost}");
        }
        Some(OpenStep::RecoveryCode) => format!(
            "Next: the check that the passkey is yours, and the admin recovery code. Until then nothing brings you back \
             if you lose that passkey. At a terminal of this host:\n  sudo {FINISH_COMMAND}\n\n\
             If the passkey is not yours, or is lost already, set up a new instance. {}",
            begin_anew(administrator.name.as_ref())
        ),
        Some(OpenStep::Destination | OpenStep::DestinationAgain) => format!(
            "Next: where Vilicus alerts you when no page is open. Sign in at {place} and go on there.\n"
        ),
        Some(OpenStep::BackupSecret) => {
            format!("Next: the backup secret. Sign in at {place} and go on there.\n")
        }
    };
    let lost = match administrator.open {
        Some(OpenStep::RecoveryCode) => String::new(),
        _ => format!("\n{if_lost}"),
    };
    format!(
        "THE SETUP OF THIS INSTANCE IS NOT FINISHED. It has had its administrator for {since}.\n\n\
         {passkeys}{compare}\n{token}\n{open}{lost}"
    )
}

#[cfg(test)]
#[path = "finish_tests.rs"]
pub(super) mod tests;
