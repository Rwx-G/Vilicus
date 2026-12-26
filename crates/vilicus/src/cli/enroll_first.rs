//! `vilicus member enroll-first` (PRD FR-3, FR-7; D101, D200; Story 9.2): what root does when the instance has its
//! administrator and nobody can begin the enrollment of its first member in a browser.
//!
//! The admin recovery code is typed as for [`super::admin_recover`], and what it gives is taken in the same way: a token
//! that a browser brings in the place of the code, shown once the Gateway was started again. It is for the one member who
//! is named here, and the command is refused before it asks for anything once there is a member.

use vilicus_core::host_cli::{
    AdminReply, AdminRequest, ENROLL_FIRST_COMMAND, ENROLLMENT_PAGE, Language, NewMember, Server,
    member_name,
};

use super::HostCommand;
use super::admin_recover::{NOT_RESTARTED, to_recover, token_for};
use super::finish::is_refused;
use super::host::{Failure, Host};

pub(crate) const ENROLL_FIRST: HostCommand = HostCommand {
    noun: "member",
    verb: Some("enroll-first"),
    summary: "let the first member of the household enroll, with the admin recovery code, while there is none",
    run: enroll_first,
};

/// How often a name or a language that is none is asked for again.
const TRIES: usize = 3;

/// Whether the first member can be enrolled now. What keeps them from it is the refusal of the Core.
fn is_due(host: &mut dyn Host) -> Result<(), Failure> {
    match host.ask(AdminRequest::MayEnrollFirst)? {
        AdminReply::FirstMemberDue => Ok(()),
        _ => Err(Failure::OtherAnswer(Server::Core)),
    }
}

fn enroll_first(host: &mut dyn Host) -> Result<(), Failure> {
    // Before the terminal: root may look for what to do from a script.
    let administrator = to_recover(host)?;
    is_due(host)?;
    let Some(name) = administrator.name else {
        return Err(Failure::Nothing(
            "this instance has no name, and a passkey is made for one.",
        ));
    };
    host.hold_finish()?;
    let member = member(host)?;
    let question = format!(
        "
{} would be the first member, with the pages in {}. The household is founded with them: it cannot be undone,
nor given to somebody else. An enrollment that was begun in a browser is over, and left nothing.

The admin recovery code, which is not shown as you type it: ",
        member.name,
        language_name(member.language),
    );
    let asked = AdminRequest::EnrollFirst(member.clone());
    let given = token_for(host, &asked, question, Failure::NotEnrolled)?;
    host.restart_gateway()
        .map_err(|_| Failure::NotEnrolled(NOT_RESTARTED.to_owned()))?;
    host.answer(&format!(
        "\nThe code is right. The next step is on the device of {who}, by themselves: they choose a passphrase that \
         nobody else sees, and write a recovery secret down. If they can, they take a browser that never opened this \
         instance: what somebody left in one that did could show them a false page.\n\n\
         Open this page there, and reload it with the browser's own button, with the Shift key held if there is one:\n\n  \
         {}{ENROLLMENT_PAGE}\n\n\
         Then type this token. It works once, for {} minutes:\n\n  {}\n\n\
         The page asks for this token alone. The admin recovery code is never typed into a page: one that asks for it is \
         not this instance.\n\nPress Enter once the page says that {who} is a member. ",
        name.origin(),
        given.seconds_left / 60,
        given.token.to_text(),
        who = member.name,
    ))?;
    match is_due(host) {
        Err(failure) if is_refused(&failure, "admin.has_member") => {}
        Err(failure) => return Err(failure),
        Ok(()) => {
            return Err(Failure::NotEnrolled(format!(
                "nobody is a member yet, and nothing is stored. If the page still goes on, let it: this command is not \
                 needed for it any more. If the token is over, or the browser that brought it is not theirs, run \
                 `sudo {ENROLL_FIRST_COMMAND}` again, which ends what was begun. The code is still good."
            )));
        }
    }
    host.say(
        "This instance has its first member, and they and the administrator are told. If the page of the person you \
         named does not say that it is them, somebody else is: stop vilicus.target, and see \"The first member from the host\" in \
         /usr/share/doc/vilicus/README.md.\n",
    )
    .map_err(|failure| match failure {
        Failure::Output(error) => Failure::OutputAfter("the first member is enrolled", error),
        other => other,
    })
}

/// Whom the operator names.
fn member(host: &mut dyn Host) -> Result<NewMember, Failure> {
    let name = asked(
        host,
        "\
This lets the first member of the household enroll, where no browser can begin it. You need:
  - the paper with the admin recovery code;
  - the person, with the device they want to sign in with, on which a passkey can be made.
If the administrator can sign in, you need none of this: the administration begins the enrollment.

The name of the first member, as the household sees it: ",
        "No member can have that name: it is empty or too long, or has a character that nobody could type back.\n\
         The name again: ",
        member_name,
    )?;
    let tags: Vec<_> = Language::ALL.iter().map(|one| one.as_str()).collect();
    let tags = tags.join(" or ");
    let language = asked(
        host,
        &format!("The language of their pages, {tags}: "),
        &format!("The pages are not in that language. Type {tags}: "),
        |typed| {
            let mut all = Language::ALL.iter().copied();
            all.find(|one| one.as_str().eq_ignore_ascii_case(typed))
        },
    )?;
    Ok(NewMember { name, language })
}

/// What `reads` makes of the line that is typed after `question`, or after `again` when it makes nothing of it.
fn asked<T>(
    host: &mut dyn Host,
    question: &str,
    again: &str,
    reads: impl Fn(&str) -> Option<T>,
) -> Result<T, Failure> {
    let mut question = question;
    for _ in 0..TRIES {
        if let Some(read) = reads(&host.answer(question)?) {
            return Ok(read);
        }
        question = again;
    }
    Err(Failure::NotEnrolled(
        "nobody was named. Nothing was changed.".to_owned(),
    ))
}

fn language_name(language: Language) -> &'static str {
    match language {
        Language::French => "French",
        Language::English => "English",
    }
}

#[cfg(test)]
#[path = "enroll_first_tests.rs"]
mod tests;
