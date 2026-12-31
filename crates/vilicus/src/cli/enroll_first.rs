//! `vilicus member enroll-first` (PRD FR-3, FR-7; D101, D200; Story 9.2): what root does when the instance has its
//! administrator and nobody can begin the enrollment of its first member in a browser.
//!
//! The admin recovery code is typed as for [`super::admin_recover`], and what it gives is taken in the same way: a token
//! that a browser brings in the place of the code, shown once the Gateway was started again. It is for the one member who
//! is named here, and the command is refused before it asks for anything once there is a member.
//!
//! At its end the member signs in once more, through a Gateway that was started again.

use vilicus_core::host_cli::{
    AdminReply, AdminRequest, ENROLL_FIRST_COMMAND, ENROLLMENT_PAGE, HostEnrollment, InstanceName,
    Language, NewMember, Server, member_name,
};

use super::HostCommand;
use super::admin_recover::{NOT_RESTARTED, to_recover, token_for};
use super::finish::{anew_steps, is_refused};
use super::host::{Failure, Host};

pub(crate) const ENROLL_FIRST: HostCommand = HostCommand {
    noun: "member",
    verb: Some("enroll-first"),
    summary: "let the first member of the household enroll, with the admin recovery code, while there is none",
    run: enroll_first,
};

/// How often the operator is asked for one thing.
const TRIES: usize = 3;

/// What the operator types to end the command before there is a member.
const STOP: &str = "stop";

/// How the command waits for the page.
const WAIT: &str = "Press Enter then, or type stop to end this command before: ";

/// Whether the first member can be enrolled now. What keeps them from it is the refusal of the Core.
fn is_due(host: &mut dyn Host) -> Result<HostEnrollment, Failure> {
    match host.ask(AdminRequest::MayEnrollFirst)? {
        AdminReply::FirstMemberDue(stands) => Ok(stands),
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
    let shown = format!(
        "\nThe code is right. The next step is on the device of {who}, by themselves: they choose a passphrase that \
         nobody else sees, and write a recovery secret down. If they can, they take a browser that never opened this \
         instance: what somebody left in one that did could show them a false page.\n\n\
         Open this page there, and reload it with the browser's own button, with the Shift key held if there is one:\n\n  \
         {}{ENROLLMENT_PAGE}\n\n\
         Then type this token. It works once, for {} minutes:\n\n  {}\n\n\
         The page asks for this token alone. The admin recovery code is never typed into a page: one that asks for it is \
         not this instance.\n\nThe page is not the last word: once it says that {who} is a member, one step is left here.\n{WAIT}",
        name.origin(),
        given.seconds_left / 60,
        given.token.to_text(),
        who = member.name,
    );
    is_stored(host, shown)?;
    host.restart_gateway().map_err(|_| {
        Failure::NotEnrolled(
            "this instance has its first member, and nobody checked that it is the person you named: the Gateway could \
             not be started again. `systemctl status vilicus-gateway` says why. Once it runs, have them close every tab \
             of Vilicus and open it in a new one, in the same browser. They reload it, sign out if it says that they are \
             signed in, and sign in with their passkey. If they cannot, see \"The first member from the host\" in \
             /usr/share/doc/vilicus/README.md."
                .to_owned(),
        )
    })?;
    let AdminReply::FirstMemberSignedOut = host.ask(AdminRequest::FirstMemberSignOut)? else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    signs_in(host, &member, &name)?;
    host.say(&format!(
        "{} is the first member of this instance: they signed in with the passkey that is stored. They and the \
         administrator are told that it was done from here.\n",
        member.name
    ))
    .map_err(|failure| match failure {
        Failure::Output(error) => Failure::OutputAfter("the first member is enrolled", error),
        other => other,
    })
}

/// Waits until there is a member, as the operator says at `question`.
fn is_stored(host: &mut dyn Host, question: String) -> Result<(), Failure> {
    let mut question = question;
    loop {
        let typed = host.answer(&question)?;
        let stands = match is_due(host) {
            Err(failure) if is_refused(&failure, "admin.has_member") => return Ok(()),
            Err(failure) => return Err(failure),
            Ok(stands) => stands,
        };
        if typed.trim().eq_ignore_ascii_case(STOP) {
            return Err(Failure::NotEnrolled(format!(
                "nobody is a member yet, and nothing is stored. A page that still goes on can go to its end, and then \
                 nobody checks here whose passkey is stored. If the token is over, or the browser that brought it is not \
                 theirs, run `sudo {ENROLL_FIRST_COMMAND}` again, which ends what was begun. The code is still good."
            )));
        }
        let how = match stands {
            HostEnrollment::Nothing => "The token is over: type stop, and run the command again.",
            HostEnrollment::Waiting => "The token still waits: no browser brought it.",
            HostEnrollment::InUse => {
                "A browser brought the token, and made no passkey yet. If it is not theirs, type stop and run the command \
                 again now, which takes it back."
            }
            HostEnrollment::Enrolling => {
                "A passkey was made with the token, and the page goes on. If the page of the person is not that far, type \
                 stop and run the command again now, which ends it."
            }
        };
        question = format!("Nobody is a member yet. {how}\n{WAIT}");
    }
}

/// That the person who was named signs in with the passkey that is stored, through a Gateway that was started again. The
/// page they had cannot show it: one of a Gateway that was taken over could have used their token for another passkey, and
/// told them the same.
///
/// The Core sees that somebody signed in as the member, and whoever took the token can do that too. So a typed yes alone
/// ends it well, and what the Core sees is told to nobody who typed anything else.
fn signs_in(host: &mut dyn Host, member: &NewMember, name: &InstanceName) -> Result<(), Failure> {
    let who = &member.name;
    let ask = format!(
        "Does the page on the device of {who} say that they are signed in, after they used their passkey just now? Type \
         yes or no: "
    );
    let mut question = format!(
        "\nThis instance has its first member. Now check that it is {who}: a false page could have used the token for \
         somebody else, and shown them the same. Vilicus restarted and signed them out.\n\n\
         In the same browser they made the passkey with, {who} closes every tab of Vilicus, opens {}/ in a new one, and \
         reloads it with the browser's own button, with the Shift key held if there is one. Then they sign in with the \
         passkey they just made.\n\n{ask}",
        name.origin()
    );
    let mut was_refused = false;
    loop {
        let typed = host.answer(&question)?.trim().to_lowercase();
        question = match typed.as_str() {
            "yes" => match host.ask(AdminRequest::FirstMemberSignedIn)? {
                AdminReply::SignedIn(true) => return Ok(()),
                AdminReply::SignedIn(false) => format!(
                    "Vilicus does not know of it: nobody signed in as the first member since it restarted. Let {who} close \
                     that page, and sign in from a new tab.\n{ask}"
                ),
                _ => return Err(Failure::OtherAnswer(Server::Core)),
            },
            "no" | "n" if was_refused => break,
            "no" | "n" => {
                was_refused = true;
                format!(
                    "First make sure that it is the same browser they made the passkey with, that it is no private window, \
                     and that they take the passkey whose name begins with \"{}\". Then let them try once more.\n{ask}",
                    match member.language {
                        Language::French => "Membre",
                        Language::English => "Member",
                    }
                )
            }
            _ => ask.clone(),
        };
    }
    Err(Failure::NotEnrolled(format!(
        "THE FIRST MEMBER OF THIS INSTANCE MAY BE SOMEBODY ELSE THAN {who}. They could not sign in with the passkey they \
         made, in the browser they made it with. Take it that a false page used the token for the passkey of somebody else. \
         A private window that was closed looks the same, and nobody can tell the two apart. Neither can be undone. Do not \
         use this instance, and set up a new one: this one has no data yet. {}",
        anew_steps(Some(name))
    )))
}

/// Whom the operator names.
fn member(host: &mut dyn Host) -> Result<NewMember, Failure> {
    let name = asked(
        host,
        "\
This lets the first member of the household enroll, where no browser can begin it. You need:
  - the paper with the admin recovery code;
  - the person, with the device they want to sign in with, on which a passkey can be made;
  - for them, pen and paper, and the phone that their notifications go to.
If the administrator can sign in, you need none of this: the administration begins the enrollment.

The name of the first member, as the household sees it: ",
        "No member can have that name: it is empty or too long, has a character that nobody could type back, or looks like \
         a code. The admin recovery code is asked for after this, and not shown there.\n\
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
