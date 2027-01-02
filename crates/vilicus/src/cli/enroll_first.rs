//! `vilicus member enroll-first` (PRD FR-3, FR-7; D101, D200; Story 9.2): what root does when the instance has its
//! administrator and nobody can begin the enrollment of its first member in a browser.
//!
//! The admin recovery code is typed as for [`super::admin_recover`], and what it gives is taken in the same way: a token
//! that a browser brings in the place of the code, shown once the Gateway was started again. It is for the one member who
//! is named here, and the command is refused before it asks for anything once there is a member.
//!
//! At its end the member signs in once more, through a Gateway that was started again. A command that was cut off before
//! that goes on there when it is run again.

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
pub(super) const STOP: &str = "stop";

/// The refusal of the Core once there is a member who was enrolled with a token, until the check.
const UNCHECKED: &str = "admin.first_unchecked";

/// The refusals of the Core for what was done all the same: its entry is late, or the audit log refused it.
pub(super) const DONE: [&str; 2] = ["admin.done_unrecorded", "admin.done_conflict"];

/// How the command waits for the page.
pub(super) const WAIT: &str = "Press Enter then, or type stop to end this command before: ";

/// Who signs in for the check at the end of a command that enrolled them.
pub(super) struct ToCheck {
    /// Who that is to the Core.
    pub(super) called: &'static str,
    /// What there is now.
    pub(super) stands: &'static str,
    pub(super) sign_out: AdminRequest,
    pub(super) signed_out: AdminReply,
    pub(super) signed_in: AdminRequest,
}

const FIRST: ToCheck = ToCheck {
    called: "the first member",
    stands: "This instance has its first member.",
    sign_out: AdminRequest::FirstMemberSignOut,
    signed_out: AdminReply::FirstMemberSignedOut,
    signed_in: AdminRequest::FirstMemberSignedIn,
};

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
    let unchecked = match is_due(host) {
        Err(failure) if is_refused(&failure, UNCHECKED) => Some(failure),
        due => {
            due?;
            None
        }
    };
    let Some(name) = administrator.name else {
        return Err(Failure::Nothing(
            "this instance has no name, and a passkey is made for one.",
        ));
    };
    if let Some(refused) = unchecked {
        return check_again(host, &name, refused);
    }
    host.hold_finish()?;
    let member = member(host, INTRODUCTION, "admin recovery code")?;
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
    check(host, &member.name, &name, "This one has no data yet.")
}

/// The check of the member who is there, which a command before was cut off from, once the operator says so. `refused` is
/// what the Core says of them.
fn check_again(host: &mut dyn Host, name: &InstanceName, refused: Failure) -> Result<(), Failure> {
    let typed = host.answer(
        "This instance has its first member already, and gives no other token. Nobody checked yet who they are. It is done now, \
         with the person beside you: Vilicus restarts, signs them out, and they sign in again.\n\
         Type yes to check it: ",
    );
    match typed {
        Ok(typed) if typed.trim().eq_ignore_ascii_case("yes") => {}
        _ => return Err(refused),
    }
    host.hold_finish()?;
    check(
        host,
        "the person you named",
        name,
        "Whatever was put into this one since may be open to them.",
    )
}

/// Has `who` sign in as the first member through a Gateway that is started again, and says what became of it. `data` is
/// what to know of the data of this instance if they cannot.
fn check(host: &mut dyn Host, who: &str, name: &InstanceName, data: &str) -> Result<(), Failure> {
    let checked = signs_in(host, &FIRST, who, name).map_err(|failure| {
        Failure::NotEnrolled(format!(
            "this instance has its first member, and nobody checked that it is {who}: {failure}\n\
             Run `sudo {ENROLL_FIRST_COMMAND}` again, which goes straight to that check. See \"The first member from the \
             host\" in /usr/share/doc/vilicus/README.md."
        ))
    })?;
    let Some(entry) = checked else {
        return Err(Failure::NotEnrolled(format!(
            "THE FIRST MEMBER OF THIS INSTANCE MAY BE SOMEBODY ELSE THAN {who}. They could not sign in with the passkey \
             they made, in the browser they made it with. Take it that a false page used the token for the passkey of \
             somebody else. A private window that was closed looks the same, and nobody can tell the two apart. Neither can \
             be undone. Do not use this instance, and set up a new one. {data} {}",
            anew_steps(Some(name))
        )));
    };
    host.say(&format!(
        "The first member of this instance is {who}: they signed in with the passkey they made. They and the administrator \
         are told of the enrollment.\n{entry}"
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
            Err(failure) if is_refused(&failure, UNCHECKED) => return Ok(()),
            Err(failure) => return Err(failure),
            Ok(stands) => stands,
        };
        if typed.trim().eq_ignore_ascii_case(STOP) {
            return Err(Failure::NotEnrolled(format!(
                "nobody is a member yet, and nothing is stored. A page that still goes on can go to its end, and then \
                 nobody checked whose passkey is stored: run this command again then. If the token is over, or the browser that brought it is not \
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

/// That `who`, whom the Core knows as `member`, signed in with the passkey that is stored, with what to say of the entry of
/// it, or `None` when they cannot.
pub(super) fn signs_in(
    host: &mut dyn Host,
    member: &ToCheck,
    who: &str,
    name: &InstanceName,
) -> Result<Option<String>, Failure> {
    let told = format!(
        "\n{} Now check that it is {who}: a false page could have used the token for \
         somebody else, and shown them the same. Vilicus restarted and signed them out.\n\n\
         In the same browser they made the passkey with, {who} closes every tab of Vilicus, opens {}/ in a new one, and \
         reloads it with the browser's own button, with the Shift key held if there is one. Then they sign in with the \
         passkey they made. Look at their page yourself.\n\n",
        member.stands,
        name.origin()
    );
    let unseen = format!(
        "Vilicus does not know of it: nobody signed in as {} since it restarted. Let {who} close \
         that page, and sign in from a new tab.",
        member.called
    );
    let check = SignInCheck {
        who,
        sign_out: member.sign_out.clone(),
        signed_out: member.signed_out.clone(),
        signed_in: member.signed_in.clone(),
        told,
        unseen,
        once_more: "\
First make sure that it is the same browser they made the passkey with, that it is no private window, and that they take \
the passkey whose name begins with \"Member\" (\"Membre\" in French). Then let them try once more.",
    };
    check.ask(host)
}

/// The check at the end of a command that stored what a page had sent: the person signs in with it, through a Gateway that
/// is started again. The page they had cannot show it: one of a Gateway that was taken over could have sent something of
/// somebody else, and told them the same.
///
/// The Core sees that somebody signed in with what is stored, and whoever sent it can do that too. So a typed yes alone ends
/// it well, and what the Core sees is told to nobody who typed anything else.
pub(super) struct SignInCheck<'a> {
    /// Whose sign-in it is.
    pub who: &'a str,
    /// Has the sessions of before end, and is answered with `signed_out`.
    pub sign_out: AdminRequest,
    pub signed_out: AdminReply,
    /// Asks whether the Core saw the sign-in, and ends the check with it.
    pub signed_in: AdminRequest,
    /// What is said before the first question.
    pub told: String,
    /// What is said to a yes when the Core saw nobody.
    pub unseen: String,
    /// What is said to the first no. The second one ends it.
    pub once_more: &'a str,
}

impl SignInCheck<'_> {
    /// What to say of the entry of the sign-in, or `None` when they cannot sign in.
    pub(super) fn ask(&self, host: &mut dyn Host) -> Result<Option<String>, Failure> {
        // Before the sessions end, so that the Gateway of before opens none after.
        host.restart_gateway()?;
        if host.ask(self.sign_out.clone())? != self.signed_out {
            return Err(Failure::OtherAnswer(Server::Core));
        }
        let (told, who) = (&self.told, self.who);
        let ask = format!(
            "Does the page on the device of {who} say that they are signed in, after they used their passkey just now? Type \
             yes or no: "
        );
        let mut question = format!("{told}{ask}");
        let mut was_refused = false;
        loop {
            let typed = host.answer(&question)?.trim().to_lowercase();
            question = match typed.as_str() {
                "yes" => match host.ask(self.signed_in.clone()) {
                    Ok(AdminReply::SignedIn(true)) => return Ok(Some(String::new())),
                    // It is stored, and only its entry is not there.
                    Err(failure) if DONE.iter().any(|done| is_refused(&failure, done)) => {
                        return Ok(Some(format!("{failure}\n")));
                    }
                    Err(failure) => return Err(failure),
                    Ok(AdminReply::SignedIn(false)) => format!("{}\n{ask}", self.unseen),
                    Ok(_) => return Err(Failure::OtherAnswer(Server::Core)),
                },
                "no" | "n" if was_refused => return Ok(None),
                "no" | "n" => {
                    was_refused = true;
                    format!("{}\n{ask}", self.once_more)
                }
                _ => ask.clone(),
            };
        }
    }
}

/// What the operator needs, and the question for the name.
const INTRODUCTION: &str = "\
This lets the first member of the household enroll, where no browser can begin it. You need:
  - the paper with the admin recovery code;
  - the person, with the device they want to sign in with, on which a passkey can be made;
  - for them, pen and paper, and the phone that their notifications go to.
If the administrator can sign in, you need none of this: the administration begins the enrollment.

The name of the first member, as the household sees it: ";

/// Whom the operator names, once `introduction` was shown. `secret` is what they are asked for next.
pub(super) fn member(
    host: &mut dyn Host,
    introduction: &str,
    secret: &str,
) -> Result<NewMember, Failure> {
    let again = format!(
        "No member can have that name: it is empty or too long, has a character that nobody could type back, or looks like \
         a code. The {secret} is asked for after this, and not shown there.\n\
         The name again: "
    );
    let name = asked(host, introduction, &again, member_name)?;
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
pub(super) fn asked<T>(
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

pub(super) fn language_name(language: Language) -> &'static str {
    match language {
        Language::French => "French",
        Language::English => "English",
    }
}

#[cfg(test)]
#[path = "enroll_first_tests.rs"]
mod tests;
