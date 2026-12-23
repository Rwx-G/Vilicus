//! The prompt on a pseudo-terminal, with `ci/vm/gates/pty_driver.py` for the person. This program runs
//! itself there: a signal waits in the thread that asks, so the process must have no other, and the
//! harness of the standard library makes one. It has none for that reason (`harness = false`).

use std::fs::File;
use std::process::{Command, Stdio};
use std::time::Duration;

use vilicus_crypto::{SecretText, Terminal};

const TYPED: &str = "correct horse battery";

const DRIVER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../ci/vm/gates/pty_driver.py"
);

/// What the process on the terminal does.
const PART: &str = "VILICUS_TEST_PROMPT";

const TESTS: &[(&str, fn())] = &[
    (
        "a_secret_is_read_without_being_shown",
        a_secret_is_read_without_being_shown,
    ),
    (
        "a_secret_can_be_corrected_as_it_is_typed",
        a_secret_can_be_corrected_as_it_is_typed,
    ),
    (
        "what_follows_the_line_is_dropped",
        what_follows_the_line_is_dropped,
    ),
    (
        "a_signal_that_ends_the_process_gives_the_echo_back_first",
        a_signal_that_ends_the_process_gives_the_echo_back_first,
    ),
    (
        "a_stop_gives_the_echo_back_and_the_prompt_starts_again",
        a_stop_gives_the_echo_back_and_the_prompt_starts_again,
    ),
    (
        "a_stop_that_cannot_wait_has_the_prompt_start_again",
        a_stop_that_cannot_wait_has_the_prompt_start_again,
    ),
    (
        "a_signal_blocked_from_the_start_is_left_alone",
        a_signal_blocked_from_the_start_is_left_alone,
    ),
    (
        "a_prompt_that_cannot_be_shown_can_be_ended",
        a_prompt_that_cannot_be_shown_can_be_ended,
    ),
    (
        "a_process_with_another_thread_asks_nothing",
        a_process_with_another_thread_asks_nothing,
    ),
    (
        "an_ignored_signal_has_the_prompt_start_again",
        an_ignored_signal_has_the_prompt_start_again,
    ),
    (
        "a_process_of_the_background_asks_nothing",
        a_process_of_the_background_asks_nothing,
    ),
    (
        "what_is_no_line_of_text_is_refused_and_the_echo_is_back",
        what_is_no_line_of_text_is_refused_and_the_echo_is_back,
    ),
    (
        "an_answer_is_read_from_what_comes_after_the_question",
        an_answer_is_read_from_what_comes_after_the_question,
    ),
    (
        "nothing_typed_after_an_answer_is_left_to_the_shell",
        nothing_typed_after_an_answer_is_left_to_the_shell,
    ),
    (
        "a_part_of_a_line_after_the_answer_is_not_left_to_the_shell",
        a_part_of_a_line_after_the_answer_is_not_left_to_the_shell,
    ),
    (
        "a_prompt_continued_in_the_background_leaves_the_terminal_alone",
        a_prompt_continued_in_the_background_leaves_the_terminal_alone,
    ),
    (
        "a_secret_from_a_file_or_a_pipe_is_not_taken",
        a_secret_from_a_file_or_a_pipe_is_not_taken,
    ),
];

fn main() {
    if let Some(part) = std::env::var_os(PART) {
        return on_the_terminal(part.to_str().expect("a part"));
    }
    let filter = std::env::args().skip(1).find(|word| !word.starts_with('-'));
    for (name, test) in TESTS {
        if filter.as_ref().is_none_or(|filter| name.contains(filter)) {
            test();
            println!("test {name} ... ok");
        }
    }
}

fn on_the_terminal(part: &str) {
    let mut terminal = match Terminal::open() {
        Ok(terminal) => terminal,
        Err(error) => return println!("refused: {error:?}"),
    };
    if part == "answer" {
        println!("soon");
        // What the person types too early must be there before the question.
        std::thread::sleep(Duration::from_secs(1));
        return match terminal.answer("Go on? ") {
            Ok(answer) => println!("answered {answer:?}"),
            Err(error) => println!("refused: {error:?}"),
        };
    }
    if part == "threads" {
        std::thread::spawn(|| std::thread::sleep(Duration::from_secs(60)));
    }
    let prompt = match part {
        // More than a terminal that nobody reads takes.
        "flood" => "Passphrase: ".repeat(40_000),
        _ => "Passphrase: ".to_owned(),
    };
    match terminal.secret(&prompt) {
        Ok(secret) if secret.as_ref() == TYPED => println!("the secret came"),
        Ok(secret) => println!("another came, of {} bytes", secret.as_ref().len()),
        Err(error) => println!("refused: {error:?}"),
    }
}

/// Runs `part` on a terminal, while the driver plays `steps`; what the terminal showed, then how the
/// process ended.
fn on_a_terminal(part: &str, steps: &[(&str, &str)]) -> (String, String) {
    on_a_terminal_through(&[], part, steps)
}

/// The same, with the process started by the command `before`.
fn on_a_terminal_through(before: &[&str], part: &str, steps: &[(&str, &str)]) -> (String, String) {
    let steps = steps.iter().flat_map(|(step, argument)| [*step, *argument]);
    let done = Command::new("python3")
        .arg(DRIVER)
        .args(steps)
        .arg("--")
        .args(before)
        .arg(std::env::current_exe().expect("this program"))
        .env(PART, part)
        .output()
        .expect("python3");
    let shown = String::from_utf8_lossy(&done.stdout);
    let said = String::from_utf8_lossy(&done.stderr);
    assert!(done.status.success(), "{shown}{said}");
    let (shown, end) = shown.rsplit_once("\n-- ").expect("an end");
    (shown.to_owned(), end.trim_end().to_owned())
}

/// How a run that nothing cut short ends.
const DONE: &str = "exited 0, echo on";

fn a_secret_is_read_without_being_shown() {
    let (shown, end) = on_a_terminal(
        "secret",
        &[
            ("expect", "Passphrase: "),
            ("echo", "off"),
            ("send", "correct horse battery\\n"),
            ("expect", "the secret came"),
        ],
    );
    assert_eq!(end, DONE);
    assert!(!shown.contains("horse"), "{shown}");
}

/// The line can be corrected with the kernel's own keys, and only its end is shown.
fn a_secret_can_be_corrected_as_it_is_typed() {
    let (shown, end) = on_a_terminal(
        "secret",
        &[
            ("expect", "Passphrase: "),
            ("send", "wrong\\x15correct horse batterz\\x7fy\\n"),
            ("expect", "\r\nthe secret came"),
        ],
    );
    assert_eq!(end, DONE);
    assert!(
        !shown.contains("horse") && !shown.contains("wrong"),
        "{shown}"
    );
}

/// What a paste has after its first line reaches neither the terminal nor the shell.
fn what_follows_the_line_is_dropped() {
    let (shown, end) = on_a_terminal(
        "secret",
        &[
            ("expect", "Passphrase: "),
            ("send", "correct horse battery\\nsecond line\\n"),
            ("expect", "the secret came"),
        ],
    );
    assert_eq!(end, DONE);
    assert!(!shown.contains("second"), "{shown}");
}

/// Every signal that ends a process, from the keyboard or not: the terminal shows what is typed again,
/// and the signal then does what it does.
fn a_signal_that_ends_the_process_gives_the_echo_back_first() {
    for (step, argument, killed_by) in [
        ("send", "\\x03", "SIGINT"),
        ("send", "\\x1c", "SIGQUIT"),
        ("signal", "TERM", "SIGTERM"),
        ("signal", "HUP", "SIGHUP"),
        ("signal", "USR1", "SIGUSR1"),
        ("signal", "ALRM", "SIGALRM"),
    ] {
        let half = ("send", "correct ho");
        let steps = [
            ("expect", "Passphrase: "),
            ("echo", "off"),
            half,
            (step, argument),
        ];
        let (shown, end) = on_a_terminal("secret", &steps);
        assert_eq!(end, format!("killed {killed_by}, echo on"));
        assert!(!shown.contains("correct"), "{shown}");
    }
}

/// A stop at the shell shows the terminal as it was found, and `fg` asks again: what was typed before
/// is gone.
fn a_stop_gives_the_echo_back_and_the_prompt_starts_again() {
    let (shown, end) = on_a_terminal(
        "secret",
        &[
            ("expect", "Passphrase: "),
            ("echo", "off"),
            ("send", "wrong\\x1a"),
            ("stopped", "on"),
            ("resume", "-"),
            ("expect", "Passphrase: "),
            ("echo", "off"),
            ("send", "correct horse battery\\n"),
            ("expect", "the secret came"),
        ],
    );
    assert_eq!(end, DONE);
    assert!(
        !shown.contains("horse") && !shown.contains("wrong"),
        "{shown}"
    );
}

/// SIGSTOP leaves the terminal without echo, and bash then sets it its own way before `fg`: the prompt
/// must not go on with the echo on.
fn a_stop_that_cannot_wait_has_the_prompt_start_again() {
    let (shown, end) = on_a_terminal(
        "secret",
        &[
            ("expect", "Passphrase: "),
            ("echo", "off"),
            ("signal", "STOP"),
            ("stopped", "off"),
            ("resume", "-"),
            ("expect", "Passphrase: "),
            ("echo", "off"),
            ("send", "correct horse battery\\n"),
            ("expect", "the secret came"),
        ],
    );
    assert_eq!(end, DONE);
    assert!(!shown.contains("horse"), "{shown}");
}

/// Whoever started the process blocked the signal, so it never comes: it must not be waited out for ever.
fn a_signal_blocked_from_the_start_is_left_alone() {
    let blocks = "import os, signal, sys
signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGINT])
os.execv(sys.argv[1], sys.argv[1:])";
    let steps = [
        ("expect", "Passphrase: "),
        ("echo", "off"),
        ("send", "\\x03"),
        ("sleep", "0.2"),
        ("send", "correct horse battery\\n"),
        ("expect", "the secret came"),
    ];
    let (shown, end) = on_a_terminal_through(&["python3", "-c", blocks], "secret", &steps);
    assert_eq!(end, DONE);
    assert_eq!(shown.matches("Passphrase: ").count(), 1);
}

/// A terminal whose output is held, as by Ctrl-S or a stalled connection.
fn a_prompt_that_cannot_be_shown_can_be_ended() {
    let steps = [
        ("expect", "Passphrase: "),
        ("unread", "0.5"),
        ("signal", "TERM"),
        ("ended", "-"),
    ];
    let (_, end) = on_a_terminal("flood", &steps);
    assert_eq!(end, "killed SIGTERM, echo on");
}

/// The signal would come to the other thread, and end the process with the echo off.
fn a_process_with_another_thread_asks_nothing() {
    let steps = [("expect", "refused: ")];
    let (shown, end) = on_a_terminal("threads", &steps);
    assert_eq!(end, DONE);
    assert!(shown.contains("ThreadsRunning { threads: 2 }"), "{shown}");
    assert!(!shown.contains("Passphrase: "), "{shown}");
}

/// Rust ignores SIGPIPE, as `nohup` does SIGHUP: the process goes on, and so must the prompt.
fn an_ignored_signal_has_the_prompt_start_again() {
    let (_, end) = on_a_terminal(
        "secret",
        &[
            ("expect", "Passphrase: "),
            ("send", "wrong"),
            ("signal", "PIPE"),
            ("expect", "Passphrase: "),
            ("echo", "off"),
            ("send", "correct horse battery\\n"),
            ("expect", "the secret came"),
        ],
    );
    assert_eq!(end, DONE);
}

/// In the background it would turn off the echo of the shell.
fn a_process_of_the_background_asks_nothing() {
    let (_, end) = on_a_terminal(
        "secret",
        &[
            ("expect", "Passphrase: "),
            ("send", "\\x1a"),
            ("stopped", "on"),
            ("background", "-"),
            ("expect", "refused: Background"),
        ],
    );
    assert_eq!(end, DONE);
}

fn what_is_no_line_of_text_is_refused_and_the_echo_is_back() {
    let too_long = format!("{}\\n", "x".repeat(SecretText::MAX_LEN + 1));
    // Past what the kernel keeps of a line, too.
    let far_too_long = format!("{}\\n", "x".repeat(6000));
    for (typed, refused) in [
        ("\\x04", "Closed"),
        ("\\xff\\xfe\\n", "NotText"),
        (&too_long, "TooLong"),
        (&far_too_long, "TooLong"),
    ] {
        let said = format!("refused: {refused}");
        let steps = [
            ("expect", "Passphrase: "),
            ("echo", "off"),
            ("send", typed),
            ("expect", &said),
        ];
        assert_eq!(on_a_terminal("secret", &steps).1, DONE);
    }
    let longest = format!("{}\\n", "x".repeat(SecretText::MAX_LEN));
    let said = format!("another came, of {} bytes", SecretText::MAX_LEN);
    let steps = [
        ("expect", "Passphrase: "),
        ("send", &longest),
        ("expect", &said),
    ];
    assert_eq!(on_a_terminal("secret", &steps).1, DONE);
}

/// An answer is shown, and one typed before the question does not count.
fn an_answer_is_read_from_what_comes_after_the_question() {
    let steps = [
        ("expect", "soon"),
        ("send", "yes\\n"),
        ("expect", "Go on? "),
        ("send", "no\\n"),
        ("expect", "answered"),
    ];
    let (shown, end) = on_a_terminal("answer", &steps);
    assert_eq!(end, DONE);
    assert!(shown.contains("Go on? no\r\nanswered \"no\""), "{shown}");
}

/// Nor what follows a line that is refused, or that a signal cuts short, and however much it is.
fn nothing_typed_after_an_answer_is_left_to_the_shell() {
    let command = "echo typed for the shell\\n";
    let long = "x".repeat(SecretText::MAX_LEN + 1);
    for (typed, said, ends) in [
        (format!("yes\\n{command}"), "answered \"yes\"", DONE),
        (
            format!("yes\\n{}", command.repeat(600)),
            "answered \"yes\"",
            DONE,
        ),
        (format!("{long}\\n{command}"), "refused: TooLong", DONE),
        (format!("\\xff\\n{command}"), "refused: NotText", DONE),
        (format!("\\x04{command}"), "refused: Closed", DONE),
        ("ye\\x03".to_owned(), "", "killed SIGINT, echo on"),
    ] {
        let steps = [("expect", "Go on? "), ("send", &typed), ("expect", said)];
        assert_eq!(on_a_terminal("answer", &steps).1, ends, "{said}");
    }
    let paste = format!("45000,{command}");
    let steps = [
        ("expect", "Go on? "),
        ("send", "yes\\n"),
        ("repeat", &paste),
        ("expect", "answered"),
    ];
    assert_eq!(on_a_terminal("answer", &steps).1, DONE, "a long paste");
    let steps = [
        ("expect", "Go on? "),
        ("send", "ye"),
        ("sleep", "0.2"),
        ("signal", "TERM"),
    ];
    let end = on_a_terminal("answer", &steps).1;
    assert_eq!(end, "killed SIGTERM, echo on");
}

/// A terminal says nothing of a line before its end, so what comes while the prompt waits for more must be
/// dropped unseen. It can also come too late, once the command ended, on a busy host: one run in time is
/// enough.
fn a_part_of_a_line_after_the_answer_is_not_left_to_the_shell() {
    for (part, line, said) in [
        ("answer", "yes\\n", "answered"),
        ("secret", "correct horse battery\\n", "the secret came"),
    ] {
        let steps = [
            (
                "expect",
                if part == "answer" {
                    "Go on? "
                } else {
                    "Passphrase: "
                },
            ),
            ("send", line),
            ("sleep", "0.02"),
            ("send", "echo typed for the shell"),
            ("expect", said),
        ];
        let is_dropped = (0..5).any(|_| on_a_terminal(part, &steps).1 == DONE);
        assert!(is_dropped, "{part}");
    }
}

/// After SIGSTOP the shell has the terminal, and edits its own line there.
fn a_prompt_continued_in_the_background_leaves_the_terminal_alone() {
    let steps = [
        ("expect", "Passphrase: "),
        ("echo", "off"),
        ("signal", "STOP"),
        ("stopped", "off"),
        ("background", "-"),
        ("expect", "refused: Background"),
    ];
    assert_eq!(on_a_terminal("secret", &steps).1, DONE);
}

/// A file or a pipe does not stand in for the person, with a terminal at hand or without.
fn a_secret_from_a_file_or_a_pipe_is_not_taken() {
    let run = |input: Stdio| {
        let done = Command::new(std::env::current_exe().expect("this program"))
            .env(PART, "secret")
            .stdin(input)
            .output()
            .expect("run");
        String::from_utf8(done.stdout).expect("UTF-8")
    };
    let path = std::env::temp_dir().join(format!("vilicus-typed-{}", std::process::id()));
    std::fs::write(&path, format!("{TYPED}\n")).expect("written");
    let file = File::open(&path).expect("open");
    std::fs::remove_file(&path).expect("removed");
    assert_eq!(run(file.into()), "refused: NoTerminal\n");
    assert_eq!(run(Stdio::null()), "refused: NoTerminal\n");

    // The terminal is at hand here, and the input is a file all the same.
    let line = "f=$(mktemp); echo typed > $f; exec 3< $f; rm $f; exec \"$0\" <&3";
    let done = Command::new("python3")
        .arg(DRIVER)
        .args(["expect", "refused: NoTerminal", "--", "sh", "-c", line])
        .arg(std::env::current_exe().expect("this program"))
        .env(PART, "secret")
        .output()
        .expect("python3");
    assert!(done.status.success(), "{done:?}");
}
