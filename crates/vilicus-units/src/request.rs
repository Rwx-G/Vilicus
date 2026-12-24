//! What the Core may ask, and what the egress proxy and the audit writer may: one line, a verb and a unit of a closed list.
//!
//! Every line of this grammar is a thing a compromised Core can have root do, so a change to it is a
//! security change (D166). There are three verbs. `cgroup` reads, for any unit that has a socket of the
//! Core. `start` and `stop` act, and take the instances of the two templates only: the type of what they
//! name is another one, [`Instance`], and no other unit can be made into it. An unknown verb is refused, so
//! an older helper refuses a newer Core.
//!
//! The egress proxy and the audit writer have one question, each on a socket of its own: the cgroup of the Core
//! ([`parse_about_core`]).

/// Longest line, its end left out.
pub(crate) const MAX_LEN: usize = 200;

/// Longest instance name of a template. Each instance runs under a user named after it, and systemd starts
/// no unit whose user name has more than 31 characters.
pub(crate) const MAX_INSTANCE_LEN: usize = 28;

/// The unit of the Core, which the egress proxy and the audit writer ask about.
const CORE: &str = "vilicus-core.service";

/// The unit of the Gateway.
const GATEWAY: &str = "vilicus-gateway.service";

/// The templates of the AI processes and of the plugins.
const TEMPLATES: [&str; 2] = ["vilicus-ai@", "vilicus-plugin@"];

/// A question the helper answers.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Question {
    /// `cgroup <unit>`: the cgroup of a unit that has a socket of the Core, and whether the unit is up.
    ControlGroup(Unit),
    /// `start <instance>` and `stop <instance>`.
    Change(Change, Instance),
}

/// What is done to an instance of a template.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    Start,
    Stop,
}

impl Change {
    /// The verb, of the Core as of `systemctl`.
    pub(crate) fn verb(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
        }
    }
}

/// The name of a unit of the closed lists: the Gateway or an instance for the Core, the Core for the others.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unit {
    Core,
    Gateway,
    Instance(Instance),
}

/// The name of an instance of one of [`TEMPLATES`]. It begins with `vilicus-` and holds nothing
/// `systemctl` reads as an option, a pattern, an escape or a path.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Instance {
    name: String,
    template: &'static str,
}

impl Unit {
    fn parse(name: &str) -> Option<Self> {
        if name == GATEWAY {
            return Some(Self::Gateway);
        }
        Instance::parse(name).map(Self::Instance)
    }

    pub(crate) fn name(&self) -> &str {
        match self {
            Self::Core => CORE,
            Self::Gateway => GATEWAY,
            Self::Instance(instance) => instance.name(),
        }
    }

    /// Which entry of the list it is, for the log.
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::Core => CORE,
            Self::Gateway => GATEWAY,
            Self::Instance(instance) => instance.template(),
        }
    }
}

impl Instance {
    fn parse(name: &str) -> Option<Self> {
        let template = TEMPLATES.into_iter().find(|template| {
            let instance = name
                .strip_prefix(template)
                .and_then(|rest| rest.strip_suffix(".service"));
            instance.is_some_and(is_instance)
        })?;
        Some(Self {
            name: name.to_owned(),
            template,
        })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Its template, for the log.
    pub(crate) fn template(&self) -> &'static str {
        self.template
    }
}

fn is_instance(name: &str) -> bool {
    let is_plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    name.len() <= MAX_INSTANCE_LEN
        && name.bytes().next().is_some_and(is_plain)
        && name.bytes().all(|byte| is_plain(byte) || byte == b'-')
}

/// The one question of the egress proxy and of the audit writer, `cgroup vilicus-core.service`; `None` for any other line.
pub(crate) fn parse_about_core(line: &[u8]) -> Option<Question> {
    let (verb, unit) = str::from_utf8(line).ok()?.split_once(' ')?;
    (verb == "cgroup" && unit == CORE).then_some(Question::ControlGroup(Unit::Core))
}

/// The question `line` of the Core asks; `None` for any other.
pub(crate) fn parse(line: &[u8]) -> Option<Question> {
    let (verb, unit) = str::from_utf8(line).ok()?.split_once(' ')?;
    match verb {
        "cgroup" => Unit::parse(unit).map(Question::ControlGroup),
        "start" => Instance::parse(unit).map(|one| Question::Change(Change::Start, one)),
        "stop" => Instance::parse(unit).map(|one| Question::Change(Change::Stop, one)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The verb, the unit and its kind.
    fn asked(line: &str) -> Option<(&'static str, String, &'static str)> {
        Some(match parse(line.as_bytes())? {
            Question::ControlGroup(unit) => ("cgroup", unit.name().to_owned(), unit.kind()),
            Question::Change(change, one) => (change.verb(), one.name, one.template),
        })
    }

    const VERBS: [&str; 3] = ["cgroup", "start", "stop"];

    #[test]
    fn a_unit_of_the_list_is_asked_about() {
        let line = format!("cgroup {GATEWAY}");
        let gateway = Some(("cgroup", GATEWAY.to_owned(), GATEWAY));
        assert_eq!(asked(&line), gateway);
    }

    /// The proxy reaches the network, so it is the likeliest to be taken over: it starts and stops nothing. Nor
    /// does the audit writer, which has the same question.
    #[test]
    fn the_egress_proxy_and_the_audit_writer_ask_for_the_cgroup_of_the_core_and_nothing_else() {
        let question = Some(Question::ControlGroup(Unit::Core));
        assert_eq!(parse_about_core(b"cgroup vilicus-core.service"), question);
        assert_eq!(Unit::Core.name(), CORE);
        let units = [CORE, GATEWAY, "vilicus-plugin@a.service", "ssh.service", ""];
        for unit in units {
            for verb in ["cgroup", "start", "stop", "restart", "Cgroup", ""] {
                let line = format!("{verb} {unit}");
                if line != "cgroup vilicus-core.service" {
                    assert_eq!(parse_about_core(line.as_bytes()), None, "{line}");
                }
            }
        }
        for line in [
            "cgroup vilicus-core.service ",
            " cgroup vilicus-core.service",
            "cgroup  vilicus-core.service",
            "cgroup vilicus-core.service\0",
            "cgroup vilicus-core.service vilicus-gateway.service",
            "cgroup",
        ] {
            assert_eq!(parse_about_core(line.as_bytes()), None, "{line}");
        }
    }

    #[test]
    fn an_instance_of_a_template_is_asked_about_started_and_stopped() {
        for template in TEMPLATES {
            let longest = "a".repeat(MAX_INSTANCE_LEN);
            for instance in ["tasks", "assistant-0190-local", "0", &longest] {
                for verb in VERBS {
                    let unit = format!("{template}{instance}.service");
                    let line = format!("{verb} {unit}");
                    assert!(line.len() <= MAX_LEN);
                    assert_eq!(asked(&line), Some((verb, unit, template)));
                }
            }
        }
    }

    /// Each instance runs under a user named after it. The names are those of the shipped templates.
    #[test]
    fn the_longest_instance_name_still_makes_a_user_name() {
        const LONGEST_USER_NAME: usize = 31;
        let units = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/systemd");
        for template in TEMPLATES {
            let file = std::fs::read_to_string(format!("{units}/{template}.service"));
            let file = file.expect("read");
            let user = file.lines().find_map(|line| line.strip_prefix("User="));
            let prefix = user.and_then(|user| user.strip_suffix("%i"));
            let prefix = prefix.expect("a user for each instance");
            assert_eq!(prefix.len() + MAX_INSTANCE_LEN, LONGEST_USER_NAME);
        }
    }

    /// The Gateway and every other unit: a compromised Core stops and starts none of them.
    #[test]
    fn no_unit_but_an_instance_is_started_or_stopped() {
        for unit in [
            GATEWAY,
            "vilicus-core.service",
            "vilicus-audit.service",
            "vilicus-egress.service",
            "vilicus-clock-wait.service",
            "vilicus-units.socket",
            "vilicus-units@1.service",
            "ssh.service",
            "poweroff.target",
        ] {
            for verb in ["start", "stop"] {
                assert_eq!(asked(&format!("{verb} {unit}")), None, "{verb} {unit}");
            }
        }
    }

    #[test]
    fn anything_else_is_refused_whatever_the_verb() {
        let too_long = format!("vilicus-ai@{}.service", "a".repeat(MAX_INSTANCE_LEN + 1));
        for unit in [
            "",
            "ssh.service",
            "vilicus-core.service",
            "vilicus-units.socket",
            "vilicus-units@1.service",
            "vilicus-gateway",
            "vilicus-gateway.service.service",
            "vilicus-gateway.socket",
            "vilicus-gateway.service ssh.service",
            " vilicus-gateway.service",
            "vilicus-gateway.service ",
            "vilicus-gateway.service\r",
            "vilicus-gateway.service\0",
            // The bare template, and other kinds of unit under its name.
            "vilicus-plugin@.service",
            "vilicus-plugin@",
            "vilicus-plugin@a",
            "vilicus-plugin@a.socket",
            "vilicus-plugin@a.service.d",
            "vilicus-plugin.service",
            "vilicus-plugin-a.service",
            r"system-vilicus\x2dplugin.slice",
            // Another unit beside it.
            "vilicus-plugin@a.service ssh.service",
            "vilicus-plugin@a.service\tssh.service",
            "vilicus-plugin@a.service,ssh.service",
            " vilicus-plugin@a.service",
            "vilicus-plugin@a.service ",
            "vilicus-plugin@a.service\r",
            // Patterns, escapes, specifiers, paths and other cases.
            "vilicus-plugin@*.service",
            "vilicus-plugin@a?.service",
            "vilicus-plugin@[a].service",
            "vilicus-*",
            "vilicus-plugin@-a.service",
            "vilicus-plugin@a@b.service",
            "vilicus-plugin@a/b.service",
            "vilicus-plugin@../a.service",
            "/usr/lib/systemd/system/vilicus-plugin@a.service",
            "vilicus-plugin@a.b.service",
            "vilicus-plugin@a_b.service",
            r"vilicus-plugin@a\x2fb.service",
            r"vilicus\x2dplugin@a.service",
            "vilicus-plugin@a%n.service",
            "vilicus-plugin@a;reboot.service",
            "vilicus-plugin@$(reboot).service",
            "vilicus-plugin@A.service",
            "Vilicus-plugin@a.service",
            "vilicus-plugin@a.SERVICE",
            "vilicus-plugin@\u{e9}.service",
            // Options.
            "--help",
            "--host=evil",
            "--root=/tmp vilicus-plugin@a.service",
            "-- vilicus-plugin@a.service",
            &too_long,
        ] {
            for verb in VERBS {
                assert_eq!(asked(&format!("{verb} {unit}")), None, "{verb} {unit}");
            }
        }
    }

    #[test]
    fn a_line_with_another_verb_is_refused() {
        let unit = "vilicus-plugin@a.service";
        for line in ["", "cgroup", "start", "stop", unit] {
            assert_eq!(asked(line), None, "{line}");
        }
        for verb in [
            "",
            "Cgroup",
            "START",
            " start",
            "start\t",
            "start ",
            "--now",
            "restart",
            "reload",
            "kill",
            "enable",
            "disable",
            "mask",
            "edit",
            "link",
            "isolate",
            "try-restart",
            "startstop",
        ] {
            assert_eq!(asked(&format!("{verb} {unit}")), None, "{verb}");
        }
        for verb in VERBS {
            assert_eq!(asked(&format!("{verb}\t{unit}")), None, "{verb}");
            let mut line = format!("{verb} vilicus-plugin@").into_bytes();
            line.extend(b"\xff.service");
            assert_eq!(parse(&line), None);
        }
    }
}
