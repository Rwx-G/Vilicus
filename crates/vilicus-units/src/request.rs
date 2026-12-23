//! What the Core may ask: one line, a verb and a unit of a closed list.
//!
//! There is one verb. Story 5.4 adds those that start and stop a unit, which take fewer units than this
//! one; an unknown verb is refused, so an older helper refuses a newer Core.

/// Longest line, its end left out.
pub(crate) const MAX_LEN: usize = 200;

/// Longest instance name of a template.
const MAX_INSTANCE_LEN: usize = 128;

/// The unit of the Gateway.
const GATEWAY: &str = "vilicus-gateway.service";

/// The templates of the AI processes and of the plugins.
const TEMPLATES: [&str; 2] = ["vilicus-ai@", "vilicus-plugin@"];

/// A question the helper answers.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Question {
    /// `cgroup <unit>`: the `ControlGroup` property of a unit that has a socket of the Core.
    ControlGroup(Unit),
}

/// The name of a unit of the closed list. It begins with `vilicus-` and holds nothing `systemctl` reads
/// as an option, a pattern or a path.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Unit {
    name: String,
    kind: &'static str,
}

impl Unit {
    fn parse(name: &str) -> Option<Self> {
        let kind = if name == GATEWAY {
            GATEWAY
        } else {
            TEMPLATES.into_iter().find(|template| {
                let instance = name
                    .strip_prefix(template)
                    .and_then(|rest| rest.strip_suffix(".service"));
                instance.is_some_and(is_instance)
            })?
        };
        Some(Self {
            name: name.to_owned(),
            kind,
        })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Which entry of the list it is, for the log.
    pub(crate) fn kind(&self) -> &'static str {
        self.kind
    }
}

fn is_instance(name: &str) -> bool {
    let is_plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    name.len() <= MAX_INSTANCE_LEN
        && name.bytes().next().is_some_and(is_plain)
        && name.bytes().all(|byte| is_plain(byte) || byte == b'-')
}

/// The question `line` asks; `None` for any other.
pub(crate) fn parse(line: &[u8]) -> Option<Question> {
    let (verb, unit) = str::from_utf8(line).ok()?.split_once(' ')?;
    match verb {
        "cgroup" => Unit::parse(unit).map(Question::ControlGroup),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(line: &str) -> Option<(String, &'static str)> {
        let Question::ControlGroup(unit) = parse(line.as_bytes())?;
        Some((unit.name, unit.kind))
    }

    #[test]
    fn a_unit_of_the_list_is_asked_about() {
        let longest = format!("vilicus-plugin@{}.service", "a".repeat(MAX_INSTANCE_LEN));
        for (unit, kind) in [
            ("vilicus-gateway.service", GATEWAY),
            ("vilicus-ai@assistant-0190-local.service", "vilicus-ai@"),
            ("vilicus-plugin@tasks.service", "vilicus-plugin@"),
            (&longest, "vilicus-plugin@"),
        ] {
            let line = format!("cgroup {unit}");
            assert!(line.len() <= MAX_LEN);
            assert_eq!(asked(&line), Some((unit.to_owned(), kind)));
        }
    }

    #[test]
    fn anything_else_is_refused() {
        let too_long = format!("vilicus-ai@{}.service", "a".repeat(MAX_INSTANCE_LEN + 1));
        for unit in [
            "",
            "ssh.service",
            "vilicus-core.service",
            "vilicus-units.socket",
            "vilicus-units@1.service",
            "vilicus-gateway.service.service",
            "vilicus-gateway.socket",
            "vilicus-gateway.service ssh.service",
            " vilicus-gateway.service",
            "vilicus-gateway.service ",
            "vilicus-gateway.service\r",
            "vilicus-gateway.service\0",
            "vilicus-plugin@.service",
            "vilicus-plugin@*.service",
            "vilicus-plugin@a?.service",
            "vilicus-plugin@[a].service",
            "vilicus-plugin@-a.service",
            "vilicus-plugin@a@b.service",
            "vilicus-plugin@a/b.service",
            "vilicus-plugin@../a.service",
            "vilicus-plugin@a.b.service",
            r"vilicus-plugin@a\x2fb.service",
            "vilicus-plugin@a%n.service",
            "vilicus-plugin@a;reboot.service",
            "vilicus-plugin@$(reboot).service",
            "vilicus-plugin@A.service",
            "vilicus-plugin@\u{e9}.service",
            "--help",
            "--host=evil",
            &too_long,
        ] {
            assert_eq!(asked(&format!("cgroup {unit}")), None, "{unit}");
        }
        for line in [
            "",
            "cgroup",
            "Cgroup vilicus-gateway.service",
            "cgroup\tvilicus-gateway.service",
            "start vilicus-plugin@a.service",
            "stop vilicus-ai@a.service",
        ] {
            assert_eq!(asked(line), None, "{line}");
        }
        assert_eq!(parse(b"cgroup vilicus-plugin@\xff.service"), None);
    }
}
