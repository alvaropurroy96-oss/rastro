use regex::Regex;
use serde::{Deserialize, Deserializer, de::Error};
use std::{net::Ipv4Addr, sync::LazyLock};

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum GroupBy {
    #[default]
    Ip,
    User,
    Host,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    #[default]
    Line,
    Sudo,
    Inotifywait,
}

#[derive(Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Subject {
    Ip(Ipv4Addr),
    User { name: String, host: Option<String> },
    Host(String),
}

pub struct Message<'a> {
    pub source: Source,
    pub host: &'a str,
    pub body: &'a str,
}

// Solo se reconoce la etiqueta del emisor en la cabecera, nunca en los argumentos.
pub fn syslog(line: &str) -> Option<Message<'_>> {
    static HEADER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"^\s*(?:[A-Za-z]{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\d[Tt]\S+)",
            r"\s+(?P<host>[A-Za-z0-9_.-]{1,253})\s+(?P<tag>sudo|sudoedit|inotifywait)",
            r"(?:\[\d+\])?:\s*(?P<body>.*)$"
        ))
        .expect("cabecera syslog")
    });
    let fields = HEADER.captures(line)?;
    let source = match &fields["tag"] {
        "sudo" | "sudoedit" => Source::Sudo,
        "inotifywait" => Source::Inotifywait,
        _ => return None,
    };
    Some(Message {
        source,
        host: fields.name("host")?.as_str(),
        body: fields.name("body")?.as_str(),
    })
}

#[derive(Debug)]
pub struct Pattern(Regex);

impl<'de> Deserialize<'de> for Pattern {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let pattern = String::deserialize(deserializer)?;
        Regex::new(&pattern).map(Self).map_err(D::Error::custom)
    }
}

fn identifier(value: &str) -> Option<String> {
    (!value.is_empty()
        && value.len() <= 253
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-@$".contains(&b)))
    .then(|| value.to_owned())
}

impl Pattern {
    pub fn supports(&self, group: GroupBy, source: Source) -> bool {
        let name = match group {
            GroupBy::Ip => "ip",
            GroupBy::User => "user",
            GroupBy::Host if source != Source::Line => return true,
            GroupBy::Host => "host",
        };
        self.0.capture_names().flatten().any(|n| n == name)
    }

    pub fn extract(&self, text: &str, group: GroupBy, host: Option<&str>) -> Option<Subject> {
        let captures = self.0.captures(text)?;
        let field = |name| captures.name(name).map(|m| m.as_str());
        match group {
            GroupBy::Ip => Some(Subject::Ip(field("ip")?.parse().ok()?)),
            GroupBy::User => Some(Subject::User {
                name: identifier(field("user")?)?,
                host: host.map(str::to_owned),
            }),
            GroupBy::Host => Some(Subject::Host(identifier(host.or_else(|| field("host"))?)?)),
        }
    }
}
