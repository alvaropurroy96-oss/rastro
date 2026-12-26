use crate::parser::IpPattern;
use serde::Deserialize;
use std::{
    collections::HashSet,
    num::{NonZeroU32, NonZeroUsize},
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    rules: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub name: String,
    enabled: bool,
    pub severity: Severity,
    pub pattern: IpPattern,
    pub threshold: NonZeroUsize,
    pub window_seconds: Option<NonZeroU32>,
    pub action: Action,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    BlockIp,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

pub fn parse_rules(source: &str, threshold: Option<NonZeroUsize>) -> Result<Vec<Rule>, String> {
    let Config { mut rules } = toml::from_str(source).map_err(|e| format!("TOML inválido: {e}"))?;
    let mut ids = HashSet::new();
    for rule in &mut rules {
        if rule.id.is_empty()
            || !rule
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(
                "el id debe contener solo letras ASCII, números, guiones o guiones bajos".into(),
            );
        }
        if !ids.insert(&rule.id) {
            return Err(format!("id de regla duplicado: {}", rule.id));
        }
        if rule.name.trim().is_empty() || rule.name.chars().any(char::is_control) {
            return Err(format!("nombre de regla inválido: {}", rule.id));
        }
        if let Some(value) = threshold {
            rule.threshold = value;
        }
    }
    rules.retain(|rule| rule.enabled);
    Ok(rules)
}
