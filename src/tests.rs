use crate::{config::parse_rules, engine::analyze};
use std::{io::ErrorKind, num::NonZeroUsize};

const SSH: &str = include_str!("../rules.toml");
const CUSTOM: &str = include_str!("../tests/custom.toml");

#[test]
fn aggregates_the_whole_file_by_ip() {
    let rules = parse_rules(SSH, None).unwrap();
    let log = "Failed password for root from 192.0.2.1 port 22 ssh2\r\n".repeat(48)
        + &"Failed password for invalid user demo from 192.0.2.2\n".repeat(4);
    let alerts = analyze(log.as_bytes(), &rules).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].count, 48);
    assert_eq!(alerts[0].ip.octets(), [192, 0, 2, 1]);
}

#[test]
fn ignores_non_ipv4_tokens_and_unrelated_lines() {
    let rules = parse_rules(SSH, NonZeroUsize::new(1)).unwrap();
    for token in [
        "256.0.0.1",
        "192.0.2.1xyz",
        "192.0.2.1;id",
        "::1",
        "localhost",
        "",
    ] {
        let log = format!("Failed password for invalid user x from {token} port 22 ssh2\n");
        assert!(analyze(log.as_bytes(), &rules).unwrap().is_empty());
    }
    assert!(analyze(&b"unrelated\n"[..], &rules).unwrap().is_empty());
    assert!(analyze(&b""[..], &rules).unwrap().is_empty());
}

#[test]
fn rules_have_independent_counters_and_can_be_disabled() {
    let log = b"Failed password for root from 192.0.2.1\nAccepted password for root from 192.0.2.1";
    let source = format!("{SSH}\n{CUSTOM}");
    let rules = parse_rules(&source, NonZeroUsize::new(2)).unwrap();
    assert!(analyze(&log[..], &rules).unwrap().is_empty());
    let rules = parse_rules(&source, None).unwrap();
    let alerts = analyze(&log[..], &rules).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule.id, "custom");
    let disabled = CUSTOM.replace("enabled = true", "enabled = false");
    let rules = parse_rules(&format!("{SSH}\n{disabled}"), None).unwrap();
    assert!(analyze(&log[..], &rules).unwrap().is_empty());
    assert!(parse_rules(&disabled, None).unwrap().is_empty());
}

#[test]
fn rejects_ambiguous_or_unsafe_configuration() {
    for invalid in [
        format!("{CUSTOM}\n{CUSTOM}"),
        CUSTOM.replace("threshold = 1", "threshold = 0"),
        CUSTOM.replace("(?P<ip>", "(?P<host>"),
        CUSTOM.replace("(?P<ip>", "["),
        CUSTOM.replace("block_ip", "arbitrary_command"),
        CUSTOM.replace("medium", "unknown"),
        CUSTOM.replace("custom", ""),
        CUSTOM.replace("Acceso de prueba", r"línea\nfalsa"),
        format!("{CUSTOM}\nwindow_seconds = 60"),
    ] {
        assert!(parse_rules(&invalid, None).is_err(), "{invalid}");
    }
}

#[test]
fn invalid_input_does_not_produce_partial_alerts() {
    let rules = parse_rules(SSH, NonZeroUsize::new(1)).unwrap();
    let log = b"Failed password for root from 192.0.2.2\n\xff";
    assert_eq!(
        analyze(&log[..], &rules).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
}
