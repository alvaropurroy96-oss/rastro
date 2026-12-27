use crate::{config::parse_rules, engine::analyze};
use std::{io::ErrorKind, num::NonZeroUsize};

const SSH: &str = include_str!("../tests/ssh.toml");
const CUSTOM: &str = include_str!("../tests/custom.toml");

#[test]
fn aggregates_the_whole_file_by_ip() {
    let rules = parse_rules(&SSH.replace("window_seconds = 60", ""), None).unwrap();
    let log = "Failed password for root from 192.0.2.1 port 22 ssh2\r\n".repeat(48)
        + &"Failed password for invalid user demo from 192.0.2.2 port 22 ssh2\n".repeat(4);
    let alerts = analyze(log.as_bytes(), &rules).unwrap().alerts;
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].count, 48);
    assert_eq!(
        alerts[0].subject,
        crate::parser::Subject::Ip([192, 0, 2, 1].into())
    );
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
        let log = format!(
            "Jan 10 00:00:00 Failed password for invalid user x from {token} port 22 ssh2\n"
        );
        assert!(analyze(log.as_bytes(), &rules).unwrap().alerts.is_empty());
    }
    assert!(
        analyze(&b"unrelated\n"[..], &rules)
            .unwrap()
            .alerts
            .is_empty()
    );
    assert!(analyze(&b""[..], &rules).unwrap().alerts.is_empty());
}

#[test]
fn rules_have_independent_counters_and_can_be_disabled() {
    let log = b"Jan 10 00:00:00 Failed password for root from 192.0.2.1 port 22 ssh2\nAccepted password for root from 192.0.2.1";
    let source = format!("{SSH}\n{CUSTOM}");
    let rules = parse_rules(&source, NonZeroUsize::new(2)).unwrap();
    assert!(analyze(&log[..], &rules).unwrap().alerts.is_empty());
    let rules = parse_rules(&source, None).unwrap();
    let alerts = analyze(&log[..], &rules).unwrap().alerts;
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule.id, "custom");
    let disabled = CUSTOM.replace("enabled = true", "enabled = false");
    let rules = parse_rules(&format!("{SSH}\n{disabled}"), None).unwrap();
    assert!(analyze(&log[..], &rules).unwrap().alerts.is_empty());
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
        format!("{CUSTOM}\nwindow_seconds = 0"),
        format!("{CUSTOM}\nwindow_seconds = -5"),
        format!("{CUSTOM}\nwindow_seconds = 0.5"),
        format!("{CUSTOM}\nwindow_second = 60"),
    ] {
        assert!(parse_rules(&invalid, None).is_err(), "{invalid}");
    }
}

fn assert_ssh_alert(log: &[u8], ip: [u8; 4], count: usize) {
    let rules = parse_rules(include_str!("../rules.toml"), None).unwrap();
    let scan = analyze(log, &rules).unwrap();
    assert_eq!(scan.skipped_lines, 0);
    assert_eq!(scan.alerts.len(), 1);
    let alert = &scan.alerts[0];
    assert_eq!(alert.rule.id, "ssh_bruteforce");
    assert_eq!(alert.subject, crate::parser::Subject::Ip(ip.into()));
    assert_eq!(alert.count, count);
}

#[test]
fn ssh_uses_the_real_ip_after_a_spoofed_username() {
    let log = "Mar  6 06:31:33 demo sshd[1]: Failed password for invalid user x from 10.0.0.1 from 203.0.113.5 port 42000 ssh2\n".repeat(5);
    assert_ssh_alert(log.as_bytes(), [203, 0, 113, 5], 5);
}

#[test]
fn ssh_accepts_spaces_in_the_username() {
    let log =
        "Mar  6 06:31:33 demo sshd[1]: Failed password for a b from 192.0.2.17 port 42000 ssh2\r\n"
            .repeat(5);
    assert_ssh_alert(log.as_bytes(), [192, 0, 2, 17], 5);
}

#[test]
fn ssh_keeps_events_before_and_after_invalid_utf8() {
    let valid =
        b"Mar  6 06:31:33 demo sshd[1]: Failed password for root from 192.0.2.17 port 42000 ssh2";
    let mut log = Vec::new();
    for _ in 0..2 {
        log.extend_from_slice(valid);
        log.extend_from_slice(b"\r\n");
    }
    log.extend_from_slice(b"\xff\xfe\n");
    for _ in 0..3 {
        log.extend_from_slice(valid);
        log.push(b'\n');
    }
    // La última línea no tiene salto final y contiene bytes inválidos en el usuario.
    log.extend_from_slice(
        b"Mar  6 06:31:34 demo sshd[2]: Failed password for x\xff from 192.0.2.17 port 42001 ssh2",
    );
    assert_ssh_alert(&log, [192, 0, 2, 17], 6);
}

fn failed(stamp: &str, host: u8) -> String {
    format!("{stamp} demo sshd[1]: Failed password for root from 192.0.2.{host} port 22 ssh2\n")
}

fn peak(stamps: &[&str], threshold: usize) -> Option<usize> {
    let rules = parse_rules(SSH, NonZeroUsize::new(threshold)).unwrap();
    let log: String = stamps.iter().map(|stamp| failed(stamp, 1)).collect();
    let scan = analyze(log.as_bytes(), &rules).unwrap();
    assert_eq!(scan.skipped_lines, 0);
    assert!(scan.alerts.len() <= 1);
    scan.alerts.first().map(|a| a.count)
}

#[test]
fn exactly_sixty_seconds_expires_the_oldest_event() {
    let mut stamps = ["Mar  6 06:31:00"; 5];
    stamps[4] = "Mar  6 06:31:59";
    assert_eq!(peak(&stamps, 5), Some(5));
    for end in ["Mar  6 06:32:00", "Mar  6 06:32:01"] {
        stamps[4] = end;
        assert_eq!(peak(&stamps, 5), None);
    }
}

#[test]
fn window_slides_across_minutes_and_preserves_the_peak() {
    let stamps = [
        "Jan 10 09:00:00",
        "Jan 10 09:00:57",
        "Jan 10 09:00:59",
        "Jan 10 09:01:00",
        "Jan 10 09:01:01",
        "Jan 10 09:01:02",
        "Jan 10 09:01:03",
        "Jan 10 12:00:00",
    ];
    assert_eq!(peak(&stamps, 5), Some(6));
}

#[test]
fn independent_windows_per_ip_and_rule() {
    let short = SSH
        .replace("ssh_bruteforce", "short")
        .replace("window_seconds = 60", "window_seconds = 10");
    let rules = parse_rules(&format!("{short}\n{SSH}"), None).unwrap();
    let log = failed("Jan  5 09:00:00", 1).repeat(3)
        + &failed("Jan  5 09:00:01", 2).repeat(4)
        + &failed("Jan  5 09:00:20", 1).repeat(2);
    let scan = analyze(log.as_bytes(), &rules).unwrap();
    assert_eq!(scan.alerts.len(), 1);
    assert_eq!(scan.alerts[0].rule.id, "ssh_bruteforce");
    assert_eq!(
        scan.alerts[0].subject,
        crate::parser::Subject::Ip([192, 0, 2, 1].into())
    );
    assert_eq!(scan.alerts[0].count, 5);
}

#[test]
fn syslog_survives_midnight_year_rollover_and_february() {
    for pair in [
        ["Dec 31 23:59:59", "Jan  1 00:00:01"],
        ["Feb 28 23:59:59", "Mar  1 00:00:01"],
        ["Feb 29 23:59:59", "Mar  1 00:00:01"],
        ["Jun 30 23:59:59", "Jul  1 00:00:01"],
    ] {
        assert_eq!(peak(&pair, 2), Some(2));
    }
    assert_eq!(peak(&["Mar  6 06:00:00", "Mar  7 06:00:00"], 2), None);
}

#[test]
fn rfc3339_respects_time_zones_and_fractional_seconds() {
    let first = "2026-12-26T09:00:00.500+01:00";
    assert_eq!(peak(&[first, "2026-12-26T08:01:00.499Z"], 2), Some(2));
    assert_eq!(peak(&[first, "2026-12-26T08:01:00.500Z"], 2), None);
}

#[test]
fn missing_dates_skip_only_temporal_rules_once_per_line() {
    let other = SSH.replace("ssh_bruteforce", "other");
    let old = SSH
        .replace("ssh_bruteforce", "legacy")
        .replace("window_seconds = 60", "");
    let rules = parse_rules(&format!("{SSH}\n{other}\n{old}"), NonZeroUsize::new(1)).unwrap();
    let log = failed("", 1) + &failed("Feb 31 99:01:00", 1) + "unrelated\n";
    let scan = analyze(log.as_bytes(), &rules).unwrap();
    assert_eq!(scan.skipped_lines, 2);
    assert_eq!(scan.alerts.len(), 1);
    assert_eq!(scan.alerts[0].rule.id, "legacy");
    assert_eq!(scan.alerts[0].count, 2);
}

#[test]
fn incompatible_or_reversed_dates_report_the_line() {
    let rules = parse_rules(SSH, None).unwrap();
    for stamp in ["Mar  6 06:30:00", "2026-03-06T06:30:00Z"] {
        let log = failed("Mar  6 06:31:00", 1) + &failed(stamp, 1);
        let error = analyze(log.as_bytes(), &rules).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert!(error.to_string().contains("línea 2"));
    }
}

#[test]
fn rolling_counts_match_a_direct_count_for_several_window_sizes() {
    let seconds = [
        0, 1, 1, 2, 5, 5, 5, 29, 30, 59, 60, 61, 69, 70, 70, 90, 179, 180, 180,
    ];
    let log: String = seconds
        .iter()
        .map(|s| failed(&format!("Jan 10 09:{:02}:{:02}", s / 60, s % 60), 1))
        .collect();
    for window in [1, 2, 10, 30, 60, 90, 180, 181] {
        let source = SSH.replace("window_seconds = 60", &format!("window_seconds = {window}"));
        let rules = parse_rules(&source, NonZeroUsize::new(1)).unwrap();
        let scan = analyze(log.as_bytes(), &rules).unwrap();
        let expected = seconds
            .iter()
            .map(|&end| {
                seconds
                    .iter()
                    .filter(|&&t| t <= end && end - t < window)
                    .count()
            })
            .max()
            .unwrap();
        assert_eq!(scan.alerts[0].count, expected, "ventana de {window} s");
    }
}
