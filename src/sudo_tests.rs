use crate::{config::parse_rules, engine::analyze, parser::Subject, response::simulate};
use std::io::Cursor;

const DEFAULTS: &str = include_str!("../rules.toml");

fn events(log: &str) -> Vec<(String, Subject, usize)> {
    let rules = parse_rules(DEFAULTS, None).unwrap();
    let scan = analyze(log.as_bytes(), &rules).unwrap();
    assert_eq!(scan.skipped_lines, 0);
    scan.alerts
        .into_iter()
        .map(|alert| (alert.rule.id.clone(), alert.subject, alert.count))
        .collect()
}

fn failure(time: &str, host: &str, user: &str) -> String {
    format!(
        "Mar  6 {time} {host} sudo[8]: pam_unix(sudo:auth): authentication failure; logname= uid=1000 ruser={user} rhost=  user=root\n"
    )
}

#[test]
fn user_windows_are_scoped_to_each_host() {
    let log = failure("09:00:00", "lab-a", "ana").repeat(2)
        + &failure("09:00:04", "lab-b", "ana")
        + &failure("09:00:05", "lab-a", "bob");
    assert!(events(&log).is_empty());
    let later = failure("09:01:00", "lab-a", "ana");
    assert!(events(&format!("{log}{later}")).is_empty());
    let third = failure("09:00:59", "lab-a", "ana");
    assert_eq!(
        events(&format!("{log}{third}")),
        vec![(
            "sudo_auth_failures".into(),
            Subject::User {
                name: "ana".into(),
                host: Some("lab-a".into())
            },
            3
        )]
    );
}

#[test]
fn pam_falls_back_to_user_and_summary_does_not_inflate_pam() {
    let line = "2026-12-27T09:30:00Z srv sudo: pam_unix(sudo:auth): authentication failure; ruser= rhost= user=demo\n";
    let summary = "2026-12-27T09:30:04Z srv sudo: demo : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash\n";
    let alerts = events(&(line.repeat(2) + summary));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].0, "sudo_password_summary");
    assert_eq!(alerts[0].2, 1);
    assert_eq!(events(&line.repeat(3))[0].0, "sudo_auth_failures");
    assert!(events(&summary.replace("3 incorrect", "2 incorrect")).is_empty());
}

#[test]
fn denied_requests_are_not_authorized_commands() {
    for reason in [
        "user NOT in sudoers",
        "command not allowed",
        "user NOT authorized on host",
    ] {
        let log = format!(
            "Mar  6 06:30:00 node sudo:  demo : {reason} ; TTY=pts/2 ; PWD=/ ; USER=root ; COMMAND=/bin/bash"
        );
        let alerts = events(&log);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].0, "sudo_denied");
    }
}

fn command(cmd: &str) -> String {
    format!("Mar  6 06:30:00 node sudo: admin : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND={cmd}\n")
}

#[test]
fn ordinary_commands_and_quoted_log_messages_are_ignored() {
    let log = command("/bin/cat /etc/sudoers")
        + &command("/usr/sbin/visudo -c")
        + &command("/usr/bin/systemctl status nginx")
        + &command("/bin/echo /usr/bin/passwd")
        + &command("/usr/bin/passwd-backup")
        + &command("/usr/bin/vim /etc/sudoers.example")
        + &command("/usr/bin/echo Failed password for root from 192.0.2.5").repeat(6)
        + &command("/bin/bash").replace("USER=root", "USER=demo")
        + "Mar  6 06:31:00 node app: sudo: demo : user NOT in sudoers ; TTY=pts/3\n";
    assert!(events(&log).is_empty());
}

#[test]
fn sensitive_command_and_edit_are_independent_of_observed_file_changes() {
    let log = command("/usr/sbin/usermod -aG admins demo")
        + &command("/usr/sbin/visudo")
        + &command("sudoedit /etc/sudoers.d/team");
    let alerts = events(&log);
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[0].0, "sudo_sensitive_command");
    assert_eq!(alerts[1].0, "sudoers_edit");
    assert_eq!(alerts[1].2, 2);
}

#[test]
fn file_events_are_grouped_by_host_and_ignore_reads_and_unrelated_files() {
    let log = "Mar  6 07:00:01 a inotifywait: /etc/ MODIFY sudoers
Mar  6 07:00:02 a inotifywait: /etc/sudoers.d/ MOVED_TO admins
Mar  6 07:00:03 b inotifywait: /etc/ DELETE sudoers
Mar  6 07:00:04 b inotifywait: /etc/ ACCESS sudoers
Mar  6 07:00:05 b inotifywait: /etc/ MODIFY sudoers.bak
Mar  6 07:00:06 b inotifywait: /etc/ MODIFY hosts";
    let alerts = events(log);
    assert_eq!(alerts.len(), 2);
    assert_eq!(
        alerts[0],
        ("sudoers_change".into(), Subject::Host("a".into()), 2)
    );
    assert_eq!(alerts[1].2, 1);
}

#[test]
fn opening_root_sessions_is_informational_and_consumes_no_input() {
    let log = "Mar  6 07:00:01 host sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ana(uid=1000)
Mar  6 07:00:02 host sudo: pam_unix(sudo:session): session closed for user root
Mar  6 07:00:03 host sudo: pam_unix(sudo:session): session opened for user root by (uid=0)
Mar  6 07:00:04 host sudo: pam_unix(sudo:session): session opened for user rootless";
    let rules = parse_rules(DEFAULTS, None).unwrap();
    let scan = analyze(log.as_bytes(), &rules).unwrap();
    assert_eq!(scan.alerts.len(), 1);
    assert_eq!(scan.alerts[0].count, 2);
    let mut input = Cursor::new(b"s\n");
    let mut out = Vec::new();
    simulate(&scan.alerts[0], &mut input, &mut out).unwrap();
    assert_eq!(input.position(), 0);
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("[i] INFO"));
    assert!(!out.contains("[s/N]"));
    assert!(!out.contains("Sugerencia"));
}

#[test]
fn custom_rules_require_compatible_captures_and_actions() {
    let rule = r#"[[rules]]
id = "actor"
name = "Actividad local"
enabled = true
severity = "high"
group_by = "user"
pattern = 'actor=(?P<user>\S+)'
threshold = 1
action = "report"
"#;
    for bad in [
        rule.replace("report", "block_ip"),
        rule.replace("<user>", "<ip>"),
        rule.replace("high", "info")
            .replace("report", "review_sudo"),
        rule.replace("group_by = \"user\"", "group_by = \"host\""),
    ] {
        assert!(parse_rules(&bad, None).is_err());
    }
    let rules = parse_rules(rule, None).unwrap();
    let log = b"actor=demo\nactor=demo;id\nactor=bad\x1b[31m\n";
    let scan = analyze(&log[..], &rules).unwrap();
    assert_eq!(scan.alerts.len(), 1);
    assert_eq!(
        scan.alerts[0].subject,
        Subject::User {
            name: "demo".into(),
            host: None
        }
    );
}
