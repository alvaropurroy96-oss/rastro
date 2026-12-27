use std::{
    io::Write,
    process::{Command, Output, Stdio},
};

fn run(args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rastro"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn success(args: &[&str], input: &str) -> String {
    let output = run(args, input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn default_rule_alerts_at_five_and_only_simulates() {
    let out = success(&["--file", "examples/auth.txt"], "S\n");
    assert_eq!(out.matches("[!] ALERTA").count(), 1);
    assert!(out.contains("Intentos  : 5 (umbral: 5)"));
    assert!(out.contains("Ventana   : 60 s"));
    assert!(out.contains("[s/N]"));
    assert!(out.contains("[SIMULACIÓN] Ejecutando: sudo iptables -A INPUT -s 192.0.2.17 -j DROP"));
    assert!(!out.contains("192.0.2.19"));
}

#[test]
fn override_raises_threshold_without_prompting() {
    let out = success(&["-f", "examples/auth.txt", "--umbral", "6"], "");
    assert!(out.contains("[OK]"));
    assert!(!out.contains("[s/N]"));
}

#[test]
fn two_ips_get_separate_confirmations() {
    let out = success(&["-f", "examples/auth.txt", "-u", "1"], "\ns\n");
    assert_eq!(out.matches("[s/N]").count(), 2);
    assert_eq!(out.matches("[SIMULACIÓN]").count(), 1);
    assert!(out.contains("Acción omitida"));
    assert!(out.contains("[SIMULACIÓN] Ejecutando: sudo iptables -A INPUT -s 192.0.2.19 -j DROP"));
    assert!(!out.contains("192.0.2.18"));
}

#[test]
fn eof_and_non_affirmative_answers_skip_response() {
    for answer in ["", "n\n", "sí\n"] {
        let out = success(&["-f", "examples/auth.txt"], answer);
        assert!(out.contains("Acción omitida"));
        assert!(!out.contains("[SIMULACIÓN]"));
    }
}

#[test]
fn custom_rules_file_changes_matching_and_threshold() {
    let out = success(
        &["-f", "examples/auth.txt", "--rules", "tests/custom.toml"],
        "",
    );
    assert!(out.contains("ALERTA MEDIA: Acceso de prueba"));
    assert!(out.contains("192.0.2.18"));
    assert!(!out.contains("192.0.2.17"));
}

#[test]
fn errors_do_not_report_a_clean_scan() {
    for args in [
        &["-f", "examples/auth.txt", "-r", "tests/missing.toml"][..],
        &["-f", "examples/auth.txt", "-r", "examples/auth.txt"],
        &["-f", "tests/missing.txt"],
        &["-f", "examples/auth.txt", "-u", "0"],
    ] {
        let output = run(args, "");
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
}

#[test]
fn five_attempts_over_seventy_seconds_do_not_trigger_the_default_rule() {
    let out = success(&["--file", "tests/spread.txt"], "");
    assert!(out.contains("[OK]"));
    assert!(!out.contains("[s/N]"));
    let out = success(&["-f", "tests/spread.txt", "--umbral", "4"], "n\n");
    assert!(out.contains("Intentos  : 4 (umbral: 4)"));
    assert!(out.contains("Ventana   : 60 s"));
}

#[test]
fn invalid_timestamps_never_produce_a_clean_report() {
    let output = run(&["--file", "tests/undated.txt", "-u", "1"], "");
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Análisis parcial: 1"));
    assert!(output.stdout.is_empty());
}

#[test]
fn sudo_example_only_simulates_fixed_review_commands() {
    let out = success(&["--file", "examples/sudo.txt"], "s\nn\nn\ns\nn\n");
    assert!(out.contains("[sudo_auth_failures]"));
    assert!(out.contains("Usuario   : ana"));
    assert!(out.contains("Equipo    : lab-a"));
    assert!(out.contains("[sudo_denied]"));
    assert!(out.contains("[sudo_sensitive_command]"));
    assert!(out.contains("[sudo_root_session]"));
    assert!(out.contains("[sudoers_edit]"));
    assert!(out.contains("[sudoers_change]"));
    assert_eq!(out.matches("[s/N]").count(), 5);
    assert_eq!(out.matches("[SIMULACIÓN]").count(), 2);
    assert!(
        out.contains("[SIMULACIÓN] Ejecutando: sudo journalctl --no-pager -t sudo -t sudoedit")
    );
    assert!(out.contains("[SIMULACIÓN] Ejecutando: sudo visudo -c"));
    assert!(!out.contains("iptables"));
    assert!(!out.contains("passwd demo"));
}
