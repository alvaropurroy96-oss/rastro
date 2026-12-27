use crate::{alert::Alert, config::Action, parser::Subject};
use std::io::{self, BufRead, Write};

pub fn simulate(
    alert: &Alert<'_>,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> io::Result<()> {
    writeln!(output, "\n{alert}")?;
    let command = match (&alert.rule.action, &alert.subject) {
        (Action::Report, _) => return Ok(()),
        (Action::ReviewSudo, _) => "sudo journalctl --no-pager -t sudo -t sudoedit".to_owned(),
        (Action::CheckSudoers, _) => "sudo visudo -c".to_owned(),
        (Action::BlockIp, Subject::Ip(ip)) => format!("sudo iptables -A INPUT -s {ip} -j DROP"),
        (Action::BlockIp, _) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "block_ip requiere una IPv4",
            ));
        }
    };
    writeln!(output, "    Sugerencia: {command}")?;
    write!(output, "    ¿Quieres simular esta acción ahora? [s/N]: ")?;
    output.flush()?;

    let mut answer = String::new();
    input.read_line(&mut answer)?;
    if answer.trim().eq_ignore_ascii_case("s") {
        writeln!(output, "    [SIMULACIÓN] Ejecutando: {command}")
    } else {
        writeln!(output, "    [-] Acción omitida.")
    }
}
