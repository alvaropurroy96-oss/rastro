use crate::{alert::Alert, config::Action};
use std::io::{self, BufRead, Write};

pub fn simulate(
    alert: &Alert<'_>,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> io::Result<()> {
    let command = match alert.rule.action {
        Action::BlockIp => format!("sudo iptables -A INPUT -s {} -j DROP", alert.ip),
    };
    writeln!(output, "\n{alert}")?;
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
