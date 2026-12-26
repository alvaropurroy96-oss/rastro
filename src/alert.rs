use crate::config::{Rule, Severity};
use std::{fmt, net::Ipv4Addr};

#[derive(Debug)]
pub struct Alert<'a> {
    pub rule: &'a Rule,
    pub ip: Ipv4Addr,
    pub count: usize,
}

impl fmt::Display for Alert<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let level = match self.rule.severity {
            Severity::Low => "BAJA",
            Severity::Medium => "MEDIA",
            Severity::High => "ALTA",
            Severity::Critical => "CRÍTICA",
        };
        writeln!(
            f,
            "[!] ALERTA {level}: {} [{}]",
            self.rule.name, self.rule.id
        )?;
        writeln!(f, "    IP origen : {}", self.ip)?;
        if let Some(seconds) = self.rule.window_seconds {
            writeln!(f, "    Ventana   : {seconds} s (máximo por IP)")?;
        }
        write!(
            f,
            "    Intentos  : {} (umbral: {})",
            self.count, self.rule.threshold
        )
    }
}
