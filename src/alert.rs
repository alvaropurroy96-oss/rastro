use crate::{
    config::{Rule, Severity},
    parser::Subject,
};
use std::fmt;

#[derive(Debug)]
pub struct Alert<'a> {
    pub rule: &'a Rule,
    pub subject: Subject,
    pub count: usize,
}

impl fmt::Display for Alert<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let level = match self.rule.severity {
            Severity::Info => "INFO",
            Severity::Low => "ALERTA BAJA",
            Severity::Medium => "ALERTA MEDIA",
            Severity::High => "ALERTA ALTA",
            Severity::Critical => "ALERTA CRÍTICA",
        };
        let marker = if matches!(self.rule.severity, Severity::Info) {
            "[i]"
        } else {
            "[!]"
        };
        writeln!(f, "{marker} {level}: {} [{}]", self.rule.name, self.rule.id)?;
        let group = match &self.subject {
            Subject::Ip(ip) => {
                writeln!(f, "    IP origen : {ip}")?;
                "IP"
            }
            Subject::User { name, host } => {
                writeln!(f, "    Usuario   : {name}")?;
                if let Some(host) = host {
                    writeln!(f, "    Equipo    : {host}")?;
                }
                "usuario"
            }
            Subject::Host(host) => {
                writeln!(f, "    Equipo    : {host}")?;
                "equipo"
            }
        };
        if let Some(seconds) = self.rule.window_seconds {
            writeln!(f, "    Ventana   : {seconds} s (máximo por {group})")?;
        }
        let label = if matches!(self.subject, Subject::Ip(_)) {
            "Intentos"
        } else {
            "Eventos "
        };
        write!(
            f,
            "    {label}  : {} (umbral: {})",
            self.count, self.rule.threshold
        )
    }
}
