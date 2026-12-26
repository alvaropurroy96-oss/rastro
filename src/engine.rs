use crate::{alert::Alert, config::Rule};
use std::{
    collections::BTreeMap,
    io::{self, BufRead},
};

pub fn analyze<'a>(mut reader: impl BufRead, rules: &'a [Rule]) -> io::Result<Vec<Alert<'a>>> {
    // Un contador por regla evita sumar eventos de detectores distintos.
    let mut counts = vec![BTreeMap::new(); rules.len()];
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let text = line.trim_end_matches(['\r', '\n']);
        for (rule, by_ip) in rules.iter().zip(&mut counts) {
            if let Some(ip) = rule.pattern.extract(text) {
                *by_ip.entry(ip).or_insert(0usize) += 1;
            }
        }
    }

    let mut alerts = Vec::new();
    for (rule, by_ip) in rules.iter().zip(counts) {
        for (ip, count) in by_ip {
            if count >= rule.threshold.get() {
                alerts.push(Alert { rule, ip, count });
            }
        }
    }
    Ok(alerts)
}
