use crate::{
    alert::Alert,
    config::Rule,
    parser::{Source, syslog},
    timestamp::Clock,
};
use chrono::TimeDelta;
use std::{
    cell::LazyCell,
    collections::{BTreeMap, VecDeque},
    io::{self, BufRead},
};

#[derive(Debug)]
pub struct Scan<'a> {
    pub alerts: Vec<Alert<'a>>,
    pub skipped_lines: usize,
}

#[derive(Default)]
struct Counter {
    // Agrupar marcas iguales reduce la memoria en ráfagas de muchos intentos.
    recent: VecDeque<(TimeDelta, usize)>,
    active: usize,
    peak: usize,
}

impl Counter {
    fn record(&mut self, now: TimeDelta, window: TimeDelta) -> io::Result<()> {
        if self.recent.back().is_some_and(|&(last, _)| last > now) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "fechas fuera de orden para la misma regla y grupo",
            ));
        }
        // La ventana móvil es (ahora - duración, ahora].
        while self.recent.front().is_some_and(|&(t, _)| now - t >= window) {
            let (_, count) = self.recent.pop_front().unwrap();
            self.active -= count;
        }
        if let Some((time, count)) = self.recent.back_mut()
            && *time == now
        {
            *count += 1;
        } else {
            self.recent.push_back((now, 1));
        }
        self.active += 1;
        self.peak = self.peak.max(self.active);
        Ok(())
    }
}

pub fn analyze<'a>(mut reader: impl BufRead, rules: &'a [Rule]) -> io::Result<Scan<'a>> {
    let mut counts: Vec<_> = rules.iter().map(|_| BTreeMap::new()).collect();
    let mut clock = Clock::default();
    let mut skipped_lines = 0;
    let mut buf = Vec::new();
    let mut line_number = 0usize;
    loop {
        buf.clear();
        if reader.read_until(b'\n', &mut buf)? == 0 {
            break;
        }
        line_number += 1;
        let bytes = buf
            .strip_suffix(b"\r\n")
            .or_else(|| buf.strip_suffix(b"\n"))
            .unwrap_or(&buf);
        let line = String::from_utf8_lossy(bytes);
        let text = line.as_ref();
        // Leer la fecha una sola vez, y solo si coincide una regla temporal.
        let mut timestamp = None;
        let message = LazyCell::new(|| syslog(text));
        let at_line = |e: io::Error| io::Error::new(e.kind(), format!("línea {line_number}: {e}"));
        for (rule, groups) in rules.iter().zip(&mut counts) {
            let (body, host) = match rule.source {
                Source::Line => (text, None),
                source => {
                    let Some(msg) = message.as_ref().filter(|msg| msg.source == source) else {
                        continue;
                    };
                    (msg.body, Some(msg.host))
                }
            };
            let Some(subject) = rule.pattern.extract(body, rule.group_by, host) else {
                continue;
            };
            let Some(window) = rule.window_seconds else {
                groups.entry(subject).or_insert_with(Counter::default).peak += 1;
                continue;
            };
            if timestamp.is_none() {
                timestamp = Some(clock.parse(text).map_err(at_line)?);
            }
            if let Some(Some(now)) = timestamp {
                groups
                    .entry(subject)
                    .or_default()
                    .record(now, TimeDelta::seconds(window.get().into()))
                    .map_err(at_line)?;
            }
        }
        if timestamp == Some(None) {
            skipped_lines += 1;
        }
    }

    let mut alerts = Vec::new();
    for (rule, groups) in rules.iter().zip(counts) {
        for (subject, counter) in groups {
            if counter.peak >= rule.threshold.get() {
                alerts.push(Alert {
                    rule,
                    subject,
                    count: counter.peak,
                });
            }
        }
    }
    Ok(Scan {
        alerts,
        skipped_lines,
    })
}
