use chrono::{DateTime, Datelike, NaiveDateTime, TimeDelta, Timelike};
use std::io;

/// Los sellos syslog no indican año ni zona. No se comparan con instantes UTC.
#[derive(Default)]
pub enum Clock {
    #[default]
    Unknown,
    Rfc3339,
    Syslog {
        previous_month: u32,
        days_before_year: i64,
        leap_day_seen: bool,
    },
}

impl Clock {
    pub fn parse(&mut self, line: &str) -> io::Result<Option<TimeDelta>> {
        let mut fields = line.split_ascii_whitespace();
        let Some(first) = fields.next() else {
            return Ok(None);
        };
        if let Ok(date) = DateTime::parse_from_rfc3339(first) {
            if matches!(self, Self::Syslog { .. }) {
                return Err(mixed_formats());
            }
            *self = Self::Rfc3339;
            return Ok(Some(date.naive_utc() - DateTime::UNIX_EPOCH.naive_utc()));
        }

        let (Some(day), Some(time)) = (fields.next(), fields.next()) else {
            return Ok(None);
        };
        // El año 2000 permite validar también el 29 de febrero.
        let stamp = format!("2000 {first} {day} {time}");
        let Ok(date) = NaiveDateTime::parse_from_str(&stamp, "%Y %b %e %T") else {
            return Ok(None);
        };
        if matches!(self, Self::Unknown) {
            *self = Self::Syslog {
                previous_month: date.month(),
                days_before_year: 0,
                leap_day_seen: false,
            };
        }
        let Self::Syslog {
            previous_month,
            days_before_year,
            leap_day_seen,
        } = self
        else {
            return Err(mixed_formats());
        };
        if *previous_month == 12 && date.month() == 1 {
            *days_before_year += 365 + i64::from(*leap_day_seen);
            *leap_day_seen = false;
        }
        *previous_month = date.month();
        *leap_day_seen |= date.month() == 2 && date.day() == 29;
        let days = *days_before_year + i64::from(date.ordinal0())
            - i64::from(date.month() > 2 && !*leap_day_seen);
        let seconds = days * 86_400 + i64::from(date.num_seconds_from_midnight());
        Ok(Some(TimeDelta::seconds(seconds)))
    }
}

fn mixed_formats() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "no se pueden mezclar fechas syslog sin año y RFC 3339 en el mismo análisis temporal",
    )
}
