use regex::Regex;
use serde::{Deserialize, Deserializer, de::Error};
use std::net::Ipv4Addr;

#[derive(Debug)]
pub struct IpPattern(Regex);

impl<'de> Deserialize<'de> for IpPattern {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let pattern = String::deserialize(deserializer)?;
        let regex = Regex::new(&pattern).map_err(D::Error::custom)?;
        if !regex.capture_names().flatten().any(|name| name == "ip") {
            return Err(D::Error::custom("falta el grupo de captura (?P<ip>...)"));
        }
        Ok(Self(regex))
    }
}

impl IpPattern {
    pub fn extract(&self, line: &str) -> Option<Ipv4Addr> {
        self.0.captures(line)?.name("ip")?.as_str().parse().ok()
    }
}
