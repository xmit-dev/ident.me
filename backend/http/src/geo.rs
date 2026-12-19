use std::{net::IpAddr, path::Path, time::Duration};

use anyhow::Result;
use hickory_resolver::{
    TokioResolver,
    proto::rr::{Name, RData},
};
use maxminddb::{Mmap, Reader};
use serde::Deserialize;
use serde_json::json;
use tokio::time::timeout;

pub struct Geo {
    db: Reader<Mmap>,
    resolver: TokioResolver,
}

// DB-IP includes fields not present in the standard GeoIP2 City type.
// Only decode English names and the fields exposed by /json.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Record<'a> {
    #[serde(borrow)]
    city: Place<'a>,
    country: Place<'a>,
    continent: Place<'a>,
    postal: Place<'a>,
    traits: Traits<'a>,
    location: Location<'a>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Place<'a> {
    #[serde(borrow)]
    names: Names<'a>,
    iso_code: &'a str,
    code: &'a str,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Names<'a> {
    en: &'a str,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Traits<'a> {
    autonomous_system_organization: &'a str,
    // MMDB differentiates uint32 and uint64 even when the value fits both.
    autonomous_system_number: u32,
    user_type: &'a str,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Location<'a> {
    latitude: f64,
    longitude: f64,
    time_zone: &'a str,
    weather_code: &'a str,
}

impl Record<'_> {
    fn json(&self, ip: IpAddr, hostname: &str) -> String {
        let mut value = json!({
            "ip": ip, "hostname": hostname,
            "aso": self.traits.autonomous_system_organization,
            "asn": self.traits.autonomous_system_number,
            "type": self.traits.user_type,
            "continent": self.continent.code, "cc": self.country.iso_code,
            "country": self.country.names.en, "city": self.city.names.en,
            "postal": self.postal.code, "latitude": self.location.latitude,
            "longitude": self.location.longitude, "tz": self.location.time_zone,
            "weather": self.location.weather_code,
        });
        value
            .as_object_mut()
            .unwrap()
            .retain(|_, v| v != "" && v.as_f64() != Some(0.0));
        value.to_string()
    }
}

impl Geo {
    pub fn open(path: &Path) -> Result<Self> {
        // SAFETY: DB updates must use atomic replacement, never in-place writes.
        let db = unsafe { Reader::open_mmap(path) }?;
        Ok(Self {
            db,
            resolver: TokioResolver::builder_tokio()?.build()?,
        })
    }

    pub async fn lookup(&self, ip: IpAddr) -> Result<String> {
        let record = self.db.lookup(ip)?.decode::<Record>()?.unwrap_or_default();
        let mut hostname = String::new();
        if let Ok(Ok(answer)) = timeout(
            Duration::from_secs(1),
            self.resolver.reverse_lookup(Name::from(ip)),
        )
        .await
        {
            for rr in answer.answers() {
                if let RData::PTR(ptr) = &rr.data {
                    hostname = ptr.to_string();
                    break;
                }
            }
        }
        Ok(record.json(ip, hostname.trim_end_matches('.')))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dbip_fields_and_omissions() {
        let record: Record = serde_json::from_str(
            r#"{
            "country":{"names":{"en":"France","fr":"France"},"iso_code":"FR"},
            "traits":{"autonomous_system_number":3215,"user_type":"business"},
            "location":{"weather_code":"FRXX0076","time_zone":"Europe/Paris"}
        }"#,
        )
        .unwrap();
        let out = record.json("::1".parse().unwrap(), "");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&out).unwrap(),
            json!({
                "ip":"::1","country":"France","cc":"FR","asn":3215,"type":"business",
                "weather":"FRXX0076","tz":"Europe/Paris"
            })
        );
    }
}
