//! The other ident daemons update the same UTC counters and HyperLogLogs.
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use hyper::header::HeaderValue;
use percent_encoding::percent_decode_str;
use redis::{
    Pipeline,
    aio::{ConnectionManager, ConnectionManagerConfig},
};
use serde_json::json;
use tokio::sync::Notify;

const SECOND: Duration = Duration::from_secs(1);
const DAY: u64 = 86400;
const FLUSH_AT: usize = 1024;
const MAX_BATCH: usize = 16384;
const SAMPLE: usize = 8192;

struct Event {
    hour: u64,
    ip: IpAddr,
    agent: String,
}

pub struct Metrics {
    redis: ConnectionManager,
    pending: Mutex<Vec<Event>>,
    agents: Mutex<Vec<String>>,
    flush: Notify,
}

fn hour() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 3600
}

fn agent(header: &str) -> String {
    if header.is_empty() {
        return "unknown".into();
    }
    let decoded;
    let value = if header.contains(['%', '+']) {
        decoded = percent_decode_str(&header.replace('+', " "))
            .decode_utf8_lossy()
            .into_owned();
        &decoded
    } else {
        header
    };
    value
        .split(['/', ' ', ';'])
        .find(|s| !s.is_empty())
        .unwrap_or(value)
        .to_owned()
}

impl Metrics {
    pub fn new(addr: &str) -> Result<Arc<Self>> {
        let config = ConnectionManagerConfig::new()
            .set_connection_timeout(Some(SECOND))
            .set_response_timeout(Some(SECOND))
            .set_number_of_retries(2);
        let redis = ConnectionManager::new_lazy_with_config(
            redis::Client::open(format!("redis://{addr}/"))?,
            config,
        )?;
        let metrics = Arc::new(Self {
            redis,
            pending: Mutex::new(Vec::new()),
            agents: Mutex::new(vec![String::new(); SAMPLE]),
            flush: Notify::new(),
        });
        tokio::spawn(metrics.clone().run());
        Ok(metrics)
    }

    pub fn record(&self, ip: IpAddr, ua: Option<&HeaderValue>) {
        // Bound both the pending batch and the retained sample, even during a Redis outage.
        let header = ua
            .and_then(|v| v.to_str().ok())
            .filter(|s| s.len() <= 2048)
            .unwrap_or("");
        let event = Event {
            hour: hour(),
            ip,
            agent: agent(header),
        };
        let mut pending = self.pending.lock().unwrap();
        if pending.len() < MAX_BATCH {
            pending.push(event);
            if pending.len() == FLUSH_AT {
                self.flush.notify_one();
            }
        }
    }

    async fn run(self: Arc<Self>) {
        let mut batch = Vec::new();
        loop {
            // Flush early under load instead of losing samples between timer ticks.
            let _ = tokio::time::timeout(Duration::from_millis(25), self.flush.notified()).await;
            std::mem::swap(&mut batch, &mut self.pending.lock().unwrap());
            if batch.is_empty() {
                continue;
            }
            {
                let mut sample = self.agents.lock().unwrap();
                for event in &mut batch {
                    sample[fastrand::usize(..SAMPLE)] = std::mem::take(&mut event.agent);
                }
            }
            let mut pipe = redis::pipe();
            for events in batch.chunk_by(|a, b| a.hour == b.hour) {
                add_batch(&mut pipe, events);
            }
            // Never retry ambiguous increments. An unavailable stats store must not
            // stall address lookups or allow an unbounded retry queue to grow.
            if let Err(err) = pipe.query_async::<()>(&mut self.redis.clone()).await {
                eprintln!("Failed to record {} lookups: {err}", batch.len());
                tokio::time::sleep(SECOND).await;
            }
            batch.clear();
        }
    }

    pub async fn next_id(&self) -> Result<String> {
        let id: u64 = redis::cmd("INCR")
            .arg("counter")
            .query_async(&mut self.redis.clone())
            .await?;
        Ok(format!("{id:016x}"))
    }

    pub async fn stats(&self) -> Result<String> {
        let now = hour();
        let mut pipe = redis::pipe();
        for h in (now - 23..=now).rev() {
            pipe.cmd("GET").arg(format!("h:{h}"));
            pipe.cmd("PFCOUNT").arg(format!("ph:{h}"));
        }
        for d in (now / 24 - 89..=now / 24).rev() {
            for key in ["d", "d4", "d6"] {
                pipe.cmd("GET").arg(format!("{key}:{d}"));
            }
            pipe.cmd("PFCOUNT").arg(format!("pd:{d}"));
        }
        let values: Vec<Option<u64>> = pipe.query_async(&mut self.redis.clone()).await?;
        let (hours, days) = values.split_at(48);
        let column = |rows: &[Option<u64>], width, i: usize| {
            rows.chunks_exact(width)
                .map(|row| row[i].unwrap_or_default())
                .collect::<Vec<_>>()
        };
        let mut counts = HashMap::new();
        for name in self.agents.lock().unwrap().iter().filter(|s| !s.is_empty()) {
            *counts.entry(name.clone()).or_insert(0u32) += 1;
        }
        Ok(format!(
            "{}\n",
            json!({
                "hourly": {"reqs": column(hours,2,0), "ips": column(hours,2,1)},
                "daily": {"reqs": column(days,4,0), "ipv4": column(days,4,1),
                          "ipv6": column(days,4,2), "ips": column(days,4,3)},
                "ua": counts,
            })
        ))
    }
}

fn add_batch(pipe: &mut Pipeline, events: &[Event]) {
    let h = events[0].hour;
    let d = h / 24;
    let total = events.len();
    let v4 = events.iter().filter(|e| e.ip.is_ipv4()).count();
    let ips: Vec<_> = events.iter().map(|e| e.ip.to_string()).collect();
    for (key, n, ttl) in [
        (format!("h:{h}"), total, 31 * DAY),
        (format!("d:{d}"), total, 366 * DAY),
        (format!("d4:{d}"), v4, 366 * DAY),
        (format!("d6:{d}"), total - v4, 366 * DAY),
    ] {
        if n > 0 {
            pipe.cmd("INCRBY").arg(&key).arg(n);
            pipe.cmd("EXPIRE").arg(&key).arg(ttl);
        }
    }
    for (key, ttl) in [
        (format!("ph:{h}"), 31 * DAY),
        (format!("pd:{d}"), 366 * DAY),
    ] {
        pipe.cmd("PFADD").arg(&key).arg(&ips);
        pipe.cmd("EXPIRE").arg(&key).arg(ttl);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sample_names() {
        assert_eq!(agent(""), "unknown");
        assert_eq!(agent("curl/8.1"), "curl");
        assert_eq!(agent("; My%20Agent/2"), "My");
        assert_eq!(agent("a+b"), "a");
    }
}
