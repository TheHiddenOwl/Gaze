use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Instant, Duration};

pub struct Normalizer {
    dns_dedup_window: Duration,
    // (pid, query_name, query_type) -> last_seen
    dns_cache: Mutex<HashMap<(u32, String, String), Instant>>,
}

impl Normalizer {
    pub fn new(dns_dedup_window_secs: u64) -> Self {
        Self {
            dns_dedup_window: Duration::from_secs(dns_dedup_window_secs),
            dns_cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn should_keep_dns(&self, pid: u32, query_name: &str, query_type: &str) -> bool {
        let mut cache = self.dns_cache.lock().unwrap();
        let key = (pid, query_name.to_string(), query_type.to_string());
        let now = Instant::now();

        if let Some(last_seen) = cache.get(&key) {
            if now.duration_since(*last_seen) < self.dns_dedup_window {
                return false;
            }
        }

        cache.insert(key, now);

        // Basic cleanup of old entries
        if cache.len() > 10000 {
            cache.retain(|_, &mut last_seen| now.duration_since(last_seen) < self.dns_dedup_window * 2);
        }

        true
    }
}
