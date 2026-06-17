use serde::{Deserialize, Serialize};
use uuid::Uuid;
use std::path::Path;
use std::fs;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Config {
    pub agent: AgentConfig,
    pub collector: CollectorConfig,
    pub process_cache: ProcessCacheConfig,
    pub sender: SenderConfig,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AgentConfig {
    pub id: Option<Uuid>,
    pub log_level: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CollectorConfig {
    pub enable_dns: bool,
    pub enable_wfp: bool,
    pub dns_dedup_window_secs: u64,
    pub filter_private_ips: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ProcessCacheConfig {
    pub max_entries: usize,
    pub ttl_secs: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SenderConfig {
    pub backend_url: String,
    pub batch_size: usize,
    pub flush_interval_secs: u64,
    pub ring_buffer_capacity: usize,
    pub retry_max_backoff_secs: u64,
}

impl Config {
    pub fn load_or_create() -> anyhow::Result<Self> {
        let config_path = "config.toml";
        if Path::new(config_path).exists() {
            let content = fs::read_to_string(config_path)?;
            Ok(toml::from_str(&content)?)
        } else {
            let config = Config::default();
            let content = toml::to_string_pretty(&config)?;
            fs::write(config_path, content)?;
            Ok(config)
        }
    }

    pub fn save(&self) -> anyhow::Result<()> {
        let content = toml::to_string_pretty(self)?;
        fs::write("config.toml", content)?;
        Ok(())
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            agent: AgentConfig {
                id: None,
                log_level: "info".to_string(),
            },
            collector: CollectorConfig {
                enable_dns: true,
                enable_wfp: true,
                dns_dedup_window_secs: 2,
                filter_private_ips: true,
            },
            process_cache: ProcessCacheConfig {
                max_entries: 2048,
                ttl_secs: 60,
            },
            sender: SenderConfig {
                backend_url: "http://localhost:8080".to_string(),
                batch_size: 100,
                flush_interval_secs: 5,
                ring_buffer_capacity: 10000,
                retry_max_backoff_secs: 60,
            },
        }
    }
}
