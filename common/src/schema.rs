use serde::{Deserialize, Serialize};
use uuid::Uuid;
use chrono::{DateTime, Utc};

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct BatchEnvelope {
    pub batch_id: Uuid,
    pub schema_version: String,
    pub agent_id: Uuid,
    pub hostname: String,
    pub os_version: Option<String>,
    pub sent_at: DateTime<Utc>,
    pub event_count: usize,
    pub events: Vec<TelemetryEvent>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(tag = "event_type", rename_all = "snake_case")]
pub enum TelemetryEvent {
    DnsQuery(DnsQueryEvent),
    NetworkConnection(NetworkConnectionEvent),
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DnsQueryEvent {
    pub event_id: Uuid,
    pub schema_version: String,
    pub timestamp: DateTime<Utc>,
    pub agent_id: Uuid,
    pub hostname: String,
    pub process: ProcessContext,
    pub dns: DnsDetails,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct NetworkConnectionEvent {
    pub event_id: Uuid,
    pub schema_version: String,
    pub timestamp: DateTime<Utc>,
    pub agent_id: Uuid,
    pub hostname: String,
    pub process: ProcessContext,
    pub connection: ConnectionDetails,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ProcessContext {
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
    pub sha256: Option<String>,
    pub parent_pid: Option<u32>,
    pub parent_name: Option<String>,
    pub username: Option<String>,
    pub session_id: Option<u32>,
    pub created_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DnsDetails {
    pub query_name: String,
    pub query_type: String,
    pub status: String,
    pub response_code: u32,
    pub resolved_addresses: Vec<String>,
    pub ttl_seconds: Option<u32>,
    pub duration_ms: Option<u32>,
    pub server_ip: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ConnectionDetails {
    pub protocol: String,
    pub direction: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub ip_version: u8,
    pub action: String,
    pub wfp_filter_id: Option<u64>,
    pub wfp_layer_id: Option<u32>,
}
