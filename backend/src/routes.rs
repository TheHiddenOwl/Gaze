use sqlx::{Pool, Postgres, Row};
use edr_common::schema::{BatchEnvelope, TelemetryEvent};
use axum::{
    extract::{State, Query},
    Json,
    response::IntoResponse,
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use tracing::{info, error};

#[derive(Debug, Serialize)]
pub struct AcceptResponse {
    pub accepted: usize,
}

pub async fn health_check() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

pub async fn receive_events(
    State(pool): State<Pool<Postgres>>,
    Json(envelope): Json<BatchEnvelope>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    info!("Received batch {} from agent {} ({}) with {} events",
        envelope.batch_id, envelope.agent_id, envelope.hostname, envelope.event_count);

    let mut tx = pool.begin().await.map_err(|e| {
        error!("Failed to start transaction: {}", e);
        (StatusCode::INTERNAL_SERVER_ERROR, "Internal server error".to_string())
    })?;

    sqlx::query(
        "INSERT INTO batches (batch_id, agent_id, hostname, os_version, sent_at, event_count) VALUES ($1, $2, $3, $4, $5, $6)"
    )
    .bind(envelope.batch_id)
    .bind(envelope.agent_id)
    .bind(envelope.hostname)
    .bind(envelope.os_version)
    .bind(envelope.sent_at)
    .bind(envelope.event_count as i32)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        error!("Failed to insert batch: {}", e);
        (StatusCode::INTERNAL_SERVER_ERROR, "Failed to store batch".to_string())
    })?;

    for event in envelope.events {
        match event {
            TelemetryEvent::DnsQuery(dns) => {
                sqlx::query(
                    "INSERT INTO dns_events (event_id, batch_id, agent_id, hostname, ts, pid, process_name, process_path, process_sha256, parent_pid, parent_name, username, query_name, query_type, status, response_code, resolved_addrs, ttl_seconds, duration_ms, dns_server_ip) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)"
                )
                .bind(dns.event_id)
                .bind(envelope.batch_id)
                .bind(dns.agent_id)
                .bind(dns.hostname)
                .bind(dns.timestamp)
                .bind(dns.process.pid as i32)
                .bind(dns.process.name)
                .bind(dns.process.path)
                .bind(dns.process.sha256)
                .bind(dns.process.parent_pid.map(|p| p as i32))
                .bind(dns.process.parent_name)
                .bind(dns.process.username)
                .bind(dns.dns.query_name)
                .bind(dns.dns.query_type)
                .bind(dns.dns.status)
                .bind(dns.dns.response_code as i32)
                .bind(&dns.dns.resolved_addresses)
                .bind(dns.dns.ttl_seconds.map(|t| t as i32))
                .bind(dns.dns.duration_ms.map(|d| d as i32))
                .bind(dns.dns.server_ip)
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    error!("Failed to insert DNS event: {}", e);
                    (StatusCode::INTERNAL_SERVER_ERROR, "Failed to store event".to_string())
                })?;
            }
            TelemetryEvent::NetworkConnection(conn) => {
                sqlx::query(
                    "INSERT INTO connection_events (event_id, batch_id, agent_id, hostname, ts, pid, process_name, process_path, process_sha256, parent_pid, parent_name, username, protocol, direction, local_ip, local_port, remote_ip, remote_port, ip_version, action, wfp_filter_id, wfp_layer_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)"
                )
                .bind(conn.event_id)
                .bind(envelope.batch_id)
                .bind(conn.agent_id)
                .bind(conn.hostname)
                .bind(conn.timestamp)
                .bind(conn.process.pid as i32)
                .bind(conn.process.name)
                .bind(conn.process.path)
                .bind(conn.process.sha256)
                .bind(conn.process.parent_pid.map(|p| p as i32))
                .bind(conn.process.parent_name)
                .bind(conn.process.username)
                .bind(conn.connection.protocol)
                .bind(conn.connection.direction)
                .bind(conn.connection.local_ip)
                .bind(conn.connection.local_port as i32)
                .bind(conn.connection.remote_ip)
                .bind(conn.connection.remote_port as i32)
                .bind(conn.connection.ip_version as i16)
                .bind(conn.connection.action)
                .bind(conn.connection.wfp_filter_id.map(|id| id as i64))
                .bind(conn.connection.wfp_layer_id.map(|id| id as i32))
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    error!("Failed to insert connection event: {}", e);
                    (StatusCode::INTERNAL_SERVER_ERROR, "Failed to store event".to_string())
                })?;
            }
        }
    }

    tx.commit().await.map_err(|e| {
        error!("Failed to commit transaction: {}", e);
        (StatusCode::INTERNAL_SERVER_ERROR, "Internal server error".to_string())
    })?;

    Ok(Json(AcceptResponse { accepted: envelope.event_count }))
}

#[derive(Debug, Deserialize)]
pub struct DnsFilter {
    pub hostname: Option<String>,
    pub pid: Option<i32>,
    pub domain: Option<String>,
    pub limit: Option<i64>,
}

pub async fn list_dns(
    State(pool): State<Pool<Postgres>>,
    Query(filter): Query<DnsFilter>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let limit = filter.limit.unwrap_or(100);

    let rows = sqlx::query(
        "SELECT json_build_object('event_id', event_id, 'ts', ts, 'hostname', hostname, 'pid', pid, 'process_name', process_name, 'query_name', query_name, 'query_type', query_type, 'status', status, 'resolved_addrs', resolved_addrs) FROM dns_events WHERE ($1::TEXT IS NULL OR hostname = $1) AND ($2::INT IS NULL OR pid = $2) AND ($3::TEXT IS NULL OR query_name LIKE $3) ORDER BY ts DESC LIMIT $4"
    )
    .bind(filter.hostname)
    .bind(filter.pid)
    .bind(filter.domain.map(|d| format!("%{}%", d)))
    .bind(limit)
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!("Failed to query DNS events: {}", e);
        (StatusCode::INTERNAL_SERVER_ERROR, "Query failed".to_string())
    })?;

    let events: Vec<serde_json::Value> = rows.iter().map(|row| row.get(0)).collect();

    Ok(Json(events))
}

#[derive(Debug, Deserialize)]
pub struct ConnectionFilter {
    pub hostname: Option<String>,
    pub pid: Option<i32>,
    pub remote_ip: Option<String>,
    pub limit: Option<i64>,
}

pub async fn list_connections(
    State(pool): State<Pool<Postgres>>,
    Query(filter): Query<ConnectionFilter>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let limit = filter.limit.unwrap_or(100);

    let rows = sqlx::query(
        "SELECT json_build_object('event_id', event_id, 'ts', ts, 'hostname', hostname, 'pid', pid, 'process_name', process_name, 'protocol', protocol, 'direction', direction, 'local_ip', local_ip, 'local_port', local_port, 'remote_ip', remote_ip, 'remote_port', remote_port, 'action', action) FROM connection_events WHERE ($1::TEXT IS NULL OR hostname = $1) AND ($2::INT IS NULL OR pid = $2) AND ($3::TEXT IS NULL OR remote_ip = $3) ORDER BY ts DESC LIMIT $4"
    )
    .bind(filter.hostname)
    .bind(filter.pid)
    .bind(filter.remote_ip)
    .bind(limit)
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!("Failed to query connection events: {}", e);
        (StatusCode::INTERNAL_SERVER_ERROR, "Query failed".to_string())
    })?;

    let events: Vec<serde_json::Value> = rows.iter().map(|row| row.get(0)).collect();

    Ok(Json(events))
}
