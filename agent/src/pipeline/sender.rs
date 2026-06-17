use std::sync::Arc;
use crate::pipeline::ring_buffer::RingBuffer;
use edr_common::schema::BatchEnvelope;
use std::time::Duration;
use uuid::Uuid;
use chrono::Utc;

pub async fn sender_task(
    ring_buffer: Arc<RingBuffer>,
    backend_url: String,
    batch_size: usize,
    flush_interval_secs: u64,
    agent_id: Uuid,
    hostname: String,
) {
    let client = reqwest::Client::new();
    let mut interval = tokio::time::interval(Duration::from_secs(flush_interval_secs));

    loop {
        interval.tick().await;

        if ring_buffer.len() == 0 {
            continue;
        }

        flush_batch(&ring_buffer, &client, &backend_url, batch_size, agent_id, &hostname, flush_interval_secs).await;
    }
}

pub async fn flush_all(
    ring_buffer: Arc<RingBuffer>,
    backend_url: String,
    batch_size: usize,
    agent_id: Uuid,
    hostname: String,
) {
    let client = reqwest::Client::new();
    while ring_buffer.len() > 0 {
        flush_batch(&ring_buffer, &client, &backend_url, batch_size, agent_id, &hostname, 5).await;
    }
}

async fn flush_batch(
    ring_buffer: &RingBuffer,
    client: &reqwest::Client,
    backend_url: &str,
    batch_size: usize,
    agent_id: Uuid,
    hostname: &str,
    max_backoff_secs: u64,
) {
    let events = ring_buffer.drain(batch_size);
    let event_count = events.len();

    let envelope = BatchEnvelope {
        batch_id: Uuid::new_v4(),
        schema_version: "1.0".to_string(),
        agent_id,
        hostname: hostname.to_string(),
        os_version: Some("Windows".to_string()),
        sent_at: Utc::now(),
        event_count,
        events,
    };

    let mut retry_wait = Duration::from_secs(1);
    let max_retry_wait = Duration::from_secs(max_backoff_secs);

    loop {
        match client.post(format!("{}/api/v1/events", backend_url))
            .json(&envelope)
            .send()
            .await {
            Ok(resp) if resp.status().is_success() => {
                tracing::info!("Flushed {} events in batch {}", event_count, envelope.batch_id);
                break;
            }
            Ok(resp) => {
                tracing::error!("Failed to flush batch {}: HTTP {}", envelope.batch_id, resp.status());
            }
            Err(e) => {
                tracing::error!("Failed to flush batch {}: {:?}", envelope.batch_id, e);
            }
        }

        tokio::time::sleep(retry_wait).await;
        retry_wait = (retry_wait * 2).min(max_retry_wait);
    }
}
