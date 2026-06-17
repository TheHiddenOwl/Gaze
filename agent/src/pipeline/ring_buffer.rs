use std::collections::VecDeque;
use std::sync::Mutex;
use edr_common::schema::TelemetryEvent;

pub struct RingBuffer {
    buffer: Mutex<VecDeque<TelemetryEvent>>,
    capacity: usize,
    dropped_count: Mutex<u64>,
}

impl RingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            buffer: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity,
            dropped_count: Mutex::new(0),
        }
    }

    pub fn push(&self, event: TelemetryEvent) {
        let mut buffer = self.buffer.lock().unwrap();
        if buffer.len() >= self.capacity {
            buffer.pop_front();
            let mut dropped = self.dropped_count.lock().unwrap();
            *dropped += 1;
        }
        buffer.push_back(event);
    }

    pub fn drain(&self, max: usize) -> Vec<TelemetryEvent> {
        let mut buffer = self.buffer.lock().unwrap();
        let count = buffer.len().min(max);
        buffer.drain(..count).collect()
    }

    pub fn dropped_count(&self) -> u64 {
        *self.dropped_count.lock().unwrap()
    }

    pub fn len(&self) -> usize {
        self.buffer.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use edr_common::schema::{TelemetryEvent, DnsQueryEvent, ProcessContext, DnsDetails};
    use uuid::Uuid;
    use chrono::Utc;

    fn mock_dns_event() -> TelemetryEvent {
        TelemetryEvent::DnsQuery(DnsQueryEvent {
            event_id: Uuid::new_v4(),
            schema_version: "1.0".to_string(),
            timestamp: Utc::now(),
            agent_id: Uuid::new_v4(),
            hostname: "test".to_string(),
            process: ProcessContext {
                pid: 123,
                name: "test.exe".to_string(),
                path: None,
                sha256: None,
                parent_pid: None,
                parent_name: None,
                username: None,
                session_id: None,
                created_at: None,
            },
            dns: DnsDetails {
                query_name: "example.com".to_string(),
                query_type: "A".to_string(),
                status: "success".to_string(),
                response_code: 0,
                resolved_addresses: vec![],
                ttl_seconds: None,
                duration_ms: None,
                server_ip: None,
            },
        })
    }

    #[test]
    fn test_ring_buffer_capacity() {
        let rb = RingBuffer::new(2);
        rb.push(mock_dns_event());
        rb.push(mock_dns_event());
        assert_eq!(rb.len(), 2);
        rb.push(mock_dns_event());
        assert_eq!(rb.len(), 2);
        assert_eq!(rb.dropped_count(), 1);
    }

    #[test]
    fn test_ring_buffer_drain() {
        let rb = RingBuffer::new(10);
        rb.push(mock_dns_event());
        rb.push(mock_dns_event());
        let drained = rb.drain(1);
        assert_eq!(drained.len(), 1);
        assert_eq!(rb.len(), 1);
    }
}
