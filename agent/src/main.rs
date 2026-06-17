mod collector;
mod enricher;
mod pipeline;
mod config;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::mpsc;
use crate::enricher::process::ProcessEnricher;
use crate::pipeline::normalizer::Normalizer;
use crate::pipeline::ring_buffer::RingBuffer;
use crate::collector::etw_dns::{map_query_type, map_status, parse_results};
use edr_common::schema::{TelemetryEvent, DnsQueryEvent, DnsDetails, NetworkConnectionEvent, ConnectionDetails};
use uuid::Uuid;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // 1. Load config
    let mut config = config::Config::load_or_create()?;

    // 2. Init tracing
    tracing_subscriber::fmt()
        .with_env_filter(&config.agent.log_level)
        .init();

    // 3. Load or generate agent_id
    let agent_id = match config.agent.id {
        Some(id) => id,
        None => {
            let id = Uuid::new_v4();
            config.agent.id = Some(id);
            config.save()?;
            id
        }
    };

    let hostname = get_hostname();
    tracing::info!("Starting EDR Agent: {} on {}", agent_id, hostname);

    // 4. Create shared state
    let enricher = Arc::new(ProcessEnricher::new(config.process_cache.max_entries));
    let normalizer = Arc::new(Normalizer::new(config.collector.dns_dedup_window_secs));
    let ring_buffer = Arc::new(RingBuffer::new(config.sender.ring_buffer_capacity));
    let running = Arc::new(AtomicBool::new(true));

    // 5. Create channels
    let (etw_tx, mut etw_rx) = mpsc::channel(100);
    let (wfp_sync_tx, wfp_sync_rx) = std::sync::mpsc::sync_channel(100);

    // 6. Spawn tasks

    // ETW DNS task
    let etw_running = running.clone();
    if config.collector.enable_dns {
        tokio::spawn(collector::etw_dns::run_etw_dns(etw_tx, etw_running));
    }

    // WFP task
    if config.collector.enable_wfp {
        let filter_private = config.collector.filter_private_ips;
        let wfp_running = running.clone();
        std::thread::spawn(move || {
            collector::wfp::run_wfp(wfp_sync_tx, filter_private, wfp_running);
        });
    }

    // Bridge WFP sync channel to tokio
    let (wfp_tx, mut wfp_rx) = mpsc::channel(100);
    tokio::spawn(async move {
        while let Ok(event) = wfp_sync_rx.recv() {
            let _ = wfp_tx.send(event).await;
        }
    });

    // Enricher task
    let enricher_c = enricher.clone();
    let normalizer_c = normalizer.clone();
    let ring_buffer_c = ring_buffer.clone();
    let hostname_c = hostname.clone();
    let enricher_running = running.clone();
    tokio::spawn(async move {
        while enricher_running.load(Ordering::SeqCst) || !etw_rx.is_empty() || !wfp_rx.is_empty() {
            tokio::select! {
                Some(dns_raw) = etw_rx.recv() => {
                    let (status_str, response_code) = map_status(dns_raw.status);
                    let qtype_str = map_query_type(dns_raw.query_type);

                    if normalizer_c.should_keep_dns(dns_raw.pid, &dns_raw.query_name, &qtype_str) {
                        let process = enricher_c.enrich(dns_raw.pid).unwrap_or_else(|_| dummy_process(dns_raw.pid));
                        let event = TelemetryEvent::DnsQuery(DnsQueryEvent {
                            event_id: Uuid::new_v4(),
                            schema_version: "1.0".to_string(),
                            timestamp: dns_raw.timestamp,
                            agent_id,
                            hostname: hostname_c.clone(),
                            process,
                            dns: DnsDetails {
                                query_name: dns_raw.query_name,
                                query_type: qtype_str,
                                status: status_str,
                                response_code,
                                resolved_addresses: parse_results(&dns_raw.results),
                                ttl_seconds: None,
                                duration_ms: None,
                                server_ip: None,
                            },
                        });
                        ring_buffer_c.push(event);
                    }
                }
                Some(wfp_raw) = wfp_rx.recv() => {
                    let process = enricher_c.enrich(wfp_raw.pid).unwrap_or_else(|_| dummy_process(wfp_raw.pid));
                    let event = TelemetryEvent::NetworkConnection(NetworkConnectionEvent {
                        event_id: Uuid::new_v4(),
                        schema_version: "1.0".to_string(),
                        timestamp: wfp_raw.timestamp,
                        agent_id,
                        hostname: hostname_c.clone(),
                        process,
                        connection: ConnectionDetails {
                            protocol: wfp_raw.protocol,
                            direction: wfp_raw.direction,
                            local_ip: wfp_raw.local_ip,
                            local_port: wfp_raw.local_port,
                            remote_ip: wfp_raw.remote_ip,
                            remote_port: wfp_raw.remote_port,
                            ip_version: wfp_raw.ip_version,
                            action: wfp_raw.action,
                            wfp_filter_id: None,
                            wfp_layer_id: None,
                        },
                    });
                    ring_buffer_c.push(event);
                }
                else => {
                    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
                }
            }
        }
    });

    // Sender task
    let sender_running = running.clone();
    let sender_ring_buffer = ring_buffer.clone();
    let sender_backend_url = config.sender.backend_url.clone();
    let sender_batch_size = config.sender.batch_size;
    let sender_flush_interval = config.sender.flush_interval_secs;
    let sender_agent_id = agent_id;
    let sender_hostname = hostname.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(sender_flush_interval));
        while sender_running.load(Ordering::SeqCst) {
            interval.tick().await;
            pipeline::sender::sender_task(
                sender_ring_buffer.clone(),
                sender_backend_url.clone(),
                sender_batch_size,
                sender_flush_interval,
                sender_agent_id,
                sender_hostname.clone(),
            ).await;
        }
    });

    // 7. Wait for Ctrl+C
    tokio::signal::ctrl_c().await?;
    tracing::info!("Shutting down...");
    running.store(false, Ordering::SeqCst);

    // 8. Final flush
    pipeline::sender::flush_all(
        ring_buffer,
        config.sender.backend_url,
        config.sender.batch_size,
        agent_id,
        hostname,
    ).await;

    tracing::info!("Final flush complete. Goodbye.");

    Ok(())
}

fn get_hostname() -> String {
    #[cfg(windows)]
    {
        use windows::Win32::System::SystemInformation::*;
        use windows::core::PWSTR;
        let mut size = 0;
        unsafe { let _ = GetComputerNameExW(ComputerNamePhysicalDnsHostname, PWSTR::null(), &mut size); }
        let mut buf = vec![0u16; size as usize];
        unsafe {
            if GetComputerNameExW(ComputerNamePhysicalDnsHostname, PWSTR(buf.as_mut_ptr()), &mut size).is_ok() {
                return String::from_utf16_lossy(&buf[..size as usize]);
            }
        }
    }

    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Unknown".to_string())
}

fn dummy_process(pid: u32) -> edr_common::schema::ProcessContext {
    edr_common::schema::ProcessContext {
        pid,
        name: format!("unknown_pid_{}", pid),
        path: None,
        sha256: None,
        parent_pid: None,
        parent_name: None,
        username: None,
        session_id: None,
        created_at: None,
    }
}
