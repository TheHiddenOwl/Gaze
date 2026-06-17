#[cfg(windows)]
use std::sync::atomic::Ordering;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use chrono::Utc;

pub struct RawDnsEvent {
    pub timestamp: chrono::DateTime<Utc>,
    pub pid: u32,
    pub query_name: String,
    pub query_type: u16,
    pub status: u32,
    pub results: String,
}

pub async fn run_etw_dns(tx: tokio::sync::mpsc::Sender<RawDnsEvent>, running: Arc<AtomicBool>) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        use ferrisetw::provider::Provider;
        use ferrisetw::trace::UserTrace;
        use ferrisetw::parser::Parser;
        use std::thread;

        let (sync_tx, sync_rx) = std::sync::mpsc::channel();

        thread::spawn(move || {
            let provider = Provider::by_guid("{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}")
                .add_callback(move |record, locator| {
                    if record.event_id() != 3008 { return; }
                    let schema = match locator.event_schema(record) {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                    let parser = Parser::create(record, &schema);
                    let query_name: String = parser.try_parse("QueryName").unwrap_or_default();
                    let query_type: u16 = parser.try_parse("QueryType").unwrap_or_default();
                    let status: u32 = parser.try_parse("Status").unwrap_or_default();
                    let results: String = parser.try_parse("QueryResults").unwrap_or_default();

                    let event = RawDnsEvent {
                        // Extract timestamp from record (FILETIME format)
                        timestamp: filetime_to_datetime(record.timestamp() as u64),
                        pid: record.process_id(),
                        query_name,
                        query_type,
                        status,
                        results,
                    };
                    let _ = sync_tx.send(event);
                })
                .build();

            let mut trace = UserTrace::new()
                .named("edr-dns-trace")
                .enable(provider)
                .start_and_process();

            if let Err(e) = trace {
                tracing::error!("ETW trace error: {:?}", e);
            }
        });

        while running.load(Ordering::SeqCst) {
            if let Ok(event) = sync_rx.recv_timeout(std::time::Duration::from_millis(500)) {
                if tx.send(event).await.is_err() {
                    break;
                }
            }
        }
        tracing::info!("ETW DNS collector stopped.");
    }

    #[cfg(not(windows))]
    {
        let _ = tx;
        let _ = running;
        tracing::warn!("ETW DNS collector is only supported on Windows");
        std::future::pending::<()>().await;
    }

    Ok(())
}

pub fn map_query_type(qt: u16) -> String {
    match qt {
        1 => "A".to_string(),
        28 => "AAAA".to_string(),
        5 => "CNAME".to_string(),
        15 => "MX".to_string(),
        16 => "TXT".to_string(),
        12 => "PTR".to_string(),
        33 => "SRV".to_string(),
        255 => "ANY".to_string(),
        _ => format!("Unknown({})", qt),
    }
}

pub fn map_status(status: u32) -> (String, u32) {
    match status {
        0 => ("success".to_string(), 0),
        9003 => ("nxdomain".to_string(), 3),
        9002 => ("servfail".to_string(), 2),
        _ => (format!("error({})", status), status),
    }
}

pub fn parse_results(results: &str) -> Vec<String> {
    results.split(';')
        .filter(|s| !s.is_empty())
        .filter_map(|s| {
            let parts: Vec<&str> = s.split_whitespace().collect();
            parts.last().map(|&ip| ip.to_string())
        })
        .collect()
}

#[allow(dead_code)]
fn filetime_to_datetime(filetime: u64) -> chrono::DateTime<chrono::Utc> {
    use chrono::TimeZone;
    let unix_epoch_as_filetime: u64 = 116444736000000000;
    let intervals_since_epoch = if filetime > unix_epoch_as_filetime {
        filetime - unix_epoch_as_filetime
    } else {
        0
    };
    let secs = (intervals_since_epoch / 10_000_000) as i64;
    let nsecs = (intervals_since_epoch % 10_000_000 * 100) as u32;
    chrono::Utc.timestamp_opt(secs, nsecs).unwrap()
}
