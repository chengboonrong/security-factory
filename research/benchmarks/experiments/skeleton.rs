// Agent skeleton: the libraries a read-only agent links, each exercised once, then idle.
// Not an agent: no eBPF/ETW/ES sensors (platform-specific), no network I/O.
use std::sync::Arc;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    // TLS client config (mTLS client would add a cert; no connection is made).
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    // Local spool: SQLite WAL, 1,000 events.
    let dir = std::env::temp_dir().join(format!("sf05-skel-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut db = rusqlite::Connection::open(dir.join("spool.db")).unwrap();
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
        CREATE TABLE spool(id INTEGER PRIMARY KEY, ts INTEGER, body TEXT);").unwrap();
    let tx = db.transaction().unwrap();
    for i in 0..1000 {
        let body = serde_json::json!({"kind":"process","pid":i,"exe":"/usr/bin/true"}).to_string();
        tx.execute("INSERT INTO spool(ts, body) VALUES (?1, ?2)", (i, body)).unwrap();
    }
    tx.commit().unwrap();
    // Process snapshot.
    let mut sys = sysinfo::System::new().unwrap();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    // YARA-X: 100 rules, scan our own executable.
    let src: String = (0..100).map(|i| format!("rule r{i} {{ strings: $a = \"marker-{i}-xyz\" condition: $a }}\n")).collect();
    let rules = yara_x::compile(src.as_str()).unwrap();
    let exe = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    let hits = yara_x::Scanner::new(&rules).scan(&exe).unwrap().matching_rules().count();
    println!("tls_versions={} procs={} yara_hits={hits}", tls.alpn_protocols.len(), sys.processes().len());
    std::fs::remove_dir_all(&dir).ok();
    println!("READY");
    let secs = std::env::var("SF_IDLE_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(30);
    tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
    drop(sys);
}
