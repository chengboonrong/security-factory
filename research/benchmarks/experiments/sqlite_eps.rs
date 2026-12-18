// SQLite insert throughput. Args: rows batch sync(NORMAL|FULL|OFF) indexes(0|2) path
use std::time::Instant;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (rows, batch): (usize, usize) = (a[1].parse().unwrap(), a[2].parse().unwrap());
    let (sync, idx, path) = (&a[3], a[4] == "2", &a[5]);
    let _ = std::fs::remove_file(path);
    let mut db = rusqlite::Connection::open(path).unwrap();
    db.execute_batch(&format!("PRAGMA journal_mode=WAL; PRAGMA synchronous={sync};
        CREATE TABLE ev(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, host TEXT NOT NULL, kind TEXT NOT NULL, body TEXT NOT NULL);")).unwrap();
    if idx {
        db.execute_batch("CREATE INDEX ev_ts ON ev(ts); CREATE INDEX ev_host_kind ON ev(host, kind);").unwrap();
    }
    // ~500-byte event body, varied per row so pages do not compress trivially.
    let pad: String = (0..420).map(|i| (b'a' + (i * 7 % 26) as u8) as char).collect();
    let kinds = ["process", "file", "network", "dns", "auth"];
    let t = Instant::now();
    let mut i = 0;
    while i < rows {
        let tx = db.transaction().unwrap();
        {
            let mut st = tx.prepare_cached("INSERT INTO ev(ts, host, kind, body) VALUES (?1, ?2, ?3, ?4)").unwrap();
            for j in i..(i + batch).min(rows) {
                let body = format!("{{\"seq\":{j},\"pid\":{},\"cmd\":\"{}\"}}", j % 65536, &pad[(j % 50)..]);
                st.execute((j as i64, format!("host-{}", j % 20), kinds[j % 5], body)).unwrap();
            }
        }
        tx.commit().unwrap();
        i += batch;
    }
    let s = t.elapsed().as_secs_f64();
    let size = std::fs::metadata(path).unwrap().len() + std::fs::metadata(format!("{path}-wal")).map(|m| m.len()).unwrap_or(0);
    println!("rows={rows} batch={batch} sync={sync} indexes={} secs={s:.3} eps={:.0} bytes={size}", if idx {2} else {0}, rows as f64 / s);
}
