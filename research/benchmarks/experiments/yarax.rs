// Compile N generated YARA rules, scan a 1 MiB buffer once, then idle so RSS can be sampled.
fn main() {
    let n: usize = std::env::args().nth(1).map(|s| s.parse().unwrap()).unwrap_or(1);
    let src: String = (0..n)
        .map(|i| format!("rule r{i} {{ strings: $a = \"marker-{i}-xyz\" $b = {{ 4D 5A ?? ?? {:02X} }} condition: $a or $b }}\n", i % 256))
        .collect();
    let rules = yara_x::compile(src.as_str()).unwrap();
    let mut scanner = yara_x::Scanner::new(&rules);
    let mut buf = vec![0u8; 1 << 20];
    buf[1000..1014].copy_from_slice(b"marker-0-xyz\0\0");
    let t = std::time::Instant::now();
    let hits = scanner.scan(&buf).unwrap().matching_rules().count();
    println!("rules={n} matches={hits} scan_1MiB_us={}", t.elapsed().as_micros());
    println!("READY");
    std::thread::sleep(std::time::Duration::from_secs(idle_secs()));
}

fn idle_secs() -> u64 {
    std::env::var("SF_IDLE_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(30)
}
