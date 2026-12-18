fn main() {
    println!("READY");
    std::thread::sleep(std::time::Duration::from_secs(idle_secs()));
}

fn idle_secs() -> u64 {
    std::env::var("SF_IDLE_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(30)
}
