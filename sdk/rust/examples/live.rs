use std::env;
use std::time::Duration;

fn main() {
    let base = env::var("LOWHUNT_BASE").unwrap();
    let token = env::var("LOWHUNT_TOKEN").unwrap();
    let target = env::var("LOWHUNT_TARGET").unwrap();

    let client = lowhunt_sdk::Client::new(&base).unwrap()
        .with_token(&token)
        .with_timeout(Duration::from_secs(60));

    let meta = client.meta().expect("meta");
    println!("rust-sdk meta: {} {}", meta.version, meta.checks);

    let options = r#"{"profile":"quick","max_pages":1,"rate":300,"max_requests":300}"#;
    let id = client.start(&[target.as_str()], Some(options)).expect("start");
    println!("rust-sdk job: {}", id);

    let snap = client.wait(&id, Duration::from_secs(180)).expect("wait");
    let findings: usize = snap.results.iter().map(|r| r.findings.len()).sum();
    println!("rust-sdk snapshot: {} results {} findings {}", snap.status, snap.results.len(), findings);

    match client.history() {
        Ok(rows) => println!("rust-sdk history: {}", rows.len()),
        Err(error) => println!("rust-sdk history error: {}", error),
    }
}