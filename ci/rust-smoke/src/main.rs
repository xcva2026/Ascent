// Smoke client: proves the Rust SDK can talk to a real console in CI.
use lowhunt_sdk::Client;
use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let base = env::var("LOWHUNT_BASE").unwrap_or_else(|_| "http://127.0.0.1:8808".to_string());
    let mut client = match Client::new(&base) {
        Ok(client) => client,
        Err(error) => {
            eprintln!("client: {error}");
            return ExitCode::FAILURE;
        }
    };
    if let Ok(token) = env::var("LOWHUNT_TOKEN") {
        client = client.with_token(&token);
    }
    match client.meta() {
        Ok(meta) => {
            println!("rust-sdk: lowhunt {} · {} checks", meta.version, meta.checks);
            if meta.checks < 60 {
                eprintln!("unexpectedly small catalogue");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("meta: {error}");
            ExitCode::FAILURE
        }
    }
}
