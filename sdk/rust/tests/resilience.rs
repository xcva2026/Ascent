use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use lowhunt_sdk::Client;

fn serve_once(responses: Vec<String>) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    thread::spawn(move || {
        for response in responses {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0u8; 4096];
                let read = stream.read(&mut buffer).unwrap_or(0);
                log.lock().unwrap().push(String::from_utf8_lossy(&buffer[..read]).to_string());
                let _ = stream.write_all(response.as_bytes());
            }
        }
    });
    (addr, seen)
}

fn ok(body: &str) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body)
}

fn unavailable(body: &str) -> String {
    format!("HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body)
}

#[test]
fn retries_a_transient_503_and_sends_the_client_header() {
    let (base, seen) = serve_once(vec![
        unavailable(r#"{"error":"temporary"}"#),
        ok(r#"{"tool":"lowhunt","version":"2.4.0","events":[{"n":1}]}"#),
    ]);
    let client = Client::new(&base).unwrap().with_retries(2).with_backoff(Duration::from_millis(1));
    let meta = client.meta().unwrap();
    assert_eq!(meta.tool, "lowhunt");
    let requests = seen.lock().unwrap();
    assert_eq!(requests.len(), 2, "expected one retry");
    assert!(requests[0].contains("X-Lowhunt-Client: rust/"));
}

#[test]
fn does_not_retry_a_404() {
    let body = r#"{"error":"unknown job"}"#;
    let response = format!(
        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let (base, seen) = serve_once(vec![response]);
    let client = Client::new(&base).unwrap().with_retries(3).with_backoff(Duration::from_millis(1));
    assert!(client.job("missing").is_err());
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn events_returns_the_array() {
    let (base, _seen) = serve_once(vec![ok(r#"{"events":[{"n":1},{"n":2}]}"#)]);
    let client = Client::new(&base).unwrap();
    let events = client.events("job1", 0).unwrap();
    assert_eq!(events.len(), 2);
}
