
use lowhunt_sdk::{Client, Error};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

fn serve<F>(count: usize, handler: F) -> (String, thread::JoinHandle<()>)
where
    F: Fn(&str) -> (u16, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handler = Arc::new(handler);
    let handle = thread::spawn(move || {
        for _ in 0..count {
            let (mut socket, _) = match listener.accept() {
                Ok(pair) => pair,
                Err(_) => return,
            };
            let mut buf = [0u8; 8192];
            let read = socket.read(&mut buf).unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..read]).to_string();
            let (status, body) = handler(&request);
            let response = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(response.as_bytes());
        }
    });
    (format!("http://{}", addr), handle)
}

#[test]
fn meta_is_parsed() {
    let (base, handle) = serve(1, |_req| {
        (200, r#"{"tool":"lowhunt","version":"2.1.0","checks":65}"#.to_string())
    });
    let client = Client::new(&base).expect("client");
    let meta = client.meta().expect("meta");
    assert_eq!(meta.version, "2.1.0");
    assert_eq!(meta.checks, 65);
    handle.join().unwrap();
}

#[test]
fn start_then_job_round_trip() {
    let responses = Arc::new(Mutex::new(vec![
        (200u16, r#"{"id":"job1"}"#.to_string()),
        (
            200,
            r#"{"id":"job1","status":"done","results":[{"target":{"url":"https://example.com"},"counts":{"high":1},"grade":"C","score":70.0,"findings":[{"check":"LH-SQL-001","severity":"high","confidence":"confirmed","title":"t","url":"u"}]}]}"#
                .to_string(),
        ),
    ]));
    let queue = Arc::clone(&responses);
    let (base, handle) = serve(2, move |_req| {
        let mut queue = queue.lock().unwrap();
        queue.remove(0)
    });
    let client = Client::new(&base).expect("client");
    let id = client.start(&["https://example.com"], None).expect("start");
    assert_eq!(id, "job1");
    let snapshot = client.wait(&id, Duration::from_secs(5)).expect("wait");
    assert_eq!(snapshot.status, "done");
    assert_eq!(snapshot.results.len(), 1);
    assert_eq!(snapshot.results[0].counts.get("high"), Some(&1));
    assert_eq!(snapshot.results[0].findings[0].check, "LH-SQL-001");
    handle.join().unwrap();
}

#[test]
fn api_errors_carry_status_and_message() {
    let (base, handle) = serve(1, |_req| (404, r#"{"error":"unknown job"}"#.to_string()));
    let client = Client::new(&base).expect("client");
    match client.job("nope") {
        Err(Error::Api { status, message }) => {
            assert_eq!(status, 404);
            assert!(message.contains("unknown job"), "{message}");
        }
        other => panic!("expected Api error, got {other:?}"),
    }
    handle.join().unwrap();
}

#[test]
fn token_header_is_sent() {
    let seen = Arc::new(Mutex::new(String::new()));
    let sink = Arc::clone(&seen);
    let (base, handle) = serve(1, move |request| {
        *sink.lock().unwrap() = request.to_string();
        (200, r#"{"tool":"lowhunt","version":"2.1.0","checks":1}"#.to_string())
    });
    let client = Client::new(&base).expect("client").with_token("s3cret");
    let _ = client.meta().expect("meta");
    assert!(seen.lock().unwrap().contains("X-Lowhunt-Token: s3cret"));
    handle.join().unwrap();
}

#[test]
fn https_is_rejected_with_a_clear_error() {
    match Client::new("https://127.0.0.1:8808") {
        Err(Error::Protocol(message)) => assert!(message.contains("TLS"), "{message}"),
        Ok(_) => panic!("expected a protocol error for https"),
        Err(other) => panic!("unexpected error: {other}"),
    }
}
