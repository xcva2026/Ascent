//! Dependency-free client for the lowhunt console API.
//!
//! The console speaks plain JSON over HTTP, so this crate is a small blocking
//! client built on `std::net` with its own JSON parser. No crates, no async
//! runtime, no TLS stack: `https` is rejected with a clear error rather than
//! silently downgraded.
//!
//! ```no_run
//! use lowhunt_sdk::Client;
//! let api = Client::new("http://127.0.0.1:8808").unwrap().with_token("secret");
//! let meta = api.meta().unwrap();
//! println!("{}", meta.version);
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

// --------------------------------------------------------------------------- //
// errors
// --------------------------------------------------------------------------- //

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Protocol(String),
    Api { status: u16, message: String },
    Json(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io: {e}"),
            Error::Protocol(m) => write!(f, "protocol: {m}"),
            Error::Api { status, message } => write!(f, "api {status}: {message}"),
            Error::Json(m) => write!(f, "json: {m}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Error::Io(value)
    }
}

// --------------------------------------------------------------------------- //
// a tiny JSON value
// --------------------------------------------------------------------------- //

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(map) => map.get(key),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Json::Num(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        self.as_f64().map(|n| n as i64)
    }

    pub fn as_arr(&self) -> &[Json] {
        match self {
            Json::Arr(items) => items,
            _ => &[],
        }
    }

    pub fn as_obj(&self) -> Option<&BTreeMap<String, Json>> {
        match self {
            Json::Obj(map) => Some(map),
            _ => None,
        }
    }
}

/// Parse one JSON document. Small on purpose: the console never sends anything
/// this parser cannot handle, and a dependency-free client is the point.
pub fn parse_json(input: &str) -> Result<Json, Error> {
    let bytes: Vec<char> = input.chars().collect();
    let mut pos = 0usize;
    let value = parse_value(&bytes, &mut pos)?;
    skip_ws(&bytes, &mut pos);
    Ok(value)
}

fn skip_ws(chars: &[char], pos: &mut usize) {
    while *pos < chars.len() && chars[*pos].is_whitespace() {
        *pos += 1;
    }
}

fn parse_value(chars: &[char], pos: &mut usize) -> Result<Json, Error> {
    skip_ws(chars, pos);
    let ch = *chars.get(*pos).ok_or_else(|| Error::Json("unexpected end".into()))?;
    match ch {
        'n' => expect(chars, pos, "null").map(|_| Json::Null),
        't' => expect(chars, pos, "true").map(|_| Json::Bool(true)),
        'f' => expect(chars, pos, "false").map(|_| Json::Bool(false)),
        '"' => parse_string(chars, pos).map(Json::Str),
        '[' => {
            *pos += 1;
            let mut items = Vec::new();
            loop {
                skip_ws(chars, pos);
                if chars.get(*pos) == Some(&']') {
                    *pos += 1;
                    return Ok(Json::Arr(items));
                }
                items.push(parse_value(chars, pos)?);
                skip_ws(chars, pos);
                match chars.get(*pos) {
                    Some(',') => *pos += 1,
                    Some(']') => {
                        *pos += 1;
                        return Ok(Json::Arr(items));
                    }
                    _ => return Err(Error::Json("expected ',' or ']'".into())),
                }
            }
        }
        '{' => {
            *pos += 1;
            let mut map = BTreeMap::new();
            loop {
                skip_ws(chars, pos);
                if chars.get(*pos) == Some(&'}') {
                    *pos += 1;
                    return Ok(Json::Obj(map));
                }
                let key = parse_string(chars, pos)?;
                skip_ws(chars, pos);
                if chars.get(*pos) != Some(&':') {
                    return Err(Error::Json("expected ':'".into()));
                }
                *pos += 1;
                let value = parse_value(chars, pos)?;
                map.insert(key, value);
                skip_ws(chars, pos);
                match chars.get(*pos) {
                    Some(',') => *pos += 1,
                    Some('}') => {
                        *pos += 1;
                        return Ok(Json::Obj(map));
                    }
                    _ => return Err(Error::Json("expected ',' or '}'".into())),
                }
            }
        }
        _ => parse_number(chars, pos),
    }
}

fn expect(chars: &[char], pos: &mut usize, literal: &str) -> Result<(), Error> {
    for expected in literal.chars() {
        if chars.get(*pos) != Some(&expected) {
            return Err(Error::Json(format!("expected {literal}")));
        }
        *pos += 1;
    }
    Ok(())
}

fn parse_string(chars: &[char], pos: &mut usize) -> Result<String, Error> {
    if chars.get(*pos) != Some(&'"') {
        return Err(Error::Json("expected string".into()));
    }
    *pos += 1;
    let mut out = String::new();
    while let Some(&ch) = chars.get(*pos) {
        *pos += 1;
        match ch {
            '"' => return Ok(out),
            '\\' => {
                let esc = *chars.get(*pos).ok_or_else(|| Error::Json("bad escape".into()))?;
                *pos += 1;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{8}'),
                    'f' => out.push('\u{c}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let hex: String = chars.get(*pos..*pos + 4)
                            .ok_or_else(|| Error::Json("bad \\u escape".into()))?
                            .iter()
                            .collect();
                        *pos += 4;
                        let code = u32::from_str_radix(&hex, 16)
                            .map_err(|_| Error::Json("bad hex".into()))?;
                        out.push(char::from_u32(code).unwrap_or('?'));
                    }
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
    Err(Error::Json("unterminated string".into()))
}

fn parse_number(chars: &[char], pos: &mut usize) -> Result<Json, Error> {
    let start = *pos;
    while let Some(&ch) = chars.get(*pos) {
        if ch == '-' || ch == '+' || ch == '.' || ch == 'e' || ch == 'E' || ch.is_ascii_digit() {
            *pos += 1;
        } else {
            break;
        }
    }
    let text: String = chars[start..*pos].iter().collect();
    text.parse::<f64>()
        .map(Json::Num)
        .map_err(|_| Error::Json(format!("bad number {text:?}")))
}

// --------------------------------------------------------------------------- //
// client
// --------------------------------------------------------------------------- //

#[derive(Debug, Clone)]
pub struct Meta {
    pub tool: String,
    pub version: String,
    pub checks: i64,
}

#[derive(Debug, Clone)]
pub struct Check {
    pub id: String,
    pub name: String,
    pub severity: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub check: String,
    pub severity: String,
    pub confidence: String,
    pub title: String,
    pub url: String,
}

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub target: String,
    pub counts: BTreeMap<String, i64>,
    pub grade: String,
    pub score: f64,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    pub id: String,
    pub status: String,
    pub error: Option<String>,
    pub results: Vec<ScanResult>,
}

pub struct Client {
    host: String,
    port: u16,
    base_path: String,
    token: Option<String>,
    timeout: Duration,
    retries: u32,
    backoff: Duration,
    client_id: String,
}

impl Client {
    /// Only `http://` is supported: the crate ships no TLS stack.
    pub fn new(base: &str) -> Result<Self, Error> {
        let rest = base
            .strip_prefix("http://")
            .ok_or_else(|| Error::Protocol("only http:// is supported (no TLS in this crate)".into()))?;
        let (authority, path) = match rest.split_once('/') {
            Some((a, p)) => (a, format!("/{p}")),
            None => (rest, String::new()),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().map_err(|_| Error::Protocol("bad port".into()))?),
            None => (authority.to_string(), 80),
        };
        Ok(Self {
            host,
            port,
            base_path: path.trim_end_matches('/').to_string(),
            token: None,
            timeout: Duration::from_secs(30),
            retries: 0,
            backoff: Duration::from_millis(200),
            client_id: "rust/1.0.0b2".to_string(),
        })
    }

    pub fn with_token(mut self, token: &str) -> Self {
        self.token = Some(token.to_string());
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Extra attempts for 429/5xx and transport errors (404 is never retried).
    pub fn with_retries(mut self, retries: u32) -> Self {
        self.retries = retries;
        self
    }

    /// Base delay; each retry doubles it.
    pub fn with_backoff(mut self, backoff: Duration) -> Self {
        self.backoff = backoff;
        self
    }

    fn request(&self, method: &str, path: &str, body: Option<&str>) -> Result<(u16, String), Error> {
        let stream = TcpStream::connect((self.host.as_str(), self.port))?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        let payload = body.unwrap_or("");
        let mut request = format!(
            "{method} {full} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept: application/json\r\n",
            full = format!("{}{}", self.base_path, path),
            host = self.host
        );
        request.push_str(&format!("X-Lowhunt-Client: {}\r\n", self.client_id));
        if let Some(token) = &self.token {
            request.push_str(&format!("X-Lowhunt-Token: {token}\r\n"));
        }
        if body.is_some() {
            request.push_str("Content-Type: application/json\r\n");
            request.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        request.push_str("\r\n");
        request.push_str(payload);

        let mut stream = stream;
        stream.write_all(request.as_bytes())?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw)?;
        parse_response(&raw)
    }

    /// True for statuses that mean "busy", not "wrong".
    fn retryable(status: u16) -> bool {
        matches!(status, 429 | 500 | 502 | 503 | 504)
    }

    fn call(&self, method: &str, path: &str, body: Option<String>) -> Result<Json, Error> {
        let mut attempt = 0u32;
        loop {
            match self.request(method, path, body.as_deref()) {
                Ok((status, text)) => {
                    if (200..300).contains(&status) {
                        return parse_json(&text);
                    }
                    let value = parse_json(&text).ok();
                    let message = value
                        .as_ref()
                        .and_then(|v| v.get("error"))
                        .and_then(|v| v.as_str())
                        .unwrap_or(&text)
                        .to_string();
                    if Self::retryable(status) && attempt < self.retries {
                        attempt += 1;
                        std::thread::sleep(self.backoff * (1u32 << (attempt - 1)));
                        continue;
                    }
                    return Err(Error::Api { status, message });
                }
                Err(err) => {
                    if attempt < self.retries {
                        attempt += 1;
                        std::thread::sleep(self.backoff * (1u32 << (attempt - 1)));
                        continue;
                    }
                    return Err(err);
                }
            }
        }
    }

    /// Incremental events for a job. Poll with a moving cursor.
    pub fn events(&self, id: &str, since: i64) -> Result<Vec<Json>, Error> {
        let value = self.call("GET", &format!("/api/v1/jobs/{id}?since={since}"), None)?;
        Ok(value
            .get("events")
            .map(|v| v.as_arr().to_vec())
            .unwrap_or_default())
    }

    pub fn meta(&self) -> Result<Meta, Error> {
        let value = self.call("GET", "/api/v1/meta", None)?;
        Ok(Meta {
            tool: value.get("tool").and_then(|v| v.as_str()).unwrap_or("lowhunt").to_string(),
            version: value.get("version").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            checks: value.get("checks").and_then(|v| v.as_i64()).unwrap_or(0),
        })
    }

    pub fn checks(&self) -> Result<Vec<Check>, Error> {
        let value = self.call("GET", "/api/v1/checks", None)?;
        let mut out = Vec::new();
        for row in value.get("checks").map(|v| v.as_arr()).unwrap_or(&[]) {
            out.push(Check {
                id: row.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                name: row.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                severity: row.get("severity").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                tags: row.get("tags").map(|v| v.as_arr()).unwrap_or(&[])
                    .iter().filter_map(|t| t.as_str().map(str::to_string)).collect(),
            });
        }
        Ok(out)
    }

    pub fn start(&self, targets: &[&str], options: Option<&str>) -> Result<String, Error> {
        let joined = targets.join("\n");
        let body = format!(
            "{{\"targets\":{},\"options\":{}}}",
            json_string(&joined),
            options.unwrap_or("{}")
        );
        let value = self.call("POST", "/api/v1/jobs", Some(body))?;
        Ok(value.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string())
    }

    /// Long-poll form of `job`: returns on news, completion, or timeout.
    pub fn job_wait(&self, id: &str, since: i64, wait_seconds: f64) -> Result<Json, Error> {
        let path = format!("/api/v1/jobs/{}?since={}&wait={}", id, since, wait_seconds);
        self.call("GET", &path, None)
    }

    pub fn job(&self, id: &str) -> Result<Snapshot, Error> {
        let value = self.call("GET", &format!("/api/v1/jobs/{id}?since=0"), None)?;
        Ok(snapshot_from(&value))
    }

    pub fn wait(&self, id: &str, timeout: Duration) -> Result<Snapshot, Error> {
        let deadline = Instant::now() + timeout;
        loop {
            let snapshot = self.job(id)?;
            match snapshot.status.as_str() {
                "done" | "error" | "cancelled" => return Ok(snapshot),
                _ => {}
            }
            if Instant::now() >= deadline {
                return Err(Error::Protocol(format!("job {id} did not finish in {timeout:?}")));
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    pub fn cancel(&self, id: &str) -> Result<(), Error> {
        self.call("POST", &format!("/api/v1/jobs/{id}/cancel"), Some("{}".into()))?;
        Ok(())
    }

    pub fn history(&self) -> Result<Vec<String>, Error> {
        let value = self.call("GET", "/api/v1/history", None)?;
        Ok(value
            .get("history")
            .map(|v| v.as_arr())
            .unwrap_or(&[])
            .iter()
            .filter_map(|row| row.get("id").and_then(|v| v.as_str()).map(str::to_string))
            .collect())
    }

    pub fn diff(&self, baseline: &str, current: &str) -> Result<Json, Error> {
        let body = format!(
            "{{\"baseline\":{},\"current\":{}}}",
            json_string(baseline),
            json_string(current)
        );
        self.call("POST", "/api/v1/diff", Some(body))
    }
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn snapshot_from(value: &Json) -> Snapshot {
    let mut results = Vec::new();
    for row in value.get("results").map(|v| v.as_arr()).unwrap_or(&[]) {
        let mut counts = BTreeMap::new();
        if let Some(map) = row.get("counts").and_then(|v| v.as_obj()) {
            for (key, val) in map {
                if let Some(n) = val.as_i64() {
                    counts.insert(key.clone(), n);
                }
            }
        }
        let mut findings = Vec::new();
        for item in row.get("findings").map(|v| v.as_arr()).unwrap_or(&[]) {
            findings.push(Finding {
                check: item.get("check").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                severity: item.get("severity").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                confidence: item.get("confidence").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                title: item.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                url: item.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            });
        }
        results.push(ScanResult {
            target: row.get("target").and_then(|t| t.get("url")).and_then(|v| v.as_str()).unwrap_or("").to_string(),
            counts,
            grade: row.get("grade").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            score: row.get("score").and_then(|v| v.as_f64()).unwrap_or(0.0),
            findings,
        });
    }
    Snapshot {
        id: value.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        status: value.get("status").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        error: value.get("error").and_then(|v| v.as_str()).map(str::to_string),
        results,
    }
}

fn parse_response(raw: &[u8]) -> Result<(u16, String), Error> {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| Error::Protocol("missing header terminator".into()))?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| Error::Protocol("bad status line".into()))?;
    let lower = head.to_ascii_lowercase();
    let body = if lower.contains("transfer-encoding: chunked") {
        dechunk(body)?
    } else {
        body.to_string()
    };
    Ok((status, body))
}

fn dechunk(body: &str) -> Result<String, Error> {
    let mut out = String::new();
    let mut rest = body;
    loop {
        let (size_line, tail) = rest
            .split_once("\r\n")
            .ok_or_else(|| Error::Protocol("bad chunk".into()))?;
        let size = usize::from_str_radix(size_line.trim(), 16)
            .map_err(|_| Error::Protocol("bad chunk size".into()))?;
        if size == 0 {
            break;
        }
        if tail.len() < size {
            return Err(Error::Protocol("short chunk".into()));
        }
        out.push_str(&tail[..size]);
        rest = tail[size..].trim_start_matches("\r\n");
    }
    Ok(out)
}
