-- lowhunt asset store. One file, SQLite, WAL, no ORM.
--
-- Why a database at all: before this, every scan left a JSON file in
-- reports/<host>/ and nothing could answer "what did this host look like last
-- week". The store keeps identity across runs: a finding keeps its row, and each
-- run adds an occurrence, so "is it still open" is one query instead of a
-- directory walk.
--
-- Nothing here stores a response body. Evidence lives in the report JSON; the
-- store keeps the pointer and the shape, so the file stays small enough to keep
-- for years.

PRAGMA foreign_keys = ON;

-- 1. meta: schema version and generator identity.
CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT
);

-- 2. run: one scan.
CREATE TABLE IF NOT EXISTS run (
  id           INTEGER PRIMARY KEY,
  started_at   TEXT NOT NULL,
  finished_at  TEXT,
  target       TEXT NOT NULL,
  host         TEXT NOT NULL,
  profile      TEXT,
  version      TEXT,
  rules_sha    TEXT,
  requests     INTEGER DEFAULT 0,
  pages        INTEGER DEFAULT 0,
  checks_run   INTEGER DEFAULT 0,
  check_errors INTEGER DEFAULT 0,
  elapsed_s    REAL,
  risk_score   REAL,
  grade        TEXT,
  report_path  TEXT
);

-- 3. host: accumulated across runs.
CREATE TABLE IF NOT EXISTS host (
  id         INTEGER PRIMARY KEY,
  name       TEXT UNIQUE NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen  TEXT NOT NULL,
  port       INTEGER,
  scheme     TEXT
);

-- 4. tech: one row per detected stack, with the source that proved it.
CREATE TABLE IF NOT EXISTS tech (
  host_id    INTEGER NOT NULL REFERENCES host(id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  version    TEXT,
  source     TEXT NOT NULL,
  confidence TEXT NOT NULL,
  first_seen TEXT,
  PRIMARY KEY (host_id, name, source)
);

-- 5. endpoint: every URL the crawl or a check actually fetched.
CREATE TABLE IF NOT EXISTS endpoint (
  id           INTEGER PRIMARY KEY,
  host_id      INTEGER NOT NULL REFERENCES host(id) ON DELETE CASCADE,
  path         TEXT NOT NULL,
  method       TEXT NOT NULL DEFAULT 'GET',
  first_seen   TEXT NOT NULL,
  last_seen    TEXT NOT NULL,
  status       INTEGER,
  content_type TEXT,
  size         INTEGER,
  UNIQUE (host_id, method, path)
);

-- 6. param: the parameter inventory the checks iterate.
CREATE TABLE IF NOT EXISTS param (
  endpoint_id INTEGER NOT NULL REFERENCES endpoint(id) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  location    TEXT NOT NULL,
  type        TEXT,
  role        TEXT,
  probed      INTEGER NOT NULL DEFAULT 0,
  first_seen  TEXT,
  PRIMARY KEY (endpoint_id, location, name)
);

-- 7. finding: identity across runs, keyed by the fingerprint the report already uses.
CREATE TABLE IF NOT EXISTS finding (
  id             INTEGER PRIMARY KEY,
  fingerprint    TEXT UNIQUE NOT NULL,
  check_id       TEXT NOT NULL,
  severity       TEXT NOT NULL,
  confidence     TEXT NOT NULL,
  evidence_level TEXT,
  title          TEXT,
  url            TEXT NOT NULL,
  first_seen     TEXT NOT NULL,
  last_seen      TEXT NOT NULL,
  status         TEXT NOT NULL DEFAULT 'open',
  status_at      TEXT,
  status_note    TEXT,
  ai_verdict     TEXT,
  body           TEXT
);

-- 8. occurrence: the same finding seen again in a later run.
CREATE TABLE IF NOT EXISTS occurrence (
  finding_id INTEGER NOT NULL REFERENCES finding(id) ON DELETE CASCADE,
  run_id     INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
  at         TEXT NOT NULL,
  url        TEXT NOT NULL,
  evidence   TEXT,
  PRIMARY KEY (finding_id, run_id, url)
);

-- 9. check_metric: what ran, what fired, what raised.
CREATE TABLE IF NOT EXISTS check_metric (
  run_id   INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
  check_id TEXT NOT NULL,
  ran      INTEGER NOT NULL DEFAULT 0,
  hits     INTEGER NOT NULL DEFAULT 0,
  errors   INTEGER NOT NULL DEFAULT 0,
  ms       INTEGER,
  PRIMARY KEY (run_id, check_id)
);

-- 10. response_cache: the L2 cache that survives a process restart.
CREATE TABLE IF NOT EXISTS response_cache (
  key        TEXT PRIMARY KEY,
  method     TEXT NOT NULL,
  url        TEXT NOT NULL,
  status     INTEGER,
  headers    TEXT,
  body_sha   TEXT,
  body_path  TEXT,
  bytes      INTEGER,
  fetched_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  identity   TEXT
);

-- 11. kb_cache: parsed knowledge-base rows, so a scan does not re-parse 9 MB.
CREATE TABLE IF NOT EXISTS kb_cache (
  name     TEXT NOT NULL,
  key      TEXT NOT NULL,
  value    TEXT,
  digested TEXT,
  built_at TEXT NOT NULL,
  PRIMARY KEY (name, key)
);

-- 12. change: what appeared, disappeared or moved between two runs.
CREATE TABLE IF NOT EXISTS change (
  id      INTEGER PRIMARY KEY,
  host_id INTEGER NOT NULL REFERENCES host(id) ON DELETE CASCADE,
  run_id  INTEGER REFERENCES run(id) ON DELETE SET NULL,
  at      TEXT NOT NULL,
  kind    TEXT NOT NULL,
  subject TEXT NOT NULL,
  detail  TEXT
);

-- 13. tag: finding tags, normalised so "every cors finding" is an index hit.
CREATE TABLE IF NOT EXISTS tag (
  finding_id INTEGER NOT NULL REFERENCES finding(id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  PRIMARY KEY (finding_id, name)
);

-- 14. cwe and 15. owasp: the reference vocabulary a report links to.
CREATE TABLE IF NOT EXISTS cwe (
  id     TEXT PRIMARY KEY,
  name   TEXT,
  parent TEXT
);

CREATE TABLE IF NOT EXISTS owasp (
  id      TEXT PRIMARY KEY,
  name    TEXT,
  edition TEXT
);

CREATE INDEX IF NOT EXISTS idx_finding_check  ON finding(check_id);
CREATE INDEX IF NOT EXISTS idx_finding_sev    ON finding(severity, status);
CREATE INDEX IF NOT EXISTS idx_occurrence_run ON occurrence(run_id);
CREATE INDEX IF NOT EXISTS idx_endpoint_host  ON endpoint(host_id);
CREATE INDEX IF NOT EXISTS idx_change_host    ON change(host_id, at);
CREATE INDEX IF NOT EXISTS idx_cache_expiry   ON response_cache(expires_at);

-- finding_fts: full text over findings, so "where did I see server-status" works.
CREATE VIRTUAL TABLE IF NOT EXISTS finding_fts USING fts5(
  title, check_id, url, body,
  content='finding', content_rowid='id', tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS finding_ai AFTER INSERT ON finding BEGIN
  INSERT INTO finding_fts(rowid, title, check_id, url, body)
  VALUES (new.id, new.title, new.check_id, new.url, '');
END;

CREATE TRIGGER IF NOT EXISTS finding_ad AFTER DELETE ON finding BEGIN
  INSERT INTO finding_fts(finding_fts, rowid, title, check_id, url, body)
  VALUES ('delete', old.id, old.title, old.check_id, old.url, '');
END;

CREATE TRIGGER IF NOT EXISTS finding_au AFTER UPDATE ON finding BEGIN
  INSERT INTO finding_fts(finding_fts, rowid, title, check_id, url, body)
  VALUES ('delete', old.id, old.title, old.check_id, old.url, '');
  INSERT INTO finding_fts(rowid, title, check_id, url, body)
  VALUES (new.id, new.title, new.check_id, new.url, '');
END;

INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', '1');
