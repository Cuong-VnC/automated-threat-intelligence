PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS imports(
 id INTEGER PRIMARY KEY, origin TEXT NOT NULL, source_run_id TEXT, digest TEXT UNIQUE NOT NULL,
 metadata TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS alerts(
 id INTEGER PRIMARY KEY, import_id INTEGER REFERENCES imports ON DELETE CASCADE,
 source_id TEXT, payload TEXT NOT NULL, UNIQUE(import_id,source_id));
CREATE TABLE IF NOT EXISTS indicators(
 id INTEGER PRIMARY KEY, namespace TEXT,kind TEXT,value TEXT,normalizer INTEGER DEFAULT 1,
 UNIQUE(namespace,kind,value,normalizer));
CREATE TABLE IF NOT EXISTS occurrences(
 alert_id INTEGER REFERENCES alerts ON DELETE CASCADE, position INTEGER, indicator_id INTEGER REFERENCES indicators,
 kind TEXT, display TEXT, scope TEXT, handling TEXT, reason TEXT, PRIMARY KEY(alert_id,position));
CREATE TABLE IF NOT EXISTS providers(
 code TEXT PRIMARY KEY,paused_until TEXT,enabled INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS runs(
 id TEXT PRIMARY KEY, import_id INTEGER REFERENCES imports ON DELETE CASCADE, mode TEXT CHECK(mode IN ('fixture','live')),
 created TEXT, finished TEXT,status TEXT,policy TEXT,approval TEXT,approved_at TEXT,plan TEXT);
CREATE TABLE IF NOT EXISTS observations(
 id INTEGER PRIMARY KEY,indicator_id INTEGER REFERENCES indicators, provider TEXT REFERENCES providers,
 mode TEXT,profile TEXT,result TEXT,fetched TEXT,expires TEXT,evidence TEXT, UNIQUE(id,indicator_id,provider,mode));
CREATE TABLE IF NOT EXISTS checks(
 id INTEGER PRIMARY KEY,run_id TEXT REFERENCES runs ON DELETE CASCADE,indicator_id INTEGER REFERENCES indicators,
 provider TEXT REFERENCES providers,mode TEXT,profile TEXT,state TEXT,reason TEXT,observation_id INTEGER,
 cache_hit INTEGER DEFAULT 0, UNIQUE(run_id,indicator_id,provider),
 FOREIGN KEY(observation_id,indicator_id,provider,mode) REFERENCES observations(id,indicator_id,provider,mode));
CREATE TABLE IF NOT EXISTS attempts(
 id INTEGER PRIMARY KEY,check_id INTEGER REFERENCES checks ON DELETE CASCADE, sequence INTEGER,
 started TEXT,finished TEXT,http INTEGER,outcome TEXT,elapsed_ms INTEGER, UNIQUE(check_id,sequence));
CREATE TABLE IF NOT EXISTS ioc_scores(
 run_id TEXT REFERENCES runs ON DELETE CASCADE,indicator_id INTEGER REFERENCES indicators,
 score INTEGER CHECK(score BETWEEN 0 AND 100),detail TEXT, PRIMARY KEY(run_id,indicator_id));
CREATE TABLE IF NOT EXISTS alert_scores(
 id INTEGER PRIMARY KEY,run_id TEXT REFERENCES runs ON DELETE CASCADE,alert_id INTEGER REFERENCES alerts ON DELETE CASCADE,
 leading_indicator_id INTEGER REFERENCES indicators,score INTEGER CHECK(score BETWEEN 0 AND 100),
 priority TEXT,detail TEXT, UNIQUE(run_id,alert_id));
CREATE TABLE IF NOT EXISTS reviews(
 id INTEGER PRIMARY KEY,score_id INTEGER REFERENCES alert_scores ON DELETE CASCADE,
 decision TEXT,rationale TEXT,created TEXT,analyst_ref TEXT DEFAULT 'local');
CREATE INDEX IF NOT EXISTS obs_cache ON observations(indicator_id,provider,mode,profile,fetched DESC);
CREATE INDEX IF NOT EXISTS occ_indicator ON occurrences(indicator_id);
CREATE INDEX IF NOT EXISTS queue ON checks(run_id,state);
CREATE INDEX IF NOT EXISTS timing ON attempts(started,check_id);
CREATE INDEX IF NOT EXISTS ranking ON alert_scores(run_id,priority);
CREATE INDEX IF NOT EXISTS decisions ON reviews(score_id,created);
CREATE UNIQUE INDEX IF NOT EXISTS one_running ON runs(status) WHERE status='running';
CREATE TABLE IF NOT EXISTS case_notes(
 id INTEGER PRIMARY KEY, subject TEXT NOT NULL,
 decision TEXT NOT NULL CHECK(decision IN ('review','escalate','benign')),
 rationale TEXT NOT NULL CHECK(length(rationale) BETWEEN 1 AND 180),
 created TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS by_subject ON case_notes(subject,id);
