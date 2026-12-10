-- C:\ctf_arena\.cf_blackboard.db

CREATE TABLE attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, rel TEXT NOT NULL, worker TEXT DEFAULT '',
  hypothesis TEXT NOT NULL, result TEXT DEFAULT '', created TEXT NOT NULL);

-- rows in attempts: 40

CREATE TABLE facts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, topic TEXT NOT NULL, fact TEXT NOT NULL,
  source TEXT DEFAULT '', created TEXT NOT NULL);

-- rows in facts: 0

CREATE TABLE solved (
  rel TEXT PRIMARY KEY, flag TEXT NOT NULL, worker TEXT DEFAULT '',
  created TEXT NOT NULL);

-- rows in solved: 1

CREATE TABLE sqlite_sequence(name,seq);

-- rows in sqlite_sequence: 2

CREATE INDEX idx_attempts_rel ON attempts(rel);

CREATE INDEX idx_facts_topic ON facts(topic);

-- DACTF source-linked evidence ledger
CREATE TABLE evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rel TEXT NOT NULL,
  kind TEXT NOT NULL,
  source TEXT NOT NULL,
  summary TEXT NOT NULL,
  confidence REAL DEFAULT 0.5,
  worker TEXT DEFAULT '',
  created TEXT NOT NULL,
  UNIQUE(rel, kind, source, summary)
);
CREATE INDEX idx_evidence_rel ON evidence(rel);
