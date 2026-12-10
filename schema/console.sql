-- C:\Users\shi\Desktop\智能体控制台\.console.db

CREATE TABLE attachments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rel TEXT NOT NULL, name TEXT NOT NULL, path TEXT NOT NULL,
  size INTEGER DEFAULT 0, sha TEXT DEFAULT '', origin TEXT DEFAULT 'files',
  added_at TEXT NOT NULL, note TEXT DEFAULT ''
);

-- rows in attachments: 0

CREATE TABLE chats (
  id INTEGER PRIMARY KEY AUTOINCREMENT, session TEXT UNIQUE NOT NULL,
  agent TEXT DEFAULT 'ctf-commander', title TEXT DEFAULT '',
  created TEXT NOT NULL, updated TEXT NOT NULL
);

-- rows in chats: 1

CREATE TABLE flags (
  rel TEXT PRIMARY KEY, seq TEXT DEFAULT '', title TEXT DEFAULT '',
  flag TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
  source TEXT DEFAULT '', worker TEXT DEFAULT '',
  created TEXT NOT NULL, updated TEXT NOT NULL
);

-- rows in flags: 14

CREATE TABLE messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT, session TEXT NOT NULL,
  role TEXT NOT NULL, text TEXT DEFAULT '', files TEXT DEFAULT '',
  created TEXT NOT NULL
);

-- rows in messages: 1

CREATE TABLE queue(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  rel TEXT NOT NULL,
  agent TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  session TEXT,
  flag TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  score REAL,
  created TEXT NOT NULL,
  started TEXT,
  finished TEXT,
  note TEXT
, log TEXT, suspect INTEGER DEFAULT 0, suspect_reason TEXT);

-- rows in queue: 13

CREATE TABLE sqlite_sequence(name,seq);

-- rows in sqlite_sequence: 3

CREATE INDEX idx_att_rel ON attachments(rel);

CREATE INDEX idx_msg_session ON messages(session);

CREATE UNIQUE INDEX idx_queue_rel ON queue(rel);
