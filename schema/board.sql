-- C:\Users\shi\Desktop\智能体控制台\.board.db

CREATE TABLE artifacts (
    artifact_id TEXT PRIMARY KEY,
    run_id      TEXT NOT NULL,
    task_id     TEXT NOT NULL,
    path        TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    size        INTEGER NOT NULL,
    created     TEXT NOT NULL
);

-- rows in artifacts: 9

CREATE TABLE runs (
    run_id      TEXT NOT NULL,
    task_id     TEXT NOT NULL,
    role        TEXT NOT NULL,
    status      TEXT NOT NULL,          -- running | done | failed | timeout | aborted
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    input_path  TEXT DEFAULT '',
    output_path TEXT DEFAULT '',
    log_path    TEXT DEFAULT '',
    model       TEXT DEFAULT '',
    exit_code   INTEGER,
    note        TEXT DEFAULT '',
    PRIMARY KEY (run_id, task_id)
);

-- rows in runs: 10

CREATE INDEX idx_art_task     ON artifacts(task_id);

CREATE UNIQUE INDEX idx_one_running
    ON runs(task_id) WHERE status = 'running';

CREATE INDEX idx_runs_started ON runs(started_at);

CREATE INDEX idx_runs_task    ON runs(task_id);
