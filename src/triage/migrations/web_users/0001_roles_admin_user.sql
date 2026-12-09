-- web_users migration 1: roles admin user.
-- Module 7: rebuild users with the new role CHECK; viewer becomes user.

CREATE TABLE users_new (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'user')),
    totp_secret TEXT,
    totp_confirmed INTEGER NOT NULL DEFAULT 0,
    totp_last_counter INTEGER NOT NULL DEFAULT 0,
    must_change_password INTEGER NOT NULL DEFAULT 1,
    active INTEGER NOT NULL DEFAULT 1,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    created_by TEXT,
    last_login TEXT
);

INSERT INTO users_new (id, username, password_hash, role, totp_secret, totp_confirmed, totp_last_counter, must_change_password, active, failed_logins, locked_until, created_at, created_by, last_login) SELECT id, username, password_hash, CASE role WHEN 'viewer' THEN 'user' ELSE role END, totp_secret, totp_confirmed, totp_last_counter, must_change_password, active, failed_logins, locked_until, created_at, created_by, last_login FROM users;

DROP TABLE users;

ALTER TABLE users_new RENAME TO users;
