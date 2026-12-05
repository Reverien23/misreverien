// Database + password hashing. Uses Node's built-in SQLite (Node 22.13 or newer).
const { DatabaseSync } = require('node:sqlite');
const crypto = require('node:crypto');
const path = require('node:path');

const db = new DatabaseSync(process.env.DB_FILE || path.join(__dirname, 'school.db'));
db.exec(`
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','teacher','parent')),
  pass TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  token TEXT PRIMARY KEY,                       -- sha256 of the cookie value
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS students(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  class TEXT NOT NULL,
  parent_id INTEGER REFERENCES users(id) ON DELETE SET NULL);
CREATE TABLE IF NOT EXISTS lessons(
  id INTEGER PRIMARY KEY,
  teacher_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  weekday INTEGER NOT NULL CHECK(weekday BETWEEN 0 AND 4),   -- 0 = Monday
  code TEXT NOT NULL, subject TEXT NOT NULL, room TEXT,
  start_time TEXT NOT NULL, end_time TEXT NOT NULL, tag TEXT,
  kind TEXT NOT NULL DEFAULT 'class' CHECK(kind IN ('class','event')));   -- 'event' = staff meeting etc.
CREATE TABLE IF NOT EXISTS tasks(
  id INTEGER PRIMARY KEY,
  teacher_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code TEXT NOT NULL, subject TEXT NOT NULL DEFAULT '', title TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('assignment','homework')),
  due TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS incidents(
  id INTEGER PRIMARY KEY,
  teacher_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK(kind IN ('absence','incident')), day TEXT NOT NULL, note TEXT);
CREATE TABLE IF NOT EXISTS results(
  id INTEGER PRIMARY KEY,
  student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
  subject TEXT NOT NULL, score INTEGER NOT NULL CHECK(score BETWEEN 0 AND 100));
CREATE TABLE IF NOT EXISTS attendance(
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL CHECK(kind IN ('student','teacher')),
  person_id INTEGER NOT NULL, day TEXT NOT NULL, present INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS payments(              -- admin only
  id INTEGER PRIMARY KEY,
  student_id INTEGER REFERENCES students(id) ON DELETE SET NULL,
  amount REAL NOT NULL CHECK(amount > 0),
  kind TEXT NOT NULL CHECK(kind IN ('fee','expense')), day TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notices(
  id INTEGER PRIMARY KEY, title TEXT NOT NULL, detail TEXT, day TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS password_resets(
  token TEXT PRIMARY KEY,                       -- sha256 of the link token
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY,
  from_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  to_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body TEXT NOT NULL, created INTEGER NOT NULL, read INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS class_teachers(       -- one class teacher per class, one class per teacher
  class TEXT PRIMARY KEY,
  teacher_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS report_comments(
  student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
  term INTEGER NOT NULL, year INTEGER NOT NULL,
  teacher_comment TEXT, head_comment TEXT,
  PRIMARY KEY(student_id, term, year));
CREATE INDEX IF NOT EXISTS i_msg ON messages(from_id, to_id);
CREATE INDEX IF NOT EXISTS i_att ON attendance(kind, person_id);
CREATE INDEX IF NOT EXISTS i_pay ON payments(kind, day);
`);

// Upgrade a database made by the first version (adds columns that did not exist)
const addColumn = (table, col, def) => {
  if (!db.prepare(`PRAGMA table_info(${table})`).all().some(c => c.name === col)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${col} ${def}`);
};
addColumn('lessons', 'kind', "TEXT NOT NULL DEFAULT 'class'");
addColumn('tasks', 'subject', "TEXT NOT NULL DEFAULT ''");
addColumn('incidents', 'note', 'TEXT');
addColumn('users', 'photo', 'TEXT');                                   // profile photo: base64 JPEG
addColumn('results', 'term', 'INTEGER NOT NULL DEFAULT 1');
addColumn('results', 'year', `INTEGER NOT NULL DEFAULT ${new Date().getFullYear()}`);
db.exec('CREATE INDEX IF NOT EXISTS i_res ON results(student_id, year, term)');

// scrypt password hashing: "salt:hash" in hex
const hash = pw => {
  const salt = crypto.randomBytes(16);
  return salt.toString('hex') + ':' + crypto.scryptSync(pw, salt, 64).toString('hex');
};
const DUMMY = hash('not-a-real-password');       // keeps login timing equal for unknown emails
const verify = (pw, stored) => {
  const [salt, key] = stored.split(':');
  const test = crypto.scryptSync(pw, Buffer.from(salt, 'hex'), 64);
  return crypto.timingSafeEqual(test, Buffer.from(key, 'hex'));
};

module.exports = { db, hash, verify, DUMMY };
