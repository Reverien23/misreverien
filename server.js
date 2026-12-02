// SMI Reverian School: backend. No npm packages needed (Node 22.13+).
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { db, hash, verify, DUMMY } = require('./db');

if (!db.prepare('SELECT 1 FROM users LIMIT 1').get()) require('./seed')(db, hash);

const PORT = process.env.PORT || 3000;
const PUBLIC = path.join(__dirname, 'public');
const INDEX_BESIDE = path.join(__dirname, 'index.html');
const PROD = process.env.NODE_ENV === 'production';
const SESSION_MS = 7 * 24 * 3600 * 1000, RESET_MS = 30 * 60 * 1000;

/* ---------- helpers ---------- */
const fail = (status, message) => Object.assign(new Error(message), { status });
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const iso = d => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
const addDays = (d, n) => { const x = new Date(d); x.setDate(x.getDate() + n); return x; };
const monday = d => addDays(d, -((d.getDay() + 6) % 7));
const pct = (p, n) => (n ? Math.round(100 * p / n) : null);
const grade = s => (s >= 85 ? 'A' : s >= 80 ? 'A-' : s >= 75 ? 'B+' : s >= 70 ? 'B' : s >= 60 ? 'C' : 'D');
const t12 = t => { const [h, m] = t.split(':').map(Number); return `${h % 12 || 12}:${String(m).padStart(2, '0')} ${h < 12 ? 'am' : 'pm'}`; };
const inList = a => a.map(() => '?').join(',');
const run = (sql, ...p) => db.prepare(sql).run(...p);
const all = (sql, ...p) => db.prepare(sql).all(...p);
const one = (sql, ...p) => db.prepare(sql).get(...p);

// One field = one string, e.g. 'text:100', 'text?:300' (? = optional), 'enum:a,b', 'int:0-100', 'id', 'date', 'time', 'num', 'bool', 'email'
function field(spec, v, label) {
  const optional = spec.includes('?'), [type, arg] = spec.replace('?', '').split(':');
  if (type === 'bool') return v ? 1 : 0;
  if (v === undefined || v === null || v === '') { if (optional) return null; throw fail(400, `${label} is required.`); }
  const bad = () => fail(400, `${label} is not valid.`);
  switch (type) {
    case 'text': if (typeof v !== 'string' || v.trim().length > (+arg || 100)) throw bad(); return v.trim();
    case 'email': if (typeof v !== 'string' || v.length > 200 || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v.trim())) throw bad(); return v.trim().toLowerCase();
    case 'enum': if (!arg.split(',').includes(String(v))) throw bad(); return String(v);
    case 'id': if (!Number.isInteger(+v) || +v < 1) throw bad(); return +v;
    case 'int': { const [lo, hi] = arg.split('-').map(Number); if (!Number.isInteger(+v) || +v < lo || +v > hi) throw bad(); return +v; }
    case 'num': if (!Number.isFinite(+v) || +v <= 0 || +v > 1e9) throw bad(); return +v;
    case 'date': if (!/^\d{4}-\d{2}-\d{2}$/.test(v)) throw bad(); return v;
    case 'time': if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(v)) throw bad(); return v;
  }
  throw bad();
}
const pwCheck = v => { if (typeof v !== 'string' || v.length < 8 || v.length > 200) throw fail(400, 'Password must be at least 8 characters.'); return v; };

/* ---------- sessions ---------- */
const cookieOf = (req, name) => (req.headers.cookie || '').split(';').map(c => c.trim().split('=')).find(([k]) => k === name)?.[1];
const userOf = req => {
  const token = cookieOf(req, 'sid');
  return token ? one('SELECT u.id, u.name, u.email, u.role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ? AND s.expires > ?', sha(token), Date.now()) || null : null;
};
const cookie = (value, maxAge) => `sid=${value}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}${PROD ? '; Secure' : ''}`;
const limiter = (max) => {                        // simple per-IP limit, 15-minute window
  const m = new Map();
  return { hit: ip => { const t = m.get(ip); m.set(ip, t && t.reset > Date.now() ? { n: t.n + 1, reset: t.reset } : { n: 1, reset: Date.now() + 15 * 60000 }); },
           blocked: ip => { const t = m.get(ip); return !!t && t.reset > Date.now() && t.n >= max; }, clear: ip => m.delete(ip) };
};
const loginLimit = limiter(10), forgotLimit = limiter(5);

function newReset(userId, req) {                  // returns a one-time link, valid 30 minutes
  const token = crypto.randomBytes(32).toString('base64url');
  run('DELETE FROM password_resets WHERE user_id = ?', userId);
  run('INSERT INTO password_resets(token,user_id,expires) VALUES(?,?,?)', sha(token), userId, Date.now() + RESET_MS);
  return `${process.env.BASE_URL || 'http://' + req.headers.host}/?reset=${token}`;
}
function setPassword(userId, pw, keepToken) {     // also signs the user out everywhere else
  run('UPDATE users SET pass = ? WHERE id = ?', hash(pwCheck(pw)), userId);
  run('DELETE FROM password_resets WHERE user_id = ?', userId);
  if (keepToken) run('DELETE FROM sessions WHERE user_id = ? AND token != ?', userId, keepToken);
  else run('DELETE FROM sessions WHERE user_id = ?', userId);
}

/* ---------- routing: route(method, path, allowedRoles, handler) ---------- */
// allowedRoles: null = public, [] = any signed-in user, ['admin'] = admin only, ...
const routes = [];
const route = (method, p, roles, handler) =>
  routes.push({ method, re: new RegExp('^' + p.replace(/:(\w+)/g, '(?<$1>[^/]+)') + '$'), roles, handler });

// crud(): list, add, edit and delete for one table.
//   own: column holding the owner id (users only see and change their own rows)
//   guard(ctx,row): may this user touch this existing row?   check(ctx,data): is the new data acceptable?
//   create/update/remove: optional hooks that run just before the change
function crud(base, roles, c) {
  const cols = Object.keys(c.fields);
  const find = ctx => {
    const row = one(`SELECT * FROM ${c.table} WHERE id = ?`, +ctx.params.id);
    if (!row || (c.own && row[c.own] !== ctx.user.id) || (c.guard && !c.guard(ctx, row))) throw fail(404, 'Not found.');
    return row;
  };
  route('GET', base, roles, ctx => ({ rows: c.list(ctx) }));
  route('POST', base, roles, ctx => {
    const d = {}; cols.forEach(k => { d[k] = field(c.fields[k], ctx.body[k], k); });
    if (c.own) d[c.own] = ctx.user.id;
    c.check && c.check(ctx, d); c.create && c.create(d, ctx);
    const keys = Object.keys(d);
    return { id: Number(run(`INSERT INTO ${c.table}(${keys}) VALUES(${inList(keys)})`, ...keys.map(k => d[k])).lastInsertRowid) };
  });
  route('PATCH', base + '/:id', roles, ctx => {
    const row = find(ctx), d = {};
    cols.forEach(k => { if (ctx.body[k] !== undefined) d[k] = field(c.fields[k], ctx.body[k], k); });
    const keys = Object.keys(d);
    if (!keys.length) throw fail(400, 'Nothing to change.');
    c.check && c.check(ctx, { ...row, ...d }); c.update && c.update(d, row, ctx);
    run(`UPDATE ${c.table} SET ${keys.map(k => k + ' = ?')} WHERE id = ?`, ...keys.map(k => d[k]), row.id);
    return { ok: true };
  });
  route('DELETE', base + '/:id', roles, ctx => {
    const row = find(ctx); c.remove && c.remove(row, ctx);
    run(`DELETE FROM ${c.table} WHERE id = ?`, row.id);
    return { ok: true };
  });
}

/* ---------- auth + passwords ---------- */
route('POST', '/api/login', null, ({ req, body, setCookie }) => {
  const ip = req.socket.remoteAddress;
  if (loginLimit.blocked(ip)) throw fail(429, 'Too many attempts. Try again in 15 minutes.');
  const email = field('text:200', body.email, 'Email'), password = field('text:200', body.password, 'Password');
  const u = one('SELECT * FROM users WHERE email = ?', email);
  if (!(verify(password, u ? u.pass : DUMMY) && u)) { loginLimit.hit(ip); throw fail(401, 'Wrong email or password.'); }
  if (body.role && body.role !== u.role) throw fail(403, `This account is not registered as ${body.role}.`);
  loginLimit.clear(ip);
  const token = crypto.randomBytes(32).toString('base64url');
  run('DELETE FROM sessions WHERE expires < ?', Date.now());
  run('INSERT INTO sessions(token,user_id,expires) VALUES(?,?,?)', sha(token), u.id, Date.now() + SESSION_MS);
  setCookie(cookie(token, SESSION_MS / 1000));
  return { id: u.id, name: u.name, email: u.email, role: u.role };
});
route('POST', '/api/logout', null, ({ req, setCookie }) => {
  const token = cookieOf(req, 'sid');
  if (token) run('DELETE FROM sessions WHERE token = ?', sha(token));
  setCookie(cookie('', 0));
  return { ok: true };
});
route('GET', '/api/me', [], ({ user }) => user);
route('POST', '/api/me/password', [], ({ req, user, body }) => {
  const u = one('SELECT pass FROM users WHERE id = ?', user.id);
  if (typeof body.current !== 'string' || !verify(body.current, u.pass)) throw fail(400, 'Your current password is not correct.');
  setPassword(user.id, body.password, sha(cookieOf(req, 'sid')));
  return { ok: true };
});
// "Forgot password": always answers the same, so it never reveals which emails exist.
// No email service is connected: the link is printed in the server log, or an admin can create one from the dashboard.
route('POST', '/api/forgot', null, ({ req, body }) => {
  const ip = req.socket.remoteAddress;
  if (forgotLimit.blocked(ip)) throw fail(429, 'Too many requests. Try again later.');
  forgotLimit.hit(ip);
  const u = typeof body.email === 'string' ? one('SELECT id, email FROM users WHERE email = ?', body.email.trim().toLowerCase()) : null;
  if (u) console.log(`[password reset] ${u.email}: ${newReset(u.id, req)}   (valid 30 minutes)`);
  return { ok: true };
});
route('POST', '/api/reset', null, ({ body }) => {
  const r = typeof body.token === 'string' && one('SELECT user_id FROM password_resets WHERE token = ? AND expires > ?', sha(body.token), Date.now());
  if (!r) throw fail(400, 'This reset link is not valid or has expired.');
  setPassword(r.user_id, body.password);
  return { ok: true };
});

/* ---------- admin (the only role that can see payments and earnings) ---------- */
route('GET', '/api/admin/summary', ['admin'], ({ query }) => {
  const year = String(+query.year || new Date().getFullYear());
  const count = role => one('SELECT COUNT(*) n FROM users WHERE role = ?', role).n;
  const monthly = kind => {
    const a = Array(12).fill(0);
    all("SELECT CAST(strftime('%m', day) AS INTEGER) m, SUM(amount) s FROM payments WHERE kind = ? AND strftime('%Y', day) = ? GROUP BY m", kind, year).forEach(r => { a[r.m - 1] = r.s; });
    return a;
  };
  const rate = kind => { const r = one('SELECT COUNT(*) n, SUM(present) p FROM attendance WHERE kind = ?', kind); return pct(r.p, r.n) ?? 0; };
  return {
    year: +year, students: one('SELECT COUNT(*) n FROM students').n, teachers: count('teacher'), parents: count('parent'),
    monthly: { earnings: monthly('fee'), expenses: monthly('expense') },
    attendance: { students: rate('student'), teachers: rate('teacher') },
    top: all('SELECT s.id, s.name, s.class, ROUND(AVG(r.score), 2) avg FROM students s JOIN results r ON r.student_id = s.id GROUP BY s.id ORDER BY avg DESC LIMIT 3'),
    notices: all('SELECT title, detail, day FROM notices WHERE day >= ? ORDER BY day LIMIT 6', iso(new Date())),
  };
});

crud('/api/admin/users', ['admin'], {
  table: 'users', fields: { name: 'text:100', email: 'email', role: 'enum:admin,teacher,parent' },
  list: ({ query }) => query.role ? all('SELECT id, email, name, role FROM users WHERE role = ? ORDER BY name', query.role) : all('SELECT id, email, name, role FROM users ORDER BY name'),
  create: (d, { body }) => { d.pass = hash(pwCheck(body.password)); },
  update: (d, row, { user }) => {
    if (d.role && d.role !== row.role) {
      if (row.id === user.id) throw fail(400, "You can't change your own role.");
      run('DELETE FROM sessions WHERE user_id = ?', row.id);
    }
  },
  remove: (row, { user }) => {
    if (row.id === user.id) throw fail(400, "You can't delete your own account.");
    run("DELETE FROM attendance WHERE kind = 'teacher' AND person_id = ?", row.id);
  },
});
route('POST', '/api/admin/users/:id/password', ['admin'], ({ params, body }) => {
  if (!one('SELECT 1 FROM users WHERE id = ?', +params.id)) throw fail(404, 'Not found.');
  setPassword(+params.id, body.password); return { ok: true };
});
route('POST', '/api/admin/users/:id/reset-link', ['admin'], ({ req, params }) => {
  if (!one('SELECT 1 FROM users WHERE id = ?', +params.id)) throw fail(404, 'Not found.');
  return { link: newReset(+params.id, req), minutes: RESET_MS / 60000 };
});
crud('/api/admin/students', ['admin'], {
  table: 'students', fields: { name: 'text:100', class: 'text:20', parent_id: 'id?' },
  list: () => all('SELECT s.id, s.name, s.class, s.parent_id, u.name parent FROM students s LEFT JOIN users u ON u.id = s.parent_id ORDER BY s.class, s.name'),
  check: (ctx, d) => { if (d.parent_id && !one("SELECT 1 FROM users WHERE id = ? AND role = 'parent'", d.parent_id)) throw fail(400, 'Choose a parent account.'); },
  remove: row => run("DELETE FROM attendance WHERE kind = 'student' AND person_id = ?", row.id),
});
crud('/api/admin/lessons', ['admin'], {
  table: 'lessons', fields: { teacher_id: 'id', weekday: 'int:0-4', code: 'text:10', subject: 'text:60', room: 'text?:40', start_time: 'time', end_time: 'time', tag: 'enum?:Assignment,Homework', kind: 'enum:class,event' },
  list: () => all('SELECT l.*, u.name teacher FROM lessons l JOIN users u ON u.id = l.teacher_id ORDER BY l.weekday, l.start_time, l.code'),
  check: (ctx, d) => {
    if (!one("SELECT 1 FROM users WHERE id = ? AND role = 'teacher'", d.teacher_id)) throw fail(400, 'Choose a teacher.');
    if (d.end_time <= d.start_time) throw fail(400, 'The end time must be after the start time.');
  },
});
crud('/api/admin/results', ['admin'], {
  table: 'results', fields: { student_id: 'id', subject: 'text:60', score: 'int:0-100' },
  list: () => all('SELECT r.id, r.student_id, r.subject, r.score, s.name student, s.class FROM results r JOIN students s ON s.id = r.student_id ORDER BY s.class, s.name, r.subject'),
});
crud('/api/admin/payments', ['admin'], {
  table: 'payments', fields: { student_id: 'id?', amount: 'num', kind: 'enum:fee,expense', day: 'date' },
  list: () => all('SELECT p.id, p.student_id, p.amount, p.kind, p.day, s.name student FROM payments p LEFT JOIN students s ON s.id = p.student_id ORDER BY p.day DESC, p.id DESC LIMIT 300'),
});
crud('/api/admin/notices', ['admin'], {
  table: 'notices', fields: { title: 'text:120', detail: 'text?:300', day: 'date' },
  list: () => all('SELECT * FROM notices ORDER BY day DESC'),
});

/* ---------- attendance: admin (any class) and teachers (their own classes) ---------- */
const classesOf = id => all("SELECT DISTINCT code FROM lessons WHERE teacher_id = ? AND kind = 'class' ORDER BY code", id).map(r => r.code);
const studentsOf = id => { const c = classesOf(id); return c.length ? all(`SELECT s.id, s.name, s.class FROM students s WHERE s.class IN (${inList(c)}) ORDER BY s.class, s.name`, ...c) : []; };
const mayUseClass = (user, cls) => { if (user.role === 'teacher' && !classesOf(user.id).includes(cls)) throw fail(403, 'You do not teach that class.'); };

route('GET', '/api/staff/classes', ['admin', 'teacher'], ({ user }) => ({
  rows: user.role === 'admin' ? all('SELECT DISTINCT class c FROM students ORDER BY c').map(r => r.c) : classesOf(user.id) }));
route('GET', '/api/staff/attendance', ['admin', 'teacher'], ({ user, query }) => {
  const cls = field('text:20', query.class, 'Class'), day = field('date', query.day, 'Date');
  mayUseClass(user, cls);
  return { rows: all("SELECT s.id, s.name, (SELECT present FROM attendance a WHERE a.kind = 'student' AND a.person_id = s.id AND a.day = ?) present FROM students s WHERE s.class = ? ORDER BY s.name", day, cls) };
});
route('POST', '/api/staff/attendance', ['admin', 'teacher'], ({ user, body }) => {
  const cls = field('text:20', body.class, 'Class'), day = field('date', body.day, 'Date');
  mayUseClass(user, cls);
  if (!Array.isArray(body.marks) || body.marks.length > 200) throw fail(400, 'Marks are not valid.');
  const ids = new Set(all('SELECT id FROM students WHERE class = ?', cls).map(r => r.id));
  db.exec('BEGIN');
  try {
    for (const m of body.marks) {
      if (!ids.has(+m.student_id)) throw fail(400, 'A student is not in this class.');
      run("DELETE FROM attendance WHERE kind = 'student' AND person_id = ? AND day = ?", +m.student_id, day);
      run("INSERT INTO attendance(kind,person_id,day,present) VALUES('student',?,?,?)", +m.student_id, day, m.present ? 1 : 0);
    }
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
  return { ok: true };
});

/* ---------- teacher: own data only (no payments, no earnings) ---------- */
route('GET', '/api/teacher/timetable', ['teacher'], ({ user }) => ({
  lessons: all('SELECT id, weekday, code, subject, room, start_time, end_time, tag, kind FROM lessons WHERE teacher_id = ? ORDER BY weekday, start_time', user.id)
    .map(l => ({ id: l.id, weekday: l.weekday, code: l.code, subject: l.subject, room: l.room, tag: l.tag, kind: l.kind, time: `${t12(l.start_time)}- ${t12(l.end_time)}` })) }));
route('GET', '/api/teacher/indicators', ['teacher'], ({ user }) => {
  const m = monday(new Date());
  const q = (kind, a, b) => one('SELECT COUNT(*) n FROM incidents WHERE teacher_id = ? AND kind = ? AND day BETWEEN ? AND ?', user.id, kind, iso(a), iso(b)).n;
  const stat = kind => { const now = q(kind, m, addDays(m, 6)), before = q(kind, addDays(m, -7), addDays(m, -1)); return { count: now, change: before ? Math.round(100 * (now - before) / before) : null }; };
  return { absences: stat('absence'), incidents: stat('incident') };
});
route('GET', '/api/teacher/classes', ['teacher'], ({ user }) => ({
  rows: classesOf(user.id).map(code => ({
    code, students: one('SELECT COUNT(*) n FROM students WHERE class = ?', code).n,
    lessons: one("SELECT COUNT(*) n FROM lessons WHERE teacher_id = ? AND code = ? AND kind = 'class'", user.id, code).n,
    subjects: all('SELECT DISTINCT subject FROM lessons WHERE teacher_id = ? AND code = ?', user.id, code).map(r => r.subject) })) }));
route('GET', '/api/teacher/students', ['teacher'], ({ user }) => ({
  rows: studentsOf(user.id).map(s => {
    const a = one("SELECT COUNT(*) n, SUM(present) p FROM attendance WHERE kind = 'student' AND person_id = ?", s.id);
    const r = one('SELECT ROUND(AVG(score)) a FROM results WHERE student_id = ?', s.id);
    return { ...s, parent: one('SELECT u.name FROM students x JOIN users u ON u.id = x.parent_id WHERE x.id = ?', s.id)?.name || '', attendance: pct(a.p, a.n), average: r.a }; }) }));

const teaches = (ctx, cls) => { if (!classesOf(ctx.user.id).includes(cls)) throw fail(400, 'You do not teach that class.'); };
crud('/api/teacher/tasks', ['teacher'], {
  table: 'tasks', own: 'teacher_id', fields: { code: 'text:10', subject: 'text?:60', title: 'text:120', kind: 'enum:assignment,homework', due: 'date', done: 'bool' },
  list: ({ user, query }) => query.kind ? all('SELECT id, code, subject, title, kind, due, done FROM tasks WHERE teacher_id = ? AND kind = ? ORDER BY due DESC', user.id, query.kind)
                                         : all('SELECT id, code, subject, title, kind, due, done FROM tasks WHERE teacher_id = ? ORDER BY due', user.id),
  check: (ctx, d) => teaches(ctx, d.code),
});
crud('/api/teacher/incidents', ['teacher'], {
  table: 'incidents', own: 'teacher_id', fields: { kind: 'enum:absence,incident', day: 'date', note: 'text?:300' },
  list: ({ user }) => all('SELECT id, kind, day, note FROM incidents WHERE teacher_id = ? ORDER BY day DESC, id DESC LIMIT 200', user.id),
});
const mine = (ctx, studentId) => studentsOf(ctx.user.id).some(s => s.id === studentId);
crud('/api/teacher/marks', ['teacher'], {
  table: 'results', fields: { student_id: 'id', subject: 'text:60', score: 'int:0-100' },
  list: ({ user }) => { const c = classesOf(user.id); return c.length ? all(`SELECT r.id, r.student_id, r.subject, r.score, s.name student, s.class FROM results r JOIN students s ON s.id = r.student_id WHERE s.class IN (${inList(c)}) ORDER BY s.class, s.name, r.subject`, ...c) : []; },
  guard: (ctx, row) => mine(ctx, row.student_id),
  check: (ctx, d) => { if (!mine(ctx, d.student_id)) throw fail(400, 'That student is not in one of your classes.'); },
});

/* ---------- parent: only their own children ---------- */
const childOf = (user, id) => one('SELECT id, name, class FROM students WHERE id = ? AND parent_id = ?', +id, user.id) || (() => { throw fail(404, 'Child not found.'); })();
route('GET', '/api/parent/children', ['parent'], ({ user }) => {
  const today = iso(new Date()), recent = iso(addDays(new Date(), -7));
  return {
    children: all('SELECT id, name, class FROM students WHERE parent_id = ?', user.id).map(k => {
      const order = all('SELECT s.id FROM students s JOIN results r ON r.student_id = s.id WHERE s.class = ? GROUP BY s.id ORDER BY AVG(r.score) DESC', k.class).map(r => r.id);
      const att = one("SELECT COUNT(*) n, SUM(present) p FROM attendance WHERE kind = 'student' AND person_id = ?", k.id);
      const results = all('SELECT subject, score FROM results WHERE student_id = ? ORDER BY subject', k.id).map(r => ({ ...r, grade: grade(r.score) }));
      return { ...k, attendance: pct(att.p, att.n),
        average: results.length ? Math.round(results.reduce((s, r) => s + r.score, 0) / results.length) : null,
        rank: order.indexOf(k.id) + 1 || null, results,
        homework: all("SELECT subject, title, due FROM tasks WHERE kind = 'homework' AND code = ? AND due >= ? ORDER BY due", k.class, recent).map(h => ({ ...h, upcoming: h.due >= today })) };
    }),
    notices: all('SELECT title, detail, day FROM notices WHERE day >= ? ORDER BY day LIMIT 5', today),
  };
});
route('GET', '/api/parent/attendance', ['parent'], ({ user, query }) => {
  const k = childOf(user, query.child);
  const rows = all("SELECT day, present FROM attendance WHERE kind = 'student' AND person_id = ? ORDER BY day DESC LIMIT 40", k.id);
  return { child: k, percent: pct(rows.reduce((s, r) => s + r.present, 0), rows.length), rows };
});
route('GET', '/api/parent/timetable', ['parent'], ({ user, query }) => {
  const k = childOf(user, query.child);
  return { child: k, lessons: all("SELECT l.weekday, l.subject, l.room, l.start_time, l.end_time, u.name teacher FROM lessons l JOIN users u ON u.id = l.teacher_id WHERE l.code = ? AND l.kind = 'class' ORDER BY l.weekday, l.start_time", k.class)
    .map(l => ({ weekday: l.weekday, subject: l.subject, room: l.room, teacher: l.teacher, time: `${t12(l.start_time)}- ${t12(l.end_time)}` })) };
});

/* ---------- messages: parents <-> their children's teachers, admin <-> everyone ---------- */
const contactsOf = u => u.role === 'admin' ? all('SELECT id, name, role FROM users WHERE id != ? ORDER BY name', u.id)
  : u.role === 'parent' ? all("SELECT id, name, role FROM users WHERE role = 'admin' OR id IN (SELECT l.teacher_id FROM lessons l JOIN students s ON s.class = l.code WHERE s.parent_id = ? AND l.kind = 'class') ORDER BY name", u.id)
  : all("SELECT id, name, role FROM users WHERE role = 'admin' OR id IN (SELECT s.parent_id FROM students s WHERE s.parent_id IS NOT NULL AND s.class IN (SELECT code FROM lessons WHERE teacher_id = ? AND kind = 'class')) ORDER BY name", u.id);
const threadWith = (u, id) => {
  const other = one('SELECT id, name, role FROM users WHERE id = ?', +id);
  const talked = other && one('SELECT 1 FROM messages WHERE (from_id = ? AND to_id = ?) OR (from_id = ? AND to_id = ?)', u.id, other.id, other.id, u.id);
  if (!other || other.id === u.id || !(talked || contactsOf(u).some(c => c.id === other.id))) throw fail(404, 'Not found.');
  return other;
};
route('GET', '/api/contacts', [], ({ user }) => ({ rows: contactsOf(user) }));
route('GET', '/api/messages', [], ({ user }) => ({
  rows: all(`SELECT u.id, u.name, u.role, m.body last, m.created,
      (SELECT COUNT(*) FROM messages x WHERE x.from_id = u.id AND x.to_id = ? AND x.read = 0) unread
    FROM users u JOIN messages m ON m.id = (SELECT MAX(id) FROM messages WHERE (from_id = u.id AND to_id = ?) OR (from_id = ? AND to_id = u.id))
    ORDER BY m.id DESC`, user.id, user.id, user.id) }));
route('GET', '/api/messages/:id', [], ({ user, params }) => {
  const other = threadWith(user, params.id);
  run('UPDATE messages SET read = 1 WHERE from_id = ? AND to_id = ?', other.id, user.id);
  return { user: other, rows: all('SELECT id, from_id, body, created FROM messages WHERE (from_id = ? AND to_id = ?) OR (from_id = ? AND to_id = ?) ORDER BY id LIMIT 300', user.id, other.id, other.id, user.id) };
});
route('POST', '/api/messages', [], ({ user, body }) => {
  const other = threadWith(user, body.to), text = field('text:1000', body.body, 'Message');
  return { id: Number(run('INSERT INTO messages(from_id,to_id,body,created) VALUES(?,?,?,?)', user.id, other.id, text, Date.now()).lastInsertRowid) };
});

/* ---------- HTTP plumbing ---------- */
const SECURITY = {
  'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com",
};
const send = (res, status, body, headers = {}) => { res.writeHead(status, { ...SECURITY, ...headers }); res.end(body); };
const sendJson = (res, status, obj, extra = []) =>
  send(res, status, JSON.stringify(obj), { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...(extra.length && { 'Set-Cookie': extra }) });

const readBody = req => new Promise((resolve, reject) => {
  let size = 0; const chunks = [];
  req.on('data', c => { size += c.length; if (size > 100_000) { reject(fail(413, 'Request too large.')); req.destroy(); } else chunks.push(c); });
  req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks)) : {}); } catch { reject(fail(400, 'Invalid JSON.')); } });
});

async function handleApi(req, res, url) {
  const matches = routes.map(r => ({ r, m: r.re.exec(url.pathname) })).filter(x => x.m);
  if (!matches.length) throw fail(404, 'Not found.');
  const hit = matches.find(x => x.r.method === req.method);
  if (!hit) throw fail(405, 'Method not allowed.');
  const user = userOf(req);
  if (hit.r.roles && !user) throw fail(401, 'Please log in.');
  if (hit.r.roles && hit.r.roles.length && !hit.r.roles.includes(user.role)) throw fail(403, 'You do not have access to this.');
  let body = {};
  if (req.method !== 'GET') {
    // Requiring JSON blocks cross-site form posts (CSRF); the cookie is also SameSite=Lax.
    if (!(req.headers['content-type'] || '').startsWith('application/json')) throw fail(415, 'Send JSON.');
    body = await readBody(req);
  }
  const cookies = [];
  const out = await hit.r.handler({ req, user, body, params: hit.m.groups || {}, query: Object.fromEntries(url.searchParams), setCookie: c => cookies.push(c) });
  sendJson(res, 200, out, cookies);
}

const TYPES = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.ico': 'image/x-icon' };
function handleStatic(req, res, url) {
  if (req.method !== 'GET') throw fail(405, 'Method not allowed.');
  const rel = decodeURIComponent(url.pathname === '/' ? '/index.html' : url.pathname);
  let file = path.join(PUBLIC, rel);
  // Also accept index.html placed next to server.js (only that one file, never anything else in this folder)
  if (rel === '/index.html' && !fs.existsSync(file) && fs.existsSync(INDEX_BESIDE)) file = INDEX_BESIDE;
  else if (!file.startsWith(PUBLIC + path.sep)) throw fail(404, 'Not found.');
  if (!fs.existsSync(file) || !fs.statSync(file).isFile()) throw fail(404, 'Not found.');
  send(res, 200, fs.readFileSync(file), { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream' });
}

http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname.startsWith('/api/')) await handleApi(req, res, url); else handleStatic(req, res, url);
  } catch (e) {
    const m = String(e.message);
    if (!e.status && /UNIQUE/.test(m)) return sendJson(res, 409, { error: 'That value is already in use.' });
    if (!e.status && /FOREIGN KEY/.test(m)) return sendJson(res, 400, { error: 'That record points to something that does not exist or is still in use.' });
    if (!e.status && /CHECK/.test(m)) return sendJson(res, 400, { error: 'One of the values is not allowed.' });
    if (!e.status) console.error(e);
    sendJson(res, e.status || 500, { error: e.status ? e.message : 'Server error.' });
  }
}).listen(PORT, () => {
  console.log(`SMI Reverian School running at http://localhost:${PORT}`);
  if (!fs.existsSync(path.join(PUBLIC, 'index.html')) && !fs.existsSync(INDEX_BESIDE))
    console.warn('\nWARNING: index.html not found. Put it in the "public" folder next to server.js (public/index.html), then refresh the page.\n');
});
