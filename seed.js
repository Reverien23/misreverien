// Demo data, created only when the database is empty. Replace with your real data.
module.exports = function seed(db, hash) {
  const pw = process.env.DEMO_PASSWORD || 'Password123!';
  const iso = d => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  const add = (n, from = new Date()) => { const d = new Date(from); d.setDate(d.getDate() + n); return d; };
  const mon = add(-((new Date().getDay() + 6) % 7));
  const year = new Date().getFullYear();

  const U = db.prepare('INSERT INTO users(email,name,role,pass) VALUES(?,?,?,?)');
  const mk = (email, name, role) => Number(U.run(email, name, role, hash(pw)).lastInsertRowid);
  const admin = mk('admin@smi.school', 'School Admin', 'admin');
  const t = mk('teacher@smi.school', 'Ms. Mukamana', 'teacher');
  const t2 = mk('teacher2@smi.school', 'Mr. Habimana', 'teacher');
  const p1 = mk('parent@smi.school', 'Mr. Uwase', 'parent');
  const p2 = mk('parent2@smi.school', 'Mrs. Bergnaum', 'parent');
  const p3 = mk('parent3@smi.school', 'Mr. Hahn', 'parent');

  const S = db.prepare('INSERT INTO students(name,class,parent_id) VALUES(?,?,?)');
  const kids = [['Grace Uwase', '10G', p1], ['Eric Uwase', '9G', p1], ['Cayla Bergnaum', '10G', p2],
                ['Enos Schimel', '11G', p2], ['Kathryn Hahn', '12G', p3]]
    .map(k => ({ id: Number(S.run(...k).lastInsertRowid), name: k[0] }));

  const L = db.prepare('INSERT INTO lessons(teacher_id,weekday,code,subject,room,start_time,end_time,tag,kind) VALUES(?,?,?,?,?,?,?,?,?)');
  const lesson = (who, [wd, code, subject, room, a, b, tag]) => L.run(who, wd, code, subject, room, a, b, tag, ['SM', 'PT'].includes(code) ? 'event' : 'class');
  [[0,'11G','Algebra','Room 201','08:00','09:00',null],[0,'10G','Geometry','Room 312','11:00','12:00','Assignment'],
   [1,'12G','Arithmetic','Room 312','09:00','10:00',null],[1,'9G','Geometry','Room 204','13:00','14:00','Homework'],[1,'SM','Staff meeting','Room 101','16:00','17:00',null],
   [2,'10G','Algebra','Room 201','08:00','09:00',null],[2,'12G','Trigonometry','Room 312','14:00','15:00',null],
   [3,'11G','Algebra','Room 201','08:00','09:00','Assignment'],[3,'12G','Arithmetic','Room 312','11:00','12:00',null],
   [3,'10G','Geometry','Room 312','14:00','15:00','Homework'],[3,'12G','Trigonometry','Room 312','15:00','16:00','Assignment'],
   [3,'SM','Staff meeting','Room 101','16:00','17:00',null],[3,'PT','Parent teacher meeting','Room 104','17:00','18:00',null],
   [4,'9G','Geometry','Room 204','09:00','10:00',null],[4,'11G','Algebra','Room 201','10:00','11:00',null]].forEach(r => lesson(t, r));
  [[0,'10G','English','Room 105','10:00','11:00',null],[1,'9G','English','Room 105','11:00','12:00',null],
   [2,'10G','Science','Lab 1','10:00','11:00',null],[3,'9G','Science','Lab 1','09:00','10:00',null]].forEach(r => lesson(t2, r));

  const T = db.prepare('INSERT INTO tasks(teacher_id,code,subject,title,kind,due,done) VALUES(?,?,?,?,?,?,?)');
  T.run(t, '10G', 'Mathematics', 'Perimeter & Area of Polygons', 'assignment', iso(add(-1)), 1);
  T.run(t, '11G', 'Mathematics', 'Polynomial equations', 'assignment', iso(new Date()), 0);
  T.run(t, '12G', 'Mathematics', 'Properties of Trigonometric Functions', 'assignment', iso(new Date()), 0);
  T.run(t, '9G', 'Mathematics', 'Pythagorean theorem', 'homework', iso(add(1)), 0);
  T.run(t, '10G', 'Mathematics', 'Fractions worksheet', 'homework', iso(add(2)), 0);
  T.run(t2, '10G', 'Science', 'Plant cell diagram', 'homework', iso(add(2)), 0);
  T.run(t2, '10G', 'English', 'Book review', 'homework', iso(add(4)), 0);
  T.run(t2, '9G', 'English', 'Spelling list 6', 'homework', iso(add(1)), 0);

  const I = db.prepare('INSERT INTO incidents(teacher_id,kind,day,note) VALUES(?,?,?,?)');
  [['absence',0],['absence',1],['incident',0],['incident',1],['incident',2],['incident',3],
   ['absence',-7],['absence',-6],['absence',-5],['absence',-4],['incident',-7],['incident',-5],['incident',-3]]
    .forEach(([k, o]) => I.run(t, k, iso(add(o, mon)), null));

  const R = db.prepare('INSERT INTO results(student_id,subject,score) VALUES(?,?,?)');
  const subj = ['Mathematics', 'English', 'Science', 'Kinyarwanda', 'Social studies'];
  [[88,79,91,82,76],[74,81,77,85,72],[99,98,99,98,99],[97,98,98,99,98],[97,96,98,97,97]]
    .forEach((scores, i) => scores.forEach((s, j) => R.run(kids[i].id, subj[j], s)));

  const A = db.prepare('INSERT INTO attendance(kind,person_id,day,present) VALUES(?,?,?,?)');
  for (let i = 0; i < 30; i++) {
    const d = add(-i); if (d.getDay() === 0 || d.getDay() === 6) continue;
    kids.forEach(k => A.run('student', k.id, iso(d), (i * 7 + k.id) % 12 === 0 ? 0 : 1));
    A.run('teacher', t, iso(d), i % 11 === 0 ? 0 : 1);
  }

  const P = db.prepare('INSERT INTO payments(student_id,amount,kind,day) VALUES(?,?,?,?)');
  const fees = [33000,25000,24000,26000,6000,23000,38000,33000,30000,27000,23000,29000];
  const cost = [17000,19000,8000,17000,12000,25000,22000,27000,24000,18000,14000,27000];
  fees.forEach((f, m) => { P.run(kids[m % kids.length].id, f, 'fee', `${year}-${String(m + 1).padStart(2, '0')}-10`);
                           P.run(null, cost[m], 'expense', `${year}-${String(m + 1).padStart(2, '0')}-20`); });

  const N = db.prepare('INSERT INTO notices(title,detail,day) VALUES(?,?,?)');
  N.run('Parent-teacher meeting', 'Room 104, 5:00 pm', iso(add(6)));
  N.run('End-of-term exams begin', 'Bring your own pens', iso(add(9)));
  N.run('School annual function', 'Main hall', iso(add(20)));
  N.run('Sport competition', 'School grounds', iso(add(30)));

  const M = db.prepare('INSERT INTO messages(from_id,to_id,body,created,read) VALUES(?,?,?,?,?)');
  const now = Date.now();
  M.run(p1, t, 'Good afternoon. Could Grace get some extra practice on fractions?', now - 7200000, 1);
  M.run(t, p1, 'Of course. I posted a fractions worksheet in her homework list. She is doing well.', now - 3600000, 0);
  console.log('Demo data created. Demo password for all accounts:', pw);
};
