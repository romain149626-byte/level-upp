const express = require('express'), { Pool } = require('pg'), bcrypt = require('bcryptjs'),
  jwt = require('jsonwebtoken'), cookieParser = require('cookie-parser'), path = require('path'), crypto = require('crypto');

const SECRET = process.env.JWT_SECRET || 'dev-secret-a-changer';
const BASE = process.env.RENDER_EXTERNAL_URL || process.env.PUBLIC_URL || 'http://localhost:3000';
const url = process.env.DATABASE_URL;
if (!url) console.error('DATABASE_URL manquante : la base PostgreSQL n’est pas reliée au site.');
const pool = new Pool({ connectionString: url, ssl: url && !/localhost|127\.0\.0\.1/.test(url) ? { rejectUnauthorized: false } : false });
const q = (s, p) => pool.query(s, p).then(r => r.rows);

const app = express();
app.set('trust proxy', 1);
app.use(express.json(), cookieParser(), express.static(path.join(__dirname, 'public')));

const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const bad = (m, status = 400) => Object.assign(new Error(m), { status });
const h = f => (req, res) => f(req, res).catch(e => {
  if (!e.status) console.error(e);
  res.status(e.status || 500).json({ error: e.status ? e.message : 'Erreur serveur.' });
});
const sign = (res, id) => res.cookie('t', jwt.sign({ id }, SECRET, { expiresIn: '30d' }),
  { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 30 * 864e5 });
const auth = async (req, res, next) => {
  try {
    const { id } = jwt.verify(req.cookies.t, SECRET);
    const [u] = await q('select * from users where id=$1', [id]);
    if (!u) throw 0;
    req.u = u; next();
  } catch { res.status(401).json({ error: 'Non connecté.' }); }
};

const notify = (uid, text, sub) => q('insert into notifs(user_id,text,sub) values($1,$2,$3)', [uid, text, sub || '']);

// E-mails via l'API HTTP de Brevo (si BREVO_API_KEY est absente, l'e-mail est seulement affiché dans les logs)
async function mail(to, subject, html) {
  if (!process.env.BREVO_API_KEY || !process.env.MAIL_FROM) { console.log('[e-mail non configuré]', to, subject); return null; }
  try {
    const r = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: { 'api-key': process.env.BREVO_API_KEY, 'content-type': 'application/json' },
      body: JSON.stringify({ sender: { name: 'LEVEL UP', email: process.env.MAIL_FROM }, to: [{ email: to }], subject, htmlContent: html })
    });
    if (!r.ok) { console.error('Erreur e-mail', r.status, await r.text()); return false; }
    return true;
  } catch (e) { console.error('Erreur e-mail', e.message); return false; }
}

app.post('/api/register', h(async (req, res) => {
  const { username, email, password } = req.body || {};
  if (!/^[\w.-]{2,20}$/.test(username || '')) throw bad('Identifiant : 2 à 20 caractères, sans espace.');
  if (!/^\S+@\S+\.\S+$/.test(email || '')) throw bad('Adresse e-mail invalide.');
  if ((password || '').length < 8) throw bad('Mot de passe : 8 caractères minimum.');
  try {
    const [u] = await q('insert into users(username,email,pass) values($1,lower($2),$3) returning id',
      [username, email, await bcrypt.hash(password, 10)]);
    sign(res, u.id); res.json({ ok: 1 });
  } catch (e) { if (e.code === '23505') throw bad('Identifiant ou e-mail déjà utilisé.', 409); throw e; }
}));

app.post('/api/login', h(async (req, res) => {
  const { id, password } = req.body || {};
  const [u] = await q('select * from users where lower(email)=lower($1) or lower(username)=lower($1)', [id || '']);
  if (!u || !(await bcrypt.compare(password || '', u.pass))) throw bad('Identifiant ou mot de passe incorrect.', 401);
  sign(res, u.id); res.json({ ok: 1 });
}));

app.post('/api/logout', (req, res) => res.clearCookie('t').json({ ok: 1 }));

app.post('/api/group/create', auth, h(async (req, res) => {
  if (req.u.group_id) throw bad('Tu as déjà un groupe.');
  const code = crypto.randomBytes(3).toString('hex').toUpperCase();
  const [g] = await q('insert into groups(code) values($1) returning id', [code]);
  await q('update users set group_id=$1 where id=$2', [g.id, req.u.id]);
  res.json({ ok: 1 });
}));

app.post('/api/group/join', auth, h(async (req, res) => {
  if (req.u.group_id) throw bad('Tu as déjà un groupe.');
  const [g] = await q('select * from groups where code=$1', [String(req.body.code || '').trim().toUpperCase()]);
  if (!g) throw bad('Code invalide.');
  const [{ n }] = await q('select count(*)::int n from users where group_id=$1', [g.id]);
  if (n >= 3) throw bad('Ce groupe est complet (3 membres).');
  await q('update users set group_id=$1 where id=$2', [g.id, req.u.id]);
  for (const m of await q('select id from users where group_id=$1 and id<>$2', [g.id, req.u.id]))
    await notify(m.id, req.u.username + ' a rejoint le groupe');
  res.json({ ok: 1 });
}));

app.get('/api/state', auth, h(async (req, res) => {
  const u = req.u, me = { id: u.id, username: u.username, email: u.email, color: u.color, bio: u.bio };
  if (!u.group_id) return res.json({ me, group: null });
  const [g] = await q('select code from groups where id=$1', [u.group_id]);
  const members = await q('select id,username,color,bio from users where group_id=$1 order by id', [u.group_id]);
  const challenges = await q(`select id,title,message,to_char(due,'YYYY-MM-DD') due,email,done,from_id "from",to_id "to"
    from challenges where group_id=$1 order by id desc`, [u.group_id]);
  const notifs = await q('select id,text,sub,unread from notifs where user_id=$1 order by id desc limit 30', [u.id]);
  res.json({ me, group: { code: g.code }, members, challenges, notifs });
}));

app.post('/api/challenges', auth, h(async (req, res) => {
  const { to, title, message, due, email } = req.body || {};
  if (!req.u.group_id) throw bad('Rejoins d’abord un groupe.');
  if (!title || !title.trim()) throw bad('Donne un titre au défi.');
  if (due && !/^\d{4}-\d{2}-\d{2}$/.test(due)) throw bad('Jour invalide.');
  const [t] = await q('select * from users where id=$1 and group_id=$2 and id<>$3', [to, req.u.group_id, req.u.id]);
  if (!t) throw bad('Destinataire invalide.');
  const ti = title.trim().slice(0, 120), msg = String(message || '').slice(0, 500);
  await q('insert into challenges(group_id,from_id,to_id,title,message,due,email) values($1,$2,$3,$4,$5,$6,$7)',
    [req.u.group_id, req.u.id, t.id, ti, msg, due || null, !!email]);
  await notify(t.id, req.u.username + ' t’a envoyé un défi', ti);
  const sent = email ? await mail(t.email, `Nouveau défi de ${req.u.username}`,
    `<p><b>${esc(req.u.username)}</b> te lance un défi :</p><h3>${esc(ti)}</h3><p>${esc(msg)}</p>${due ? `<p>À faire pour le ${esc(due)}.</p>` : ''}<p><a href="${BASE}">Ouvrir LEVEL UP</a></p>`) : undefined;
  res.json({ ok: 1, mail: email ? sent : undefined });
}));

app.post('/api/challenges/:id/done', auth, h(async (req, res) => {
  const [c] = await q('update challenges set done=true where id=$1 and to_id=$2 and not done returning *', [req.params.id, req.u.id]);
  if (!c) throw bad('Défi introuvable.', 404);
  const [f] = await q('select email from users where id=$1', [c.from_id]);
  await notify(c.from_id, req.u.username + ' a terminé un défi', c.title);
  if (c.email) mail(f.email, `${req.u.username} a terminé ton défi`,
    `<p><b>${esc(req.u.username)}</b> a terminé : ${esc(c.title)}.</p><p><a href="${BASE}">Ouvrir LEVEL UP</a></p>`);
  res.json({ ok: 1 });
}));

app.post('/api/notifs/read', auth, h(async (req, res) => {
  await q('update notifs set unread=false where user_id=$1', [req.u.id]); res.json({ ok: 1 });
}));

app.put('/api/profile', auth, h(async (req, res) => {
  const { username, bio, color } = req.body || {};
  if (!/^[\w.-]{2,20}$/.test(username || '')) throw bad('Identifiant : 2 à 20 caractères, sans espace.');
  try {
    await q('update users set username=$1,bio=$2,color=$3 where id=$4',
      [username, String(bio || '').slice(0, 120), /^#[0-9a-f]{6}$/i.test(color) ? color : '#7c5cff', req.u.id]);
    res.json({ ok: 1 });
  } catch (e) { if (e.code === '23505') throw bad('Cet identifiant est déjà pris.', 409); throw e; }
}));

const init = () => pool.query(`
  create table if not exists groups(id serial primary key, code text unique not null);
  create table if not exists users(id serial primary key, username text unique not null, email text unique not null,
    pass text not null, color text default '#7c5cff', bio text default '', group_id int references groups(id));
  create table if not exists challenges(id serial primary key, group_id int not null, from_id int not null, to_id int not null,
    title text not null, message text default '', due date, email boolean default false, done boolean default false,
    created timestamptz default now());
  create table if not exists notifs(id serial primary key, user_id int not null, text text not null, sub text default '',
    unread boolean default true, created timestamptz default now());`);

init().then(() => app.listen(process.env.PORT || 3000, () => console.log('LEVEL UP prêt')))
  .catch(e => { console.error('Base de données inaccessible :', e.message); process.exit(1); });
