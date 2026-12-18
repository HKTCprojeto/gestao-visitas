const express = require('express');
const { DatabaseSync } = require('node:sqlite'); // SQLite embutido no Node (22.13+)
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });

// Segredo usado para assinar as sessões (gerado uma vez e guardado em data/secret.key)
let SECRET = process.env.JWT_SECRET;
if (!SECRET) {
  const f = path.join(DATA_DIR, 'secret.key');
  if (!fs.existsSync(f)) fs.writeFileSync(f, crypto.randomBytes(48).toString('hex'));
  SECRET = fs.readFileSync(f, 'utf8');
}

// ---------- Banco de dados ----------
const db = new DatabaseSync(path.join(DATA_DIR, 'visitas.db'));
db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
db.exec(`
CREATE TABLE IF NOT EXISTS users(
  id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, hash TEXT NOT NULL, admin INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS gerentes(
  id TEXT PRIMARY KEY, nome TEXT NOT NULL, tel TEXT, banco TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS visitas(
  id TEXT PRIMARY KEY,
  gerente_id TEXT NOT NULL REFERENCES gerentes(id) ON DELETE CASCADE,
  data TEXT NOT NULL, hora TEXT, status TEXT NOT NULL, obs TEXT
);`);

const BANCOS = ['Caixa Econômica', 'Banco do Brasil', 'Itaú', 'Santander', 'Bradesco', 'Casa de Câmbio'];
const STATUS = ['Agendada', 'Realizada', 'Cancelada'];
const str = (v, max) => String(v ?? '').trim().slice(0, max);
const newId = () => crypto.randomUUID();
const validId = s => typeof s === 'string' && /^[\w-]{1,60}$/.test(s);
const publicUser = u => ({ username: u.username, admin: !!u.admin });

// ---------- App ----------
const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '50kb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

function startSession(res, u) {
  const token = jwt.sign({ id: u.id }, SECRET, { expiresIn: '7d' });
  res.cookie('token', token, {
    httpOnly: true, sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production', maxAge: 7 * 864e5
  });
}
function auth(req, res, next) {
  try {
    const { id } = jwt.verify(req.cookies.token, SECRET);
    const u = db.prepare('SELECT id,username,admin FROM users WHERE id=?').get(id);
    if (!u) throw new Error('sem usuário');
    req.user = u; next();
  } catch (e) { res.status(401).json({ erro: 'Faça login para continuar.' }); }
}
const adminOnly = (req, res, next) =>
  req.user.admin ? next() : res.status(403).json({ erro: 'Apenas administradores.' });

// Limite de tentativas de login: 10 a cada 15 minutos por IP
const tries = new Map();
function limiter(req, res, next) {
  const now = Date.now();
  let t = tries.get(req.ip);
  if (!t || now - t.t > 9e5) t = { n: 0, t: now };
  if (t.n >= 10) return res.status(429).json({ erro: 'Muitas tentativas. Aguarde 15 minutos.' });
  t.n++; tries.set(req.ip, t); next();
}

function createUser(b, admin) {
  const username = str(b.username, 60).toLowerCase();
  const password = String(b.password ?? '');
  if (!/^[a-z0-9._@+-]{3,60}$/.test(username))
    return { erro: 'Usuário: 3 a 60 caracteres, sem espaços (pode ser um e-mail).' };
  if (password.length < 6) return { erro: 'A senha precisa ter ao menos 6 caracteres.' };
  if (db.prepare('SELECT 1 FROM users WHERE username=?').get(username)) return { erro: 'Esse usuário já existe.' };
  const id = newId();
  db.prepare('INSERT INTO users(id,username,hash,admin) VALUES(?,?,?,?)')
    .run(id, username, bcrypt.hashSync(password, 10), admin);
  return { user: { id, username, admin } };
}

// ---------- Autenticação ----------
app.get('/api/status', (req, res) =>
  res.json({ hasUsers: db.prepare('SELECT COUNT(*) c FROM users').get().c > 0 }));

app.post('/api/setup', limiter, (req, res) => {
  if (db.prepare('SELECT COUNT(*) c FROM users').get().c)
    return res.status(403).json({ erro: 'O sistema já foi configurado.' });
  const r = createUser(req.body, 1);
  if (r.erro) return res.status(400).json(r);
  startSession(res, r.user); res.json({ user: publicUser(r.user) });
});

app.post('/api/login', limiter, (req, res) => {
  const username = str(req.body.username, 60).toLowerCase();
  const password = String(req.body.password ?? '');
  const u = db.prepare('SELECT * FROM users WHERE username=?').get(username);
  if (!u || !bcrypt.compareSync(password, u.hash))
    return res.status(401).json({ erro: 'Usuário ou senha incorretos.' });
  tries.delete(req.ip); startSession(res, u); res.json({ user: publicUser(u) });
});

app.post('/api/logout', (req, res) => { res.clearCookie('token'); res.json({ ok: true }); });
app.get('/api/me', auth, (req, res) => res.json({ user: publicUser(req.user) }));

// ---------- Dados ----------
app.get('/api/data', auth, (req, res) => res.json({
  gerentes: db.prepare('SELECT id,nome,tel,banco FROM gerentes').all(),
  visitas: db.prepare('SELECT id,gerente_id AS gerenteId,data,hora,status,obs FROM visitas').all()
}));

app.post('/api/gerentes', auth, (req, res) => {
  const b = req.body;
  const g = { id: validId(b.id) ? b.id : newId(), nome: str(b.nome, 120), tel: str(b.tel, 20), banco: str(b.banco, 40) };
  if (!g.nome || !BANCOS.includes(g.banco))
    return res.status(400).json({ erro: 'Informe o nome e escolha um banco válido.' });
  db.prepare(`INSERT INTO gerentes(id,nome,tel,banco) VALUES(@id,@nome,@tel,@banco)
    ON CONFLICT(id) DO UPDATE SET nome=@nome,tel=@tel,banco=@banco`).run(g);
  res.json(g);
});
app.delete('/api/gerentes/:id', auth, (req, res) => {
  db.prepare('DELETE FROM gerentes WHERE id=?').run(req.params.id); res.json({ ok: true });
});

app.post('/api/visitas', auth, (req, res) => {
  const b = req.body;
  const v = {
    id: validId(b.id) ? b.id : newId(), gerente_id: str(b.gerenteId, 60), data: str(b.data, 10),
    hora: str(b.hora, 5), status: str(b.status, 12), obs: str(b.obs, 1000)
  };
  if (!/^\d{4}-\d{2}-\d{2}$/.test(v.data) || !STATUS.includes(v.status))
    return res.status(400).json({ erro: 'Data ou status inválido.' });
  if (!db.prepare('SELECT 1 FROM gerentes WHERE id=?').get(v.gerente_id))
    return res.status(400).json({ erro: 'Gerente não encontrado.' });
  db.prepare(`INSERT INTO visitas(id,gerente_id,data,hora,status,obs) VALUES(@id,@gerente_id,@data,@hora,@status,@obs)
    ON CONFLICT(id) DO UPDATE SET gerente_id=@gerente_id,data=@data,hora=@hora,status=@status,obs=@obs`).run(v);
  res.json({ ok: true });
});
app.delete('/api/visitas/:id', auth, (req, res) => {
  db.prepare('DELETE FROM visitas WHERE id=?').run(req.params.id); res.json({ ok: true });
});

// ---------- Usuários (somente administrador) ----------
app.get('/api/users', auth, adminOnly, (req, res) =>
  res.json(db.prepare('SELECT id,username,admin FROM users ORDER BY username').all()));
app.post('/api/users', auth, adminOnly, (req, res) => {
  const r = createUser(req.body, 0);
  r.erro ? res.status(400).json(r) : res.json({ ok: true });
});
app.delete('/api/users/:id', auth, adminOnly, (req, res) => {
  if (req.params.id === req.user.id) return res.status(400).json({ erro: 'Você não pode excluir o seu próprio usuário.' });
  db.prepare('DELETE FROM users WHERE id=?').run(req.params.id); res.json({ ok: true });
});

app.use((err, req, res, next) => res.status(400).json({ erro: 'Requisição inválida.' }));

app.listen(PORT, '0.0.0.0', () => console.log(`Sistema rodando em http://localhost:${PORT}`));
