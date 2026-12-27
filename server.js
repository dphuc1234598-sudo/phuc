#!/usr/bin/env node
const express = require('express');
const http = require('http');
const path = require('path');
const fs = require('fs');
const os = require('os');
const crypto = require('crypto');
const { spawn, execSync } = require('child_process');
const { WebSocketServer } = require('ws');
const multer = require('multer');
const JSZip = require('jszip');

const app = express();
const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });

const PORT = process.env.PORT || 3000;
const ROOT = __dirname;
const SERVERS_DIR = path.join(ROOT, 'servers');
const BACKUPS_DIR = path.join(ROOT, 'backups');
const DATA_DIR = path.join(ROOT, 'data');
[SERVERS_DIR, BACKUPS_DIR, DATA_DIR].forEach(d => fs.mkdirSync(d, { recursive: true }));

const SERVER_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const COIN_COOLDOWN_MS = 10 * 1000;
const COIN_PER_CLAIM = 1;
const COIN_MAX_PER_DAY = 10;

const ADMIN_USERS = new Set(
  (process.env.ADMIN_USERS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean)
);

const PLANS = {
  10:  { name: 'Starter',   cpu: 30,  memory: '256 MiB', storage: '1 GiB',  memoryMB: 256,  storageMB: 1024, color: '#58a6ff' },
  20:  { name: 'Double',    cpu: 60,  memory: '512 MiB', storage: '2 GiB',  memoryMB: 512,  storageMB: 2048, color: '#bc8cff' },
  40:  { name: 'Advanced',  cpu: 100, memory: '1 GiB',   storage: '5 GiB',  memoryMB: 1024, storageMB: 5120, color: '#3fb950' },
  80:  { name: 'Pro',       cpu: 150, memory: '2 GiB',   storage: '10 GiB', memoryMB: 2048, storageMB: 10240, color: '#fbbf24' },
  160: { name: 'Ultra',     cpu: 200, memory: '4 GiB',   storage: '20 GiB', memoryMB: 4096, storageMB: 20480, color: '#f85149' }
};

// ============================================================
//  PYTHON DETECTION — ưu tiên 3.12+ trên mọi OS
// ============================================================
function detectPython() {
  const candidates = process.platform === 'win32'
    ? ['python', 'py', 'python3', 'python3.12', 'python3.13']
    : ['python3.12', 'python3.13', 'python3', 'python'];
  // 1) thử biến môi trường
  if (process.env.PYTHON) {
    try {
      const v = execSync(`"${process.env.PYTHON}" --version`, { stdio: 'pipe' }).toString().trim();
      if (v.toLowerCase().includes('python')) return process.env.PYTHON;
    } catch {}
  }
  // 2) thử danh sách
  for (const c of candidates) {
    try {
      const cmd = c === 'py' ? 'py -3 --version' : `"${c}" --version`;
      const v = execSync(cmd, { stdio: 'pipe' }).toString().trim();
      if (v.toLowerCase().includes('python')) {
        return c === 'py' ? 'py -3' : c;
      }
    } catch {}
  }
  return null;
}
const PY = detectPython();
const NODE_BIN = process.env.NODE_BIN || 'node';

let PY_VERSION = '';
if (PY) {
  try { PY_VERSION = execSync(`${PY} --version`, { stdio: 'pipe' }).toString().trim(); } catch {}
}

let DOCKER = false;
try {
  execSync('docker --version', { stdio: 'ignore' });
  execSync('docker info', { stdio: 'ignore' });
  DOCKER = true;
} catch { DOCKER = false; }

console.log(`Python: ${PY || '❌ NOT FOUND'} | Version: ${PY_VERSION || 'n/a'} | Node: ${NODE_BIN} | Docker: ${DOCKER}`);

app.use(express.json({ limit: '100mb' }));

// ============================================================
//  PING / KEEP-ALIVE
// ============================================================
app.get('/api/ping', (req, res) => {
  res.json({
    ok: true, time: Date.now(), uptime: Math.floor(process.uptime()),
    serversRunning: Array.from(running.keys()).length,
    python: PY, pythonVersion: PY_VERSION, docker: DOCKER
  });
});

if (process.env.RENDER || process.env.RENDER_EXTERNAL_URL) {
  const SELF_URL = process.env.RENDER_EXTERNAL_URL || `https://khang-bot.onrender.com`;
  setInterval(async () => {
    try {
      const r = await fetch(SELF_URL + '/api/ping');
      console.log(`[KEEP-ALIVE] ping -> ${r.status} | ${new Date().toLocaleTimeString()}`);
    } catch (e) { console.log('[KEEP-ALIVE] lỗi ping:', e.message); }
  }, 10 * 60 * 1000);
}

// ============================================================
//  STORAGE
// ============================================================
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const SESSIONS_FILE = path.join(DATA_DIR, 'sessions.json');
function loadUsers() { try { const data = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8')); return data && typeof data === 'object' ? data : {}; } catch { return {}; } }
function saveUsers(u) { fs.writeFileSync(USERS_FILE, JSON.stringify(u, null, 2)); }
function loadSessions() { try { const data = JSON.parse(fs.readFileSync(SESSIONS_FILE, 'utf8')); return data && typeof data === 'object' ? data : {}; } catch { return {}; } }
function saveSessions(s) { fs.writeFileSync(SESSIONS_FILE, JSON.stringify(s, null, 2)); }
function hashPw(pw, salt) { return crypto.createHash('sha256').update(salt + ':' + pw).digest('hex'); }
function makeToken() { return crypto.randomBytes(32).toString('hex'); }
const TOKENS = new Map(Object.entries(loadSessions()));

function todayStr() {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`;
}

function isAdminUser(username) {
  if (!username) return false;
  if (ADMIN_USERS.has(username.toLowerCase())) return true;
  const users = loadUsers();
  const list = Object.keys(users);
  if (list.length > 0 && list[0].toLowerCase() === username.toLowerCase()) return true;
  return false;
}

function authReq(req, res, next) {
  const t = req.headers['x-auth-token'] || req.query.token;
  if (!t || !TOKENS.has(t)) return res.status(401).json({ error: 'unauthorized' });
  req.user = TOKENS.get(t);
  req.token = t;
  req.isAdmin = isAdminUser(req.user);
  next();
}
function adminReq(req, res, next) {
  if (!req.isAdmin) return res.status(403).json({ error: 'Chỉ Admin mới có quyền truy cập' });
  next();
}

app.post('/api/auth/register', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password || username.length < 3 || password.length < 4)
    return res.status(400).json({ error: 'Username >=3 ký tự, password >=4 ký tự' });
  const users = loadUsers();
  if (users[username]) return res.status(400).json({ error: 'Tài khoản đã tồn tại' });
  const salt = crypto.randomBytes(8).toString('hex');
  users[username] = { salt, pw: hashPw(password, salt), coins: 0, coinsToday: 0, lastCoinAt: 0, lastClaim: null, hostings: [], createdAt: Date.now() };
  saveUsers(users);
  const token = makeToken(); TOKENS.set(token, username); saveSessions(Object.fromEntries(TOKENS));
  res.json({ token, username, isAdmin: isAdminUser(username) });
});

app.post('/api/auth/login', (req, res) => {
  const { username, password } = req.body || {};
  const users = loadUsers();
  const u = users[username];
  if (!u || u.pw !== hashPw(password, u.salt)) return res.status(400).json({ error: 'Sai tài khoản hoặc mật khẩu' });
  const token = makeToken(); TOKENS.set(token, username); saveSessions(Object.fromEntries(TOKENS));
  res.json({ token, username, isAdmin: isAdminUser(username) });
});

app.get('/api/auth/me', authReq, (req, res) => {
  const users = loadUsers();
  const u = users[req.user];
  if (!u) return res.status(401).json({ error: 'no user' });
  res.json({
    username: req.user, isAdmin: req.isAdmin, coins: u.coins, coinsToday: u.coinsToday || 0,
    lastCoinAt: u.lastCoinAt || 0, lastClaim: u.lastClaim, hostings: u.hostings || [], plans: PLANS,
    python: PY, pythonVersion: PY_VERSION, docker: DOCKER
  });
});

app.post('/api/auth/logout', authReq, (req, res) => {
  TOKENS.delete(req.token); saveSessions(Object.fromEntries(TOKENS)); res.json({ ok: true });
});

app.post('/api/auth/claim', authReq, (req, res) => {
  const users = loadUsers(); const u = users[req.user]; const today = todayStr(); const now = Date.now();
  if (u.lastClaim !== today) { u.lastClaim = today; u.coinsToday = 0; }
  if ((u.coinsToday || 0) >= COIN_MAX_PER_DAY)
    return res.status(400).json({ error: 'max_today', message: 'Hôm nay đã nhặt đủ 10 xu. Mai quay lại nhé!' });
  const waitMs = COIN_COOLDOWN_MS - (now - (u.lastCoinAt || 0));
  if (waitMs > 0) return res.status(429).json({ error: 'cooldown', waitMs, message: `Đợi ${Math.ceil(waitMs/1000)} giây nữa mới nhặt tiếp!` });
  u.coins += COIN_PER_CLAIM; u.coinsToday = (u.coinsToday || 0) + COIN_PER_CLAIM; u.lastCoinAt = now;
  saveUsers(users);
  res.json({ coins: u.coins, coinsToday: u.coinsToday, lastCoinAt: u.lastCoinAt, maxToday: COIN_MAX_PER_DAY, cooldownMs: COIN_COOLDOWN_MS });
});

app.post('/api/auth/save', authReq, (req, res) => {
  const users = loadUsers(); const u = users[req.user];
  if (typeof req.body.coins === 'number') u.coins = req.body.coins;
  if (Array.isArray(req.body.hostings)) u.hostings = req.body.hostings;
  saveUsers(users); res.json({ ok: true });
});

// ============================================================
//  ADMIN API
// ============================================================
app.get('/api/admin/overview', authReq, adminReq, (req, res) => {
  const users = loadUsers(); const list = [];
  let totalServers = 0, totalRunning = 0, totalCoins = 0;
  for (const uname of Object.keys(users)) {
    const u = users[uname]; const hs = Array.isArray(u.hostings) ? u.hostings : [];
    totalServers += hs.length; totalCoins += (u.coins || 0);
    for (const h of hs) {
      const isRun = running.has(h.id); if (isRun) totalRunning++;
      list.push({ owner: uname, isAdmin: isAdminUser(uname), id: h.id, name: h.name || 'Server', language: h.language, plan: h.plan, cpu: h.cpu, memory: h.memory, storage: h.storage, entry: h.entry, isRunning: isRun, createdAt: h.createdAt || 0, expiresAt: h.expiresAt || 0 });
    }
  }
  res.json({
    totalUsers: Object.keys(users).length, totalServers, totalRunning, totalCoins,
    users: Object.keys(users).map(uname => ({ username: uname, coins: users[uname].coins || 0, servers: (users[uname].hostings || []).length, isAdmin: isAdminUser(uname), createdAt: users[uname].createdAt || 0 })),
    servers: list
  });
});

app.post('/api/admin/users/:username/coins', authReq, adminReq, (req, res) => {
  const users = loadUsers(); const u = users[req.params.username];
  if (!u) return res.status(404).json({ error: 'User không tồn tại' });
  const amount = Number(req.body.amount || 0);
  if (!Number.isFinite(amount)) return res.status(400).json({ error: 'amount không hợp lệ' });
  u.coins = Math.max(0, (u.coins || 0) + amount); saveUsers(users);
  res.json({ ok: true, coins: u.coins });
});

app.delete('/api/admin/users/:username', authReq, adminReq, (req, res) => {
  const uname = req.params.username;
  if (uname.toLowerCase() === req.user.toLowerCase()) return res.status(400).json({ error: 'Không thể tự xóa chính mình' });
  const users = loadUsers(); const u = users[uname];
  if (!u) return res.status(404).json({ error: 'User không tồn tại' });
  for (const h of (u.hostings || [])) {
    killServerProcess(h.id);
    try { fs.rmSync(path.join(SERVERS_DIR, h.id), { recursive: true, force: true }); } catch {}
    try { fs.rmSync(path.join(BACKUPS_DIR, h.id), { recursive: true, force: true }); } catch {}
  }
  delete users[uname]; saveUsers(users); res.json({ ok: true });
});

app.delete('/api/admin/servers/:id', authReq, adminReq, (req, res) => {
  const id = req.params.id; const users = loadUsers(); let found = false;
  for (const uname of Object.keys(users)) {
    const u = users[uname]; if (!Array.isArray(u.hostings)) continue;
    const before = u.hostings.length;
    u.hostings = u.hostings.filter(h => h.id !== id);
    if (u.hostings.length !== before) found = true;
  }
  if (!found) return res.status(404).json({ error: 'Không tìm thấy server' });
  killServerProcess(id);
  try { fs.rmSync(path.join(SERVERS_DIR, id), { recursive: true, force: true }); } catch {}
  try { fs.rmSync(path.join(BACKUPS_DIR, id), { recursive: true, force: true }); } catch {}
  saveUsers(users); res.json({ ok: true });
});

// ============================================================
//  HELPERS
// ============================================================
function srvDir(id) {
  if (!/^srv_[a-z0-9]{4,12}$/.test(id)) throw new Error('bad id');
  const d = path.join(SERVERS_DIR, id);
  fs.mkdirSync(d, { recursive: true });
  return d;
}
function safeJoin(base, name) {
  const p = path.normalize(path.join(base, name));
  if (!p.startsWith(base + path.sep) && p !== base) throw new Error('path escape');
  return p;
}
function listFiles(id, sub = '') {
  const dir = safeJoin(srvDir(id), sub);
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir, { withFileTypes: true }).map(e => {
    const full = path.join(dir, e.name); let stat; try { stat = fs.statSync(full); } catch { return null; }
    return { name: e.name, isDir: e.isDirectory(), size: stat.size, mtime: stat.mtimeMs, path: sub ? `${sub}/${e.name}` : e.name };
  }).filter(Boolean);
}
function readMemoryMB(pid) {
  try { const st = fs.readFileSync(`/proc/${pid}/status`, 'utf8'); const m = st.match(/VmRSS:\s+(\d+)\s+kB/); if (m) return parseFloat((parseInt(m[1]) / 1024).toFixed(2)); } catch {}
  return 0;
}
function dirSizeMB(dir) {
  let total = 0;
  (function walk(d) {
    try {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, e.name);
        if (e.isDirectory()) walk(p);
        else try { total += fs.statSync(p).size; } catch {}
      }
    } catch {}
  })(dir);
  return parseFloat((total / (1024 * 1024)).toFixed(2));
}
function wildcardPath(req) { const s = req.params.splat; return Array.isArray(s) ? s.join('/') : (s || ''); }

// ============================================================
//  PYTHON ENTRY RESOLVER — chạy được MỌI file .py
// ============================================================
function resolvePythonEntry(dir, preferred) {
  const cands = [];
  if (preferred) cands.push(preferred);
  cands.push(
    'main.py', 'app.py', 'bot.py', 'index.py',
    'run.py', 'server.py', 'start.py', 'launch.py',
    '__main__.py'
  );
  for (const c of cands) {
    const p = path.join(dir, c);
    try {
      if (fs.existsSync(p) && fs.statSync(p).isFile()) return c;
    } catch {}
  }
  // fallback: bất kỳ *.py nào (bỏ qua file _bắt đầu bằng _ và __init__.py)
  try {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    // ưu tiên file không bắt đầu bằng _
    for (const e of entries) {
      if (e.isFile() && e.name.endsWith('.py') && !e.name.startsWith('_')) return e.name;
    }
    // nếu chỉ có __init__.py hay file bắt đầu bằng _ thì trả luôn
    for (const e of entries) {
      if (e.isFile() && e.name.endsWith('.py')) return e.name;
    }
  } catch {}
  return null;
}

function resolveNodeEntry(dir, preferred) {
  const cands = [preferred, 'index.js', 'app.js', 'server.js', 'bot.js', 'main.js', 'index.mjs'].filter(Boolean);
  for (const c of cands) {
    const p = path.join(dir, c);
    try { if (fs.existsSync(p) && fs.statSync(p).isFile()) return c; } catch {}
  }
  try {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const e of entries) {
      if (e.isFile() && (e.name.endsWith('.js') || e.name.endsWith('.mjs'))) return e.name;
    }
  } catch {}
  return null;
}

// ============================================================
//  PROCESS MANAGER
// ============================================================
const running = new Map();
function broadcast(id, msg) {
  const r = running.get(id); if (!r) return;
  const data = JSON.stringify(msg);
  for (const ws of r.wsClients) if (ws.readyState === 1) ws.send(data);
}

function findServerOwner(id) {
  const users = loadUsers();
  for (const uname of Object.keys(users)) {
    const u = users[uname];
    if (Array.isArray(u.hostings) && u.hostings.some(h => h.id === id)) return uname;
  }
  return null;
}
function canControlServer(req, id) {
  const owner = findServerOwner(id);
  if (!owner) return false;
  return req.isAdmin || owner.toLowerCase() === req.user.toLowerCase();
}

// ---- START ----
app.post('/api/servers/:id/start', authReq, (req, res) => {
  const id = req.params.id;
  if (!canControlServer(req, id)) return res.status(403).json({ error: 'Bạn không có quyền điều khiển server này' });
  if (running.has(id)) {
    try {
      const old = running.get(id);
      if (process.platform === 'win32' && old.proc.pid) execSync(`taskkill /PID ${old.proc.pid} /T /F`, { stdio: 'ignore' });
      else old.proc.kill('SIGKILL');
    } catch {}
    running.delete(id);
  }

  const dir = srvDir(id);
  const lang = req.body.language || 'python';
  const mem = req.body.memoryMB || 256;
  const cpu = req.body.cpu || 30;

  let entry;
  if (lang === 'python') {
    if (!PY) return res.status(400).json({ error: 'Python not found on host. Cài Python 3.12+ rồi chạy lại app.' });
    entry = resolvePythonEntry(dir, req.body.entry);
    if (!entry) {
      return res.status(400).json({
        error: 'Không tìm thấy file .py nào trong server. Hãy upload ít nhất 1 file .py (main.py, bot.py, app.py...) trước khi Start.'
      });
    }
  } else {
    entry = resolveNodeEntry(dir, req.body.entry);
    if (!entry) {
      return res.status(400).json({ error: 'Không tìm thấy file entry Node (index.js/app.js/server.js...). Hãy upload file trước.' });
    }
  }

  const entryPath = path.join(dir, entry);
  if (!fs.existsSync(entryPath)) {
    return res.status(400).json({ error: `Không tìm thấy ${entry} trong server.` });
  }

  // Tạo venv riêng cho server nếu chưa có (chỉ Python, không Docker)
  let pythonCmd = PY;
  const venvDir = path.join(dir, '.venv');
  if (lang === 'python' && !DOCKER && !fs.existsSync(venvDir)) {
    try {
      execSync(`${PY} -m venv "${venvDir}"`, { stdio: 'pipe', timeout: 60000 });
    } catch (e) {
      // Không tạo được venv → dùng python global, không sao
      console.log('[venv] không tạo được venv cho', id, e.message);
    }
  }
  if (lang === 'python' && !DOCKER && fs.existsSync(venvDir)) {
    const vpy = process.platform === 'win32'
      ? path.join(venvDir, 'Scripts', 'python.exe')
      : path.join(venvDir, 'bin', 'python');
    if (fs.existsSync(vpy)) pythonCmd = vpy;
  }

  let proc, docker = false, containerId = null;
  if (DOCKER && lang === 'python') {
    docker = true;
    containerId = 'wb_' + id + '_' + Date.now();
    proc = spawn('docker', [
      'run', '--rm', '-i',
      '--name', containerId,
      '--memory', `${mem}m`,
      '--cpus', String((cpu / 100).toFixed(2)),
      '-v', `${dir}:/app`,
      '-w', '/app',
      'python:3.12-slim',
      'python', '-u', entry
    ], { stdio: ['pipe', 'pipe', 'pipe'] });
  } else {
    const cmd = lang === 'python' ? pythonCmd : NODE_BIN;
    const args = lang === 'python' ? ['-u', entry] : [entry];
    const env = {
      ...process.env,
      PYTHONUNBUFFERED: '1',
      PYTHONIOENCODING: 'utf-8',
      PYTHONUTF8: '1',
      PYTHONDONTWRITEBYTECODE: '1',
      PYTHONPATH: dir,
      PIP_DISABLE_PIP_VERSION_CHECK: '1'
    };
    proc = spawn(cmd, args, { cwd: dir, env, stdio: ['pipe', 'pipe', 'pipe'] });
  }

  const rec = {
    proc, startedAt: Date.now(), wsClients: new Set(), logBuffer: [],
    docker, containerId, memoryLimit: mem, cpuLimit: cpu,
    dir, lang, entry, pythonCmd
  };
  running.set(id, rec);

  const emit = (stream, text) => {
    const lines = text.toString('utf8').split(/\r?\n/);
    for (const line of lines) {
      if (!line.trim()) continue;
      const msg = { type: 'log', stream, text: line, time: Date.now() };
      rec.logBuffer.push(msg);
      if (rec.logBuffer.length > 800) rec.logBuffer.shift();
      broadcast(id, msg);
    }
  };
  proc.stdout.on('data', d => emit('out', d));
  proc.stderr.on('data', d => emit('err', d));
  proc.on('exit', (code, signal) => {
    emit('sys', `Process exited (code=${code}, signal=${signal})`);
    broadcast(id, { type: 'exit', code, signal });
    running.delete(id);
  });
  proc.on('error', err => {
    emit('err', `Spawn error: ${err.message}`);
    running.delete(id);
  });

  res.json({ ok: true, pid: proc.pid, docker, python: PY, pythonVersion: PY_VERSION, entry, cmd: pythonCmd });
});

// ---- STOP ----
app.post('/api/servers/:id/stop', authReq, (req, res) => {
  const id = req.params.id;
  if (!canControlServer(req, id)) return res.status(403).json({ error: 'Bạn không có quyền điều khiển server này' });
  const r = running.get(id); if (!r) return res.json({ ok: true, note: 'already stopped' });
  try {
    if (r.docker && r.containerId) execSync(`docker stop -t 2 ${r.containerId}`);
    else if (process.platform === 'win32' && r.proc.pid) execSync(`taskkill /PID ${r.proc.pid} /T /F`, { stdio: 'ignore' });
    else { r.proc.kill('SIGTERM'); setTimeout(() => { try { r.proc.kill('SIGKILL'); } catch {} }, 2000); }
  } catch {}
  running.delete(id);
  broadcast(id, { type: 'exit', code: 0, signal: 'SIGTERM' });
  res.json({ ok: true });
});

// ---- STDIN ----
app.post('/api/servers/:id/stdin', authReq, (req, res) => {
  const id = req.params.id;
  if (!canControlServer(req, id)) return res.status(403).json({ error: 'Bạn không có quyền điều khiển server này' });
  const r = running.get(id); if (!r) return res.status(400).json({ error: 'not running' });
  r.proc.stdin.write(req.body.line + '\n'); res.json({ ok: true });
});

// ---- STATUS ----
app.get('/api/servers/:id/status', authReq, (req, res) => {
  const id = req.params.id;
  if (!canControlServer(req, id)) return res.status(403).json({ error: 'Bạn không có quyền xem server này' });
  const r = running.get(id);
  if (!r) return res.json({ running: false, uptime: 0, pid: null, memoryMB: 0, diskMB: dirSizeMB(srvDir(id)) });
  const mem = r.docker ? 0 : readMemoryMB(r.proc.pid);
  res.json({ running: true, uptime: Math.floor((Date.now() - r.startedAt) / 1000), pid: r.proc.pid, memoryMB: mem, diskMB: dirSizeMB(r.dir), docker: r.docker, entry: r.entry });
});

// ---- PIP INSTALL ----
app.post('/api/servers/:id/pip', authReq, (req, res) => {
  const id = req.params.id;
  if (!canControlServer(req, id)) return res.status(403).json({ error: 'forbidden' });
  if (!PY) return res.status(400).json({ error: 'Python not found on host' });

  const dir = srvDir(id);
  const pkg = String(req.body.package || '').trim();
  const useReq = !!req.body.requirements;

  // venv nếu có
  let pipCmd;
  const venvDir = path.join(dir, '.venv');
  if (fs.existsSync(venvDir)) {
    const vpy = process.platform === 'win32'
      ? path.join(venvDir, 'Scripts', 'python.exe')
      : path.join(venvDir, 'bin', 'python');
    if (fs.existsSync(vpy)) pipCmd = `"${vpy}" -m pip install`;
  }
  if (!pipCmd) pipCmd = `"${PY}" -m pip install --user`;

  try {
    let cmd;
    if (useReq) {
      const reqFile = path.join(dir, 'requirements.txt');
      if (!fs.existsSync(reqFile)) {
        return res.status(400).json({ error: 'Không có requirements.txt trong thư mục server' });
      }
      cmd = `${pipCmd} --disable-pip-version-check -r requirements.txt`;
    } else {
      if (!/^[a-zA-Z0-9_\-\.\[\]>=<, ]+$/.test(pkg)) {
        return res.status(400).json({ error: 'Tên package không hợp lệ' });
      }
      cmd = `${pipCmd} --disable-pip-version-check ${pkg}`;
    }
    const out = execSync(cmd, { cwd: dir, stdio: 'pipe', timeout: 300000 }).toString();
    res.json({ ok: true, log: out.slice(-3000) });
  } catch (e) {
    res.status(400).json({
      error: 'pip install lỗi',
      log: ((e.stdout || '') + '\n' + (e.stderr || '') + '\n' + e.message).toString().slice(-3000)
    });
  }
});

// ============================================================
//  FILES / BACKUPS / NETWORK
// ============================================================
app.get('/api/servers/:id/files', authReq, (req, res) => {
  if (!canControlServer(req, req.params.id)) return res.status(403).json({ error: 'forbidden' });
  try { res.json(listFiles(req.params.id, req.query.path || '')); } catch (e) { res.status(400).json({ error: e.message }); }
});
app.get('/api/servers/:id/files/*splat', authReq, (req, res) => {
  if (!canControlServer(req, req.params.id)) return res.status(403).json({ error: 'forbidden' });
  try { const p = safeJoin(srvDir(req.params.id), wildcardPath(req)); res.type('text/plain').send(fs.readFileSync(p, 'utf8')); } catch (e) { res.status(404).json({ error: e.message }); }
});
app.post('/api/servers/:id/files/*splat', authReq, (req, res) => {
  if (!canControlServer(req, req.params.id)) return res.status(403).json({ error: 'forbidden' });
  try { const p = safeJoin(srvDir(req.params.id), wildcardPath(req)); fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, req.body.content ?? '', 'utf8'); res.json({ ok: true }); } catch (e) { res.status(400).json({ error: e.message }); }
});
app.delete('/api/servers/:id/files/*splat', authReq, (req, res) => {
  if (!canControlServer(req, req.params.id)) return res.status(403).json({ error: 'forbidden' });
  try { fs.rmSync(safeJoin(srvDir(req.params.id), wildcardPath(req)), { recursive: true, force: true }); res.json({ ok: true }); } catch (e) { res.status(400).json({ error: e.message }); }
});
app.post('/api/servers/:id/mkdir', authReq, (req, res) => {
  if (!canControlServer(req, req.params.id)) return res.status(403).json({ error: 'forbidden' });
  try { fs.mkdirSync(safeJoin(srvDir(req.params.id), req.body.name), { recursive: true }); res.json({ ok: true }); } catch (e) { res.status(400).json({ error: e.message }); }
});
app.post('/api/servers/:id/rename', authReq, (req, res) => {
  if (!canControlServer(req, req.params.id)) return res.status(403).json({ error: 'forbidden' });
  try { const base = srvDir(req.params.id); fs.renameSync(safeJoin(base, req.body.from), safeJoin(base, req.body.to)); res.json({ ok: true }); } catch (e) { res.status(400).json({ error: e.message }); }
});

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 100 * 1024 * 1024 } });
app.post('/api/servers/:id/upload', authReq, upload.single('file'), (req, res) => {
  if (!canControlServer(req, req.params.id)) return res.status(403).json({ error: 'forbidden' });
  try { const p = safeJoin(srvDir(req.params.id), req.file.originalname); fs.writeFileSync(p, req.file.buffer); res.json({ ok: true }); } catch (e) { res.status(400).json({ error: e.message }); }
});
app.post('/api/servers/:id/unzip/*splat', authReq, async (req, res) => {
  if (!canControlServer(req, req.params.id)) return res.status(403).json({ error: 'forbidden' });
  try {
    const dir = srvDir(req.params.id); const zipPath = safeJoin(dir, wildcardPath(req));
    const zip = await JSZip.loadAsync(fs.readFileSync(zipPath)); let count = 0;
    for (const [name, f] of Object.entries(zip.files)) { if (f.dir) continue; const target = safeJoin(dir, name); fs.mkdirSync(path.dirname(target), { recursive: true }); fs.writeFileSync(target, await f.async('nodebuffer')); count++; }
    res.json({ ok: true, count });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

app.get('/api/servers/:id/backups', authReq, (req, res) => {
  if (!canControlServer(req, req.params.id)) return res.status(403).json({ error: 'forbidden' });
  const dir = path.join(BACKUPS_DIR, req.params.id); fs.mkdirSync(dir, { recursive: true });
  res.json(fs.readdirSync(dir).map(f => { const st = fs.statSync(path.join(dir, f)); return { name: f, size: st.size, mtime: st.mtimeMs }; }));
});
app.post('/api/servers/:id/backups', authReq, async (req, res) => {
  if (!canControlServer(req, req.params.id)) return res.status(403).json({ error: 'forbidden' });
  try {
    const id = req.params.id; const dir = path.join(BACKUPS_DIR, id); fs.mkdirSync(dir, { recursive: true });
    const zip = new JSZip(); const src = srvDir(id);
    (function walk(d, rel = '') { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); const r = rel ? `${rel}/${e.name}` : e.name; if (e.isDirectory()) walk(p, r); else zip.file(r, fs.readFileSync(p)); } })(src);
    const name = `backup_${Date.now()}.zip`; fs.writeFileSync(path.join(dir, name), await zip.generateAsync({ type: 'nodebuffer' }));
    res.json({ ok: true, name });
  } catch (e) { res.status(400).json({ error: e.message }); }
});
app.post('/api/servers/:id/backups/:name/restore', authReq, async (req, res) => {
  if (!canControlServer(req, req.params.id)) return res.status(403).json({ error: 'forbidden' });
  try {
    const id = req.params.id; const zip = await JSZip.loadAsync(fs.readFileSync(path.join(BACKUPS_DIR, id, req.params.name)));
    const target = srvDir(id); fs.rmSync(target, { recursive: true, force: true }); fs.mkdirSync(target, { recursive: true });
    for (const [name, f] of Object.entries(zip.files)) { if (f.dir) continue; const p = safeJoin(target, name); fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, await f.async('nodebuffer')); }
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});
app.delete('/api/servers/:id/backups/:name', authReq, (req, res) => {
  if (!canControlServer(req, req.params.id)) return res.status(403).json({ error: 'forbidden' });
  try { fs.rmSync(path.join(BACKUPS_DIR, req.params.id, req.params.name), { force: true }); res.json({ ok: true }); } catch (e) { res.status(400).json({ error: e.message }); }
});

const NETWORK_FILE = path.join(DATA_DIR, 'network.json');
function loadNet() { try { return JSON.parse(fs.readFileSync(NETWORK_FILE, 'utf8')); } catch { return {}; } }
function saveNet(n) { fs.writeFileSync(NETWORK_FILE, JSON.stringify(n, null, 2)); }
app.get('/api/servers/:id/network', authReq, (req, res) => {
  if (!canControlServer(req, req.params.id)) return res.status(403).json({ error: 'forbidden' });
  const n = loadNet(); const id = req.params.id;
  if (!n[id]) { const used = new Set(Object.values(n).map(x => x.port)); let port = 20500; while (used.has(port)) port++; n[id] = { host: os.hostname(), port, protocol: 'tcp' }; saveNet(n); }
  res.json(n[id]);
});

// ============================================================
//  AUTO RENEW / AUTO DELETE SAU 7 NGÀY
// ============================================================
function killServerProcess(id) {
  if (!running.has(id)) return;
  const r = running.get(id);
  try {
    if (r.docker && r.containerId) execSync(`docker stop -t 2 ${r.containerId}`);
    else if (process.platform === 'win32' && r.proc.pid) execSync(`taskkill /PID ${r.proc.pid} /T /F`, { stdio: 'ignore' });
    else r.proc.kill('SIGKILL');
  } catch {}
  running.delete(id);
}
function processExpirations() {
  const users = loadUsers(); let changed = false; const now = Date.now();
  for (const uname of Object.keys(users)) {
    const u = users[uname]; if (!Array.isArray(u.hostings)) continue; const keep = [];
    for (const h of u.hostings) {
      if (!h.expiresAt) { const created = h.createdAt || now; h.expiresAt = created + SERVER_TTL_MS; changed = true; }
      if (h.expiresAt <= now) {
        const cost = h.plan || 10;
        if (u.coins >= cost) { u.coins -= cost; h.expiresAt = now + SERVER_TTL_MS; changed = true; console.log(`[AUTO-RENEW] ${uname} - ${h.id} tự gia hạn -${cost} xu`); }
        else { console.log(`[AUTO-DELETE] ${uname} - ${h.id} hết hạn, thiếu xu (${u.coins}/${cost}) => xóa`); killServerProcess(h.id); try { fs.rmSync(path.join(SERVERS_DIR, h.id), { recursive: true, force: true }); } catch {} try { fs.rmSync(path.join(BACKUPS_DIR, h.id), { recursive: true, force: true }); } catch {} changed = true; continue; }
      }
      keep.push(h);
    }
    u.hostings = keep;
  }
  if (changed) saveUsers(users);
}
processExpirations(); setInterval(processExpirations, 30 * 60 * 1000);

// ============================================================
//  WEBSOCKET
// ============================================================
wss.on('connection', (ws, req) => {
  const url = new URL(req.url, 'http://x'); const id = url.searchParams.get('server'); if (!id) return ws.close();
  ws.isAlive = true; ws.serverId = id;
  ws.on('pong', () => { ws.isAlive = true; });
  ws.on('message', (data) => { try { const msg = JSON.parse(data.toString()); if (msg.type === 'ping') ws.send(JSON.stringify({ type: 'pong', t: Date.now() })); } catch {} });
  const attach = (r) => { r.wsClients.add(ws); if (r.logBuffer) for (const l of r.logBuffer) ws.send(JSON.stringify(l)); ws.on('close', () => r.wsClients.delete(ws)); };
  const r = running.get(id); ws.send(JSON.stringify({ type: 'status', running: !!r }));
  if (r) attach(r);
  else { const t = setInterval(() => { const rr = running.get(id); if (rr) { clearInterval(t); attach(rr); } }, 400); ws.on('close', () => clearInterval(t)); }
});
setInterval(() => { wss.clients.forEach(ws => { if (ws.readyState !== 1) return; if (ws.isAlive === false) return ws.terminate(); ws.isAlive = false; try { ws.ping(); } catch {} }); }, 25000);

// ============================================================
//  ROUTES HTML
// ============================================================
app.get('/', (req, res) => { res.type('text/html').send(USER_HTML); });
app.get('/admin', (req, res) => { res.type('text/html').send(ADMIN_HTML); });

// ============================================================
//  HTML USER
// ============================================================
const USER_HTML = `<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Duy Phúc Hosting — Python & Node Cloud</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
  :root {
    --bg:#05070b; --bg2:#0a0f17; --card:rgba(15,20,28,0.72); --border:rgba(255,255,255,0.08);
    --border-hi:rgba(88,166,255,0.45); --text:#e6edf3; --muted:#7d8590; --blue:#58a6ff;
    --purple:#bc8cff; --green:#3fb950; --red:#f85149; --amber:#fbbf24;
    --grad:linear-gradient(135deg,#4f8cff 0%,#bc8cff 60%,#ff7eb6 100%);
    --grad2:linear-gradient(135deg,#1f6feb,#58a6ff);
  }
  *{margin:0;padding:0;box-sizing:border-box;} html,body{height:100%;}
  body{font-family:'Inter',system-ui,sans-serif;
    background:radial-gradient(1200px 700px at 15% -10%,rgba(79,140,255,0.16),transparent 60%),
               radial-gradient(1000px 600px at 110% 15%,rgba(188,140,255,0.14),transparent 60%),
               radial-gradient(900px 500px at 50% 110%,rgba(63,185,80,0.08),transparent 60%),var(--bg);
    color:var(--text);min-height:100vh;font-size:14px;-webkit-font-smoothing:antialiased;overflow-x:hidden;}
  a{color:var(--blue);text-decoration:none;}
  button{font-family:inherit;background:var(--grad2);color:#fff;border:none;padding:10px 18px;border-radius:10px;
    font-weight:600;cursor:pointer;font-size:13px;transition:.2s;box-shadow:0 6px 20px rgba(31,111,235,0.35);}
  button:hover{transform:translateY(-1px);filter:brightness(1.1);box-shadow:0 8px 24px rgba(31,111,235,0.45);}
  button:active{transform:translateY(0);}
  button:disabled{background:#1c232d;color:#5c6570;box-shadow:none;cursor:not-allowed;transform:none;}
  button.blue{background:var(--grad2);}
  button.red{background:linear-gradient(135deg,#da3633,#f85149);box-shadow:0 6px 20px rgba(248,81,73,0.35);}
  button.gray{background:#1c232d;color:#c9d1d9;box-shadow:none;border:1px solid var(--border);}
  button.gray:hover{background:#252e3a;}
  input,select{font-family:inherit;background:rgba(10,15,23,0.85);border:1px solid var(--border);color:var(--text);
    padding:11px 14px;border-radius:10px;outline:none;font-size:13px;transition:.2s;width:100%;}
  input:focus{border-color:var(--blue);box-shadow:0 0 0 3px rgba(88,166,255,0.18);}

  .auth-screen{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;position:relative;}
  .auth-screen::before{content:'';position:absolute;inset:0;
    background:radial-gradient(600px 300px at 50% 0%,rgba(79,140,255,0.18),transparent 70%);pointer-events:none;}
  .auth-card{position:relative;z-index:1;width:100%;max-width:430px;background:rgba(15,20,28,0.78);
    backdrop-filter:blur(24px);border:1px solid var(--border);border-radius:22px;padding:40px 36px;
    box-shadow:0 30px 80px rgba(0,0,0,0.65),inset 0 1px 0 rgba(255,255,255,0.06);}
  .auth-logo{width:56px;height:56px;border-radius:16px;background:var(--grad);display:grid;place-items:center;
    font-size:26px;margin-bottom:22px;box-shadow:0 10px 30px rgba(79,140,255,0.45);}
  .auth-card h1{font-size:24px;font-weight:800;margin-bottom:6px;letter-spacing:-0.5px;}
  .auth-card p.sub{color:var(--muted);font-size:13px;margin-bottom:28px;}
  .auth-card input{margin-bottom:14px;padding:13px 15px;font-size:13.5px;}
  .auth-card button.main{width:100%;padding:14px;font-size:14px;margin-top:8px;}
  .auth-switch{text-align:center;margin-top:20px;font-size:13px;color:var(--muted);}
  .auth-switch a{cursor:pointer;font-weight:600;color:var(--blue);}

  .app{display:flex;min-height:100vh;}
  .sidebar{width:256px;background:rgba(10,15,23,0.72);backdrop-filter:blur(20px);
    border-right:1px solid var(--border);padding:24px 14px;display:flex;flex-direction:column;
    position:sticky;top:0;height:100vh;}
  .brand{display:flex;align-items:center;gap:12px;padding:0 10px 26px;font-size:17px;font-weight:800;letter-spacing:-0.3px;}
  .brand-ico{width:34px;height:34px;border-radius:10px;background:var(--grad);display:grid;place-items:center;
    font-size:16px;box-shadow:0 6px 18px rgba(79,140,255,0.4);}
  .nav-item{padding:11px 14px;border-radius:10px;cursor:pointer;color:var(--muted);margin-bottom:4px;
    display:flex;align-items:center;gap:12px;font-size:14px;font-weight:500;transition:.18s;}
  .nav-item:hover{background:rgba(255,255,255,0.05);color:var(--text);}
  .nav-item.active{background:linear-gradient(90deg,rgba(79,140,255,0.22),rgba(188,140,255,0.08));
    color:#fff;border-left:3px solid var(--blue);}
  .main{flex:1;padding:30px 38px;overflow-y:auto;max-width:1400px;margin:0 auto;width:100%;}
  .topbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:30px;flex-wrap:wrap;gap:12px;}
  .topbar h1{font-size:26px;font-weight:800;letter-spacing:-0.6px;
    background:linear-gradient(90deg,#fff,#b9c6d8);-webkit-background-clip:text;background-clip:text;color:transparent;}
  .user-chip{display:flex;align-items:center;gap:12px;}
  .coin{background:rgba(251,191,36,0.14);color:var(--amber);padding:8px 15px;border-radius:10px;
    font-weight:700;font-size:13px;border:1px solid rgba(251,191,36,0.3);display:flex;align-items:center;gap:6px;}
  .avatar{width:40px;height:40px;border-radius:12px;background:var(--grad);display:grid;place-items:center;
    color:#fff;font-weight:800;font-size:15px;box-shadow:0 6px 18px rgba(79,140,255,0.4);}

  .grid-2{display:grid;grid-template-columns:1fr 1fr;gap:20px;}
  @media (max-width:960px){.grid-2{grid-template-columns:1fr;}.sidebar{width:78px;padding:16px 8px;}
    .brand span,.nav-item span.label{display:none;}.main{padding:20px;}}
  .card{background:var(--card);backdrop-filter:blur(16px);border:1px solid var(--border);
    border-radius:18px;padding:24px;box-shadow:0 12px 36px rgba(0,0,0,0.4),inset 0 1px 0 rgba(255,255,255,0.04);}
  .card h2{font-size:16px;font-weight:700;margin-bottom:16px;display:flex;align-items:center;gap:8px;}
  .muted{color:var(--muted);font-size:13px;}

  .plan-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:14px;}
  .plan-box{background:rgba(10,15,23,0.75);border:1px solid var(--border);border-radius:16px;
    padding:20px;transition:.22s;display:flex;flex-direction:column;position:relative;overflow:hidden;}
  .plan-box::before{content:'';position:absolute;inset:0;opacity:0.08;pointer-events:none;
    background:radial-gradient(300px 160px at 100% 0%,var(--plan-color,#58a6ff),transparent 70%);}
  .plan-box:hover{border-color:var(--border-hi);transform:translateY(-3px);box-shadow:0 14px 36px rgba(88,166,255,0.14);}
  .plan-box h3{font-size:15px;font-weight:800;margin-bottom:6px;position:relative;z-index:1;}
  .plan-box .price{color:var(--amber);font-weight:800;font-size:22px;margin:12px 0 14px;position:relative;z-index:1;}
  .plan-box button{width:100%;margin-top:auto;position:relative;z-index:1;}

  .srv-card{background:rgba(10,15,23,0.72);border:1px solid var(--border);border-radius:16px;
    padding:20px 22px;margin-bottom:12px;cursor:pointer;transition:.22s;position:relative;overflow:hidden;}
  .srv-card::after{content:'';position:absolute;left:0;top:0;bottom:0;width:3px;
    background:var(--srv-color,var(--blue));opacity:.85;}
  .srv-card:hover{border-color:var(--border-hi);transform:translateY(-2px);box-shadow:0 12px 32px rgba(88,166,255,0.12);}
  .srv-top{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;}
  .srv-name{font-weight:700;font-size:15px;display:flex;align-items:center;gap:9px;}
  .badge{font-size:11px;padding:3px 11px;border-radius:20px;font-weight:700;letter-spacing:0.3px;}
  .badge.on{background:rgba(63,185,80,0.15);color:var(--green);border:1px solid rgba(63,185,80,0.4);}
  .badge.off{background:rgba(139,148,158,0.12);color:var(--muted);border:1px solid var(--border);}
  .dot{width:9px;height:9px;border-radius:50%;display:inline-block;margin-right:7px;}
  .dot.on{background:var(--green);box-shadow:0 0 10px var(--green);animation:pulse 1.8s infinite;}
  .dot.off{background:#484f58;}
  @keyframes pulse{0%,100%{opacity:1;}50%{opacity:.4;}}
  .srv-meta{color:var(--muted);font-size:12px;}
  .srv-expiry{margin-top:10px;font-size:12px;padding:6px 11px;border-radius:8px;background:rgba(88,166,255,0.08);
    color:var(--blue);border:1px solid rgba(88,166,255,0.2);display:inline-block;}
  .srv-expiry.warn{background:rgba(251,191,36,0.1);color:var(--amber);border-color:rgba(251,191,36,0.28);}
  .srv-expiry.danger{background:rgba(248,81,73,0.1);color:var(--red);border-color:rgba(248,81,73,0.32);}

  .modal{position:fixed;inset:0;background:rgba(0,0,0,0.78);backdrop-filter:blur(8px);display:none;
    justify-content:center;align-items:center;z-index:1000;padding:12px;}
  .modal.show{display:flex;}
  .modal-box{background:#0a0f17;border:1px solid var(--border);border-radius:20px;width:100%;max-width:1160px;
    height:90vh;display:flex;flex-direction:column;overflow:hidden;box-shadow:0 40px 100px rgba(0,0,0,0.8);}
  .modal-header{padding:18px 24px;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;
    align-items:center;flex-wrap:wrap;gap:10px;background:rgba(15,20,28,0.7);}
  .modal-header h2{font-size:18px;font-weight:800;}
  .modal-header p{color:var(--muted);font-size:12px;margin-top:2px;}
  .tabs{display:flex;background:#05070b;border-bottom:1px solid var(--border);overflow-x:auto;padding:0 16px;gap:2px;}
  .tab{padding:13px 18px;cursor:pointer;color:var(--muted);font-size:13px;font-weight:500;
    border-bottom:2px solid transparent;white-space:nowrap;transition:.15s;}
  .tab.active{color:#fff;border-bottom-color:var(--purple);}
  .tab:hover:not(.active){color:var(--text);}
  .modal-body{flex:1;overflow-y:auto;background:#05070b;position:relative;}

  .console-wrap{display:flex;flex-direction:column;height:100%;padding:18px;gap:14px;}
  .terminal{flex:1;background:#02040a;border-radius:12px;padding:16px;font-family:'JetBrains Mono','Consolas',monospace;
    font-size:13px;color:#e6edf3;overflow-y:auto;line-height:1.65;border:1px solid var(--border);min-height:220px;position:relative;}
  .terminal::before{content:'● ● ●';display:block;color:#3a424d;letter-spacing:4px;font-size:10px;margin-bottom:10px;}
  .terminal .t{color:#6e7681;} .terminal .o{color:#e6edf3;} .terminal .e{color:#f85149;} .terminal .s{color:#58a6ff;}
  .console-input{display:flex;background:#02040a;border:1px solid var(--border);border-radius:12px;overflow:hidden;}
  .console-input span{padding:12px 16px;color:#6e7681;font-family:'JetBrains Mono',monospace;}
  .console-input input{flex:1;background:transparent;border:none;color:#fff;padding:12px;
    font-family:'JetBrains Mono',monospace;font-size:13px;outline:none;}
  .stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;}
  @media (max-width:768px){.stats{grid-template-columns:repeat(2,1fr);}}
  .stat{background:rgba(15,20,28,0.75);border:1px solid var(--border);border-radius:12px;padding:14px;}
  .stat .lbl{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:0.6px;font-weight:600;}
  .stat .val{color:#fff;font-weight:700;font-size:15px;margin-top:5px;}

  .files-wrap{padding:18px;display:flex;flex-direction:column;height:100%;position:relative;}
  .toolbar{display:flex;gap:10px;margin-bottom:16px;flex-wrap:wrap;}
  .toolbar button{flex:1;padding:11px;min-width:120px;}
  .file-table{width:100%;border-collapse:collapse;background:rgba(15,20,28,0.7);border:1px solid var(--border);
    border-radius:12px;overflow:hidden;}
  .file-table th,.file-table td{padding:12px 16px;text-align:left;border-bottom:1px solid var(--border);font-size:13px;}
  .file-table th{background:rgba(5,7,11,0.85);color:var(--muted);font-weight:600;font-size:12px;}
  .file-table tr:last-child td{border-bottom:none;}
  .file-table tr:hover{background:rgba(88,166,255,0.06);}
  .file-link{color:var(--text);cursor:pointer;font-weight:500;}
  .file-link:hover{color:var(--blue);}
  .file-menu-btn{cursor:pointer;color:var(--muted);font-weight:800;letter-spacing:2px;padding:4px 10px;
    border-radius:6px;display:inline-block;}
  .file-menu-btn:hover{color:#fff;background:#1c232d;}

  .dropdown{position:fixed;background:#121922;border:1px solid #2a3441;border-radius:10px;
    box-shadow:0 16px 40px rgba(0,0,0,0.75);z-index:9999;display:none;flex-direction:column;min-width:130px;
    padding:5px 0;overflow:hidden;}
  .dropdown.show{display:flex;}
  .dropdown button{background:transparent;color:#c9d1d9;text-align:left;padding:9px 15px;border-radius:0;
    font-weight:500;font-size:13px;width:100%;box-shadow:none;}
  .dropdown button:hover{background:#1c232d;color:#fff;transform:none;}
  .dropdown button.del{color:var(--red);}
  .dropdown button.del:hover{background:rgba(248,81,73,0.12);}

  .editor-full{position:absolute;inset:0;background:#05070b;display:none;flex-direction:column;z-index:50;}
  .editor-full.show{display:flex;}
  .editor-bar{padding:14px 18px;background:#121922;border-bottom:1px solid var(--border);
    display:flex;justify-content:space-between;align-items:center;}
  .editor-bar span{font-weight:700;}
  textarea.code{flex:1;background:#02040a;color:#e6edf3;border:none;padding:18px;
    font-family:'JetBrains Mono',monospace;font-size:14px;resize:none;outline:none;line-height:1.6;}

  .placeholder{padding:50px 20px;text-align:center;color:var(--muted);}
  .placeholder h3{color:#fff;margin-bottom:10px;font-size:17px;}
  .placeholder .box{background:rgba(15,20,28,0.75);border:1px solid var(--border);border-radius:14px;
    padding:20px;margin:16px auto;max-width:560px;text-align:left;}

  .toast{position:fixed;bottom:26px;right:26px;background:#121922;border:1px solid #2a3441;
    border-left:4px solid var(--blue);padding:14px 20px;border-radius:10px;display:none;z-index:3000;
    color:#fff;box-shadow:0 20px 50px rgba(0,0,0,0.65);font-size:13px;}
  .toast.show{display:block;animation:slideIn .25s;}
  .toast.ok{border-left-color:var(--green);}
  .toast.err{border-left-color:var(--red);}
  @keyframes slideIn{from{transform:translateX(100%);opacity:0;}to{transform:translateX(0);opacity:1;}}
  .hidden{display:none !important;}
</style>
</head>
<body>

<div id="authScreen" class="auth-screen">
  <div class="auth-card">
    <div class="auth-logo">⚡</div>
    <h1 id="authTitle">Chào mừng đến Duy Phúc Hosting</h1>
    <p class="sub" id="authSub">Đăng nhập để quản lý cloud server của bạn.</p>
    <input id="authUser" placeholder="Tên đăng nhập" autocomplete="username">
    <input id="authPass" type="password" placeholder="Mật khẩu" autocomplete="current-password">
    <button class="main" onclick="doAuth()" id="authBtn">Đăng nhập</button>
    <div class="auth-switch">Chưa có tài khoản? <a onclick="toggleAuth()" id="authSwitch">Đăng ký ngay</a></div>
  </div>
</div>

<div id="app" class="app hidden">
  <aside class="sidebar">
    <div class="brand"><div class="brand-ico">⚡</div><span>Duy Phúc Hosting</span></div>
    <div class="nav-item active" onclick="showPage('dashboard')">📊 <span class="label">Dashboard</span></div>
    <div class="nav-item" onclick="showPage('servers')">🖥️ <span class="label">Servers</span></div>
    <div class="nav-item" onclick="showPage('coins')">💎 <span class="label">Coins</span></div>
    <div class="nav-item" onclick="logout()">🚪 <span class="label">Đăng xuất</span></div>
  </aside>
  <main class="main">
    <div class="topbar">
      <h1 id="pageTitle">Dashboard</h1>
      <div class="user-chip">
        <div class="coin">💎 <span id="coinDisplay">0 xu</span></div>
        <div class="avatar" id="avatar">U</div>
      </div>
    </div>
    <div id="pageContent"></div>
  </main>
</div>

<div class="modal" id="srvModal">
  <div class="modal-box">
    <div class="modal-header">
      <div>
        <h2 id="mTitle">Server</h2>
        <p id="mSub">ID: srv_xxx</p>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <button id="btnStart" class="blue" onclick="startServer()">▶ Start</button>
        <button id="btnStop" class="red" onclick="stopServer()" disabled>⏹ Stop</button>
        <button class="gray" onclick="closeModal()">Đóng</button>
      </div>
    </div>
    <div class="tabs">
      <div class="tab active" data-tab="console" onclick="switchTab('console')">Console</div>
      <div class="tab" data-tab="files" onclick="switchTab('files')">Files</div>
      <div class="tab" data-tab="backups" onclick="switchTab('backups')">Backups</div>
      <div class="tab" data-tab="network" onclick="switchTab('network')">Network</div>
      <div class="tab" data-tab="startup" onclick="switchTab('startup')">Startup</div>
    </div>
    <div class="modal-body">
      <div id="tab-console" class="console-wrap">
        <div class="terminal" id="term">Server offline. Nhấn Start để chạy.</div>
        <div class="console-input">
          <span>»</span>
          <input id="cmdInput" placeholder="Nhập lệnh..." onkeydown="onCmd(event)" disabled>
        </div>
        <div class="stats">
          <div class="stat"><div class="lbl">Address</div><div class="val" id="stAddr" style="font-size:12px;">localhost</div></div>
          <div class="stat"><div class="lbl">Uptime</div><div class="val" id="stUptime">0h 0m 0s</div></div>
          <div class="stat"><div class="lbl">Memory</div><div class="val" id="stMem">0 MiB</div></div>
          <div class="stat"><div class="lbl">Disk</div><div class="val" id="stDisk">0 MiB</div></div>
        </div>
      </div>
      <div id="tab-files" class="files-wrap" style="display:none;">
        <div class="toolbar">
          <button class="gray" onclick="mkDir()">Create Directory</button>
          <button onclick="document.getElementById('fileInput').click()">Upload</button>
          <button class="gray" onclick="newFile()">New File</button>
          <input type="file" id="fileInput" onchange="onUpload(event)" style="display:none;">
        </div>
        <table class="file-table">
          <thead><tr><th>Name</th><th style="width:60px;"></th></tr></thead>
          <tbody id="fileBody"></tbody>
        </table>
        <div class="dropdown" id="fileMenu">
          <button onclick="editSelectedFile()">Edit</button>
          <button onclick="renameSelectedFile()">Rename</button>
          <button id="unzipBtn" style="color:#fbbf24;display:none;" onclick="unzipSelectedFile()">Unzip</button>
          <button class="del" onclick="deleteSelectedFile()">Delete</button>
        </div>
        <div class="editor-full" id="editor">
          <div class="editor-bar">
            <span id="editorName">main.py</span>
            <div style="display:flex;gap:8px;">
              <button onclick="saveFile()">Save</button>
              <button class="gray" onclick="closeEditor()">Close</button>
            </div>
          </div>
          <textarea class="code" id="codeArea"></textarea>
        </div>
      </div>
      <div id="tab-backups" class="placeholder" style="display:none;">
        <h3>Backups</h3>
        <div class="box">
          <button onclick="makeBackup()">Tạo backup</button>
          <div id="backupList" style="margin-top:14px;"></div>
        </div>
      </div>
      <div id="tab-network" class="placeholder" style="display:none;">
        <h3>Network</h3>
        <div class="box">
          <p>Host: <strong id="netHost">-</strong></p>
          <p>Port: <strong id="netPort">-</strong></p>
          <p>Protocol: <strong id="netProto">tcp</strong></p>
        </div>
      </div>
      <div id="tab-startup" class="placeholder" style="display:none;">
        <h3>Startup</h3>
        <div class="box">
          <p>Entry: <strong id="stEntry">auto</strong></p>
          <p>Language: <strong id="stLang">python</strong></p>
          <div style="margin-top:12px;">
            <label class="muted" style="font-size:12px;">File entry (để trống = tự động dò)</label>
            <input id="entryInput" placeholder="vd: bot.py / main.py / app.py" style="margin-top:6px;">
          </div>
          <div style="margin-top:12px;">
            <label class="muted" style="font-size:12px;">Cài thư viện Python (pip install)</label>
            <input id="pipInput" placeholder="vd: requests discord.py flask" style="margin-top:6px;">
            <div style="display:flex;gap:8px;margin-top:8px;">
              <button class="gray" style="flex:1;" onclick="pipInstall()">Cài package</button>
              <button class="gray" style="flex:1;" onclick="pipRequirements()">Cài requirements.txt</button>
            </div>
          </div>
          <p class="muted" style="margin-top:12px;">
            Python: tự dò <b>main.py → app.py → bot.py → index.py → run.py → server.py</b> rồi tới bất kỳ <b>*.py</b> nào.
            Nhập tên file cụ thể ở trên để ưu tiên chạy file đó.
          </p>
        </div>
      </div>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
let token = localStorage.getItem('wb_token') || null;
let authMode = 'login';
let state = { coins: 0, hostings: [], coinsToday: 0, lastCoinAt: 0, plans: {}, isAdmin: false, username: '', python: null, pythonVersion: '' };
let currentIdx = -1;
let currentServerId = null;
let selectedLang = 'python';
let ws = null, uptimeTimer = null, wsReconnectTimer = null, wsPingTimer = null;
let selFile = null, editingFileName = null;
let claimTimer = null;

function toggleAuth() {
  authMode = authMode === 'login' ? 'register' : 'login';
  document.getElementById('authTitle').textContent = authMode === 'login' ? 'Chào mừng đến Duy Phúc Hosting' : 'Tạo tài khoản mới';
  document.getElementById('authSub').textContent = authMode === 'login' ? 'Đăng nhập để quản lý cloud server của bạn.' : 'Đăng ký miễn phí, bắt đầu ngay.';
  document.getElementById('authBtn').textContent = authMode === 'login' ? 'Đăng nhập' : 'Đăng ký';
  document.getElementById('authSwitch').textContent = authMode === 'login' ? 'Đăng ký ngay' : 'Đăng nhập';
  document.querySelector('.auth-switch').firstChild.textContent = authMode === 'login' ? 'Chưa có tài khoản? ' : 'Đã có tài khoản? ';
}
async function doAuth() {
  const u = document.getElementById('authUser').value.trim();
  const p = document.getElementById('authPass').value;
  if (!u || !p) return toast('Nhập đủ thông tin', 'err');
  try {
    const r = await fetch('/api/auth/' + authMode, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: u, password: p }) });
    const j = await r.json();
    if (!r.ok) return toast(j.error || 'Lỗi', 'err');
    token = j.token; localStorage.setItem('wb_token', token);
    await loadMe();
    document.getElementById('authScreen').classList.add('hidden');
    document.getElementById('app').classList.remove('hidden');
    document.getElementById('avatar').textContent = u[0].toUpperCase();
    showPage('dashboard');
    toast('Xin chào ' + u + ' 👋', 'ok');
  } catch (e) { toast('Lỗi kết nối server', 'err'); }
}
async function loadMe() {
  const r = await fetch('/api/auth/me', { headers: { 'x-auth-token': token } });
  if (!r.ok) { logout(); return false; }
  const j = await r.json();
  state.username = j.username; state.isAdmin = !!j.isAdmin;
  state.coins = j.coins; state.hostings = j.hostings || [];
  state.coinsToday = j.coinsToday || 0; state.lastCoinAt = j.lastCoinAt || 0;
  state.plans = j.plans || {};
  state.python = j.python; state.pythonVersion = j.pythonVersion || '';
  document.getElementById('coinDisplay').textContent = state.coins + ' xu';
  document.getElementById('avatar').textContent = j.username[0].toUpperCase();
  return true;
}
function logout() {
  if (token) fetch('/api/auth/logout', { method: 'POST', headers: { 'x-auth-token': token } }).catch(()=>{});
  token = null; localStorage.removeItem('wb_token');
  document.getElementById('app').classList.add('hidden');
  document.getElementById('authScreen').classList.remove('hidden');
}
function planCardsHTML() {
  return Object.entries(state.plans).map(([price, p]) =>
    '<div class="plan-box" style="--plan-color:' + (p.color || '#58a6ff') + '">' +
      '<h3>' + p.name + '</h3>' +
      '<div class="muted">CPU ' + p.cpu + '% · RAM ' + p.memory + ' · Disk ' + p.storage + ' · Hạn 7 ngày</div>' +
      '<div class="price">' + price + ' xu</div>' +
      '<button onclick="buy(' + price + ')" id="buy' + price + '">Mua ngay</button>' +
    '</div>'
  ).join('');
}
function showPage(p) {
  document.querySelectorAll('.nav-item').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(el => { if (el.textContent.toLowerCase().includes(p === 'coins' ? 'coin' : p)) el.classList.add('active'); });
  document.getElementById('pageTitle').textContent = p === 'dashboard' ? 'Dashboard' : p === 'servers' ? 'Servers' : 'Coins';
  const c = document.getElementById('pageContent');
  if (p === 'dashboard') {
    c.innerHTML = '<div class="grid-2">' +
      '<div class="card"><h2>💎 Nhặt xu</h2><p class="muted" style="margin-bottom:14px;">Mỗi lần bấm được <b>+1 xu</b>, đợi 10 giây mới nhặt tiếp. Tối đa 10 xu/ngày.</p>' +
      '<button id="claimBtn" style="width:100%;padding:13px;" onclick="claim()">Nhặt 1 xu</button>' +
      '<p class="muted" style="margin-top:10px;" id="claimInfo"></p></div>' +
      '<div class="card"><h2>🖥️ Server của bạn</h2><div id="srvList"></div></div></div>' +
      '<div style="margin-top:20px;" class="card"><h2>🚀 Tạo server mới</h2>' +
      '<div style="display:flex;gap:10px;margin-bottom:16px;">' +
      '<div class="lang-opt" data-lang="python" onclick="pickLang(\\'python\\')" style="flex:1;padding:12px;border:1px solid #58a6ff;background:rgba(88,166,255,0.12);border-radius:10px;cursor:pointer;text-align:center;color:#58a6ff;font-weight:700;">🐍 Python</div>' +
      '<div class="lang-opt" data-lang="node" onclick="pickLang(\\'node\\')" style="flex:1;padding:12px;border:1px solid rgba(255,255,255,0.1);background:rgba(10,15,23,0.6);border-radius:10px;cursor:pointer;text-align:center;color:#8b949e;font-weight:700;">🟩 Node.js</div></div>' +
      '<div class="plan-grid">' + planCardsHTML() + '</div>' +
      '<p class="muted" style="margin-top:14px;">⏳ Sau 7 ngày: nếu tài khoản còn đủ xu, server tự động gia hạn. Nếu không đủ xu, server sẽ tự động bị xóa. Server mới tạo sẽ trống — bạn tự upload file code vào tab Files.</p>' +
      (state.python ? '<p class="muted" style="margin-top:8px;">🐍 Python: <b>' + state.python + '</b> ' + (state.pythonVersion || '') + '</p>' : '<p style="color:#f85149;margin-top:8px;">⚠️ Máy chủ chưa có Python — server Python sẽ không chạy được.</p>') +
      '</div>';
    renderServers(); refreshBuyButtons(); updateClaimUI();
  } else if (p === 'servers') {
    c.innerHTML = '<div id="srvListFull"></div>'; renderServersFull();
  } else if (p === 'coins') {
    c.innerHTML = '<div class="card"><h2>Số dư: <span style="color:#fbbf24;">' + state.coins + ' xu</span></h2>' +
      '<p class="muted" style="margin:12px 0;">Nhặt +1 xu mỗi 10 giây, tối đa 10 xu/ngày.</p>' +
      '<button onclick="claim()" id="claimBtn2" style="padding:12px 24px;">Nhặt 1 xu</button>' +
      '<p class="muted" style="margin-top:10px;" id="claimInfo2"></p></div>';
    updateClaimUI();
  }
}
function pickLang(lang) {
  selectedLang = lang;
  document.querySelectorAll('.lang-opt').forEach(el => {
    const on = el.dataset.lang === lang;
    el.style.borderColor = on ? '#58a6ff' : 'rgba(255,255,255,0.1)';
    el.style.background = on ? 'rgba(88,166,255,0.12)' : 'rgba(10,15,23,0.6)';
    el.style.color = on ? '#58a6ff' : '#8b949e';
  });
}
function refreshBuyButtons() {
  Object.keys(state.plans).forEach(price => { const btn = document.getElementById('buy' + price); if (btn) btn.disabled = state.coins < Number(price); });
}
function updateClaimUI() {
  const now = Date.now(); const remaining = Math.max(0, 10 * 1000 - (now - state.lastCoinAt));
  const maxed = (state.coinsToday || 0) >= 10;
  const btn = document.getElementById('claimBtn') || document.getElementById('claimBtn2');
  const info = document.getElementById('claimInfo') || document.getElementById('claimInfo2');
  if (btn) {
    if (maxed) { btn.disabled = true; btn.textContent = '✅ Đã đủ 10 xu hôm nay'; }
    else if (remaining > 0) { btn.disabled = true; btn.textContent = '⏳ ' + Math.ceil(remaining / 1000) + 's...'; }
    else { btn.disabled = false; btn.textContent = 'Nhặt 1 xu'; }
  }
  if (info) info.textContent = 'Hôm nay: ' + (state.coinsToday || 0) + '/10 xu';
  if (claimTimer) clearInterval(claimTimer);
  if (!maxed && remaining > 0) claimTimer = setInterval(() => { updateClaimUI(); }, 250);
}
async function claim() {
  const r = await fetch('/api/auth/claim', { method: 'POST', headers: { 'x-auth-token': token } });
  const j = await r.json();
  if (!r.ok) {
    if (j.error === 'cooldown') { state.lastCoinAt = Date.now() - (10000 - j.waitMs); updateClaimUI(); return toast(j.message, 'err'); }
    if (j.error === 'max_today') return toast(j.message || 'Hết xu hôm nay', 'err');
    return toast(j.error || 'Lỗi', 'err');
  }
  state.coins = j.coins; state.coinsToday = j.coinsToday; state.lastCoinAt = j.lastCoinAt;
  document.getElementById('coinDisplay').textContent = state.coins + ' xu';
  refreshBuyButtons(); updateClaimUI(); toast('+1 xu! 💎', 'ok');
}
async function buy(price) {
  if (state.coins < price) return toast('Không đủ xu', 'err');
  const p = state.plans[price] || state.plans[String(price)];
  if (!p) return toast('Gói không tồn tại', 'err');
  const id = 'srv_' + Math.random().toString(36).substr(2, 6);
  const entry = '';
  const now = Date.now();
  state.coins -= price;
  state.hostings.unshift({ id, language: selectedLang, plan: price, cpu: p.cpu, memory: p.memory, storage: p.storage, memoryMB: p.memoryMB, entry, isRunning: false, createdAt: now, expiresAt: now + 7*24*60*60*1000, name: (selectedLang === 'python' ? 'Python' : 'Node') + ' - ' + p.name });
  await fetch('/api/auth/save', { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token }, body: JSON.stringify({ coins: state.coins, hostings: state.hostings }) });
  document.getElementById('coinDisplay').textContent = state.coins + ' xu';
  renderServers(); refreshBuyButtons(); toast('Mua gói ' + p.name + ' thành công! Server đang trống — hãy upload file .py trong tab Files. 🚀', 'ok');
}
function timeLeftText(expiresAt) { if (!expiresAt) return 'Chưa rõ hạn'; const ms = expiresAt - Date.now(); if (ms <= 0) return 'Đã hết hạn'; const d = Math.floor(ms / (24*3600*1000)); const h = Math.floor((ms % (24*3600*1000)) / (3600*1000)); const m = Math.floor((ms % (3600*1000)) / (60*1000)); if (d > 0) return 'Còn ' + d + ' ngày ' + h + ' giờ'; if (h > 0) return 'Còn ' + h + ' giờ ' + m + ' phút'; return 'Còn ' + m + ' phút'; }
function expiryClass(expiresAt) { if (!expiresAt) return ''; const ms = expiresAt - Date.now(); if (ms <= 24*3600*1000) return 'danger'; if (ms <= 2*24*3600*1000) return 'warn'; return ''; }
function renderServers() { const el = document.getElementById('srvList'); if (!el) return; if (!state.hostings.length) { el.innerHTML = '<p class="muted">Chưa có server nào.</p>'; return; } el.innerHTML = state.hostings.map((h, i) => srvCardHTML(h, i)).join(''); document.querySelectorAll('.srv-card').forEach((el, i) => el.onclick = () => openModal(i)); }
function renderServersFull() { const el = document.getElementById('srvListFull'); if (!el) return; if (!state.hostings.length) { el.innerHTML = '<p class="muted">Chưa có server nào.</p>'; return; } el.innerHTML = state.hostings.map((h, i) => srvCardHTML(h, i)).join(''); document.querySelectorAll('.srv-card').forEach((el, i) => el.onclick = () => openModal(i)); }
function srvCardHTML(h, i) {
  const on = h.isRunning; const exp = timeLeftText(h.expiresAt); const eCls = expiryClass(h.expiresAt);
  const pname = (state.plans[h.plan] && state.plans[h.plan].name) || (h.plan + ' xu');
  const pcolor = (state.plans[h.plan] && state.plans[h.plan].color) || '#58a6ff';
  return '<div class="srv-card" style="--srv-color:' + pcolor + '">' +
    '<div class="srv-top"><div class="srv-name"><span class="dot ' + (on?'on':'off') + '"></span>' + (h.name || 'Server') + ' <span class="muted" style="font-weight:400;">(' + h.language + ')</span></div><div class="badge ' + (on?'on':'off') + '">' + (on?'ONLINE':'OFFLINE') + '</div></div>' +
    '<div class="srv-meta">ID: ' + h.id + ' · CPU ' + h.cpu + '% · RAM ' + h.memory + ' · Disk ' + h.storage + ' · Gói ' + pname + '</div>' +
    '<div class="srv-expiry ' + eCls + '">⏳ ' + exp + ' · tự gia hạn -' + h.plan + ' xu nếu đủ</div></div>';
}
function openModal(i) {
  currentIdx = i; const h = state.hostings[i]; currentServerId = h.id;
  document.getElementById('mTitle').textContent = (h.name || 'Server');
  document.getElementById('mSub').textContent = 'ID: ' + h.id + ' · ' + h.language;
  document.getElementById('stAddr').textContent = location.host + '/' + h.id;
  document.getElementById('stEntry').textContent = h.entry || 'auto';
  document.getElementById('stLang').textContent = h.language;
  const ei = document.getElementById('entryInput'); if (ei) ei.value = h.entry || '';
  document.getElementById('srvModal').classList.add('show');
  switchTab('console');
  document.getElementById('term').innerHTML = '';
  connectWS(h.id); refreshFiles(h.id); pollStatus(h.id); loadNetwork(h.id); setRunUI(h.isRunning);
}
function closeModal() {
  document.getElementById('srvModal').classList.remove('show');
  if (wsReconnectTimer) clearTimeout(wsReconnectTimer);
  if (wsPingTimer) clearInterval(wsPingTimer);
  if (ws) { ws.onclose = null; ws.close(); ws = null; }
  if (uptimeTimer) { clearInterval(uptimeTimer); uptimeTimer = null; }
  currentIdx = -1; currentServerId = null;
}
function switchTab(t) {
  document.querySelectorAll('.tab').forEach(el => el.classList.remove('active'));
  document.querySelector('.tab[data-tab="' + t + '"]').classList.add('active');
  document.querySelectorAll('.modal-body > div').forEach(el => el.style.display = 'none');
  const el = document.getElementById('tab-' + t);
  if (t === 'console') el.style.display = 'flex';
  else if (t === 'files') { el.style.display = 'flex'; closeEditor(); }
  else el.style.display = 'block';
  if (t === 'backups') loadBackups();
  if (t === 'network') loadNetwork(currentServerId);
}
function connectWS(id) {
  if (wsReconnectTimer) clearTimeout(wsReconnectTimer); if (wsPingTimer) clearInterval(wsPingTimer);
  if (ws) { ws.onclose = null; ws.close(); }
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  ws = new WebSocket(proto + '://' + location.host + '/ws?server=' + id);
  ws.onopen = () => { wsPingTimer = setInterval(() => { if (ws && ws.readyState === 1) ws.send(JSON.stringify({ type: 'ping' })); }, 20000); };
  ws.onmessage = ev => { try { const m = JSON.parse(ev.data); if (m.type === 'log') addLog(m.stream, m.text); else if (m.type === 'status') setRunUI(m.running); else if (m.type === 'exit') { setRunUI(false); addLog('sys', 'Server stopped (code=' + m.code + ')'); } } catch {} };
  ws.onclose = () => { if (wsPingTimer) clearInterval(wsPingTimer); if (currentServerId) wsReconnectTimer = setTimeout(() => connectWS(currentServerId), 2000); };
}
function addLog(stream, text) { const t = document.getElementById('term'); const time = new Date().toLocaleTimeString('vi-VN', { hour12: false }); const cls = stream === 'err' ? 'e' : stream === 'sys' ? 's' : 'o'; const d = document.createElement('div'); d.innerHTML = '<span class="t">[' + time + ']</span> <span class="' + cls + '">' + esc(text) + '</span>'; t.appendChild(d); t.scrollTop = t.scrollHeight; }
function esc(s) { return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function setRunUI(on) {
  document.getElementById('btnStart').disabled = on; document.getElementById('btnStop').disabled = !on; document.getElementById('cmdInput').disabled = !on;
  const h = currentIdx >= 0 ? state.hostings[currentIdx] : null;
  if (h) { h.isRunning = on; renderServers(); renderServersFull(); fetch('/api/auth/save', { method:'POST', headers:{'Content-Type':'application/json','x-auth-token':token}, body: JSON.stringify({hostings: state.hostings}) }); }
  if (!on) { if (uptimeTimer) clearInterval(uptimeTimer); document.getElementById('stUptime').textContent = '0h 0m 0s'; document.getElementById('stMem').textContent = '0 MiB'; }
}
async function startServer() {
  const id = currentServerId; if (!id) return;
  const h = currentIdx >= 0 ? state.hostings[currentIdx] : null;
  const entryInput = document.getElementById('entryInput');
  const entry = entryInput && entryInput.value.trim() ? entryInput.value.trim() : undefined;
  const body = h ? { language: h.language, memoryMB: h.memoryMB, cpu: h.cpu, entry } : { language: 'python', memoryMB: 256, cpu: 30, entry };
  const r = await fetch('/api/servers/' + id + '/start', { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token }, body: JSON.stringify(body) });
  const j = await r.json(); if (!r.ok) return toast(j.error || 'Start failed', 'err');
  if (h) { h.entry = j.entry; document.getElementById('stEntry').textContent = j.entry; await fetch('/api/auth/save', { method:'POST', headers:{'Content-Type':'application/json','x-auth-token':token}, body: JSON.stringify({hostings: state.hostings}) }); }
  setRunUI(true); addLog('sys', 'Started pid=' + j.pid + ' file=' + j.entry + ' cmd=' + (j.cmd || j.python || ''));
}
async function stopServer() {
  const id = currentServerId; if (!id) return;
  try { const r = await fetch('/api/servers/' + id + '/stop', { method: 'POST', headers: { 'x-auth-token': token } }); if (!r.ok) { const j = await r.json().catch(()=>({})); toast(j.error || 'Không dừng được', 'err'); } } catch {}
  setRunUI(false); addLog('sys', 'Đã gửi lệnh Stop');
}
function pollStatus(idArg) {
  if (uptimeTimer) clearInterval(uptimeTimer);
  uptimeTimer = setInterval(async () => {
    const id = idArg || currentServerId; if (!id) return;
    const r = await fetch('/api/servers/' + id + '/status', { headers: { 'x-auth-token': token } });
    const j = await r.json();
    const hrs = Math.floor(j.uptime / 3600), mins = Math.floor((j.uptime % 3600) / 60), secs = j.uptime % 60;
    document.getElementById('stUptime').textContent = hrs + 'h ' + mins + 'm ' + secs + 's';
    document.getElementById('stMem').textContent = (j.memoryMB || 0) + ' MiB';
    document.getElementById('stDisk').textContent = (j.diskMB || 0) + ' MiB';
  }, 1000);
}
async function loadNetwork(idArg) { const id = idArg || currentServerId; if (!id) return; const r = await fetch('/api/servers/' + id + '/network', { headers: { 'x-auth-token': token } }); const j = await r.json(); document.getElementById('netHost').textContent = j.host; document.getElementById('netPort').textContent = j.port; document.getElementById('netProto').textContent = j.protocol; }
async function refreshFiles(idArg) {
  const id = idArg || currentServerId;
  const r = await fetch('/api/servers/' + id + '/files', { headers: { 'x-auth-token': token } });
  const files = await r.json();
  const tb = document.getElementById('fileBody');
  if (!files.length) { tb.innerHTML = '<tr><td colspan="2" style="text-align:center;color:#6e7681;padding:20px;">Empty</td></tr>'; return; }
  tb.innerHTML = files.map(f => { const icon = f.name.endsWith('.py') ? '🐍' : f.name.endsWith('.js') ? '🟩' : f.name.endsWith('.zip') ? '📦' : f.isDir ? '📁' : '📄'; return '<tr><td><a class="file-link" onclick="openEdit(\\'' + f.name + '\\')"><span style="margin-right:8px;">' + icon + '</span>' + f.name + '</a></td><td style="text-align:right;"><span class="file-menu-btn" onclick="showMenu(event, \\'' + f.name + '\\', this)">···</span></td></tr>'; }).join('');
}
function showMenu(e, name, btn) {
  e.stopPropagation(); selFile = name;
  const m = document.getElementById('fileMenu');
  document.getElementById('unzipBtn').style.display = name.endsWith('.zip') ? 'block' : 'none';
  m.classList.add('show');
  const rect = btn.getBoundingClientRect(); const menuW = m.offsetWidth || 130; const menuH = m.offsetHeight || 130;
  let top = rect.bottom + 4; let left = rect.right - menuW;
  if (top + menuH > window.innerHeight - 8) top = rect.top - menuH - 4;
  if (left < 8) left = 8;
  m.style.top = top + 'px'; m.style.left = left + 'px';
}
document.addEventListener('click', e => { const m = document.getElementById('fileMenu'); if (m && !m.contains(e.target)) m.classList.remove('show'); });
window.addEventListener('resize', () => { const m = document.getElementById('fileMenu'); if (m) m.classList.remove('show'); });
function editSelectedFile() { const m = document.getElementById('fileMenu'); if (m) m.classList.remove('show'); if (selFile) openEdit(selFile); }
async function renameSelectedFile() { const m = document.getElementById('fileMenu'); if (m) m.classList.remove('show'); if (!selFile) return; const n = prompt('Tên mới:', selFile); if (!n || n === selFile) return; const id = currentServerId; await fetch('/api/servers/' + id + '/rename', { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token }, body: JSON.stringify({ from: selFile, to: n }) }); refreshFiles(id); toast('Đã đổi tên', 'ok'); }
async function deleteSelectedFile() { const m = document.getElementById('fileMenu'); if (m) m.classList.remove('show'); if (!selFile || !confirm('Xóa ' + selFile + '?')) return; const id = currentServerId; await fetch('/api/servers/' + id + '/files/' + selFile, { method: 'DELETE', headers: { 'x-auth-token': token } }); refreshFiles(id); toast('Đã xóa', 'ok'); }
async function unzipSelectedFile() { const m = document.getElementById('fileMenu'); if (m) m.classList.remove('show'); if (!selFile) return; const id = currentServerId; const r = await fetch('/api/servers/' + id + '/unzip/' + selFile, { method: 'POST', headers: { 'x-auth-token': token } }); const j = await r.json(); if (!r.ok) return toast(j.error, 'err'); refreshFiles(id); toast('Đã giải nén ' + j.count + ' file', 'ok'); }
async function mkDir() { const n = prompt('Tên thư mục:'); if (!n) return; const id = currentServerId; await fetch('/api/servers/' + id + '/mkdir', { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token }, body: JSON.stringify({ name: n }) }); refreshFiles(id); toast('Đã tạo thư mục', 'ok'); }
async function newFile() { const n = prompt('Tên file (vd: main.py):'); if (!n) return; const id = currentServerId; await fetch('/api/servers/' + id + '/files/' + n, { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token }, body: JSON.stringify({ content: '' }) }); refreshFiles(id); toast('Đã tạo ' + n, 'ok'); }
async function onUpload(e) { const f = e.target.files[0]; if (!f) return; const id = currentServerId; const fd = new FormData(); fd.append('file', f); const r = await fetch('/api/servers/' + id + '/upload', { method: 'POST', headers: { 'x-auth-token': token }, body: fd }); if (!r.ok) return toast('Upload fail', 'err'); refreshFiles(id); toast('Uploaded: ' + f.name, 'ok'); e.target.value = ''; }
async function openEdit(name) { const id = currentServerId; const r = await fetch('/api/servers/' + id + '/files/' + name, { headers: { 'x-auth-token': token } }); if (!r.ok) return toast('Lỗi đọc file', 'err'); editingFileName = name; document.getElementById('editorName').textContent = name; document.getElementById('codeArea').value = await r.text(); document.getElementById('editor').classList.add('show'); }
function closeEditor() { document.getElementById('editor').classList.remove('show'); editingFileName = null; }
async function saveFile() { if (!editingFileName) return; const id = currentServerId; await fetch('/api/servers/' + id + '/files/' + editingFileName, { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token }, body: JSON.stringify({ content: document.getElementById('codeArea').value }) }); toast('Đã lưu file', 'ok'); }
async function loadBackups() { const id = currentServerId; if (!id) return; const r = await fetch('/api/servers/' + id + '/backups', { headers: { 'x-auth-token': token } }); const list = await r.json(); const el = document.getElementById('backupList'); if (!list.length) { el.innerHTML = '<p class="muted">Chưa có backup.</p>'; return; } el.innerHTML = list.map(b => '<div style="display:flex;justify-content:space-between;align-items:center;padding:10px;border:1px solid #2a3441;border-radius:10px;margin-bottom:8px;"><div><strong>' + b.name + '</strong> <span class="muted">(' + (b.size/1024).toFixed(1) + ' KB)</span></div><div style="display:flex;gap:6px;"><button onclick="restoreB(\\'' + b.name + '\\')">Restore</button><button class="red" onclick="deleteB(\\'' + b.name + '\\')">Delete</button></div></div>').join(''); }
async function makeBackup() { const id = currentServerId; const r = await fetch('/api/servers/' + id + '/backups', { method: 'POST', headers: { 'x-auth-token': token } }); const j = await r.json(); if (!r.ok) return toast(j.error, 'err'); toast('Backup xong: ' + j.name, 'ok'); loadBackups(); }
async function restoreB(name) { const id = currentServerId; const r = await fetch('/api/servers/' + id + '/backups/' + name + '/restore', { method: 'POST', headers: { 'x-auth-token': token } }); if (r.ok) toast('Đã restore', 'ok'); else toast('Lỗi restore', 'err'); }
async function deleteB(name) { const id = currentServerId; await fetch('/api/servers/' + id + '/backups/' + name, { method: 'DELETE', headers: { 'x-auth-token': token } }); loadBackups(); }
function onCmd(e) { if (e.key !== 'Enter') return; const inp = e.target; const cmd = inp.value.trim(); if (!cmd) return; inp.value = ''; if (cmd === 'clear') { document.getElementById('term').innerHTML = ''; return; } const id = currentServerId; fetch('/api/servers/' + id + '/stdin', { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token }, body: JSON.stringify({ line: cmd }) }); addLog('sys', '➜ ' + cmd); }
async function pipInstall() {
  const id = currentServerId; if (!id) return;
  const pkg = document.getElementById('pipInput').value.trim();
  if (!pkg) return toast('Nhập tên thư viện', 'err');
  toast('Đang cài ' + pkg + ', đợi chút...', 'ok');
  addLog('sys', 'pip install ' + pkg + ' ...');
  const r = await fetch('/api/servers/' + id + '/pip', { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token }, body: JSON.stringify({ package: pkg }) });
  const j = await r.json();
  if (!r.ok) { addLog('err', j.error + ': ' + (j.log || '')); return toast(j.error, 'err'); }
  addLog('sys', 'pip done: ' + pkg);
  toast('Cài xong: ' + pkg, 'ok');
}
async function pipRequirements() {
  const id = currentServerId; if (!id) return;
  toast('Đang cài requirements.txt...', 'ok');
  addLog('sys', 'pip install -r requirements.txt ...');
  const r = await fetch('/api/servers/' + id + '/pip', { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token }, body: JSON.stringify({ requirements: true }) });
  const j = await r.json();
  if (!r.ok) { addLog('err', j.error + ': ' + (j.log || '')); return toast(j.error, 'err'); }
  addLog('sys', 'pip requirements done');
  toast('Cài xong requirements.txt', 'ok');
}
let toastTimer;
function toast(msg, type) { const el = document.getElementById('toast'); el.textContent = msg; el.className = 'toast show ' + (type || 'ok'); clearTimeout(toastTimer); toastTimer = setTimeout(() => el.classList.remove('show'), 3000); }
(async function boot() { if (token) { try { const ok = await loadMe(); if (ok) { document.getElementById('authScreen').classList.add('hidden'); document.getElementById('app').classList.remove('hidden'); showPage('dashboard'); return; } } catch {} logout(); } })();
</script>
</body>
</html>`;

// ============================================================
//  HTML ADMIN
// ============================================================
const ADMIN_HTML = `<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Duy Phúc Hosting — Admin Panel</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<style>
  *{margin:0;padding:0;box-sizing:border-box;}
  body{font-family:'Inter',system-ui,sans-serif;background:#070a10;color:#e6edf3;min-height:100vh;font-size:14px;
    background-image:radial-gradient(1000px 500px at 10% -10%,rgba(251,191,36,0.12),transparent 60%),
                     radial-gradient(900px 500px at 100% 0%,rgba(248,81,73,0.1),transparent 60%);}
  .wrap{max-width:1300px;margin:0 auto;padding:30px 24px;}
  .topbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:26px;flex-wrap:wrap;gap:12px;}
  .topbar h1{font-size:24px;font-weight:800;letter-spacing:-0.5px;color:#fbbf24;}
  .topbar p{color:#8b949e;font-size:13px;margin-top:4px;}
  .back{background:#1f2937;color:#e5e7eb;padding:10px 16px;border-radius:10px;text-decoration:none;font-weight:600;font-size:13px;border:1px solid #374151;}
  .back:hover{background:#374151;}
  .card{background:rgba(15,20,28,0.75);border:1px solid rgba(255,255,255,0.08);border-radius:16px;padding:22px;margin-bottom:20px;}
  .card h2{font-size:16px;font-weight:700;margin-bottom:14px;color:#fff;}
  .stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;}
  @media (max-width:800px){.stats{grid-template-columns:repeat(2,1fr);}}
  .stat{background:rgba(10,15,23,0.8);border:1px solid rgba(255,255,255,0.06);border-radius:12px;padding:16px;}
  .stat .lbl{color:#8b949e;font-size:11px;text-transform:uppercase;letter-spacing:0.6px;font-weight:600;}
  .stat .val{color:#fff;font-weight:800;font-size:22px;margin-top:6px;}
  .row{display:flex;justify-content:space-between;align-items:center;padding:12px 14px;border:1px solid rgba(255,255,255,0.08);border-radius:12px;margin-bottom:8px;background:rgba(10,15,23,0.6);cursor:pointer;transition:.15s;}
  .row:hover{border-color:rgba(251,191,36,0.45);background:rgba(251,191,36,0.06);}
  .btn{padding:7px 12px;border-radius:8px;border:none;font-weight:600;font-size:12px;cursor:pointer;color:#fff;transition:.15s;}
  .btn:hover{filter:brightness(1.15);}
  .btn.blue{background:#1f6feb;}
  .btn.red{background:#da3633;}
  .btn.gray{background:#21262d;color:#c9d1d9;border:1px solid rgba(255,255,255,0.1);}
  .btn.amber{background:#b45309;}
  .badge{font-size:10px;padding:2px 8px;border-radius:20px;font-weight:700;margin-left:6px;}
  .badge.on{background:rgba(63,185,80,0.15);color:#3fb950;border:1px solid rgba(63,185,80,0.4);}
  .badge.off{background:rgba(139,148,158,0.12);color:#8b949e;border:1px solid rgba(255,255,255,0.1);}
  .badge.admin{background:rgba(251,191,36,0.15);color:#fbbf24;border:1px solid rgba(251,191,36,0.4);}
  .muted{color:#8b949e;font-size:12px;}
  .srv-card{background:rgba(10,15,23,0.72);border:1px solid rgba(255,255,255,0.08);border-radius:14px;padding:16px 18px;margin-bottom:10px;position:relative;}
  .srv-card::after{content:'';position:absolute;left:0;top:0;bottom:0;width:3px;background:#fbbf24;border-radius:3px 0 0 3px;}
  .srv-top{display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;}
  .srv-name{font-weight:700;font-size:15px;}
  .dot{width:9px;height:9px;border-radius:50%;display:inline-block;margin-right:7px;}
  .dot.on{background:#3fb950;box-shadow:0 0 8px #3fb950;}
  .dot.off{background:#484f58;}
  .toast{position:fixed;bottom:24px;right:24px;background:#121922;border:1px solid #2a3441;border-left:4px solid #58a6ff;padding:14px 20px;border-radius:10px;display:none;z-index:9999;color:#fff;font-size:13px;}
  .toast.show{display:block;}
  .toast.ok{border-left-color:#3fb950;} .toast.err{border-left-color:#f85149;}

  .modal{position:fixed;inset:0;background:rgba(0,0,0,0.78);backdrop-filter:blur(6px);display:none;justify-content:center;align-items:center;z-index:1000;padding:14px;}
  .modal.show{display:flex;}
  .modal-box{background:#0a0f17;border:1px solid rgba(255,255,255,0.1);border-radius:18px;width:100%;max-width:860px;max-height:88vh;overflow-y:auto;padding:24px;box-shadow:0 30px 80px rgba(0,0,0,0.8);}
  .modal-header{display:flex;justify-content:space-between;align-items:center;margin-bottom:18px;gap:10px;flex-wrap:wrap;}
  .modal-header h3{font-size:19px;font-weight:800;color:#fbbf24;}
  .close-btn{background:#21262d;color:#fff;border:1px solid rgba(255,255,255,0.15);padding:8px 14px;border-radius:8px;cursor:pointer;font-weight:600;font-size:13px;}
  .close-btn:hover{background:#30363d;}
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <div>
      <h1>🛡️ Duy Phúc Hosting — Admin Panel</h1>
      <p>Quản trị toàn bộ người dùng & server trên hệ thống</p>
    </div>
    <a href="/" class="back">← Về trang chủ</a>
  </div>
  <div id="content"><p class="muted">Đang tải dữ liệu...</p></div>
</div>

<div class="modal" id="userModal">
  <div class="modal-box">
    <div class="modal-header">
      <h3 id="umTitle">Server của tài khoản</h3>
      <button class="close-btn" onclick="closeUserModal()">Đóng</button>
    </div>
    <div id="umContent"></div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
const token = localStorage.getItem('wb_token') || '';
let state = {};

async function api(path, opts = {}) {
  const r = await fetch(path, {
    ...opts,
    headers: { 'Content-Type': 'application/json', 'x-auth-token': token, ...(opts.headers || {}) }
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || 'Lỗi API');
  return j;
}

async function loadAll() {
  if (!token) { document.getElementById('content').innerHTML = '<p class="muted">Chưa đăng nhập. Hãy đăng nhập trang chủ trước.</p>'; return; }
  try {
    const j = await api('/api/admin/overview');
    state = j;
    render(j);
  } catch (e) {
    document.getElementById('content').innerHTML = '<div class="card"><h2>⛔ Không có quyền</h2><p class="muted">' + e.message + '</p><p class="muted" style="margin-top:10px;">Chỉ tài khoản admin mới truy cập được.</p></div>';
  }
}

function render(j) {
  const usersHtml = j.users.length ? j.users.map(u =>
    '<div class="row" onclick="viewUserServers(\\'' + u.username + '\\')">' +
      '<div><strong>' + u.username + '</strong>' + (u.isAdmin ? '<span class="badge admin">ADMIN</span>' : '') +
      ' <span class="muted">· ' + u.coins + ' xu · ' + u.servers + ' server</span></div>' +
      '<div style="display:flex;gap:6px;flex-wrap:wrap;" onclick="event.stopPropagation()">' +
        '<button class="btn amber" onclick="addCoins(\\'' + u.username + '\\', 10)">+10 xu</button>' +
        '<button class="btn amber" onclick="addCoins(\\'' + u.username + '\\', 50)">+50 xu</button>' +
        '<button class="btn gray" onclick="addCoins(\\'' + u.username + '\\', 100)">+100 xu</button>' +
        '<button class="btn blue" onclick="viewUserServers(\\'' + u.username + '\\')">Xem server</button>' +
        '<button class="btn red" onclick="delUser(\\'' + u.username + '\\')">Xóa user</button>' +
      '</div>' +
    '</div>'
  ).join('') : '<p class="muted">Chưa có user.</p>';

  const srvsHtml = j.servers.length ? j.servers.map(s =>
    '<div class="srv-card">' +
      '<div class="srv-top">' +
        '<div class="srv-name"><span class="dot ' + (s.isRunning?'on':'off') + '"></span>' + s.name + ' <span class="muted">(' + s.language + ')</span></div>' +
        '<div class="badge ' + (s.isRunning?'on':'off') + '">' + (s.isRunning?'ONLINE':'OFFLINE') + '</div>' +
      '</div>' +
      '<div class="muted">Chủ: <b style="color:#fbbf24;">' + s.owner + '</b> · ID: ' + s.id + ' · CPU ' + s.cpu + '% · RAM ' + s.memory + ' · Disk ' + s.storage + ' · Gói ' + s.plan + ' xu</div>' +
      '<div style="margin-top:10px;display:flex;gap:6px;flex-wrap:wrap;">' +
        '<button class="btn blue" onclick="ctrl(\\'' + s.id + '\\', \\'start\\')">▶ Start</button>' +
        '<button class="btn red" onclick="ctrl(\\'' + s.id + '\\', \\'stop\\')">⏹ Stop</button>' +
        '<button class="btn gray" onclick="delServer(\\'' + s.id + '\\')">🗑 Xóa server</button>' +
      '</div>' +
    '</div>'
  ).join('') : '<p class="muted">Chưa có server nào.</p>';

  document.getElementById('content').innerHTML =
    '<div class="card"><h2>📊 Thống kê toàn hệ thống</h2>' +
    '<div class="stats">' +
      '<div class="stat"><div class="lbl">Tổng users</div><div class="val">' + j.totalUsers + '</div></div>' +
      '<div class="stat"><div class="lbl">Tổng server</div><div class="val">' + j.totalServers + '</div></div>' +
      '<div class="stat"><div class="lbl">Đang chạy</div><div class="val" style="color:#3fb950;">' + j.totalRunning + '</div></div>' +
      '<div class="stat"><div class="lbl">Tổng xu</div><div class="val" style="color:#fbbf24;">' + j.totalCoins + '</div></div>' +
    '</div></div>' +
    '<div class="card"><h2>👤 Danh sách người dùng <span class="muted" style="font-weight:400;">(bấm vào tài khoản để xem server)</span></h2>' + usersHtml + '</div>' +
    '<div class="card"><h2>🖥️ Tất cả server (' + j.servers.length + ')</h2>' + srvsHtml + '</div>';
}

function viewUserServers(username) {
  const u = (state.users || []).find(x => x.username === username);
  const servers = (state.servers || []).filter(s => s.owner === username);
  document.getElementById('umTitle').textContent = '🖥️ Server của ' + username + ' (' + servers.length + ')';
  let html = '';
  if (u) {
    html += '<div class="muted" style="margin-bottom:14px;">Tổng xu: <b style="color:#fbbf24;">' + u.coins + '</b> · Tổng server: <b>' + u.servers + '</b>' + (u.isAdmin ? ' · <span class="badge admin">ADMIN</span>' : '') + '</div>';
  }
  if (!servers.length) {
    html += '<p class="muted">Tài khoản này chưa có server nào.</p>';
  } else {
    html += servers.map(s =>
      '<div class="srv-card">' +
        '<div class="srv-top">' +
          '<div class="srv-name"><span class="dot ' + (s.isRunning?'on':'off') + '"></span>' + s.name + ' <span class="muted">(' + s.language + ')</span></div>' +
          '<div class="badge ' + (s.isRunning?'on':'off') + '">' + (s.isRunning?'ONLINE':'OFFLINE') + '</div>' +
        '</div>' +
        '<div class="muted">ID: ' + s.id + ' · CPU ' + s.cpu + '% · RAM ' + s.memory + ' · Disk ' + s.storage + ' · Gói ' + s.plan + ' xu</div>' +
        '<div class="muted" style="margin-top:6px;">⏳ Hạn: ' + new Date(s.expiresAt).toLocaleString('vi-VN') + '</div>' +
        '<div style="margin-top:10px;display:flex;gap:6px;flex-wrap:wrap;">' +
          '<button class="btn blue" onclick="ctrl(\\'' + s.id + '\\', \\'start\\')">▶ Start</button>' +
          '<button class="btn red" onclick="ctrl(\\'' + s.id + '\\', \\'stop\\')">⏹ Stop</button>' +
          '<button class="btn gray" onclick="delServer(\\'' + s.id + '\\')">🗑 Xóa server</button>' +
        '</div>' +
      '</div>'
    ).join('');
  }
  document.getElementById('umContent').innerHTML = html;
  document.getElementById('userModal').classList.add('show');
}

function closeUserModal() {
  document.getElementById('userModal').classList.remove('show');
}

async function addCoins(uname, amount) {
  try { await api('/api/admin/users/' + encodeURIComponent(uname) + '/coins', { method: 'POST', body: JSON.stringify({ amount }) }); toast('Đã cộng ' + amount + ' xu cho ' + uname, 'ok'); loadAll(); }
  catch (e) { toast(e.message, 'err'); }
}
async function delUser(uname) {
  if (!confirm('Xóa user ' + uname + ' và tất cả server?')) return;
  try { await api('/api/admin/users/' + encodeURIComponent(uname), { method: 'DELETE' }); toast('Đã xóa ' + uname, 'ok'); loadAll(); }
  catch (e) { toast(e.message, 'err'); }
}
async function delServer(id) {
  if (!confirm('Xóa server ' + id + '?')) return;
  try { await api('/api/admin/servers/' + id, { method: 'DELETE' }); toast('Đã xóa server ' + id, 'ok'); loadAll(); closeUserModal(); }
  catch (e) { toast(e.message, 'err'); }
}
async function ctrl(id, action) {
  try {
    await api('/api/servers/' + id + '/' + action, { method: 'POST', body: JSON.stringify({ language: 'python', memoryMB: 256, cpu: 30 }) });
    toast('Đã ' + action + ' server ' + id, 'ok'); loadAll(); closeUserModal();
  } catch (e) { toast(e.message, 'err'); }
}

let tt;
function toast(msg, type) { const el = document.getElementById('toast'); el.textContent = msg; el.className = 'toast show ' + (type || 'ok'); clearTimeout(tt); tt = setTimeout(() => el.classList.remove('show'), 3000); }

loadAll();
</script>
</body>
</html>`;

server.listen(PORT, () => {
  console.log(`\n⚡ DUY PHÚC HOSTING — http://localhost:${PORT}`);
  console.log(`   Admin Panel: http://localhost:${PORT}/admin`);
  console.log(`   Python: ${PY || '❌ NOT FOUND'} | Version: ${PY_VERSION || 'n/a'} | Node: ${NODE_BIN} | Docker: ${DOCKER}`);
  console.log(`   Servers: ${SERVERS_DIR}\n`);
  if (!PY) console.log('⚠️  Không tìm thấy Python. Cài Python 3.12+ rồi chạy lại.\n');
});
