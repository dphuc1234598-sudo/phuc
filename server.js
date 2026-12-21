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

function detectPython() {
  const candidates = process.platform === 'win32'
    ? ['python', 'py', 'python3']
    : ['python3', 'python'];
  for (const c of candidates) {
    try {
      const v = execSync(`${c} --version`, { stdio: 'pipe' }).toString().trim();
      if (v.toLowerCase().includes('python')) return c;
    } catch {}
  }
  return null;
}
const PY = process.env.PYTHON || detectPython();
const NODE_BIN = process.env.NODE_BIN || 'node';
let DOCKER = false;
try {
  execSync('docker --version', { stdio: 'ignore' });
  execSync('docker info', { stdio: 'ignore' });
  DOCKER = true;
} catch { DOCKER = false; }

console.log(`Python: ${PY || '❌ NOT FOUND'} | Node: ${NODE_BIN} | Docker: ${DOCKER}`);

app.use(express.json({ limit: '100mb' }));

// ============================================================
//  PING / KEEP-ALIVE (giữ web Render không ngủ)
// ============================================================
app.get('/api/ping', (req, res) => {
  res.json({
    ok: true,
    time: Date.now(),
    uptime: Math.floor(process.uptime()),
    serversRunning: Array.from(running.keys()).length,
  });
});

if (process.env.RENDER || process.env.RENDER_EXTERNAL_URL) {
  const SELF_URL = process.env.RENDER_EXTERNAL_URL || `https://khang-bot.onrender.com`;
  const INTERVAL = 10 * 60 * 1000;
  setInterval(async () => {
    try {
      const r = await fetch(SELF_URL + '/api/ping');
      console.log(`[KEEP-ALIVE] ping -> ${r.status} | ${new Date().toLocaleTimeString()}`);
    } catch (e) {
      console.log('[KEEP-ALIVE] lỗi ping:', e.message);
    }
  }, INTERVAL);
}

// ============================================================
//  STORAGE
// ============================================================
const USERS_FILE = path.join(DATA_DIR, 'users.json');
function loadUsers() {
  try {
    const data = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
    return data && typeof data === 'object' ? data : {};
  } catch { return {}; }
}
function saveUsers(u) { fs.writeFileSync(USERS_FILE, JSON.stringify(u, null, 2)); }
function hashPw(pw, salt) { return crypto.createHash('sha256').update(salt + ':' + pw).digest('hex'); }
function makeToken() { return crypto.randomBytes(24).toString('hex'); }
const TOKENS = new Map();

function authReq(req, res, next) {
  const t = req.headers['x-auth-token'] || req.query.token;
  if (!t || !TOKENS.has(t)) return res.status(401).json({ error: 'unauthorized' });
  req.user = TOKENS.get(t);
  next();
}

app.post('/api/auth/register', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password || username.length < 3 || password.length < 4)
    return res.status(400).json({ error: 'username >=3, password >=4' });
  const users = loadUsers();
  if (users[username]) return res.status(400).json({ error: 'exists' });
  const salt = crypto.randomBytes(8).toString('hex');
  users[username] = { salt, pw: hashPw(password, salt), coins: 0, lastClaim: null, hostings: [] };
  saveUsers(users);
  const token = makeToken(); TOKENS.set(token, username);
  res.json({ token, username });
});

app.post('/api/auth/login', (req, res) => {
  const { username, password } = req.body || {};
  const users = loadUsers();
  const u = users[username];
  if (!u || u.pw !== hashPw(password, u.salt)) return res.status(400).json({ error: 'bad creds' });
  const token = makeToken(); TOKENS.set(token, username);
  res.json({ token, username });
});

app.get('/api/auth/me', authReq, (req, res) => {
  const users = loadUsers();
  const u = users[req.user];
  res.json({ username: req.user, coins: u.coins, lastClaim: u.lastClaim, hostings: u.hostings || [] });
});

app.post('/api/auth/claim', authReq, (req, res) => {
  const users = loadUsers();
  const u = users[req.user];
  const today = new Date().toISOString().slice(0, 10);
  if (u.lastClaim === today) return res.status(400).json({ error: 'already' });
  u.coins += 10; u.lastClaim = today;
  saveUsers(users);
  res.json({ coins: u.coins });
});

app.post('/api/auth/save', authReq, (req, res) => {
  const users = loadUsers();
  const u = users[req.user];
  if (typeof req.body.coins === 'number') u.coins = req.body.coins;
  if (Array.isArray(req.body.hostings)) u.hostings = req.body.hostings;
  saveUsers(users);
  res.json({ ok: true });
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
    const full = path.join(dir, e.name);
    let stat; try { stat = fs.statSync(full); } catch { return null; }
    return { name: e.name, isDir: e.isDirectory(), size: stat.size, mtime: stat.mtimeMs, path: sub ? `${sub}/${e.name}` : e.name };
  }).filter(Boolean);
}
function readMemoryMB(pid) {
  try {
    const st = fs.readFileSync(`/proc/${pid}/status`, 'utf8');
    const m = st.match(/VmRSS:\s+(\d+)\s+kB/);
    if (m) return parseFloat((parseInt(m[1]) / 1024).toFixed(2));
  } catch {}
  return 0;
}
function dirSizeMB(dir) {
  let total = 0;
  (function walk(d) {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else try { total += fs.statSync(p).size; } catch {}
    }
  })(dir);
  return parseFloat((total / (1024 * 1024)).toFixed(2));
}
function wildcardPath(req) {
  const s = req.params.splat;
  return Array.isArray(s) ? s.join('/') : (s || '');
}

// ============================================================
//  PROCESS MANAGER
// ============================================================
const running = new Map();

function broadcast(id, msg) {
  const r = running.get(id);
  if (!r) return;
  const data = JSON.stringify(msg);
  for (const ws of r.wsClients) if (ws.readyState === 1) ws.send(data);
}

app.post('/api/servers/:id/start', authReq, (req, res) => {
  const id = req.params.id;
  if (running.has(id)) {
    try {
      const old = running.get(id);
      if (process.platform === 'win32' && old.proc.pid) execSync(`taskkill /PID ${old.proc.pid} /T /F`, { stdio: 'ignore' });
      else old.proc.kill('SIGKILL');
    } catch {}
    running.delete(id);
  }
  if (!PY && (req.body.language || 'python') === 'python')
    return res.status(400).json({ error: 'Python not found on host. Install Python 3.' });

  const dir = srvDir(id);
  const lang = req.body.language || 'python';
  const entry = lang === 'python' ? 'main.py' : (req.body.entry || 'index.js');
  const mem = req.body.memoryMB || 256;
  const cpu = req.body.cpu || 0.3;
  const entryPath = path.join(dir, entry);
  if (!fs.existsSync(entryPath)) return res.status(400).json({ error: `entry not found: ${entry}` });

  let proc, docker = false, containerId = null;
  if (DOCKER && lang === 'python') {
    docker = true;
    containerId = 'wb_' + id + '_' + Date.now();
    proc = spawn('docker', [
      'run', '--rm', '-i', '--name', containerId,
      '--memory', `${mem}m`, '--cpus', String(cpu),
      '-v', `${dir}:/app`, '-w', '/app',
      'python:3.11-slim', 'python', '-u', entry,
    ], { stdio: ['pipe', 'pipe', 'pipe'] });
  } else {
    const cmd = lang === 'python' ? PY : NODE_BIN;
    const args = lang === 'python' ? ['-u', entry] : [entry];
    proc = spawn(cmd, args, {
      cwd: dir,
      env: { ...process.env, PYTHONUNBUFFERED: '1', PYTHONIOENCODING: 'utf-8' },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  }

  const rec = {
    proc,
    startedAt: Date.now(),
    wsClients: new Set(),
    logBuffer: [],
    docker,
    containerId,
    memoryLimit: mem,
    cpuLimit: cpu,
    dir,
    lang,
    entry,
  };
  running.set(id, rec);

  const emit = (stream, text) => {
    const lines = text.toString('utf8').split(/\r?\n/);
    for (const line of lines) {
      if (!line.trim()) continue;
      const msg = { type: 'log', stream, text: line, time: Date.now() };
      rec.logBuffer.push(msg);
      if (rec.logBuffer.length > 500) rec.logBuffer.shift();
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
  proc.on('error', err => { emit('err', `Spawn error: ${err.message}`); running.delete(id); });

  res.json({ ok: true, pid: proc.pid, docker, python: PY, entry });
});

app.post('/api/servers/:id/stop', authReq, (req, res) => {
  const id = req.params.id;
  const r = running.get(id);
  if (!r) return res.json({ ok: true, note: 'already stopped' });
  try {
    if (r.docker && r.containerId) {
      execSync(`docker stop -t 2 ${r.containerId}`);
    } else if (process.platform === 'win32' && r.proc.pid) {
      execSync(`taskkill /PID ${r.proc.pid} /T /F`, { stdio: 'ignore' });
    } else {
      r.proc.kill('SIGTERM');
      setTimeout(() => { try { r.proc.kill('SIGKILL'); } catch {} }, 2000);
    }
  } catch (e) {}
  running.delete(id);
  broadcast(id, { type: 'exit', code: 0, signal: 'SIGTERM' });
  res.json({ ok: true });
});

app.post('/api/servers/:id/stdin', authReq, (req, res) => {
  const r = running.get(req.params.id);
  if (!r) return res.status(400).json({ error: 'not running' });
  r.proc.stdin.write(req.body.line + '\n');
  res.json({ ok: true });
});

app.get('/api/servers/:id/status', authReq, (req, res) => {
  const r = running.get(req.params.id);
  if (!r) return res.json({ running: false, uptime: 0, pid: null, memoryMB: 0, diskMB: dirSizeMB(srvDir(req.params.id)) });
  const mem = r.docker ? 0 : readMemoryMB(r.proc.pid);
  res.json({
    running: true,
    uptime: Math.floor((Date.now() - r.startedAt) / 1000),
    pid: r.proc.pid,
    memoryMB: mem,
    diskMB: dirSizeMB(r.dir),
    docker: r.docker,
  });
});

// ============================================================
//  FILES
// ============================================================
app.get('/api/servers/:id/files', authReq, (req, res) => {
  try { res.json(listFiles(req.params.id, req.query.path || '')); }
  catch (e) { res.status(400).json({ error: e.message }); }
});

app.get('/api/servers/:id/files/*splat', authReq, (req, res) => {
  try {
    const p = safeJoin(srvDir(req.params.id), wildcardPath(req));
    res.type('text/plain').send(fs.readFileSync(p, 'utf8'));
  } catch (e) { res.status(404).json({ error: e.message }); }
});

app.post('/api/servers/:id/files/*splat', authReq, (req, res) => {
  try {
    const p = safeJoin(srvDir(req.params.id), wildcardPath(req));
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, req.body.content ?? '', 'utf8');
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

app.delete('/api/servers/:id/files/*splat', authReq, (req, res) => {
  try {
    fs.rmSync(safeJoin(srvDir(req.params.id), wildcardPath(req)), { recursive: true, force: true });
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

app.post('/api/servers/:id/mkdir', authReq, (req, res) => {
  try { fs.mkdirSync(safeJoin(srvDir(req.params.id), req.body.name), { recursive: true }); res.json({ ok: true }); }
  catch (e) { res.status(400).json({ error: e.message }); }
});

app.post('/api/servers/:id/rename', authReq, (req, res) => {
  try {
    const base = srvDir(req.params.id);
    fs.renameSync(safeJoin(base, req.body.from), safeJoin(base, req.body.to));
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 100 * 1024 * 1024 } });
app.post('/api/servers/:id/upload', authReq, upload.single('file'), (req, res) => {
  try {
    const p = safeJoin(srvDir(req.params.id), req.file.originalname);
    fs.writeFileSync(p, req.file.buffer);
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

app.post('/api/servers/:id/unzip/*splat', authReq, async (req, res) => {
  try {
    const dir = srvDir(req.params.id);
    const zipPath = safeJoin(dir, wildcardPath(req));
    const zip = await JSZip.loadAsync(fs.readFileSync(zipPath));
    let count = 0;
    for (const [name, f] of Object.entries(zip.files)) {
      if (f.dir) continue;
      const target = safeJoin(dir, name);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, await f.async('nodebuffer'));
      count++;
    }
    res.json({ ok: true, count });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// ============================================================
//  BACKUPS
// ============================================================
app.get('/api/servers/:id/backups', authReq, (req, res) => {
  const dir = path.join(BACKUPS_DIR, req.params.id);
  fs.mkdirSync(dir, { recursive: true });
  const list = fs.readdirSync(dir).map(f => {
    const st = fs.statSync(path.join(dir, f));
    return { name: f, size: st.size, mtime: st.mtimeMs };
  });
  res.json(list);
});

app.post('/api/servers/:id/backups', authReq, async (req, res) => {
  try {
    const id = req.params.id;
    const dir = path.join(BACKUPS_DIR, id);
    fs.mkdirSync(dir, { recursive: true });
    const zip = new JSZip();
    const src = srvDir(id);
    (function walk(d, rel = '') {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, e.name);
        const r = rel ? `${rel}/${e.name}` : e.name;
        if (e.isDirectory()) walk(p, r);
        else zip.file(r, fs.readFileSync(p));
      }
    })(src);
    const name = `backup_${Date.now()}.zip`;
    fs.writeFileSync(path.join(dir, name), await zip.generateAsync({ type: 'nodebuffer' }));
    res.json({ ok: true, name });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

app.post('/api/servers/:id/backups/:name/restore', authReq, async (req, res) => {
  try {
    const id = req.params.id;
    const zip = await JSZip.loadAsync(fs.readFileSync(path.join(BACKUPS_DIR, id, req.params.name)));
    const target = srvDir(id);
    fs.rmSync(target, { recursive: true, force: true });
    fs.mkdirSync(target, { recursive: true });
    for (const [name, f] of Object.entries(zip.files)) {
      if (f.dir) continue;
      const p = safeJoin(target, name);
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, await f.async('nodebuffer'));
    }
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

app.delete('/api/servers/:id/backups/:name', authReq, (req, res) => {
  try {
    fs.rmSync(path.join(BACKUPS_DIR, req.params.id, req.params.name), { force: true });
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// ============================================================
//  NETWORK
// ============================================================
const NETWORK_FILE = path.join(DATA_DIR, 'network.json');
function loadNet() { try { return JSON.parse(fs.readFileSync(NETWORK_FILE, 'utf8')); } catch { return {}; } }
function saveNet(n) { fs.writeFileSync(NETWORK_FILE, JSON.stringify(n, null, 2)); }

app.get('/api/servers/:id/network', authReq, (req, res) => {
  const n = loadNet();
  const id = req.params.id;
  if (!n[id]) {
    const used = new Set(Object.values(n).map(x => x.port));
    let port = 20500; while (used.has(port)) port++;
    n[id] = { host: os.hostname(), port, protocol: 'tcp' };
    saveNet(n);
  }
  res.json(n[id]);
});

// ============================================================
//  WEBSOCKET
// ============================================================
wss.on('connection', (ws, req) => {
  const url = new URL(req.url, 'http://x');
  const id = url.searchParams.get('server');
  if (!id) return ws.close();

  ws.isAlive = true;
  ws.serverId = id;
  ws.on('pong', () => { ws.isAlive = true; });
  ws.on('message', (data) => {
    try {
      const msg = JSON.parse(data.toString());
      if (msg.type === 'ping') ws.send(JSON.stringify({ type: 'pong', t: Date.now() }));
    } catch {}
  });

  const attach = (r) => {
    r.wsClients.add(ws);
    if (r.logBuffer) {
      for (const l of r.logBuffer) ws.send(JSON.stringify(l));
    }
    ws.on('close', () => r.wsClients.delete(ws));
  };

  const r = running.get(id);
  ws.send(JSON.stringify({ type: 'status', running: !!r }));
  if (r) attach(r);
  else {
    const t = setInterval(() => {
      const rr = running.get(id);
      if (rr) { clearInterval(t); attach(rr); }
    }, 400);
    ws.on('close', () => clearInterval(t));
  }
});

setInterval(() => {
  wss.clients.forEach(ws => {
    if (ws.readyState !== 1) return;
    if (ws.isAlive === false) return ws.terminate();
    ws.isAlive = false;
    try { ws.ping(); } catch {}
  });
}, 25000);

// ============================================================
//  SERVE HTML — REDESIGNED MODERN UI
// ============================================================
app.get('/', (req, res) => { res.type('text/html').send(HTML); });

const HTML = `<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Wispbyte — Modern Cloud Hosting</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
  :root {
    --bg: #0a0c10;
    --bg-2: #0f1318;
    --surface: rgba(22, 27, 34, 0.72);
    --surface-solid: #161b22;
    --border: rgba(240, 246, 252, 0.08);
    --border-strong: rgba(240, 246, 252, 0.14);
    --text: #e6edf3;
    --text-dim: #8b949e;
    --text-faint: #6e7681;
    --accent: #58a6ff;
    --accent-2: #79c0ff;
    --green: #3fb950;
    --green-soft: rgba(63, 185, 80, 0.14);
    --red: #f85149;
    --red-soft: rgba(248, 81, 73, 0.12);
    --amber: #fbbf24;
    --amber-soft: rgba(251, 191, 36, 0.12);
    --grad-1: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
    --grad-2: linear-gradient(135deg, #58a6ff 0%, #a371f7 100%);
    --grad-3: linear-gradient(135deg, #3fb950 0%, #2ea043 100%);
    --shadow: 0 8px 32px rgba(0,0,0,0.45);
    --shadow-lg: 0 16px 48px rgba(0,0,0,0.55);
    --radius: 12px;
    --radius-sm: 8px;
    --ease: cubic-bezier(0.22, 1, 0.36, 1);
  }
  * { margin: 0; padding: 0; box-sizing: border-box; }
  ::selection { background: rgba(88, 166, 255, 0.35); }
  html { scroll-behavior: smooth; }
  body {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    background: var(--bg);
    color: var(--text);
    min-height: 100vh;
    font-size: 14px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
    overflow-x: hidden;
  }
  body::before {
    content: '';
    position: fixed;
    inset: 0;
    background:
      radial-gradient(ellipse 80% 60% at 20% 0%, rgba(88, 166, 255, 0.12), transparent 60%),
      radial-gradient(ellipse 70% 50% at 80% 20%, rgba(163, 113, 247, 0.10), transparent 60%),
      radial-gradient(ellipse 90% 60% at 50% 100%, rgba(63, 185, 80, 0.06), transparent 70%);
    pointer-events: none;
    z-index: 0;
  }
  ::-webkit-scrollbar { width: 10px; height: 10px; }
  ::-webkit-scrollbar-track { background: transparent; }
  ::-webkit-scrollbar-thumb { background: rgba(240,246,252,0.12); border-radius: 8px; border: 2px solid transparent; background-clip: content-box; }
  ::-webkit-scrollbar-thumb:hover { background: rgba(240,246,252,0.22); background-clip: content-box; }

  a { color: var(--accent); text-decoration: none; transition: color 0.2s; }
  a:hover { color: var(--accent-2); }

  /* ===== BUTTONS ===== */
  .btn {
    display: inline-flex; align-items: center; justify-content: center; gap: 8px;
    background: var(--grad-3); color: #fff; border: none;
    padding: 10px 18px; border-radius: var(--radius-sm);
    font-weight: 600; font-size: 13px; cursor: pointer;
    font-family: inherit;
    transition: transform 0.15s var(--ease), box-shadow 0.2s, filter 0.2s;
    box-shadow: 0 2px 8px rgba(63, 185, 80, 0.25);
    white-space: nowrap;
  }
  .btn:hover:not(:disabled) { transform: translateY(-1px); filter: brightness(1.08); box-shadow: 0 4px 14px rgba(63, 185, 80, 0.35); }
  .btn:active:not(:disabled) { transform: translateY(0); }
  .btn:disabled { background: #21262d; color: var(--text-faint); cursor: not-allowed; box-shadow: none; }
  .btn.blue { background: linear-gradient(135deg, #1f6feb 0%, #58a6ff 100%); box-shadow: 0 2px 8px rgba(88, 166, 255, 0.3); }
  .btn.blue:hover:not(:disabled) { box-shadow: 0 4px 14px rgba(88, 166, 255, 0.4); }
  .btn.red { background: linear-gradient(135deg, #da3633 0%, #f85149 100%); box-shadow: 0 2px 8px rgba(248, 81, 73, 0.3); }
  .btn.red:hover:not(:disabled) { box-shadow: 0 4px 14px rgba(248, 81, 73, 0.4); }
  .btn.gray { background: rgba(110, 118, 129, 0.15); color: var(--text); box-shadow: none; border: 1px solid var(--border-strong); }
  .btn.gray:hover:not(:disabled) { background: rgba(110, 118, 129, 0.25); box-shadow: none; }
  .btn.ghost { background: transparent; border: 1px solid var(--border-strong); color: var(--text-dim); box-shadow: none; }
  .btn.ghost:hover:not(:disabled) { background: rgba(110,118,129,0.12); color: var(--text); }
  .btn.sm { padding: 7px 12px; font-size: 12px; }
  .btn.block { width: 100%; }
  .btn.lg { padding: 13px 24px; font-size: 14px; }

  /* ===== INPUTS ===== */
  .input, input, select {
    background: rgba(13, 17, 23, 0.6);
    border: 1px solid var(--border-strong);
    color: var(--text);
    padding: 11px 14px;
    border-radius: var(--radius-sm);
    outline: none;
    font-size: 13px;
    font-family: inherit;
    transition: border-color 0.2s, box-shadow 0.2s, background 0.2s;
    width: 100%;
  }
  input:focus, select:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(88, 166, 255, 0.15); background: rgba(13, 17, 23, 0.9); }
  input::placeholder { color: var(--text-faint); }

  /* ===== AUTH ===== */
  .auth-wrap {
    max-width: 400px; margin: 0 auto; padding: 40px 32px;
    background: var(--surface);
    backdrop-filter: blur(20px); -webkit-backdrop-filter: blur(20px);
    border: 1px solid var(--border-strong);
    border-radius: 20px;
    box-shadow: var(--shadow-lg);
    position: relative; z-index: 1;
    animation: fadeUp 0.5s var(--ease);
  }
  .auth-wrap::before {
    content: ''; position: absolute; inset: -1px; border-radius: 20px; padding: 1px;
    background: linear-gradient(135deg, rgba(88,166,255,0.5), rgba(163,113,247,0.3), transparent 60%);
    -webkit-mask: linear-gradient(#fff 0 0) content-box, linear-gradient(#fff 0 0);
    -webkit-mask-composite: xor; mask-composite: exclude; pointer-events: none;
  }
  #authScreen {
    position: fixed; inset: 0; z-index: 100;
    display: flex; flex-direction: column; align-items: center; justify-content: center;
    padding: 20px;
    background: radial-gradient(ellipse at 50% 0%, rgba(88,166,255,0.08), transparent 60%), var(--bg);
  }
  #authScreen.hidden { display: none; }
  .auth-logo {
    display: flex; align-items: center; gap: 10px;
    font-size: 26px; font-weight: 800; letter-spacing: -0.5px;
    margin-bottom: 28px; color: #fff;
    position: relative; z-index: 1;
  }
  .auth-logo .logo-mark {
    width: 36px; height: 36px; border-radius: 10px;
    background: var(--grad-2);
    display: grid; place-items: center; font-size: 18px;
    box-shadow: 0 4px 16px rgba(88,166,255,0.4);
  }
  .auth-wrap h1 { color: #fff; font-size: 22px; font-weight: 700; margin-bottom: 6px; letter-spacing: -0.3px; }
  .auth-wrap p { color: var(--text-dim); font-size: 13px; margin-bottom: 24px; }
  .auth-wrap input { margin-bottom: 12px; padding: 12px 14px; font-size: 14px; }
  .auth-wrap .btn { width: 100%; padding: 13px; font-size: 14px; margin-top: 4px; }
  .auth-switch { text-align: center; margin-top: 18px; font-size: 13px; color: var(--text-dim); }
  .auth-switch a { cursor: pointer; font-weight: 600; }

  /* ===== LAYOUT ===== */
  .layout { display: flex; min-height: 100vh; position: relative; z-index: 1; }
  .sidebar {
    width: 244px; background: rgba(13, 17, 23, 0.6);
    backdrop-filter: blur(20px); -webkit-backdrop-filter: blur(20px);
    border-right: 1px solid var(--border);
    padding: 22px 14px;
    position: sticky; top: 0; height: 100vh;
    display: flex; flex-direction: column;
    transition: transform 0.3s var(--ease);
    z-index: 20;
  }
  .brand {
    display: flex; align-items: center; gap: 10px;
    color: #fff; font-size: 18px; font-weight: 800; letter-spacing: -0.4px;
    padding: 4px 10px 24px 10px;
  }
  .brand-dot {
    width: 30px; height: 30px; border-radius: 9px;
    background: var(--grad-2);
    display: grid; place-items: center;
    font-size: 15px;
    box-shadow: 0 4px 14px rgba(88,166,255,0.35);
    flex-shrink: 0;
  }
  .nav-item {
    padding: 10px 12px; border-radius: var(--radius-sm); cursor: pointer;
    color: var(--text-dim); margin-bottom: 2px;
    display: flex; align-items: center; gap: 11px; font-size: 13.5px; font-weight: 500;
    transition: all 0.2s var(--ease);
    user-select: none;
  }
  .nav-item .ico { font-size: 15px; }
  .nav-item:hover { background: rgba(110,118,129,0.12); color: var(--text); }
  .nav-item.active {
    background: linear-gradient(135deg, rgba(88,166,255,0.18), rgba(163,113,247,0.12));
    color: #fff; font-weight: 600;
    box-shadow: inset 0 0 0 1px rgba(88,166,255,0.25);
  }
  .nav-item.active .ico { filter: drop-shadow(0 0 6px rgba(88,166,255,0.6)); }
  .sidebar-footer {
    margin-top: auto; padding: 12px 10px 0 10px;
    border-top: 1px solid var(--border);
    font-size: 11px; color: var(--text-faint);
  }
  .sidebar-footer .status-dot {
    display: inline-block; width: 7px; height: 7px; border-radius: 50%;
    background: var(--green); margin-right: 6px;
    box-shadow: 0 0 8px var(--green);
    animation: pulse 2s infinite;
  }

  .main { flex: 1; padding: 24px 32px; overflow-y: auto; min-width: 0; }
  .topbar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 28px; gap: 16px; flex-wrap: wrap; }
  .topbar h1 { color: #fff; font-size: 24px; font-weight: 700; letter-spacing: -0.4px; }
  .topbar .subtitle { color: var(--text-dim); font-size: 13px; margin-top: 2px; }
  .user-chip { display: flex; align-items: center; gap: 12px; }
  .coin {
    display: flex; align-items: center; gap: 6px;
    background: linear-gradient(135deg, rgba(251,191,36,0.16), rgba(251,191,36,0.08));
    color: var(--amber); padding: 7px 14px; border-radius: 20px;
    font-weight: 700; font-size: 13px;
    border: 1px solid rgba(251,191,36,0.25);
  }
  .avatar {
    width: 36px; height: 36px; border-radius: 50%;
    background: var(--grad-2);
    display: grid; place-items: center;
    color: #fff; font-weight: 700; font-size: 14px;
    box-shadow: 0 2px 10px rgba(88,166,255,0.35);
  }

  /* ===== CARDS ===== */
  .card {
    background: var(--surface); backdrop-filter: blur(16px); -webkit-backdrop-filter: blur(16px);
    border: 1px solid var(--border); border-radius: var(--radius);
    padding: 22px;
    transition: border-color 0.25s, transform 0.25s var(--ease);
  }
  .card:hover { border-color: var(--border-strong); }
  .card h2 { color: #fff; font-size: 15px; font-weight: 600; margin-bottom: 14px; display: flex; align-items: center; gap: 8px; }
  .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
  @media (max-width: 900px) { .grid-2 { grid-template-columns: 1fr; } }
  .muted { color: var(--text-faint); font-size: 12.5px; }

  /* ===== PLANS ===== */
  .plan-box {
    background: rgba(13,17,23,0.5);
    border: 1px solid var(--border); border-radius: var(--radius-sm);
    padding: 18px; margin-bottom: 12px;
    transition: border-color 0.25s, transform 0.25s var(--ease);
    position: relative; overflow: hidden;
  }
  .plan-box:hover { border-color: rgba(88,166,255,0.4); transform: translateY(-2px); }
  .plan-box h3 { color: #fff; font-size: 14px; font-weight: 600; margin-bottom: 6px; }
  .plan-box .price {
    background: linear-gradient(135deg, #fbbf24, #f59e0b);
    -webkit-background-clip: text; background-clip: text; -webkit-text-fill-color: transparent;
    font-weight: 800; font-size: 22px; margin: 12px 0;
  }
  .plan-box .btn { width: 100%; }

  /* ===== LANG PICKER ===== */
  .lang-opt {
    flex: 1; padding: 14px;
    border-radius: var(--radius-sm);
    cursor: pointer; text-align: center;
    font-weight: 600; font-size: 13px;
    transition: all 0.2s var(--ease);
    border: 1px solid var(--border-strong);
    background: rgba(13,17,23,0.5);
    color: var(--text-dim);
    display: flex; align-items: center; justify-content: center; gap: 8px;
  }
  .lang-opt:hover { border-color: rgba(88,166,255,0.5); color: var(--text); }
  .lang-opt.active {
    border-color: var(--accent); color: var(--accent);
    background: linear-gradient(135deg, rgba(88,166,255,0.14), rgba(163,113,247,0.08));
    box-shadow: 0 0 0 3px rgba(88,166,255,0.1);
  }
  .lang-opt .emoji { font-size: 16px; }

  /* ===== SERVER CARDS ===== */
  .srv-card {
    background: var(--surface); backdrop-filter: blur(16px); -webkit-backdrop-filter: blur(16px);
    border: 1px solid var(--border); border-radius: var(--radius);
    padding: 16px 20px; margin-bottom: 12px;
    cursor: pointer;
    transition: all 0.25s var(--ease);
    position: relative; overflow: hidden;
  }
  .srv-card::before {
    content: ''; position: absolute; inset: 0;
    background: linear-gradient(135deg, rgba(88,166,255,0.06), transparent 50%);
    opacity: 0; transition: opacity 0.25s; pointer-events: none;
  }
  .srv-card:hover {
    border-color: rgba(88,166,255,0.5);
    transform: translateY(-2px);
    box-shadow: 0 8px 24px rgba(0,0,0,0.35);
  }
  .srv-card:hover::before { opacity: 1; }
  .srv-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; gap: 10px; }
  .srv-name { color: #fff; font-weight: 600; font-size: 14.5px; display: flex; align-items: center; gap: 8px; }
  .badge {
    font-size: 10.5px; padding: 3px 10px; border-radius: 20px; font-weight: 700;
    letter-spacing: 0.4px; text-transform: uppercase;
    display: inline-flex; align-items: center; gap: 5px;
    flex-shrink: 0;
  }
  .badge.on {
    background: var(--green-soft); color: var(--green);
    border: 1px solid rgba(63,185,80,0.3);
  }
  .badge.off { background: rgba(110,118,129,0.15); color: var(--text-dim); border: 1px solid var(--border-strong); }
  .srv-meta { color: var(--text-faint); font-size: 12px; display: flex; gap: 12px; flex-wrap: wrap; }
  .srv-meta .k { color: var(--text-dim); }
  .dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; }
  .dot.on { background: var(--green); box-shadow: 0 0 8px var(--green); animation: pulse 2s infinite; }
  .dot.off { background: var(--text-faint); }

  /* ===== MODAL ===== */
  .modal {
    position: fixed; inset: 0;
    background: rgba(1, 4, 9, 0.7);
    backdrop-filter: blur(8px); -webkit-backdrop-filter: blur(8px);
    display: none; justify-content: center; align-items: center;
    z-index: 1000; padding: 14px;
    animation: fadeIn 0.2s var(--ease);
  }
  .modal.show { display: flex; }
  .modal-box {
    background: rgba(22, 27, 34, 0.92);
    backdrop-filter: blur(24px); -webkit-backdrop-filter: blur(24px);
    border: 1px solid var(--border-strong);
    border-radius: 16px;
    width: 100%; max-width: 1120px; height: 90vh;
    display: flex; flex-direction: column;
    overflow: hidden;
    box-shadow: var(--shadow-lg);
    animation: slideUp 0.3s var(--ease);
  }
  .modal-header {
    padding: 18px 22px;
    border-bottom: 1px solid var(--border);
    display: flex; justify-content: space-between; align-items: center;
    gap: 12px; flex-wrap: wrap;
    background: rgba(13,17,23,0.6);
  }
  .modal-header h2 { color: #fff; font-size: 17px; font-weight: 700; margin: 0; letter-spacing: -0.3px; }
  .modal-header p { color: var(--text-faint); font-size: 12px; margin-top: 2px; font-family: 'JetBrains Mono', monospace; }

  /* ===== TABS ===== */
  .tabs {
    display: flex; background: rgba(13,17,23,0.6);
    border-bottom: 1px solid var(--border);
    overflow-x: auto; padding: 0 16px;
    scrollbar-width: none;
  }
  .tabs::-webkit-scrollbar { display: none; }
  .tab {
    padding: 13px 18px; cursor: pointer;
    color: var(--text-dim); font-size: 13px; font-weight: 500;
    border-bottom: 2px solid transparent;
    white-space: nowrap;
    transition: color 0.2s, border-color 0.2s;
  }
  .tab:hover:not(.active) { color: var(--text); }
  .tab.active { color: #fff; border-bottom-color: var(--accent); font-weight: 600; }

  .modal-body { flex: 1; overflow-y: auto; background: rgba(13,17,23,0.5); position: relative; }

  /* ===== CONSOLE ===== */
  .console-wrap { display: flex; flex-direction: column; height: 100%; padding: 16px; gap: 12px; }
  .terminal {
    flex: 1;
    background: #010409;
    border-radius: var(--radius-sm);
    padding: 14px 16px;
    font-family: 'JetBrains Mono', 'Consolas', monospace;
    font-size: 12.5px;
    color: #e6edf3;
    overflow-y: auto;
    white-space: pre-wrap;
    line-height: 1.6;
    border: 1px solid var(--border-strong);
    min-height: 200px;
  }
  .terminal::-webkit-scrollbar-thumb { background: rgba(240,246,252,0.15); }
  .terminal .t { color: var(--text-faint); user-select: none; }
  .terminal .o { color: #e6edf3; }
  .terminal .e { color: #ff7b72; }
  .terminal .s { color: #79c0ff; }
  .console-input {
    display: flex;
    background: #010409;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-sm);
    transition: border-color 0.2s, box-shadow 0.2s;
  }
  .console-input:focus-within { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(88,166,255,0.12); }
  .console-input span {
    padding: 10px 14px; color: var(--accent);
    font-family: 'JetBrains Mono', monospace;
    font-weight: 700; font-size: 14px;
  }
  .console-input input {
    flex: 1; background: transparent; border: none;
    color: #fff; padding: 10px 14px 10px 0;
    font-family: 'JetBrains Mono', monospace;
    font-size: 12.5px; outline: none;
  }
  .console-input input:focus { box-shadow: none; }

  .stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; }
  @media (max-width: 768px) { .stats { grid-template-columns: repeat(2, 1fr); } }
  .stat {
    background: rgba(22,27,34,0.6);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 12px 14px;
    transition: border-color 0.2s;
  }
  .stat:hover { border-color: var(--border-strong); }
  .stat .lbl {
    color: var(--text-faint); font-size: 10.5px;
    text-transform: uppercase; letter-spacing: 0.6px; font-weight: 600;
  }
  .stat .val {
    color: #fff; font-weight: 600; font-size: 14px; margin-top: 4px;
    font-family: 'JetBrains Mono', monospace;
    overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  }

  /* ===== FILES ===== */
  .files-wrap { padding: 16px; display: flex; flex-direction: column; height: 100%; position: relative; }
  .toolbar { display: flex; gap: 8px; margin-bottom: 16px; flex-wrap: wrap; }
  .toolbar .btn { flex: 1; min-width: 120px; }
  .file-table {
    width: 100%; border-collapse: collapse;
    background: rgba(22,27,34,0.6);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    overflow: hidden;
  }
  .file-table th, .file-table td {
    padding: 11px 16px; text-align: left;
    border-bottom: 1px solid var(--border);
    font-size: 13px;
  }
  .file-table th {
    background: rgba(13,17,23,0.7);
    color: var(--text-faint); font-weight: 600;
    font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.5px;
  }
  .file-table tr:last-child td { border-bottom: none; }
  .file-table tbody tr { transition: background 0.15s; }
  .file-table tbody tr:hover { background: rgba(88,166,255,0.06); }
  .file-link { color: var(--text); cursor: pointer; transition: color 0.2s; display: inline-flex; align-items: center; gap: 8px; }
  .file-link:hover { color: var(--accent); }
  .file-menu-btn {
    cursor: pointer; color: var(--text-faint);
    font-weight: 700; letter-spacing: 2px;
    padding: 4px 10px; border-radius: 6px; display: inline-block;
    transition: all 0.2s;
  }
  .file-menu-btn:hover { color: #fff; background: rgba(110,118,129,0.2); }

  .dropdown {
    position: fixed;
    background: #1c2128;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-sm);
    box-shadow: 0 12px 32px rgba(0,0,0,0.6);
    z-index: 9999;
    display: none;
    flex-direction: column;
    min-width: 140px;
    padding: 6px;
    overflow: hidden;
    animation: popIn 0.15s var(--ease);
  }
  .dropdown.show { display: flex; }
  .dropdown button {
    background: transparent; color: var(--text);
    text-align: left; padding: 8px 12px;
    border-radius: 6px; border: none;
    font-weight: 500; font-size: 13px; width: 100%;
    box-shadow: none; justify-content: flex-start;
    display: flex; align-items: center; gap: 8px;
  }
  .dropdown button:hover { background: rgba(88,166,255,0.15); color: #fff; box-shadow: none; transform: none; }
  .dropdown button.del { color: var(--red); }
  .dropdown button.del:hover { background: var(--red-soft); color: var(--red); }

  /* ===== EDITOR ===== */
  .editor-full {
    position: absolute; inset: 0;
    background: #0d1117;
    display: none; flex-direction: column;
    z-index: 50;
  }
  .editor-full.show { display: flex; }
  .editor-bar {
    padding: 12px 16px; background: rgba(22,27,34,0.95);
    border-bottom: 1px solid var(--border);
    display: flex; justify-content: space-between; align-items: center;
    gap: 10px;
  }
  .editor-bar span {
    color: #fff; font-weight: 600; font-size: 13px;
    font-family: 'JetBrains Mono', monospace;
    display: flex; align-items: center; gap: 8px;
  }
  textarea.code {
    flex: 1; background: #010409; color: #e6edf3;
    border: none; padding: 18px 20px;
    font-family: 'JetBrains Mono', monospace;
    font-size: 13.5px; line-height: 1.6;
    resize: none; outline: none; width: 100%;
    tab-size: 4;
  }

  /* ===== PLACEHOLDER ===== */
  .placeholder { padding: 32px 20px; text-align: center; color: var(--text-dim); }
  .placeholder h3 { color: #fff; margin-bottom: 6px; font-size: 16px; }
  .placeholder .box {
    background: rgba(22,27,34,0.6);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 18px; margin: 16px auto;
    max-width: 560px; text-align: left;
  }
  .placeholder .box p { margin-bottom: 8px; font-size: 13px; }
  .placeholder .box strong { color: var(--text); font-family: 'JetBrains Mono', monospace; }

  /* ===== TOAST ===== */
  .toast {
    position: fixed; bottom: 24px; right: 24px;
    background: rgba(22, 27, 34, 0.95);
    backdrop-filter: blur(16px); -webkit-backdrop-filter: blur(16px);
    border: 1px solid var(--border-strong);
    border-left: 3px solid var(--accent);
    padding: 13px 18px;
    border-radius: var(--radius-sm);
    display: none; z-index: 2000; color: #fff;
    font-weight: 500; font-size: 13px;
    box-shadow: var(--shadow);
    max-width: 340px;
  }
  .toast.show { display: block; animation: slideInR 0.28s var(--ease); }
  .toast.ok { border-left-color: var(--green); }
  .toast.err { border-left-color: var(--red); }

  .hidden { display: none !important; }

  /* ===== ANIMATIONS ===== */
  @keyframes fadeIn { from { opacity: 0; } to { opacity: 1; } }
  @keyframes fadeUp { from { opacity: 0; transform: translateY(12px); } to { opacity: 1; transform: translateY(0); } }
  @keyframes slideUp { from { opacity: 0; transform: translateY(20px) scale(0.98); } to { opacity: 1; transform: translateY(0) scale(1); } }
  @keyframes slideInR { from { opacity: 0; transform: translateX(30px); } to { opacity: 1; transform: translateX(0); } }
  @keyframes popIn { from { opacity: 0; transform: scale(0.95); } to { opacity: 1; transform: scale(1); } }
  @keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.45; } }

  /* ===== RESPONSIVE ===== */
  .menu-toggle {
    display: none; background: transparent; border: 1px solid var(--border-strong);
    color: var(--text); padding: 8px 10px; border-radius: 8px; cursor: pointer;
    font-size: 16px; box-shadow: none;
  }
  @media (max-width: 768px) {
    .sidebar {
      position: fixed; left: 0; top: 0; bottom: 0;
      transform: translateX(-100%);
      width: 240px;
      box-shadow: 0 0 40px rgba(0,0,0,0.5);
    }
    .sidebar.open { transform: translateX(0); }
    .menu-toggle { display: inline-flex; align-items: center; justify-content: center; }
    .main { padding: 16px; }
    .topbar h1 { font-size: 20px; }
    .modal-box { height: 96vh; border-radius: 12px; }
    .modal { padding: 6px; }
    .file-table th:nth-child(2), .file-table td:nth-child(2) { width: 40px; }
    .stats { grid-template-columns: repeat(2, 1fr); }
    .auth-wrap { padding: 28px 22px; }
    .grid-2 { gap: 14px; }
    .card { padding: 16px; }
    .toolbar .btn { flex: 1 1 calc(50% - 4px); }
  }
  @media (max-width: 400px) {
    .user-chip .coin { padding: 5px 10px; font-size: 12px; }
    .auth-wrap h1 { font-size: 19px; }
  }
  .menu-backdrop {
    display: none; position: fixed; inset: 0;
    background: rgba(0,0,0,0.5); z-index: 15;
  }
  .menu-backdrop.show { display: block; }
</style>
</head>
<body>

<div id="authScreen">
  <div class="auth-logo"><span class="logo-mark">⚡</span> Wispbyte</div>
  <div class="auth-wrap">
    <h1 id="authTitle">Chào mừng trở lại</h1>
    <p id="authSub">Đăng nhập để quản lý server của bạn.</p>
    <input id="authUser" placeholder="Username" autocomplete="username">
    <input id="authPass" type="password" placeholder="Password" autocomplete="current-password" onkeydown="if(event.key==='Enter')doAuth()">
    <button class="btn" onclick="doAuth()" id="authBtn">Đăng nhập</button>
    <div class="auth-switch">Chưa có tài khoản? <a onclick="toggleAuth()" id="authSwitch">Đăng ký</a></div>
  </div>
</div>

<div class="menu-backdrop" id="menuBackdrop" onclick="toggleSidebar(false)"></div>

<div id="app" class="layout hidden">
  <aside class="sidebar" id="sidebar">
    <div class="brand"><span class="brand-dot">⚡</span> Wispbyte</div>
    <div class="nav-item active" onclick="showPage('dashboard'); toggleSidebar(false)"><span class="ico">📊</span> Dashboard</div>
    <div class="nav-item" onclick="showPage('servers'); toggleSidebar(false)"><span class="ico">🖥️</span> Servers</div>
    <div class="nav-item" onclick="showPage('coins'); toggleSidebar(false)"><span class="ico">💰</span> Coins</div>
    <div class="nav-item" onclick="logout()"><span class="ico">🚪</span> Logout</div>
    <div class="sidebar-footer">
      <div><span class="status-dot"></span> All systems normal</div>
    </div>
  </aside>
  <main class="main">
    <div class="topbar">
      <div style="display:flex;align-items:center;gap:12px;">
        <button class="menu-toggle" onclick="toggleSidebar(true)">☰</button>
        <div>
          <h1 id="pageTitle">Dashboard</h1>
          <div class="subtitle" id="pageSubtitle">Tổng quan tài khoản và server</div>
        </div>
      </div>
      <div class="user-chip">
        <div class="coin"><span>💰</span> <span id="coinDisplay">0 xu</span></div>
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
        <button id="btnStart" class="btn blue" onclick="startServer()">▶ Start</button>
        <button id="btnStop" class="btn red" onclick="stopServer()" disabled>⏹ Stop</button>
        <button class="btn gray" onclick="closeModal()">Đóng</button>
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
          <div class="stat"><div class="lbl">Address</div><div class="val" id="stAddr">localhost</div></div>
          <div class="stat"><div class="lbl">Uptime</div><div class="val" id="stUptime">0h 0m 0s</div></div>
          <div class="stat"><div class="lbl">Memory</div><div class="val" id="stMem">0 MiB</div></div>
          <div class="stat"><div class="lbl">Disk</div><div class="val" id="stDisk">0 MiB</div></div>
        </div>
      </div>
      <div id="tab-files" class="files-wrap" style="display:none;">
        <div class="toolbar">
          <button class="btn gray" onclick="mkDir()">📁 Create Directory</button>
          <button class="btn" onclick="document.getElementById('fileInput').click()">⬆ Upload</button>
          <button class="btn gray" onclick="newFile()">📄 New File</button>
          <input type="file" id="fileInput" onchange="onUpload(event)" style="display:none;">
        </div>
        <table class="file-table">
          <thead><tr><th>Name</th><th style="width:60px;"></th></tr></thead>
          <tbody id="fileBody"></tbody>
        </table>
        <div class="dropdown" id="fileMenu">
          <button onclick="editSelectedFile()">✏️ Edit</button>
          <button onclick="renameSelectedFile()">🏷 Rename</button>
          <button id="unzipBtn" style="color:#fbbf24;display:none;" onclick="unzipSelectedFile()">📦 Unzip</button>
          <button class="del" onclick="deleteSelectedFile()">🗑 Delete</button>
        </div>
        <div class="editor-full" id="editor">
          <div class="editor-bar">
            <span id="editorName">main.py</span>
            <div style="display:flex;gap:8px;">
              <button class="btn" onclick="saveFile()">💾 Save</button>
              <button class="btn gray" onclick="closeEditor()">Close</button>
            </div>
          </div>
          <textarea class="code" id="codeArea" spellcheck="false"></textarea>
        </div>
      </div>
      <div id="tab-backups" class="placeholder" style="display:none;">
        <h3>Backups</h3>
        <div class="box">
          <button class="btn" onclick="makeBackup()">➕ Tạo backup</button>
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
          <p>Entry: <strong id="stEntry">main.py</strong></p>
          <p>Language: <strong id="stLang">python</strong></p>
          <p class="muted" style="margin-top:10px;">Mọi file Python đều chạy qua <b>main.py</b> — hãy đổi tên file bạn muốn chạy thành main.py trong tab Files.</p>
        </div>
      </div>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
let token = localStorage.getItem('wb_token') || null;
let authMode = 'login';
let state = { coins: 0, hostings: [] };
let currentIdx = -1;
let selectedLang = 'python';
let ws = null, uptimeTimer = null, wsReconnectTimer = null, wsPingTimer = null;
let selFile = null, editingFileName = null;

function toggleSidebar(open) {
  const sb = document.getElementById('sidebar');
  const bd = document.getElementById('menuBackdrop');
  if (open) { sb.classList.add('open'); bd.classList.add('show'); }
  else { sb.classList.remove('open'); bd.classList.remove('show'); }
}

function toggleAuth() {
  authMode = authMode === 'login' ? 'register' : 'login';
  document.getElementById('authTitle').textContent = authMode === 'login' ? 'Chào mừng trở lại' : 'Tạo tài khoản';
  document.getElementById('authSub').textContent = authMode === 'login' ? 'Đăng nhập để quản lý server.' : 'Đăng ký miễn phí, bắt đầu ngay.';
  document.getElementById('authBtn').textContent = authMode === 'login' ? 'Đăng nhập' : 'Đăng ký';
  document.getElementById('authSwitch').textContent = authMode === 'login' ? 'Đăng ký' : 'Đăng nhập';
  document.querySelector('.auth-switch').firstChild.textContent = authMode === 'login' ? 'Chưa có tài khoản? ' : 'Đã có tài khoản? ';
}

async function doAuth() {
  const u = document.getElementById('authUser').value.trim();
  const p = document.getElementById('authPass').value;
  if (!u || !p) return toast('Nhập đủ thông tin', 'err');
  try {
    const r = await fetch('/api/auth/' + authMode, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: u, password: p }),
    });
    const j = await r.json();
    if (!r.ok) return toast(j.error || 'Lỗi', 'err');
    token = j.token; localStorage.setItem('wb_token', token);
    await loadMe();
    document.getElementById('authScreen').classList.add('hidden');
    document.getElementById('app').classList.remove('hidden');
    document.getElementById('avatar').textContent = u[0].toUpperCase();
    showPage('dashboard');
    toast('Xin chào ' + u, 'ok');
  } catch (e) {
    toast('Lỗi kết nối server', 'err');
  }
}

async function loadMe() {
  const r = await fetch('/api/auth/me', { headers: { 'x-auth-token': token } });
  if (!r.ok) { logout(); return; }
  const j = await r.json();
  state.coins = j.coins; state.hostings = j.hostings || [];
  document.getElementById('coinDisplay').textContent = state.coins + ' xu';
}

function logout() {
  token = null; localStorage.removeItem('wb_token');
  document.getElementById('app').classList.add('hidden');
  document.getElementById('authScreen').classList.remove('hidden');
}

function showPage(p) {
  document.querySelectorAll('.nav-item').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(el => {
    const t = el.textContent.toLowerCase();
    if ((p === 'coins' && t.includes('coin')) || (p === 'servers' && t.includes('server')) || (p === 'dashboard' && t.includes('dashboard'))) el.classList.add('active');
  });
  const titles = { dashboard: ['Dashboard', 'Tổng quan tài khoản và server'], servers: ['Servers', 'Quản lý tất cả server của bạn'], coins: ['Coins', 'Nhận xu và mua server'] };
  document.getElementById('pageTitle').textContent = titles[p][0];
  document.getElementById('pageSubtitle').textContent = titles[p][1];
  const c = document.getElementById('pageContent');

  if (p === 'dashboard') {
    c.innerHTML = '<div class="grid-2">' +
      '<div class="card"><h2>🎁 Nhận xu miễn phí</h2><p class="muted" style="margin-bottom:14px;">Mỗi ngày nhận tối đa 10 xu. Dùng xu để mua server.</p><button class="btn lg block" id="claimBtn" onclick="claim()">Nhận 10 xu hôm nay</button></div>' +
      '<div class="card"><h2>🖥️ Server của bạn</h2><div id="srvList"></div></div></div>' +
      '<div style="margin-top:20px;" class="card"><h2>✨ Tạo server mới</h2>' +
      '<div style="display:flex;gap:10px;margin-bottom:16px;">' +
      '<div class="lang-opt active" data-lang="python" onclick="pickLang(\\'python\\')"><span class="emoji">🐍</span> Python</div>' +
      '<div class="lang-opt" data-lang="node" onclick="pickLang(\\'node\\')"><span class="emoji">🟩</span> Node.js</div></div>' +
      '<div class="grid-2">' +
      '<div class="plan-box"><h3>Gói Cơ Bản</h3><div class="muted">CPU 30% · RAM 256MB · Disk 1GB</div><div class="price">10 xu</div><button class="btn block" onclick="buy(10)" id="buy10">Mua ngay</button></div>' +
      '<div class="plan-box"><h3>Gói Nhân Đôi</h3><div class="muted">CPU 60% · RAM 512MB · Disk 2GB</div><div class="price">20 xu</div><button class="btn block" onclick="buy(20)" id="buy20">Mua ngay</button></div>' +
      '</div></div>';
    renderServers();
    refreshBuyButtons();
  } else if (p === 'servers') {
    c.innerHTML = '<div id="srvListFull"></div>';
    renderServersFull();
  } else if (p === 'coins') {
    c.innerHTML = '<div class="card"><h2>💰 Số dư: <span id="coinBig" style="color:var(--amber);">' + state.coins + ' xu</span></h2><p class="muted" style="margin:12px 0;">Nhận 10 xu mỗi ngày. Xu dùng để mua server.</p><button class="btn lg" onclick="claim()">Nhận 10 xu hôm nay</button></div>';
  }
}

function pickLang(lang) {
  selectedLang = lang;
  document.querySelectorAll('.lang-opt').forEach(el => {
    el.classList.toggle('active', el.dataset.lang === lang);
  });
}

function refreshBuyButtons() {
  const b10 = document.getElementById('buy10'), b20 = document.getElementById('buy20');
  if (b10) b10.disabled = state.coins < 10;
  if (b20) b20.disabled = state.coins < 20;
}

async function claim() {
  const r = await fetch('/api/auth/claim', { method: 'POST', headers: { 'x-auth-token': token } });
  const j = await r.json();
  if (!r.ok) return toast(j.error === 'already' ? 'Đã nhận hôm nay' : 'Lỗi', 'err');
  state.coins = j.coins;
  document.getElementById('coinDisplay').textContent = state.coins + ' xu';
  refreshBuyButtons();
  toast('+10 xu!', 'ok');
}

async function buy(price) {
  if (state.coins < price) return toast('Không đủ xu', 'err');
  const specs = price === 10
    ? { cpu: 30, memory: '256 MiB', storage: '1 GiB', memoryMB: 256 }
    : { cpu: 60, memory: '512 MiB', storage: '2 GiB', memoryMB: 512 };
  const id = 'srv_' + Math.random().toString(36).substr(2, 6);
  const entry = selectedLang === 'python' ? 'main.py' : 'index.js';
  const starter = selectedLang === 'python'
    ? 'import time\\nprint("Bot is starting...")\\nwhile True:\\n    print("Sent message successfully!")\\n    time.sleep(2)\\n'
    : 'console.log("Bot is starting...");\\nsetInterval(()=>console.log("Sent message successfully!"), 2000);\\n';
  const r = await fetch('/api/servers/' + id + '/files/' + entry, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token },
    body: JSON.stringify({ content: starter }),
  });
  if (!r.ok) return toast('Tạo server fail', 'err');
  state.coins -= price;
  state.hostings.unshift({
    id, language: selectedLang, plan: price, cpu: specs.cpu, memory: specs.memory, storage: specs.storage,
    memoryMB: specs.memoryMB, entry, isRunning: false, name: (selectedLang === 'python' ? 'Python' : 'Node') + ' Server #' + (state.hostings.length + 1),
  });
  await fetch('/api/auth/save', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token },
    body: JSON.stringify({ coins: state.coins, hostings: state.hostings }),
  });
  document.getElementById('coinDisplay').textContent = state.coins + ' xu';
  renderServers();
  refreshBuyButtons();
  toast('Mua thành công!', 'ok');
}

function renderServers() {
  const el = document.getElementById('srvList');
  if (!el) return;
  if (!state.hostings.length) { el.innerHTML = '<p class="muted">Chưa có server nào. Mua bên dưới.</p>'; return; }
  el.innerHTML = state.hostings.map((h, i) => srvCardHTML(h, i)).join('');
  document.querySelectorAll('.srv-card').forEach((el, i) => el.onclick = () => openModal(i));
}
function renderServersFull() {
  const el = document.getElementById('srvListFull');
  if (!el) return;
  if (!state.hostings.length) { el.innerHTML = '<p class="muted">Chưa có server nào.</p>'; return; }
  el.innerHTML = state.hostings.map((h, i) => srvCardHTML(h, i)).join('');
  document.querySelectorAll('.srv-card').forEach((el, i) => el.onclick = () => openModal(i));
}
function srvCardHTML(h, i) {
  const on = h.isRunning;
  return '<div class="srv-card">' +
    '<div class="srv-top">' +
      '<div class="srv-name"><span class="dot ' + (on?'on':'off') + '"></span>' + (h.name || 'Server') + ' <span class="muted" style="font-weight:400;">(' + h.language + ')</span></div>' +
      '<div class="badge ' + (on?'on':'off') + '">' + (on?'Online':'Offline') + '</div>' +
    '</div>' +
    '<div class="srv-meta"><span><span class="k">ID:</span> ' + h.id + '</span><span><span class="k">RAM:</span> ' + h.memory + '</span><span><span class="k">Disk:</span> ' + h.storage + '</span><span><span class="k">Gói:</span> ' + h.plan + ' xu</span></div>' +
  '</div>';
}

function openModal(i) {
  currentIdx = i;
  const h = state.hostings[i];
  document.getElementById('mTitle').textContent = (h.name || 'Server');
  document.getElementById('mSub').textContent = 'ID: ' + h.id + ' · ' + h.language;
  document.getElementById('stAddr').textContent = location.host + '/' + h.id;
  document.getElementById('stEntry').textContent = h.language === 'python' ? 'main.py' : (h.entry || 'index.js');
  document.getElementById('stLang').textContent = h.language;
  document.getElementById('srvModal').classList.add('show');
  switchTab('console');
  document.getElementById('term').innerHTML = '';
  connectWS(h.id);
  refreshFiles();
  pollStatus();
  loadNetwork();
  setRunUI(h.isRunning);
}

function closeModal() {
  document.getElementById('srvModal').classList.remove('show');
  if (wsReconnectTimer) clearTimeout(wsReconnectTimer);
  if (wsPingTimer) clearInterval(wsPingTimer);
  if (ws) { ws.onclose = null; ws.close(); ws = null; }
  if (uptimeTimer) { clearInterval(uptimeTimer); uptimeTimer = null; }
  currentIdx = -1;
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
  if (t === 'network') loadNetwork();
}

function connectWS(id) {
  if (wsReconnectTimer) clearTimeout(wsReconnectTimer);
  if (wsPingTimer) clearInterval(wsPingTimer);
  if (ws) { ws.onclose = null; ws.close(); }

  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  ws = new WebSocket(proto + '://' + location.host + '/ws?server=' + id);

  ws.onopen = () => {
    wsPingTimer = setInterval(() => {
      if (ws && ws.readyState === 1) ws.send(JSON.stringify({ type: 'ping' }));
    }, 20000);
  };

  ws.onmessage = ev => {
    try {
      const m = JSON.parse(ev.data);
      if (m.type === 'log') addLog(m.stream, m.text);
      else if (m.type === 'status') setRunUI(m.running);
      else if (m.type === 'exit') { setRunUI(false); addLog('sys', 'Server stopped (code=' + m.code + ')'); }
    } catch {}
  };

  ws.onclose = () => {
    if (wsPingTimer) clearInterval(wsPingTimer);
    if (currentIdx !== -1) {
      wsReconnectTimer = setTimeout(() => connectWS(id), 2000);
    }
  };
}

function addLog(stream, text) {
  const t = document.getElementById('term');
  const time = new Date().toLocaleTimeString('vi-VN', { hour12: false });
  const cls = stream === 'err' ? 'e' : stream === 'sys' ? 's' : 'o';
  const d = document.createElement('div');
  d.innerHTML = '<span class="t">[' + time + ']</span> <span class="' + cls + '">' + esc(text) + '</span>';
  t.appendChild(d);
  t.scrollTop = t.scrollHeight;
}
function esc(s) { return s.replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

function setRunUI(on) {
  document.getElementById('btnStart').disabled = on;
  document.getElementById('btnStop').disabled = !on;
  document.getElementById('cmdInput').disabled = !on;
  const h = state.hostings[currentIdx];
  if (h) {
    h.isRunning = on;
    renderServers();
    renderServersFull();
    fetch('/api/auth/save', { method:'POST', headers:{'Content-Type':'application/json','x-auth-token':token}, body: JSON.stringify({hostings: state.hostings}) });
  }
  if (!on) {
    if (uptimeTimer) clearInterval(uptimeTimer);
    document.getElementById('stUptime').textContent = '0h 0m 0s';
    document.getElementById('stMem').textContent = '0 MiB';
  }
}

async function startServer() {
  const h = state.hostings[currentIdx];
  const r = await fetch('/api/servers/' + h.id + '/start', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token },
    body: JSON.stringify({ language: h.language, memoryMB: h.memoryMB, cpu: h.cpu / 100 }),
  });
  const j = await r.json();
  if (!r.ok) return toast(j.error || 'Start failed', 'err');
  setRunUI(true);
  addLog('sys', 'Started pid=' + j.pid + ' mode=' + (j.docker ? 'docker' : 'host') + ' file=' + j.entry);
}

async function stopServer() {
  const h = state.hostings[currentIdx];
  if (!h) return;
  try {
    const r = await fetch('/api/servers/' + h.id + '/stop', {
      method: 'POST',
      headers: { 'x-auth-token': token }
    });
    if (!r.ok) {
      const j = await r.json().catch(() => ({}));
      toast(j.error || 'Không dừng được server', 'err');
    }
  } catch (e) {}
  setRunUI(false);
  addLog('sys', 'Đã gửi lệnh Stop');
}

function pollStatus() {
  if (uptimeTimer) clearInterval(uptimeTimer);
  uptimeTimer = setInterval(async () => {
    if (currentIdx === -1) return;
    const h = state.hostings[currentIdx];
    const r = await fetch('/api/servers/' + h.id + '/status', { headers: { 'x-auth-token': token } });
    const j = await r.json();
    const hrs = Math.floor(j.uptime / 3600), mins = Math.floor((j.uptime % 3600) / 60), secs = j.uptime % 60;
    document.getElementById('stUptime').textContent = hrs + 'h ' + mins + 'm ' + secs + 's';
    document.getElementById('stMem').textContent = (j.memoryMB || 0) + ' MiB';
    document.getElementById('stDisk').textContent = (j.diskMB || 0) + ' MiB';
  }, 1000);
}

async function loadNetwork() {
  const h = state.hostings[currentIdx]; if (!h) return;
  const r = await fetch('/api/servers/' + h.id + '/network', { headers: { 'x-auth-token': token } });
  const j = await r.json();
  document.getElementById('netHost').textContent = j.host;
  document.getElementById('netPort').textContent = j.port;
  document.getElementById('netProto').textContent = j.protocol;
}

async function refreshFiles() {
  const h = state.hostings[currentIdx];
  const r = await fetch('/api/servers/' + h.id + '/files', { headers: { 'x-auth-token': token } });
  const files = await r.json();
  const tb = document.getElementById('fileBody');
  if (!files.length) { tb.innerHTML = '<tr><td colspan="2" style="text-align:center;color:var(--text-faint);padding:28px;font-style:italic;">📭 Empty</td></tr>'; return; }
  tb.innerHTML = files.map(f => {
    const icon = f.name.endsWith('.py') ? '🐍' : f.name.endsWith('.js') ? '🟩' : f.name.endsWith('.zip') ? '📦' : f.isDir ? '📁' : '📄';
    return '<tr><td><a class="file-link" onclick="openEdit(\\'' + f.name + '\\')"><span>' + icon + '</span>' + f.name + '</a></td><td style="text-align:right;"><span class="file-menu-btn" onclick="showMenu(event, \\'' + f.name + '\\', this)">···</span></td></tr>';
  }).join('');
}

function showMenu(e, name, btn) {
  e.stopPropagation();
  selFile = name;
  const m = document.getElementById('fileMenu');
  document.getElementById('unzipBtn').style.display = name.endsWith('.zip') ? 'flex' : 'none';

  m.classList.add('show');
  const rect = btn.getBoundingClientRect();
  const menuW = m.offsetWidth || 140;
  const menuH = m.offsetHeight || 160;

  let top = rect.bottom + 4;
  let left = rect.right - menuW;
  if (top + menuH > window.innerHeight - 8) top = rect.top - menuH - 4;
  if (left < 8) left = 8;

  m.style.top = top + 'px';
  m.style.left = left + 'px';
}
document.addEventListener('click', e => {
  const m = document.getElementById('fileMenu');
  if (m && !m.contains(e.target)) m.classList.remove('show');
});
window.addEventListener('resize', () => {
  const m = document.getElementById('fileMenu');
  if (m) m.classList.remove('show');
});
document.getElementById('tab-files').addEventListener('scroll', () => {
  const m = document.getElementById('fileMenu');
  if (m) m.classList.remove('show');
});

function editSelectedFile() {
  const m = document.getElementById('fileMenu');
  if (m) m.classList.remove('show');
  if (selFile) openEdit(selFile);
}
async function renameSelectedFile() {
  const m = document.getElementById('fileMenu');
  if (m) m.classList.remove('show');
  if (!selFile) return;
  const n = prompt('Tên mới:', selFile); if (!n || n === selFile) return;
  const h = state.hostings[currentIdx];
  await fetch('/api/servers/' + h.id + '/rename', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token },
    body: JSON.stringify({ from: selFile, to: n }),
  });
  refreshFiles(); toast('Đã đổi tên', 'ok');
}
async function deleteSelectedFile() {
  const m = document.getElementById('fileMenu');
  if (m) m.classList.remove('show');
  if (!selFile || !confirm('Xóa ' + selFile + '?')) return;
  const h = state.hostings[currentIdx];
  await fetch('/api/servers/' + h.id + '/files/' + selFile, { method: 'DELETE', headers: { 'x-auth-token': token } });
  refreshFiles(); toast('Đã xóa', 'ok');
}
async function unzipSelectedFile() {
  const m = document.getElementById('fileMenu');
  if (m) m.classList.remove('show');
  if (!selFile) return;
  const h = state.hostings[currentIdx];
  const r = await fetch('/api/servers/' + h.id + '/unzip/' + selFile, { method: 'POST', headers: { 'x-auth-token': token } });
  const j = await r.json();
  if (!r.ok) return toast(j.error, 'err');
  refreshFiles(); toast('Đã giải nén ' + j.count + ' file', 'ok');
}

async function mkDir() {
  const n = prompt('Tên thư mục:'); if (!n) return;
  const h = state.hostings[currentIdx];
  await fetch('/api/servers/' + h.id + '/mkdir', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token },
    body: JSON.stringify({ name: n }),
  });
  refreshFiles(); toast('Đã tạo thư mục', 'ok');
}
async function newFile() {
  const n = prompt('Tên file (vd: main.py):'); if (!n) return;
  const h = state.hostings[currentIdx];
  await fetch('/api/servers/' + h.id + '/files/' + n, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token },
    body: JSON.stringify({ content: '' }),
  });
  refreshFiles(); toast('Đã tạo ' + n, 'ok');
}
async function onUpload(e) {
  const f = e.target.files[0]; if (!f) return;
  const h = state.hostings[currentIdx];
  const fd = new FormData(); fd.append('file', f);
  const r = await fetch('/api/servers/' + h.id + '/upload', { method: 'POST', headers: { 'x-auth-token': token }, body: fd });
  if (!r.ok) return toast('Upload fail', 'err');
  refreshFiles(); toast('Uploaded: ' + f.name, 'ok');
  e.target.value = '';
}
async function openEdit(name) {
  const h = state.hostings[currentIdx];
  const r = await fetch('/api/servers/' + h.id + '/files/' + name, { headers: { 'x-auth-token': token } });
  if (!r.ok) return toast('Lỗi đọc file', 'err');
  editingFileName = name;
  document.getElementById('editorName').textContent = name;
  document.getElementById('codeArea').value = await r.text();
  document.getElementById('editor').classList.add('show');
}
function closeEditor() { document.getElementById('editor').classList.remove('show'); editingFileName = null; }
async function saveFile() {
  if (!editingFileName) return;
  const h = state.hostings[currentIdx];
  await fetch('/api/servers/' + h.id + '/files/' + editingFileName, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token },
    body: JSON.stringify({ content: document.getElementById('codeArea').value }),
  });
  toast('Đã lưu', 'ok');
}

async function loadBackups() {
  const h = state.hostings[currentIdx]; if (!h) return;
  const r = await fetch('/api/servers/' + h.id + '/backups', { headers: { 'x-auth-token': token } });
  const list = await r.json();
  const el = document.getElementById('backupList');
  if (!list.length) { el.innerHTML = '<p class="muted">Chưa có backup.</p>'; return; }
  el.innerHTML = list.map(b => '<div style="display:flex;justify-content:space-between;align-items:center;padding:11px 14px;border:1px solid var(--border);border-radius:8px;margin-bottom:8px;background:rgba(13,17,23,0.5);gap:10px;flex-wrap:wrap;"><div><strong style="color:#fff;">' + b.name + '</strong> <span class="muted">(' + (b.size/1024).toFixed(1) + ' KB)</span></div><div style="display:flex;gap:6px;"><button class="btn sm" onclick="restoreB(\\'' + b.name + '\\')">Restore</button><button class="btn red sm" onclick="deleteB(\\'' + b.name + '\\')">Delete</button></div></div>').join('');
}
async function makeBackup() {
  const h = state.hostings[currentIdx];
  const r = await fetch('/api/servers/' + h.id + '/backups', { method: 'POST', headers: { 'x-auth-token': token } });
  const j = await r.json();
  if (!r.ok) return toast(j.error, 'err');
  toast('Backup xong: ' + j.name, 'ok'); loadBackups();
}
async function restoreB(name) {
  const h = state.hostings[currentIdx];
  const r = await fetch('/api/servers/' + h.id + '/backups/' + name + '/restore', { method: 'POST', headers: { 'x-auth-token': token } });
  if (r.ok) toast('Đã restore', 'ok'); else toast('Lỗi restore', 'err');
}
async function deleteB(name) {
  const h = state.hostings[currentIdx];
  await fetch('/api/servers/' + h.id + '/backups/' + name, { method: 'DELETE', headers: { 'x-auth-token': token } });
  loadBackups();
}

function onCmd(e) {
  if (e.key !== 'Enter') return;
  const inp = e.target;
  const cmd = inp.value.trim(); if (!cmd) return;
  inp.value = '';
  if (cmd === 'clear') { document.getElementById('term').innerHTML = ''; return; }
  const h = state.hostings[currentIdx];
  fetch('/api/servers/' + h.id + '/stdin', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'x-auth-token': token },
    body: JSON.stringify({ line: cmd }),
  });
  addLog('sys', '➜ ' + cmd);
}

let toastTimer;
function toast(msg, type) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = 'toast show ' + (type || 'ok');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 3000);
}

(async function boot() {
  if (token) {
    try {
      const r = await fetch('/api/auth/me', { headers: { 'x-auth-token': token } });
      if (r.ok) {
        const j = await r.json();
        state.coins = j.coins; state.hostings = j.hostings || [];
        document.getElementById('coinDisplay').textContent = state.coins + ' xu';
        document.getElementById('authScreen').classList.add('hidden');
        document.getElementById('app').classList.remove('hidden');
        document.getElementById('avatar').textContent = j.username[0].toUpperCase();
        showPage('dashboard');
        return;
      }
    } catch {}
    logout();
  }
})();
</script>
</body>
</html>`;

server.listen(PORT, () => {
  console.log(`\n✅ WISPBYTE-STYLE HOSTING — http://localhost:${PORT}`);
  console.log(`   Python: ${PY || '❌ NOT FOUND'} | Node: ${NODE_BIN} | Docker: ${DOCKER}`);
  console.log(`   Servers: ${SERVERS_DIR}\n`);
  if (!PY) console.log('⚠️  Không tìm thấy Python. Cài Python 3 rồi chạy lại.\n');
});
