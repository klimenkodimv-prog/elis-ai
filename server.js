import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';
import fs from 'fs/promises';
import crypto from 'crypto';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.use(cors());
app.use(express.json({ limit: '10mb' }));

const DATA_DIR = path.join(__dirname, 'data');
const SESSIONS_FILE = path.join(DATA_DIR, 'sessions.json');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const USER_CHATS_FILE = path.join(DATA_DIR, 'user-chats.json');

const AUTH_SECRET = process.env.AUTH_SECRET || crypto.createHash('sha256').update(process.env.GEMINI_API_KEY || 'elis-dev-secret').digest('hex');

const sessions = new Map();
let users = [];
let userChats = {};

async function loadJsonFile(filePath, fallback) {
  try {
    const raw = await fs.readFile(filePath, 'utf8');
    return JSON.parse(raw);
  } catch (err) {
    if (err.code !== 'ENOENT') {
      console.error(`Не вдалося завантажити ${path.basename(filePath)}:`, err.message);
    }
    return fallback;
  }
}

async function saveJsonFile(filePath, data) {
  await fs.mkdir(DATA_DIR, { recursive: true });
  await fs.writeFile(filePath, JSON.stringify(data, null, 2), 'utf8');
}

async function loadSessions() {
  const parsed = await loadJsonFile(SESSIONS_FILE, {});
  for (const [key, value] of Object.entries(parsed)) {
    if (Array.isArray(value)) {
      sessions.set(key, value);
    }
  }
}

async function saveSessions() {
  const obj = Object.fromEntries(sessions.entries());
  await saveJsonFile(SESSIONS_FILE, obj);
}

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, key] = String(stored || '').split(':');
  if (!salt || !key) return false;
  const keyBuf = Buffer.from(key, 'hex');
  const derivedBuf = crypto.scryptSync(password, salt, 64);
  if (keyBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(keyBuf, derivedBuf);
}

function signToken(payload) {
  const body = Buffer.from(JSON.stringify({ ...payload, exp: Date.now() + 1000 * 60 * 60 * 24 * 7 })).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', AUTH_SECRET).update(body).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!parsed.exp || parsed.exp < Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}

function getAuthUser(req) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const payload = verifyToken(token);
  if (!payload) return null;
  return users.find(u => u.id === payload.userId) || null;
}

await loadSessions();
users = await loadJsonFile(USERS_FILE, []);
userChats = await loadJsonFile(USER_CHATS_FILE, {});

const MODE_PROMPTS = {
  'Elis Core': 'Ти Elis — розумний, чіткий і дружній ШІ-асистент. Пояснюй просто, тримай контекст.',
  'Elis Code': 'Ти Elis Code — старший інженер. Пиши чистий код, шукай баги, пояснюй архітектуру.',
  'Elis Search': 'Ти Elis Search — аналітик. Структуруй факти, порівнюй дані, чесно позначай обмеження.',
  'Elis Vision': 'Ти Elis Vision — креативний директор і дизайнер. Допомагай з концепціями, текстами та візуалами.'
};

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/api/health', (req, res) => {
  res.json({ ok: true, sessions: sessions.size, users: users.length });
});

app.post('/api/auth/register', async (req, res) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const name = String(req.body?.name || '').trim() || email.split('@')[0] || 'User';

    if (!email || !email.includes('@') || password.length < 6) {
      return res.status(400).json({ error: 'Вкажи коректний email і пароль (від 6 символів).' });
    }
    if (users.some(u => u.email === email)) {
      return res.status(409).json({ error: 'Користувач з таким email уже існує.' });
    }

    const user = {
      id: crypto.randomUUID(),
      email,
      name,
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString()
    };
    users.push(user);
    userChats[user.id] = [];

    await saveJsonFile(USERS_FILE, users);
    await saveJsonFile(USER_CHATS_FILE, userChats);

    const token = signToken({ userId: user.id });
    res.status(201).json({
      token,
      user: { id: user.id, email: user.email, name: user.name }
    });
  } catch (err) {
    res.status(500).json({ error: err.message || 'Помилка реєстрації' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const user = users.find(u => u.email === email);

    if (!user || !verifyPassword(password, user.passwordHash)) {
      return res.status(401).json({ error: 'Невірний email або пароль.' });
    }

    const token = signToken({ userId: user.id });
    res.json({
      token,
      user: { id: user.id, email: user.email, name: user.name }
    });
  } catch (err) {
    res.status(500).json({ error: err.message || 'Помилка входу' });
  }
});

app.get('/api/auth/me', (req, res) => {
  const user = getAuthUser(req);
  if (!user) {
    return res.status(401).json({ error: 'Неавторизований запит' });
  }
  res.json({ user: { id: user.id, email: user.email, name: user.name } });
});

app.get('/api/chats', (req, res) => {
  const user = getAuthUser(req);
  if (!user) {
    return res.status(401).json({ error: 'Потрібен вхід в акаунт' });
  }
  res.json({ chats: userChats[user.id] || [] });
});

app.put('/api/chats', async (req, res) => {
  const user = getAuthUser(req);
  if (!user) {
    return res.status(401).json({ error: 'Потрібен вхід в акаунт' });
  }
  const incoming = Array.isArray(req.body?.chats) ? req.body.chats.slice(0, 30) : [];
  userChats[user.id] = incoming;
  await saveJsonFile(USER_CHATS_FILE, userChats);
  res.json({ ok: true, count: incoming.length });
});

app.post('/api/chat', async (req, res) => {
  try {
    const { sessionId = 'default', message, mode = 'Elis Core', tools = [] } = req.body;
    if (!message || !message.trim()) {
      return res.status(400).json({ error: 'Порожнє повідомлення' });
    }

    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) {
      return res.status(500).json({ error: 'Не задано GEMINI_API_KEY у .env' });
    }

    const authUser = getAuthUser(req);
    const storageKey = authUser ? `${authUser.id}:${sessionId}` : sessionId;

    const history = sessions.get(storageKey) || [];
    history.push({ role: 'user', parts: [{ text: message }] });

    const systemInstruction = [
      MODE_PROMPTS[mode] || MODE_PROMPTS['Elis Core'],
      tools.length ? `Активні інструменти користувача: ${tools.join(', ')}.` : ''
    ].filter(Boolean).join(' ');

    const response = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent?key=${apiKey}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: systemInstruction }] },
          contents: history.slice(-20)
        })
      }
    );

    const data = await response.json();
    if (!response.ok) {
      return res.status(response.status).json({ error: data.error?.message || 'Помилка Gemini API' });
    }

    const reply =
      data.candidates?.[0]?.content?.parts?.map(p => p.text).join('') ||
      'Не вдалося сформувати відповідь.';

    history.push({ role: 'model', parts: [{ text: reply }] });
    sessions.set(storageKey, history);
    await saveSessions();

    res.json({ reply });
  } catch (err) {
    res.status(500).json({ error: err.message || 'Внутрішня помилка сервера' });
  }
});

const port = process.env.PORT || 3000;
app.listen(port, () => {
  console.log(`Elis backend запущено на http://localhost:${port}`);
});