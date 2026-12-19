import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';
import fs from 'fs/promises';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.use(cors());
app.use(express.json({ limit: '10mb' }));

const DATA_DIR = path.join(__dirname, 'data');
const SESSIONS_FILE = path.join(DATA_DIR, 'sessions.json');

const sessions = new Map();

async function loadSessions() {
  try {
    const raw = await fs.readFile(SESSIONS_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    for (const [key, value] of Object.entries(parsed)) {
      if (Array.isArray(value)) {
        sessions.set(key, value);
      }
    }
  } catch (err) {
    if (err.code !== 'ENOENT') {
      console.error('Не вдалося завантажити sessions.json:', err.message);
    }
  }
}

async function saveSessions() {
  await fs.mkdir(DATA_DIR, { recursive: true });
  const obj = Object.fromEntries(sessions.entries());
  await fs.writeFile(SESSIONS_FILE, JSON.stringify(obj, null, 2), 'utf8');
}

await loadSessions();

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
  res.json({ ok: true, sessions: sessions.size });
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

    const history = sessions.get(sessionId) || [];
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
    sessions.set(sessionId, history);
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