const express = require('express');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Resend } = require('resend');

// ⚠️ 云端部署环境变量由平台提供
const PORT         = process.env.PORT || 3000;
const JWT_SECRET   = process.env.JWT_SECRET || 'fallback_secret_please_change';
const MAIL_FROM    = process.env.MAIL_FROM || 'Years 更新 <onboarding@resend.dev>';
const SITE_NAME    = process.env.SITE_NAME || 'Years 更新';
const RESEND_KEY   = process.env.RESEND_API_KEY;

const resend = new Resend(RESEND_KEY);

// 内存存储（云平台免费版重启会清空，测试完全足够）
let accounts = [];
let codes = {};
let rate = {};

/* ---------- 工具 ---------- */
const sha256 = (s) => require('crypto').createHash('sha256').update(s).digest('hex');
const now = () => Date.now();

function validEmail(s) {
  return typeof s === 'string' && s.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(s);
}

function rateOk(key, limit, windowMs) {
  const t = now();
  const row = rate[key];
  if (!row || row.resetAt <= t) {
    rate[key] = { count: 1, resetAt: t + windowMs };
    return { ok: true };
  }
  if (row.count >= limit) return { ok: false, retryAfter: Math.ceil((row.resetAt - t) / 1000) };
  row.count += 1;
  return { ok: true };
}

function clientIp(req) {
  return ((req.headers['x-forwarded-for'] || '').toString().split(',')[0].trim()) || req.socket.remoteAddress || 'unknown';
}

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '32kb' }));

/* ========== 发送验证码 ========== */
app.post('/api/auth/send-code', async (req, res) => {
  const { email, purpose } = req.body || {};
  if (!validEmail(email)) return res.status(400).json({ error: '邮箱格式不正确' });
  if (purpose !== 'register') return res.status(400).json({ error: '参数错误' });

  const e = email.toLowerCase();
  if (accounts.some((a) => a.email === e)) return res.status(409).json({ error: '该邮箱已注册，请直接登录' });

  const r1 = rateOk('send:email:' + e, 1, 60000);
  if (!r1.ok) return res.status(429).json({ error: `请求过于频繁，请 ${r1.retryAfter} 秒后再试` });

  const r2 = rateOk('send:ip:' + clientIp(req), 10, 3600000);
  if (!r2.ok) return res.status(429).json({ error: '当前网络请求过多，请稍后再试' });

  const code = String(Math.floor(100000 + Math.random() * 900000));
  codes[e] = { codeHash: sha256(e + ':' + code), expiresAt: now() + 300000, attempts: 0 };

  try {
    const { error } = await resend.emails.send({
      from: MAIL_FROM,
      to: e,
      subject: `${SITE_NAME} 注册验证码`,
      html: `<div style="font-family:sans-serif;padding:20px;">
        <h2 style="color:#3b6cf6;">${SITE_NAME}</h2>
        <p>你的注册验证码：</p>
        <p style="font-size:28px;font-weight:bold;letter-spacing:5px;">${code}</p>
        <p style="color:#888;font-size:12px;">5 分钟内有效。如非本人操作请忽略。</p>
      </div>`
    });
    if (error) return res.status(502).json({ error: '邮件发送失败: ' + error.message });
    return res.json({ ok: true });
  } catch (err) {
    return res.status(500).json({ error: '邮件发送异常' });
  }
});

/* ========== 注册 ========== */
app.post('/api/auth/register', async (req, res) => {
  const { email, password, code } = req.body || {};
  if (!validEmail(email)) return res.status(400).json({ error: '邮箱格式不正确' });
  if (typeof password !== 'string' || password.length < 8) return res.status(400).json({ error: '密码至少 8 位' });
  if (!/^\d{6}$/.test(String(code || ''))) return res.status(400).json({ error: '验证码格式错误' });

  const e = email.toLowerCase();
  if (accounts.some((a) => a.email === e)) return res.status(409).json({ error: '该邮箱已注册' });

  const rec = codes[e];
  if (!rec) return res.status(400).json({ error: '请先获取验证码' });
  if (rec.expiresAt < now()) return res.status(400).json({ error: '验证码已过期' });
  if (rec.attempts >= 5) return res.status(400).json({ error: '尝试次数过多' });

  if (rec.codeHash !== sha256(e + ':' + code)) {
    rec.attempts += 1;
    return res.status(400).json({ error: '验证码错误' });
  }

  try {
    const hash = await bcrypt.hash(password, 10);
    const account = { id: require('crypto').randomUUID(), email: e, passwordHash: hash, createdAt: now() };
    accounts.push(account);
    delete codes[e];

    const token = jwt.sign({ id: account.id, email: e }, JWT_SECRET, { expiresIn: '30d' });
    return res.json({ ok: true, token, email: e });
  } catch (err) {
    return res.status(500).json({ error: '服务器错误' });
  }
});

/* ========== 登录 ========== */
app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (!validEmail(email) || typeof password !== 'string') return res.status(400).json({ error: '参数错误' });

  const e = email.toLowerCase();
  const r = rateOk('login:ip:' + clientIp(req), 30, 900000);
  if (!r.ok) return res.status(429).json({ error: '尝试过于频繁' });

  const acc = accounts.find((a) => a.email === e);
  if (!acc) return res.status(401).json({ error: '邮箱或密码错误' });

  const ok = await bcrypt.compare(password, acc.passwordHash);
  if (!ok) return res.status(401).json({ error: '邮箱或密码错误' });

  const token = jwt.sign({ id: acc.id, email: acc.email }, JWT_SECRET, { expiresIn: '30d' });
  return res.json({ ok: true, token, email: acc.email });
});

/* ========== 静态托管 ========== */
app.use(express.static(__dirname, { extensions: ['html'] }));

app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`);
});