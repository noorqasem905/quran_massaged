// api/quran.js — Vercel Serverless Function (CommonJS)
// Environment variables (Vercel → Settings → Environment Variables):
//   SUPABASE_URL
//   SUPABASE_SERVICE_ROLE_KEY   (recommended)  or  SUPABASE_ANON_KEY
const { createClient } = require("@supabase/supabase-js");

let client = null;
function getClient() {
  if (client) return client;
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_ANON_KEY;
  if (!url || !key) return null;
  client = createClient(url, key, { auth: { persistSession: false, autoRefreshToken: false } });
  return client;
}

function setCors(res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  res.setHeader("Cache-Control", "no-store");
}

async function readBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  if (typeof req.body === "string" && req.body) return JSON.parse(req.body);
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const raw = Buffer.concat(chunks).toString("utf8");
  return raw ? JSON.parse(raw) : {};
}

module.exports = async function handler(req, res) {
  setCors(res);
  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  const sb = getClient();
  if (!sb) {
    return res.status(500).json({ error: "متغيرات البيئة SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY غير مضبوطة في Vercel" });
  }

  let body;
  try { body = await readBody(req); }
  catch (e) { return res.status(400).json({ error: "طلب غير صالح" }); }

  const { action, username, password, token, data } = body || {};
  if (typeof username !== "string" || !username.trim() || username.length > 100) {
    return res.status(400).json({ error: "اسم المستخدم مطلوب" });
  }
  const user = username.trim();
  const needToken = () => typeof token === "string" && token.length >= 32 && token.length <= 200;

  try {
    if (action === "login") {
      if (typeof password !== "string" || !password || password.length > 200) {
        return res.status(400).json({ error: "كلمة المرور مطلوبة" });
      }
      const { data: out, error } = await sb.rpc("login_quran_account", { p_username: user, p_password: password });
      if (error) return res.status(500).json({ error: "خطأ في قاعدة البيانات" });
      if (!out || !out.ok) {
        if (out && out.locked) return res.status(429).json({ error: "تم قفل الحساب مؤقتاً بعد محاولات خاطئة. حاول بعد 15 دقيقة" });
        return res.status(401).json({ error: "اسم المستخدم أو كلمة المرور غير صحيحة" });
      }
      return res.status(200).json({ token: out.token, data: out.data || {} });
    }

    if (action === "resume") {
      if (!needToken()) return res.status(401).json({ error: "جلسة غير صالحة" });
      const { data: out, error } = await sb.rpc("resume_quran_session", { p_username: user, p_token: token });
      if (error) return res.status(500).json({ error: "خطأ في قاعدة البيانات" });
      if (out === null || out === undefined) return res.status(401).json({ error: "انتهت الجلسة" });
      return res.status(200).json({ data: out });
    }

    if (action === "save") {
      if (!needToken()) return res.status(401).json({ error: "جلسة غير صالحة" });
      if (!data || typeof data !== "object" || !Array.isArray(data.students)) {
        return res.status(400).json({ error: "بيانات الحفظ غير صالحة" });
      }
      const { data: ok, error } = await sb.rpc("save_quran_account", { p_username: user, p_token: token, p_data: data });
      if (error) return res.status(500).json({ error: "خطأ في قاعدة البيانات" });
      if (ok !== true) return res.status(401).json({ error: "انتهت الجلسة، سجّل الدخول من جديد" });
      return res.status(200).json({ ok: true });
    }

    if (action === "logout") {
      if (needToken()) await sb.rpc("logout_quran_account", { p_username: user, p_token: token });
      return res.status(200).json({ ok: true });
    }

    return res.status(400).json({ error: "إجراء غير معروف" });
  } catch (e) {
    return res.status(500).json({ error: "خطأ داخلي في الخادم" });
  }
};

module.exports.config = { api: { bodyParser: { sizeLimit: "4mb" } } };
