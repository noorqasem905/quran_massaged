// api/quran.js — Vercel Serverless Function (CommonJS)
// الواجهة لا تصل لقاعدة البيانات مباشرة؛ كل الطلبات تمر من هنا إلى دوال RPC (service_role فقط).
// بنية الاستجابة:
//   login  → { token, role, student_id, data }
//   resume → { role, student_id, data }
//   save / logout → { ok: true }            (الطالب: 403 للقراءة فقط)
//   list_students → { accounts: [...] }  |  create_student / delete_student → { ok: true }
// Environment variables: SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY (أو SUPABASE_ANON_KEY)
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

const STUDENT_USER_RE = /^[A-Za-z0-9_.@-]{3,50}$/;

// يحوّل حالة دوال الإدارة إلى استجابة HTTP؛ يعيد true إن كانت ok
function sendStatus(res, status) {
  const map = {
    invalid:    [401, "انتهت الجلسة، سجّل الدخول من جديد"],
    forbidden:  [403, "هذه العملية للمعلم فقط"],
    exists:     [409, "اسم المستخدم مستخدم مسبقاً، اختر اسماً آخر"],
    no_student: [404, "الطالب غير موجود في السجل السحابي بعد، انتظر ثانية حتى تتم المزامنة ثم أعد المحاولة"],
    bad_input:  [400, "بيانات غير صالحة (اسم مستخدم 3-50 حرفاً إنجليزياً/أرقاماً، وكلمة مرور 6 أحرف على الأقل)"]
  };
  const m = map[status];
  if (!m) { res.status(500).json({ error: "استجابة غير متوقعة من قاعدة البيانات" }); return false; }
  res.status(m[0]).json({ error: m[1] });
  return false;
}

module.exports = async function handler(req, res) {
  setCors(res);
  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  const sb = getClient();
  if (!sb) return res.status(500).json({ error: "متغيرات البيئة SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY غير مضبوطة في Vercel" });

  let body;
  try { body = await readBody(req); }
  catch (e) { return res.status(400).json({ error: "طلب غير صالح" }); }

  const { action, username, password, token, data, studentUsername, studentPassword, studentId } = body || {};
  if (typeof username !== "string" || !username.trim() || username.length > 100) {
    return res.status(400).json({ error: "اسم المستخدم مطلوب" });
  }
  const user = username.trim();
  const tokenOk = typeof token === "string" && token.length >= 32 && token.length <= 200;
  const dbErr = () => res.status(500).json({ error: "خطأ في قاعدة البيانات" });

  try {
    if (action === "login") {
      if (typeof password !== "string" || !password || password.length > 200) {
        return res.status(400).json({ error: "كلمة المرور مطلوبة" });
      }
      const { data: out, error } = await sb.rpc("login_quran_account", { p_username: user, p_password: password });
      if (error) return dbErr();
      if (!out || !out.ok) {
        if (out && out.locked) return res.status(429).json({ error: "تم قفل الحساب مؤقتاً بعد محاولات خاطئة. حاول بعد 15 دقيقة" });
        return res.status(401).json({ error: "اسم المستخدم أو كلمة المرور غير صحيحة" });
      }
      return res.status(200).json({ token: out.token, role: out.role || "teacher", student_id: out.student_id || null, data: out.data || {} });
    }

    if (!tokenOk) return res.status(401).json({ error: "جلسة غير صالحة" });

    if (action === "resume") {
      const { data: out, error } = await sb.rpc("resume_quran_session", { p_username: user, p_token: token });
      if (error) return dbErr();
      if (!out) return res.status(401).json({ error: "انتهت الجلسة" });
      return res.status(200).json({ role: out.role || "teacher", student_id: out.student_id || null, data: out.data || {} });
    }

    if (action === "save") {
      if (!data || typeof data !== "object" || !Array.isArray(data.students)) {
        return res.status(400).json({ error: "بيانات الحفظ غير صالحة" });
      }
      const { data: st, error } = await sb.rpc("save_quran_account", { p_username: user, p_token: token, p_data: data });
      if (error) return dbErr();
      if (st === "ok") return res.status(200).json({ ok: true });
      if (st === "forbidden") return res.status(403).json({ error: "حساب الطالب للقراءة فقط" });
      return sendStatus(res, st);
    }

    if (action === "logout") {
      await sb.rpc("logout_quran_account", { p_username: user, p_token: token });
      return res.status(200).json({ ok: true });
    }

    if (action === "list_students") {
      const { data: out, error } = await sb.rpc("list_student_accounts", { p_username: user, p_token: token });
      if (error) return dbErr();
      if (!out || out.status !== "ok") return sendStatus(res, out && out.status);
      return res.status(200).json({ accounts: out.accounts || [] });
    }

    if (action === "create_student") {
      if (typeof studentUsername !== "string" || !STUDENT_USER_RE.test(studentUsername) ||
          typeof studentPassword !== "string" || studentPassword.length < 6 || studentPassword.length > 100 ||
          typeof studentId !== "string" || !studentId || studentId.length > 100) {
        return sendStatus(res, "bad_input");
      }
      const { data: out, error } = await sb.rpc("create_student_account", {
        p_username: user, p_token: token,
        p_student_username: studentUsername, p_student_password: studentPassword, p_student_id: studentId
      });
      if (error) return dbErr();
      if (!out || out.status !== "ok") return sendStatus(res, out && out.status);
      return res.status(200).json({ ok: true });
    }

    if (action === "delete_student") {
      if (typeof studentId !== "string" || !studentId || studentId.length > 100) return sendStatus(res, "bad_input");
      const { data: out, error } = await sb.rpc("delete_student_account", { p_username: user, p_token: token, p_student_id: studentId });
      if (error) return dbErr();
      if (!out || out.status !== "ok") return sendStatus(res, out && out.status);
      return res.status(200).json({ ok: true });
    }

    return res.status(400).json({ error: "إجراء غير معروف" });
  } catch (e) {
    return res.status(500).json({ error: "خطأ داخلي في الخادم" });
  }
};

module.exports.config = { api: { bodyParser: { sizeLimit: "4mb" } } };
