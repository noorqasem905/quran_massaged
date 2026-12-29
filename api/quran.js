// api/quran.js — Vercel Serverless Function (CommonJS)
// الواجهة لا تصل لقاعدة البيانات مباشرة؛ كل الطلبات تمر من هنا إلى دوال RPC (service_role فقط).
// بنية الاستجابة:
//   login  → { token, role, student_id, data }
//   resume → { role, student_id, data }
//   save / logout → { ok: true }            (الطالب: 403 للقراءة فقط)
//   list_students → { accounts: [...] }  |  create_student / delete_student → { ok: true }
//   set_student_suspended { studentId, suspended } → { ok: true }
//   طالب موقوف (login / resume) → 403 { error, code: "suspended" }
// Environment variables: SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY
const { createClient } = require("@supabase/supabase-js");

let client = null;
function getClient() {
  if (client) return client;
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) return null;
  client = createClient(url, key, { auth: { persistSession: false, autoRefreshToken: false } });
  return client;
}

const ID_RE = /^[\w.:-]{1,100}$/;
const isNum = v => v === undefined || v === null || v === "" || Number.isFinite(Number(v));
const validStudent = s => s && ID_RE.test(s.id) && typeof s.name === "string" && isNum(s.points) && isNum(s.streak) &&
  (s.plans === undefined || (Array.isArray(s.plans) && s.plans.every(p => p && (p.rows === undefined ||
    (Array.isArray(p.rows) && p.rows.every(r => r && isNum(r.memErr) && isNum(r.tajErr)))))));

// تحديد المحاولات الفاشلة (ذاكرة مؤقتة لكل نسخة من الدالة)
const fails = new Map();
const ipOf = req => String(req.headers["x-forwarded-for"] || "").split(",")[0].trim();
const recent = ip => (fails.get(ip) || []).filter(t => Date.now() - t < 15 * 60000);

async function dataVersion(sb) {
  const { data } = await sb.from("quran_app_data").select("version").eq("id", "default_circle").maybeSingle();
  return data ? data.version : null;
}

// يضيف الإنذارات النشطة (دون السبب أو اسم المعلم) إلى لوحة التميز الخاصة بالطالب.
// أي فشل هنا لا يمنع الدخول: تبقى البيانات كما أعادتها قاعدة البيانات.
async function withWarnings(sb, out) {
  const d = out.data || {};
  if (out.role !== "student" || !Array.isArray(d.leaderboard)) return d;
  try {
    const { data: row } = await sb.from("quran_app_data").select("*").eq("id", "default_circle").maybeSingle();
    const students = row && row.data && row.data.students;
    if (!Array.isArray(students)) return d;
    const byId = new Map(students.filter(s => s && Array.isArray(s.warnings)).map(s => [s.id,
      s.warnings.filter(w => w && w.active !== false).map(w => ({ id: w.id, level: w.level, date: w.date, active: true }))]));
    return { ...d, leaderboard: d.leaderboard.map(x => ({ ...x, warnings: byId.get(x.id) || [] })) };
  } catch (e) { return d; }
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
const SUSPENDED_BODY = { error: "تم إيقاف هذا الحساب من قبل المعلم", code: "suspended" };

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
      const ip = ipOf(req);
      if (recent(ip).length >= 30) return res.status(429).json({ error: "محاولات كثيرة. حاول بعد 15 دقيقة" });
      const version = await dataVersion(sb); // يُقرأ قبل البيانات عمداً
      const { data: out, error } = await sb.rpc("login_quran_account", { p_username: user, p_password: password });
      if (error) return dbErr();
      if (out && out.suspended) return res.status(403).json(SUSPENDED_BODY);
      if (!out || !out.ok) {
        if (out && out.locked) return res.status(429).json({ error: "تم قفل الحساب مؤقتاً بعد محاولات خاطئة. حاول بعد 15 دقيقة" });
        fails.set(ip, recent(ip).concat(Date.now()));
        return res.status(401).json({ error: "اسم المستخدم أو كلمة المرور غير صحيحة" });
      }
      return res.status(200).json({ version, token: out.token, role: out.role || "teacher", student_id: out.student_id || null, data: await withWarnings(sb, out) });
    }

    if (!tokenOk) return res.status(401).json({ error: "جلسة غير صالحة" });

    if (action === "resume") {
      const version = await dataVersion(sb);
      const { data: out, error } = await sb.rpc("resume_quran_session", { p_username: user, p_token: token });
      if (error) return dbErr();
      if (!out) return res.status(401).json({ error: "انتهت الجلسة" });
      if (out.suspended) return res.status(403).json(SUSPENDED_BODY);
      return res.status(200).json({ version, role: out.role || "teacher", student_id: out.student_id || null, data: await withWarnings(sb, out) });
    }

    if (action === "save") {
      if (!data || typeof data !== "object" || !Array.isArray(data.students) || !data.students.every(validStudent)) {
        return res.status(400).json({ error: "بيانات الحفظ غير صالحة" });
      }
      const { data: out, error } = await sb.rpc("save_quran_account_v", { p_username: user, p_token: token, p_data: data, p_expected: Number(body.version) || 0 });
      if (error) return dbErr();
      const st = out && out.status;
      if (st === "ok") return res.status(200).json({ ok: true, version: out.version });
      if (st === "conflict") return res.status(409).json({ error: "البيانات تغيّرت من جهاز آخر. صدّر نسخة احتياطية ثم حدّث الصفحة قبل المتابعة" });
      if (st === "forbidden") return res.status(403).json({ error: "حساب الطالب للقراءة فقط" });
      return sendStatus(res, st);
    }

    if (action === "logout") {
      const { error } = await sb.rpc("logout_quran_account", { p_username: user, p_token: token });
      if (error) return dbErr();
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

    if (action === "set_student_suspended") {
      const { suspended } = body;
      if (typeof studentId !== "string" || !studentId || studentId.length > 100 || typeof suspended !== "boolean") {
        return sendStatus(res, "bad_input");
      }
      const { data: out, error } = await sb.rpc("set_student_suspended", {
        p_username: user, p_token: token, p_student_id: studentId, p_suspended: suspended
      });
      if (error) return dbErr();
      if (!out || out.status !== "ok") return sendStatus(res, out && out.status);
      return res.status(200).json({ ok: true, version: await dataVersion(sb) });
    }

    return res.status(400).json({ error: "إجراء غير معروف" });
  } catch (e) {
    return res.status(500).json({ error: "خطأ داخلي في الخادم" });
  }
};

module.exports.config = { api: { bodyParser: { sizeLimit: "8mb" } } };
