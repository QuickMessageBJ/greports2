const http = require("http");
const fs = require("fs");
const path = require("path");
const url = require("url");
const crypto = require("crypto");
const mysql = require("mysql2/promise");
const ExcelJS = require("exceljs");
require("dotenv").config();

const PORT = Number(process.env.PORT || 3000);
const COOKIE_NAME = "sid";
const SESSION_TTL_HOURS = Number(process.env.SESSION_TTL_HOURS || 12);

const REQUIRED_ENV = [
  "DB_HOST",
  "DB_USER",
  "DB_PASSWORD",
  "DB_NAME",
  "APP_USER",
  "APP_PASS",
  "SESSION_SECRET"
];

const missingEnv = REQUIRED_ENV.filter((k) => !process.env[k]);
if (missingEnv.length > 0) {
  console.error("❌ Faltan variables en .env:", missingEnv.join(", "));
  process.exit(1);
}

const APP_USER = String(process.env.APP_USER);
const APP_PASS = String(process.env.APP_PASS);
const SESSION_SECRET = String(process.env.SESSION_SECRET);

// =======================
// POOL MYSQL
// =======================
const pool = mysql.createPool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  charset: "utf8mb4",
  dateStrings: true, // evita desfase de timezone
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
});

// =======================
// HELPERS GENERALES
// =======================
function sendJson(res, status, data) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(data));
}

function isValidDateYYYYMMDD(value) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const d = new Date(`${value}T00:00:00Z`);
  if (Number.isNaN(d.getTime())) return false;
  return d.toISOString().slice(0, 10) === value;
}

function parseYMDToUTC(value) {
  const [y, m, d] = value.split("-").map(Number);
  return Date.UTC(y, m - 1, d);
}

function daysInclusive(from, to) {
  const msPerDay = 24 * 60 * 60 * 1000;
  const diff = Math.floor((parseYMDToUTC(to) - parseYMDToUTC(from)) / msPerDay);
  return diff + 1;
}

function toMySQLDateTime(date, endOfDay = false) {
  return `${date} ${endOfDay ? "23:59:59" : "00:00:00"}`;
}

function safeFileName(text) {
  return text.replace(/[^\w.-]/g, "_");
}

function formatMySQLDateTime(value) {
  if (!value) return "";
  return String(value)
    .replace("T", " ")
    .replace("Z", "")
    .replace(/\.\d+$/, "")
    .slice(0, 19);
}

function formatMySQLDate(value) {
  if (!value) return "";
  return formatMySQLDateTime(value).slice(0, 10);
}

async function serveFile(res, filePath, contentType) {
  try {
    const data = fs.readFileSync(filePath);
    res.writeHead(200, { "Content-Type": contentType });
    res.end(data);
  } catch {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Archivo no encontrado");
  }
}

function readJsonBody(req, maxBytes = 1_000_000) {
  return new Promise((resolve, reject) => {
    let raw = "";
    let size = 0;

    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error("Payload demasiado grande"));
        req.destroy();
        return;
      }
      raw += chunk.toString("utf8");
    });

    req.on("end", () => {
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error("JSON inválido"));
      }
    });

    req.on("error", reject);
  });
}

// =======================
// HELPERS AUTH
// =======================
function toBase64Url(input) {
  const b64 = Buffer.isBuffer(input)
    ? input.toString("base64")
    : Buffer.from(String(input), "utf8").toString("base64");
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64UrlToString(input) {
  let b64 = String(input).replace(/-/g, "+").replace(/_/g, "/");
  const pad = b64.length % 4;
  if (pad) b64 += "=".repeat(4 - pad);
  return Buffer.from(b64, "base64").toString("utf8");
}

function safeEqual(a, b) {
  const aBuf = Buffer.from(String(a), "utf8");
  const bBuf = Buffer.from(String(b), "utf8");
  if (aBuf.length !== bBuf.length) return false;
  return crypto.timingSafeEqual(aBuf, bBuf);
}

function sign(value) {
  const digest = crypto.createHmac("sha256", SESSION_SECRET).update(value).digest();
  return toBase64Url(digest);
}

function createSessionToken(username) {
  const exp = Date.now() + SESSION_TTL_HOURS * 60 * 60 * 1000;
  const payload = `${username}|${exp}`;
  const payloadB64 = toBase64Url(payload);
  const signature = sign(payloadB64);
  return `${payloadB64}.${signature}`;
}

function verifySessionToken(token) {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;

  const [payloadB64, signature] = parts;
  const expected = sign(payloadB64);
  if (!safeEqual(signature, expected)) return null;

  let payload;
  try {
    payload = fromBase64UrlToString(payloadB64);
  } catch {
    return null;
  }

  const [username, expStr] = payload.split("|");
  const exp = Number(expStr);

  if (!username || !Number.isFinite(exp)) return null;
  if (Date.now() > exp) return null;
  if (!safeEqual(username, APP_USER)) return null;

  return { username, exp };
}

function parseCookies(req) {
  const raw = req.headers.cookie || "";
  const cookies = {};
  raw.split(";").forEach((part) => {
    const i = part.indexOf("=");
    if (i > -1) {
      const key = part.slice(0, i).trim();
      const val = part.slice(i + 1).trim();
      cookies[key] = decodeURIComponent(val);
    }
  });
  return cookies;
}

function getAuthUser(req) {
  const cookies = parseCookies(req);
  const token = cookies[COOKIE_NAME];
  const session = verifySessionToken(token);
  return session ? session.username : null;
}

function setSessionCookie(res, token) {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  const maxAge = SESSION_TTL_HOURS * 60 * 60;
  res.setHeader(
    "Set-Cookie",
    `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Strict; Max-Age=${maxAge}${secure}`
  );
}

function clearSessionCookie(res) {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  res.setHeader(
    "Set-Cookie",
    `${COOKIE_NAME}=; HttpOnly; Path=/; SameSite=Strict; Max-Age=0${secure}`
  );
}

// =======================
// TEST CONEXIÓN BD
// =======================
async function testDbConnection() {
  let conn;
  try {
    conn = await pool.getConnection();
    await conn.ping();
    const [rows] = await conn.query("SELECT DATABASE() AS db_name, NOW() AS server_time");

    console.log("✅ Conexión a BD exitosa");
    console.log(`   Host: ${process.env.DB_HOST}:${process.env.DB_PORT || 3306}`);
    console.log(`   DB: ${rows[0].db_name}`);
    console.log(`   Hora servidor BD: ${rows[0].server_time}`);
    return true;
  } catch (err) {
    console.error("❌ Error conectando a la BD");
    console.error(`   Código: ${err.code || "N/A"}`);
    console.error(`   Mensaje: ${err.message}`);
    return false;
  } finally {
    if (conn) conn.release();
  }
}

// =======================
// SERVER
// =======================
const server = http.createServer(async (req, res) => {
  try {
    const parsed = url.parse(req.url, true);
    const pathname = parsed.pathname || "/";

    if (req.method === "GET" && pathname === "/favicon.ico") {
      res.writeHead(204);
      return res.end();
    }

    // FRONT
    if (req.method === "GET" && pathname === "/") {
      const indexPath = path.join(__dirname, "public", "index.html");
      return serveFile(res, indexPath, "text/html; charset=utf-8");
    }

    // ---------- AUTH ----------
    if (req.method === "POST" && pathname === "/api/auth/login") {
      let body;
      try {
        body = await readJsonBody(req);
      } catch (e) {
        return sendJson(res, 400, { ok: false, error: e.message });
      }

      const username = String(body.username || "");
      const password = String(body.password || "");

      if (!username || !password) {
        return sendJson(res, 400, { ok: false, error: "Usuario y contraseña requeridos." });
      }

      const userOk = safeEqual(username, APP_USER);
      const passOk = safeEqual(password, APP_PASS);

      if (!userOk || !passOk) {
        return sendJson(res, 401, { ok: false, error: "Credenciales inválidas." });
      }

      const token = createSessionToken(username);
      setSessionCookie(res, token);
      return sendJson(res, 200, { ok: true, message: "Login correcto." });
    }

    if (req.method === "POST" && pathname === "/api/auth/logout") {
      clearSessionCookie(res);
      return sendJson(res, 200, { ok: true, message: "Sesión cerrada." });
    }

    if (req.method === "GET" && pathname === "/api/auth/me") {
      const user = getAuthUser(req);
      if (!user) return sendJson(res, 401, { ok: false, authenticated: false });
      return sendJson(res, 200, { ok: true, authenticated: true, user });
    }

    // ---------- HEALTH ----------
    if (req.method === "GET" && pathname === "/api/health") {
      return sendJson(res, 200, {
        ok: true,
        service: "up",
        uptime_sec: Math.floor(process.uptime()),
        timestamp: new Date().toISOString()
      });
    }

    if (req.method === "GET" && pathname === "/api/health/db") {
      try {
        const [rows] = await pool.query(
          "SELECT 1 AS ok, DATABASE() AS db_name, NOW() AS server_time"
        );
        return sendJson(res, 200, { ok: true, db: "connected", result: rows[0] });
      } catch (err) {
        return sendJson(res, 500, {
          ok: false,
          db: "disconnected",
          error: {
            code: err.code || null,
            errno: err.errno || null,
            sqlState: err.sqlState || null,
            message: err.message
          }
        });
      }
    }

    // ---------- REPORTE RAC (PROTEGIDO) ----------
    // GET /api/reporte/rac?from=YYYY-MM-DD&to=YYYY-MM-DD
    if (req.method === "GET" && pathname === "/api/reporte/rac") {
      const authUser = getAuthUser(req);
      if (!authUser) {
        return sendJson(res, 401, { ok: false, error: "No autorizado. Inicia sesión." });
      }

      const from = String(parsed.query.from || "");
      const to = String(parsed.query.to || "");

      if (!from || !to) {
        return sendJson(res, 400, {
          ok: false,
          error: "Debes enviar from y to en formato YYYY-MM-DD"
        });
      }

      if (!isValidDateYYYYMMDD(from) || !isValidDateYYYYMMDD(to)) {
        return sendJson(res, 400, {
          ok: false,
          error: "Formato inválido. Usa YYYY-MM-DD"
        });
      }

      if (from > to) {
        return sendJson(res, 400, {
          ok: false,
          error: "La fecha inicial no puede ser mayor a la final"
        });
      }

      // límite: máximo 2 días
      const rangeDays = daysInclusive(from, to);
      if (rangeDays > 2) {
        return sendJson(res, 400, {
          ok: false,
          error: "Rango no permitido. Solo puedes consultar 1 o 2 días como máximo.",
          days_requested: rangeDays,
          max_allowed_days: 2
        });
      }

      const fromDateTime = toMySQLDateTime(from, false);
      const toDateTime = toMySQLDateTime(to, true);

      const sql = `
        SELECT
          s.num_sub,
          s.tienda,
          s.region,
          s.num_cont_paq,
          s.nom_deu,
          r.tel_cont,
          r.cod_res,
          r.nom_agen,
          r.fech_prom,
          r.monto_prom,
          r.com_gest,
          r.fech_reg
        FROM bujic474_workspace.comentarios_gestion r
        INNER JOIN bujic474_workspace.subcreditos_rac s
          ON s.num_sub = r.num_sub
         AND s.agen_asig = 'TIENDAS'
        WHERE r.prod_deu = 'RAC'
          AND r.fech_reg >= ?
          AND r.fech_reg <= ?
        ORDER BY r.fech_reg ASC
      `;

      let conn;
      try {
        conn = await pool.getConnection();
        await conn.query("SET SESSION SQL_BIG_SELECTS=1");

        const [rows] = await conn.execute(sql, [fromDateTime, toDateTime]);

        const wb = new ExcelJS.Workbook();
        const ws = wb.addWorksheet("RAC");

        ws.columns = [
          { header: "num_sub", key: "num_sub" },
          { header: "tienda", key: "tienda" },
          { header: "region", key: "region" },
          { header: "num_cont_paq", key: "num_cont_paq" },
          { header: "nom_deu", key: "nom_deu" },
          { header: "tel_cont", key: "tel_cont" },
          { header: "cod_res", key: "cod_res" },
          { header: "nom_agen", key: "nom_agen" },
          { header: "fech_prom", key: "fech_prom" },
          { header: "monto_prom", key: "monto_prom" },
          { header: "com_gest", key: "com_gest" },
          { header: "fech_reg", key: "fech_reg" }
        ];

        for (const r of rows) {
          ws.addRow({
            num_sub: r.num_sub ?? "",
            tienda: r.tienda ?? "",
            region: r.region ?? "",
            num_cont_paq: r.num_cont_paq ?? "",
            nom_deu: r.nom_deu ?? "",
            tel_cont: r.tel_cont != null ? String(r.tel_cont) : "",
            cod_res: r.cod_res ?? "",
            nom_agen: r.nom_agen ?? "",
            fech_prom: formatMySQLDate(r.fech_prom),      // texto fecha
            monto_prom: r.monto_prom ?? "",
            com_gest: r.com_gest ?? "",
            fech_reg: formatMySQLDateTime(r.fech_reg)     // texto fecha+hora exacta BD
          });
        }

        const fileName = safeFileName(`reporte_rac_${from}_a_${to}.xlsx`);

        res.writeHead(200, {
          "Content-Type":
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
          "Content-Disposition": `attachment; filename="${fileName}"`
        });

        await wb.xlsx.write(res);
        return res.end();
      } catch (err) {
        if (err.code === "ER_TOO_BIG_SELECT") {
          return sendJson(res, 413, {
            ok: false,
            error: "La consulta es demasiado grande para MAX_JOIN_SIZE.",
            detail: "Reduce rango de fechas o agrega índices."
          });
        }

        return sendJson(res, 500, {
          ok: false,
          error: "Error al generar reporte RAC",
          detail: err.message,
          code: err.code || null
        });
      } finally {
        if (conn) conn.release();
      }
    }

    // 404
    res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify({ ok: false, error: "Ruta no encontrada" }));
  } catch (err) {
    console.error("Error no controlado:", err);
    return sendJson(res, 500, {
      ok: false,
      error: "Error interno del servidor",
      detail: err.message
    });
  }
});

// =======================
// ERRORES GLOBALES
// =======================
process.on("unhandledRejection", (reason) => {
  console.error("UnhandledRejection:", reason);
});

process.on("uncaughtException", (err) => {
  console.error("UncaughtException:", err);
});

// =======================
// ARRANQUE
// =======================
async function startServer() {
  const ok = await testDbConnection();

  if (!ok) {
    console.error("⛔ No se levantó el servidor porque la BD no conectó.");
    process.exit(1);
  }

  server.listen(PORT, () => {
    console.log(`🚀 Servidor corriendo en http://localhost:${PORT}`);
    console.log("🔐 Login activo en /api/auth/login");
    console.log("📥 Reporte RAC protegido: /api/reporte/rac?from=YYYY-MM-DD&to=YYYY-MM-DD");
    console.log("🔒 Límite activo: máximo 2 días por consulta");
  });
}

startServer();
