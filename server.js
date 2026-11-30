// server.js dibuat oleh Mythos Builder. Bahasa: nodejs, database: postgresql
// Env: PORT atau SERVER_PORT, HKA_TOKEN (opsional, menimpa token di file ini), DATABASE_URL
"use strict";
const http = require("http");
const util = require("util");
const crypto = require("crypto");
const LANG = "nodejs", DB = "postgresql";
const TOKEN = process.env.HKA_TOKEN || "";
if (TOKEN.length < 8) { console.error("HKA_TOKEN wajib diisi (min 8 karakter), samakan dengan Token server di builder"); process.exit(1); }
const PORT = Number(process.env.SERVER_PORT || process.env.PORT) || 3000;
const START = Date.now(), CAP = 500;
const logs = { server: [], db: [], app: [] };
const push = (src, lv, msg) => {
  const a = logs[src];
  a.push({ t: Date.now(), lv, msg: String(msg).slice(0, 500) });
  if (a.length > CAP) a.shift();
};
for (const [fn, lv] of [["log", "I"], ["info", "I"], ["warn", "W"], ["error", "E"]]) {
  const orig = console[fn].bind(console);
  console[fn] = (...a) => { push("server", lv, util.format(...a)); orig(...a); };
}

let client = null, dbOk = false, dbMs = -1, connecting = false;
async function connect() {
  if (DB === "none" || connecting) return;
  connecting = true;
  try {
    if (DB === "mongodb") {
      const { MongoClient } = require("mongodb");
      client = new MongoClient(process.env.MONGO_URL, { serverSelectionTimeoutMS: 8000 });
      await client.connect();
    } else if (DB === "mariadb") {
      client = require("mysql2/promise").createPool(process.env.MARIADB_URL);
    } else if (DB === "redis") {
      const { createClient } = require("redis");
      client = createClient({ url: process.env.REDIS_URL });
      client.on("error", (e) => push("db", "E", "redis: " + e.message));
      await client.connect();
    } else if (DB === "postgresql") {
      const { Pool } = require("pg");
      client = new Pool({ connectionString: process.env.DATABASE_URL, max: 3 });
      await client.query("CREATE TABLE IF NOT EXISTS app_users (device_id text PRIMARY KEY, data jsonb NOT NULL DEFAULT '{}', created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now())");
    }
    push("db", "I", "klien " + DB + " dibuat");
  } catch (e) {
    client = null;
    push("db", "E", "gagal konek " + DB + ": " + e.message);
  }
  connecting = false;
}
async function ping() {
  if (DB === "none") return;
  if (!client) await connect();
  if (!client) { dbOk = false; dbMs = -1; return; }
  const t = Date.now();
  try {
    if (DB === "mongodb") await client.db().command({ ping: 1 });
    else if (DB === "mariadb" || DB === "postgresql") await client.query("SELECT 1");
    else if (DB === "redis") await client.ping();
    const ok = true, ms = Date.now() - t;
    if (!dbOk) push("db", "I", "tersambung, " + ms + " ms");
    dbOk = ok; dbMs = ms;
  } catch (e) {
    if (dbOk || dbMs !== -1) push("db", "E", "ping gagal: " + e.message);
    dbOk = false; dbMs = -1;
  }
}
const withTimeout = (p, ms) => Promise.race([p, new Promise((r) => setTimeout(r, ms))]);
setInterval(() => ping().catch(() => {}), 30000);
ping().catch(() => {});

const same = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "Content-Type, X-HKA-Token, X-Device-Id",
  "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS",
  "Access-Control-Max-Age": "600",
};
const send = (res, code, obj) => {
  res.writeHead(code, { ...cors, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  res.end(JSON.stringify(obj));
};

http.createServer(async (req, res) => {
  const u = new URL(req.url, "http://x"), p = u.pathname;
  if (req.method === "OPTIONS") { res.writeHead(204, cors); return res.end(); }
  try {
    if (p === "/health" && req.method === "GET") {
      await withTimeout(ping(), 5000);
      return send(res, 200, { ok: true, hka: "server-v1", lang: LANG, db: DB, dbOk: DB === "none" ? null : dbOk, dbMs, up: Math.round((Date.now() - START) / 1000) });
    }
    if (p !== "/log" && p !== "/logs" && p !== "/api/data") return send(res, 404, { ok: false });
    if (!same(req.headers["x-hka-token"] || "", TOKEN)) return send(res, 401, { ok: false, error: "token salah" });
    if (p === "/api/data") {
      const dev = String(req.headers["x-device-id"] || "");
      if (!/^[0-9a-f]{32}$/.test(dev)) return send(res, 400, { ok: false, error: "X-Device-Id tidak valid" });
      if (!client) return send(res, 503, { ok: false, error: "database belum tersambung" });
      if (req.method === "GET") {
        const r = await client.query("SELECT data, updated_at FROM app_users WHERE device_id = $1", [dev]);
        return send(res, 200, { ok: true, data: r.rows[0] ? r.rows[0].data : null, updated: r.rows[0] ? r.rows[0].updated_at : null });
      }
      if (req.method === "PUT") {
        let b = "";
        for await (const c of req) { b += c; if (b.length > 1048576) return send(res, 413, { ok: false, error: "data maks 1 MB" }); }
        let j;
        try { j = JSON.parse(b); } catch { return send(res, 400, { ok: false, error: "JSON salah" }); }
        if (!j || typeof j !== "object" || Array.isArray(j)) return send(res, 400, { ok: false, error: "data harus objek JSON" });
        await client.query("INSERT INTO app_users (device_id, data) VALUES ($1, $2) ON CONFLICT (device_id) DO UPDATE SET data = $2, updated_at = now()", [dev, JSON.stringify(j)]);
        return send(res, 200, { ok: true });
      }
      return send(res, 405, { ok: false });
    }
    if (p === "/logs" && req.method === "GET") {
      const since = Number(u.searchParams.get("since")) || 0, src = u.searchParams.get("src");
      const pick = (k) => logs[k].filter((x) => x.t > since);
      return send(res, 200, src && logs[src] ? { ok: true, [src]: pick(src) } : { ok: true, server: pick("server"), db: pick("db"), app: pick("app") });
    }
    if (p === "/log" && req.method === "POST") {
      let b = "";
      for await (const c of req) { b += c; if (b.length > 8192) return send(res, 413, { ok: false }); }
      let j = {};
      try { j = JSON.parse(b); } catch { return send(res, 400, { ok: false }); }
      const lv = ["I", "W", "E"].includes(j.lv) ? j.lv : "I";
      push("app", lv, j.msg || "");
      return send(res, 200, { ok: true });
    }
    return send(res, 405, { ok: false });
  } catch (e) {
    console.error("server: " + e.message);
    send(res, 500, { ok: false });
  }
}).listen(PORT, "0.0.0.0", () => console.log("server siap di port " + PORT + " (" + LANG + ", " + DB + ")"));
