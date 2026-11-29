// SPDX-License-Identifier: GPL-3.0-only
// /api/v1/admin/* — behind Cloudflare Access *and* our own JWT check (see access.ts). Every list is
// keyset-paginated on an indexed column with a hard LIMIT: no unbounded scans, no COUNT(*).
import { Hono } from "hono";
import type { AccessIdentity } from "./access";
import { imageResponse, planName, planScale, readPlanImage } from "./floorplans";
import { HttpError, UUID_RE, newEnrollCode, normalizeEnrollCode, nowIso, sha256hex, utcDay, uuid7, type Env } from "./util";

type Ctx = { Bindings: Env; Variables: { who: AccessIdentity } };
export const admin = new Hono<Ctx>();

const PAGE = 50;
const ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const limit = (v: string | undefined): number => Math.min(Math.max(Number(v) || PAGE, 1), 100);
const parse = <T>(s: string | null | undefined, d: T): T => {
  try {
    return s ? (JSON.parse(s) as T) : d;
  } catch {
    return d;
  }
};

async function jsonBody(req: Request): Promise<Record<string, unknown>> {
  const t = await req.text();
  if (t.length > 64 * 1024) throw new HttpError(413, "body too large");
  try {
    const v = JSON.parse(t || "{}");
    if (typeof v !== "object" || v === null || Array.isArray(v)) throw new Error();
    return v as Record<string, unknown>;
  } catch {
    throw new HttpError(400, "JSON object expected");
  }
}

admin.get("/me", (c) => c.json({ email: c.get("who").email }));

admin.get("/overview", async (c) => {
  const db = c.env.DB;
  const since = utcDay(new Date(Date.now() - 13 * 86400_000));
  const [devices, usage, recent] = await db.batch([
    db.prepare(
      "SELECT d.id, d.name, d.site_id, s.name AS site, d.created_at, d.last_seen_at, d.revoked_at, d.info" +
        " FROM devices d LEFT JOIN sites s ON s.id = d.site_id ORDER BY d.created_at DESC LIMIT 200",
    ),
    db.prepare("SELECT day, requests, rows_written FROM usage_meter WHERE day >= ? ORDER BY day").bind(since),
    db.prepare(
      "SELECT r.id, r.device_id, r.profile_id, r.started_at, r.status, r.summary FROM test_runs r" +
        " ORDER BY r.started_at DESC LIMIT 10",
    ),
  ]);
  return c.json({
    devices: (devices!.results as Record<string, unknown>[]).map((d) => ({ ...d, info: parse(d.info as string, {}) })),
    usage: usage!.results,
    budget: Number(c.env.DAILY_ROW_BUDGET) || 100_000,
    recent: (recent!.results as Record<string, unknown>[]).map((r) => ({ ...r, summary: parse(r.summary as string, {}) })),
  });
});

// ---- enrollment & devices

admin.post("/enroll-codes", async (c) => {
  const b = await jsonBody(c.req.raw);
  const name = typeof b.name === "string" ? b.name.trim().slice(0, 64) : "";
  if (!name) throw new HttpError(400, "device name required");
  const site = typeof b.site_id === "string" && b.site_id ? b.site_id : null;
  if (site && !(await c.env.DB.prepare("SELECT 1 FROM sites WHERE id = ?").bind(site).first()))
    throw new HttpError(404, "no such site");
  const code = newEnrollCode();
  const now = new Date();
  const expires = nowIso(new Date(now.getTime() + 15 * 60_000));
  await c.env.DB.prepare(
    "INSERT INTO enroll_codes(code_hash, device_name, site_id, created_at, expires_at, created_by) VALUES (?,?,?,?,?,?)",
  )
    .bind(await sha256hex(normalizeEnrollCode(code)!), name, site, nowIso(now), expires, c.get("who").email)
    .run();
  // The code is shown once and never stored in clear.
  return c.json({ code, expires_at: expires, name });
});

admin.post("/devices/:id/revoke", async (c) => {
  const id = c.req.param("id");
  const now = nowIso();
  const [d] = await c.env.DB.batch([
    c.env.DB.prepare("UPDATE devices SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL").bind(now, id),
    c.env.DB.prepare("UPDATE device_tokens SET revoked_at = ? WHERE device_id = ? AND revoked_at IS NULL").bind(
      now,
      id,
    ),
  ]);
  if (!d!.meta.changes) throw new HttpError(404, "no such active device");
  return c.json({ ok: true, revoked_at: now });
});

admin.post("/devices/:id", async (c) => {
  const b = await jsonBody(c.req.raw);
  const name = typeof b.name === "string" ? b.name.trim().slice(0, 64) : null;
  const site = b.site_id === null || typeof b.site_id === "string" ? (b.site_id as string | null) || null : undefined;
  const r = await c.env.DB.prepare(
    "UPDATE devices SET name = COALESCE(?1, name), site_id = CASE WHEN ?2 = 1 THEN ?3 ELSE site_id END WHERE id = ?4",
  )
    .bind(name || null, site === undefined ? 0 : 1, site ?? null, c.req.param("id"))
    .run();
  if (!r.meta.changes) throw new HttpError(404, "no such device");
  return c.json({ ok: true });
});

// ---- sites

admin.get("/sites", async (c) => {
  const r = await c.env.DB.prepare("SELECT id, name, created_at FROM sites ORDER BY name LIMIT 500").all();
  return c.json({ sites: r.results });
});

admin.post("/sites", async (c) => {
  const b = await jsonBody(c.req.raw);
  const name = typeof b.name === "string" ? b.name.trim().slice(0, 80) : "";
  if (!name) throw new HttpError(400, "site name required");
  const id = uuid7();
  await c.env.DB.batch([
    c.env.DB.prepare("INSERT INTO sites(id, name, created_at) VALUES (?, ?, ?)").bind(id, name, nowIso()),
    bumpConfig(c.env.DB),
  ]);
  return c.json({ id, name });
});

// ---- runs / results / findings / audit

admin.get("/runs", async (c) => {
  const q = c.req.query();
  const before = q.before ?? "9999";
  const n = limit(q.limit);
  const stmt = q.device_id
    ? c.env.DB.prepare(
        "SELECT id, device_id, site_id, profile_id, started_at, finished_at, status, clock_synced, summary, results_pruned" +
          " FROM test_runs WHERE device_id = ? AND started_at < ? ORDER BY started_at DESC LIMIT ?",
      ).bind(q.device_id, before, n)
    : c.env.DB.prepare(
        "SELECT id, device_id, site_id, profile_id, started_at, finished_at, status, clock_synced, summary, results_pruned" +
          " FROM test_runs WHERE started_at < ? ORDER BY started_at DESC LIMIT ?",
      ).bind(before, n);
  const r = await stmt.all<{ summary: string; started_at: string }>();
  const runs = r.results.map((x) => ({ ...x, summary: parse(x.summary, {}) }));
  return c.json({ runs, next: runs.length === n ? runs[runs.length - 1]!.started_at : null });
});

admin.get("/runs/:id", async (c) => {
  const id = c.req.param("id");
  const [run, results, findings] = await c.env.DB.batch([
    c.env.DB.prepare("SELECT * FROM test_runs WHERE id = ?").bind(id),
    c.env.DB.prepare("SELECT body FROM test_results WHERE run_id = ? ORDER BY started_at LIMIT 500").bind(id),
    c.env.DB.prepare("SELECT * FROM findings WHERE run_id = ? LIMIT 500").bind(id),
  ]);
  const r = run!.results[0] as { summary: string } | undefined;
  if (!r) throw new HttpError(404, "no such run");
  return c.json({
    run: { ...r, summary: parse(r.summary, {}) },
    results: (results!.results as { body: string }[]).map((x) => parse(x.body, {})),
    findings: (findings!.results as { evidence: string }[]).map((f) => ({ ...f, evidence: parse(f.evidence, {}) })),
  });
});

admin.get("/findings", async (c) => {
  const q = c.req.query();
  const n = limit(q.limit);
  const r = await c.env.DB.prepare(
    "SELECT id, device_id, run_id, severity, rule_id, title, created_at, evidence FROM findings" +
      " WHERE created_at < ? ORDER BY created_at DESC LIMIT ?",
  )
    .bind(q.before ?? "9999", n)
    .all<{ evidence: string; created_at: string }>();
  const findings = r.results.map((f) => ({ ...f, evidence: parse(f.evidence, {}) }));
  return c.json({ findings, next: findings.length === n ? findings[findings.length - 1]!.created_at : null });
});

admin.get("/audit", async (c) => {
  const q = c.req.query();
  if (!q.device_id) throw new HttpError(400, "device_id required");
  const n = limit(q.limit);
  const r = await c.env.DB.prepare(
    "SELECT id, ts, actor, action, engagement_id, detail, prev_hash, hash FROM audit_log" +
      " WHERE device_id = ? AND ts < ? ORDER BY ts DESC LIMIT ?",
  )
    .bind(q.device_id, q.before ?? "9999", n)
    .all<{ detail: string; ts: string; prev_hash: string; hash: string }>();
  const entries = r.results.map((e) => ({ ...e, detail: parse(e.detail, {}) }));
  // Chain linkage within the page (newest first): each entry's prev_hash is the next one's hash.
  const linked = entries.map((e, i) => (i + 1 < entries.length ? e.prev_hash === entries[i + 1]!.hash : null));
  return c.json({ entries, linked, next: entries.length === n ? entries[entries.length - 1]!.ts : null });
});

// ---- profiles (pushed to devices via /api/v1/config)

function bumpConfig(db: D1Database): D1PreparedStatement {
  return db.prepare(
    "UPDATE settings SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT) WHERE key = 'config_version'",
  );
}

export function checkProfile(p: unknown): string | null {
  if (!p || typeof p !== "object") return "profile must be an object";
  const x = p as Record<string, unknown>;
  if (typeof x.id !== "string" || !ID_RE.test(x.id)) return "id: lowercase letters, digits, . _ - (max 64)";
  if (typeof x.name !== "string" || !x.name.trim() || x.name.length > 80) return "name required (max 80)";
  if (x.interface !== undefined && x.interface !== "test-wired" && x.interface !== "test-wifi")
    return "interface: test-wired or test-wifi";
  if (!Array.isArray(x.steps) || x.steps.length === 0 || x.steps.length > 50) return "steps: 1-50 entries";
  for (const s of x.steps) {
    if (!s || typeof s !== "object") return "each step must be an object";
    const st = s as Record<string, unknown>;
    if (typeof st.module !== "string" || !/^[a-z0-9_]+(\.[a-z0-9_]+)+$/.test(st.module)) return "step.module invalid";
    if (st.config !== undefined && (typeof st.config !== "object" || Array.isArray(st.config)))
      return "step.config must be an object";
    if (st.thresholds !== undefined && !Array.isArray(st.thresholds)) return "step.thresholds must be a list";
  }
  // Credentials never live in the cloud: they stay in the device's local secret store.
  if (/"(password|passphrase|private_key_password|psk|community|auth_password|priv_password|credentials)"\s*:/i.test(JSON.stringify(x.steps)))
    return "credentials can't be stored in cloud profiles — save them on the device";
  return null;
}

admin.get("/profiles", async (c) => {
  const r = await c.env.DB.prepare("SELECT body, updated_at FROM profiles ORDER BY id LIMIT 200").all<{
    body: string;
    updated_at: string;
  }>();
  return c.json({ profiles: r.results.map((p) => ({ ...parse(p.body, {}), updated_at: p.updated_at })) });
});

admin.put("/profiles/:id", async (c) => {
  const b = await jsonBody(c.req.raw);
  if (b.id !== c.req.param("id")) throw new HttpError(400, "id in path and body differ");
  const err = checkProfile(b);
  if (err) throw new HttpError(400, err);
  const body = {
    id: b.id,
    name: b.name,
    description: typeof b.description === "string" ? b.description.slice(0, 500) : "",
    interface: b.interface ?? "test-wired",
    steps: b.steps,
  };
  await c.env.DB.batch([
    c.env.DB.prepare(
      "INSERT INTO profiles(id, body, updated_at) VALUES (?1, ?2, ?3) ON CONFLICT(id) DO UPDATE SET body = ?2, updated_at = ?3",
    ).bind(body.id, JSON.stringify(body), nowIso()),
    bumpConfig(c.env.DB),
  ]);
  return c.json(body);
});

admin.delete("/profiles/:id", async (c) => {
  const [r] = await c.env.DB.batch([
    c.env.DB.prepare("DELETE FROM profiles WHERE id = ?").bind(c.req.param("id")),
    bumpConfig(c.env.DB),
  ]);
  if (!r!.meta.changes) throw new HttpError(404, "no such profile");
  return c.json({ ok: true });
});

// ---- policies (rules + known-infrastructure baseline; pushed via /api/v1/config). Format: docs/POLICIES.md.

const RULE_ID_RE = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const SEVERITIES = ["info", "low", "medium", "high", "critical"];
const ENTITIES = ["host", "service", "cve", "bss", "ssid", "segment"];
const OPS = ["eq", "ne", "in", "not_in", "contains", "not_contains", "regex", "lt", "gt", "exists", "missing"];
const FIELD_RE = /^[a-z][a-z0-9_]*(\.[a-z0-9_]+){0,3}$/;
const CRED_RE = /"(password|passphrase|private_key_password|psk|community|auth_password|priv_password|credentials|api_key|token|secret)"\s*:/i;

function checkConds(v: unknown, where: string): string | null {
  if (v === undefined) return null;
  if (!Array.isArray(v) || v.length > 12) return `${where}: a list of up to 12 conditions`;
  for (const c of v) {
    if (!c || typeof c !== "object") return `${where}: each condition is an object`;
    const x = c as Record<string, unknown>;
    if (typeof x.field !== "string" || !FIELD_RE.test(x.field)) return `${where}: bad field`;
    if (typeof x.op !== "string" || !OPS.includes(x.op)) return `${where}: op must be one of ${OPS.join(", ")}`;
    if (x.op === "regex" && (typeof x.value !== "string" || x.value.length > 200)) return `${where}: regex up to 200 chars`;
  }
  return null;
}

/** Structural check; the device re-validates every rule with the real model and skips what it can't use. */
export function checkPolicy(p: unknown): string | null {
  if (!p || typeof p !== "object") return "policy must be an object";
  const x = p as Record<string, unknown>;
  if (typeof x.id !== "string" || !ID_RE.test(x.id)) return "id: lowercase letters, digits, . _ - (max 64)";
  if (typeof x.name !== "string" || !x.name.trim() || x.name.length > 80) return "name required (max 80)";
  if (x.rules !== undefined && (!Array.isArray(x.rules) || x.rules.length > 200)) return "rules: up to 200";
  for (const r of (x.rules as unknown[] | undefined) ?? []) {
    if (!r || typeof r !== "object") return "each rule must be an object";
    const rr = r as Record<string, unknown>;
    const id = typeof rr.id === "string" ? rr.id : "?";
    if (!RULE_ID_RE.test(id)) return `rule ${id}: id invalid`;
    if (typeof rr.title !== "string" || !rr.title.trim() || rr.title.length > 120) return `rule ${id}: title required (max 120)`;
    if (typeof rr.severity !== "string" || !SEVERITIES.includes(rr.severity)) return `rule ${id}: severity ${SEVERITIES.join("/")}`;
    if (typeof rr.entity !== "string" || !ENTITIES.includes(rr.entity)) return `rule ${id}: entity ${ENTITIES.join("/")}`;
    const w = rr.when as Record<string, unknown> | undefined;
    if (!w || typeof w !== "object") return `rule ${id}: when {all/any} required`;
    const e = checkConds(w.all, `rule ${id} when.all`) ?? checkConds(w.any, `rule ${id} when.any`);
    if (e) return e;
    if (!(Array.isArray(w.all) && w.all.length) && !(Array.isArray(w.any) && w.any.length)) return `rule ${id}: needs a condition`;
  }
  if (x.disable !== undefined && (!Array.isArray(x.disable) || x.disable.some((d) => typeof d !== "string" || !RULE_ID_RE.test(d))))
    return "disable: a list of rule ids";
  if (x.known !== undefined && (typeof x.known !== "object" || x.known === null || Array.isArray(x.known))) return "known must be an object";
  if (CRED_RE.test(JSON.stringify([x.rules, x.known]))) return "credentials can't be stored in cloud policies";
  return null;
}

admin.get("/policies", async (c) => {
  const r = await c.env.DB.prepare("SELECT body, updated_at FROM policies ORDER BY id LIMIT 100").all<{
    body: string;
    updated_at: string;
  }>();
  return c.json({ policies: r.results.map((p) => ({ ...parse(p.body, {}), updated_at: p.updated_at })) });
});

admin.put("/policies/:id", async (c) => {
  const b = await jsonBody(c.req.raw);
  if (b.id !== c.req.param("id")) throw new HttpError(400, "id in path and body differ");
  const err = checkPolicy(b);
  if (err) throw new HttpError(400, err);
  const body = {
    id: b.id,
    name: b.name,
    description: typeof b.description === "string" ? b.description.slice(0, 500) : "",
    rules: b.rules ?? [],
    disable: b.disable ?? [],
    ...(b.known ? { known: b.known } : {}),
  };
  await c.env.DB.batch([
    c.env.DB.prepare(
      "INSERT INTO policies(id, body, updated_at) VALUES (?1, ?2, ?3) ON CONFLICT(id) DO UPDATE SET body = ?2, updated_at = ?3",
    ).bind(body.id, JSON.stringify(body), nowIso()),
    bumpConfig(c.env.DB),
  ]);
  return c.json(body);
});

admin.delete("/policies/:id", async (c) => {
  const [r] = await c.env.DB.batch([
    c.env.DB.prepare("DELETE FROM policies WHERE id = ?").bind(c.req.param("id")),
    bumpConfig(c.env.DB),
  ]);
  if (!r!.meta.changes) throw new HttpError(404, "no such policy");
  return c.json({ ok: true });
});

// ---- AirMapper: floor plans (dashboard uploads go to devices via /api/v1/config) and surveys

const uuidParam = (v: string): string => {
  if (!UUID_RE.test(v)) throw new HttpError(400, "id must be a UUID");
  return v;
};

admin.get("/floorplans", async (c) => {
  const r = await c.env.DB.prepare(
    "SELECT p.id, p.name, p.site_id, s.name AS site, p.device_id, p.w, p.h, p.m_per_px, p.sha256, p.updated_at," +
      " length(p.image) AS bytes FROM floorplans p LEFT JOIN sites s ON s.id = p.site_id" +
      " ORDER BY p.updated_at DESC LIMIT 200",
  ).all();
  return c.json({ floorplans: r.results });
});

admin.get("/floorplans/:id/image", async (c) => {
  const row = await c.env.DB.prepare("SELECT image, sha256 FROM floorplans WHERE id = ?")
    .bind(uuidParam(c.req.param("id")))
    .first<{ image: ArrayBuffer; sha256: string }>();
  if (!row) throw new HttpError(404, "no such floor plan");
  return imageResponse(c.req.raw, row);
});

/** PUT raw JPEG (resized in the browser) ?name=&m_per_px=&site_id= — new or replaced dashboard plan. */
admin.put("/floorplans/:id", async (c) => {
  const id = uuidParam(c.req.param("id"));
  const q = new URL(c.req.url).searchParams;
  const name = planName(q.get("name"));
  const mpp = planScale(q.get("m_per_px"));
  const site = q.get("site_id") || null;
  if (site !== null && !ID_RE.test(site) && !UUID_RE.test(site)) throw new HttpError(400, "site_id invalid");
  const img = await readPlanImage(c.req.raw);
  const db = c.env.DB;
  const [r] = await db.batch([
    db.prepare(
      "INSERT INTO floorplans(id, site_id, device_id, name, w, h, m_per_px, sha256, image, updated_at)" +
        " VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET name = excluded.name," +
        " site_id = excluded.site_id, w = excluded.w, h = excluded.h, m_per_px = excluded.m_per_px," +
        " sha256 = excluded.sha256, image = excluded.image, updated_at = excluded.updated_at" +
        " WHERE floorplans.device_id IS NULL",
    ).bind(id, site, name, img.w, img.h, mpp, img.sha256, img.bytes, nowIso()),
    bumpConfig(db),
  ]);
  if (!r!.meta.changes) throw new HttpError(409, "a device owns that plan");
  return c.json({ id, name, w: img.w, h: img.h, m_per_px: mpp, sha256: img.sha256 });
});

admin.delete("/floorplans/:id", async (c) => {
  const [r] = await c.env.DB.batch([
    c.env.DB.prepare("DELETE FROM floorplans WHERE id = ?").bind(uuidParam(c.req.param("id"))),
    bumpConfig(c.env.DB),
  ]);
  if (!r!.meta.changes) throw new HttpError(404, "no such floor plan");
  return c.json({ ok: true });
});

admin.get("/surveys", async (c) => {
  const q = c.req.query();
  const n = limit(q.limit);
  const cols =
    "v.id, v.name, v.mode, v.device_id, v.site_id, v.floorplan_id, v.created_at, v.updated_at, v.ended_at," +
    " json_extract(v.body, '$.samples') AS samples, json_extract(v.body, '$.coverage.ok_pct') AS ok_pct," +
    " json_extract(v.body, '$.requirement.preset') AS preset, p.name AS plan";
  const from = " FROM surveys v LEFT JOIN floorplans p ON p.id = v.floorplan_id";
  const r = q.site_id
    ? await c.env.DB.prepare(`SELECT ${cols}${from} WHERE v.site_id = ? AND v.updated_at < ? ORDER BY v.updated_at DESC LIMIT ?`)
        .bind(q.site_id, q.before ?? "9999", n)
        .all<{ updated_at: string }>()
    : await c.env.DB.prepare(`SELECT ${cols}${from} WHERE v.updated_at < ? ORDER BY v.updated_at DESC LIMIT ?`)
        .bind(q.before ?? "9999", n)
        .all<{ updated_at: string }>();
  const rows = r.results;
  return c.json({ surveys: rows, next: rows.length === n ? rows[rows.length - 1]!.updated_at : null });
});

admin.get("/surveys/:id", async (c) => {
  const v = await c.env.DB.prepare(
    "SELECT v.id, v.name, v.mode, v.device_id, v.site_id, v.floorplan_id, v.created_at, v.updated_at, v.ended_at," +
      " v.clock_synced, v.body, p.name AS plan, p.w AS plan_w, p.h AS plan_h, p.m_per_px AS plan_mpp" +
      " FROM surveys v LEFT JOIN floorplans p ON p.id = v.floorplan_id WHERE v.id = ?",
  )
    .bind(uuidParam(c.req.param("id")))
    .first<Record<string, unknown> & { body: string }>();
  if (!v) throw new HttpError(404, "no such survey");
  return c.json({ ...v, body: parse(v.body, {}) });
});

admin.delete("/surveys/:id", async (c) => {
  const r = await c.env.DB.prepare("DELETE FROM surveys WHERE id = ?").bind(uuidParam(c.req.param("id"))).run();
  if (!r.meta.changes) throw new HttpError(404, "no such survey");
  return c.json({ ok: true });
});

// ---- settings (retention)

const TUNABLE = ["retention_result_days", "retention_finding_days", "retention_usage_days"] as const;

admin.get("/settings", async (c) => {
  const r = await c.env.DB.prepare("SELECT key, value FROM settings").all<{ key: string; value: string }>();
  return c.json(Object.fromEntries(r.results.map((x) => [x.key, x.value])));
});

admin.post("/settings", async (c) => {
  const b = await jsonBody(c.req.raw);
  const stmts: D1PreparedStatement[] = [];
  for (const k of TUNABLE) {
    if (b[k] === undefined) continue;
    const v = Number(b[k]);
    if (!Number.isInteger(v) || v < 7 || v > 3650) throw new HttpError(400, `${k}: 7-3650 days`);
    stmts.push(c.env.DB.prepare("UPDATE settings SET value = ? WHERE key = ?").bind(String(v), k));
  }
  if (stmts.length) await c.env.DB.batch(stmts);
  return c.json({ ok: true });
});
