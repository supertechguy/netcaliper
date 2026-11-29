// SPDX-License-Identifier: GPL-3.0-only
// AirMapper floor plans (ARCHITECTURE §7.4). Images are downscaled JPEGs (≤ 2048 px, ≤ 512 KB) made on
// the device or in the dashboard's browser: the Worker never decodes pixels (10 ms CPU), it only checks
// the magic bytes and reads the dimensions from the JPEG frame header. Devices upload the plans their
// surveys use (and may only overwrite their own); plans added in the dashboard (device_id NULL) go to
// the devices of their site (or every device when the site is empty) via /api/v1/config.
import type { Device } from "./device";
import { budgetLevel } from "./sync";
import { HttpError, nowIso, readBytes, sha256bytes, UUID_RE, type Env } from "./util";

export const PLAN_MAX_BYTES = 512 * 1024;
export const PLAN_MAX_PX = 2048;

/** Width/height from the first SOF marker; null if this isn't a well-formed baseline/progressive JPEG. */
export function jpegSize(b: Uint8Array): { w: number; h: number } | null {
  if (b.length < 4 || b[0] !== 0xff || b[1] !== 0xd8 || b[2] !== 0xff) return null;
  let i = 2;
  while (i + 9 < b.length) {
    if (b[i] !== 0xff) return null;
    const m = b[i + 1]!;
    if (m === 0xff) {
      i++; // fill byte
      continue;
    }
    if (m === 0xd8 || m === 0x01 || (m >= 0xd0 && m <= 0xd7)) {
      i += 2;
      continue;
    }
    const len = (b[i + 2]! << 8) | b[i + 3]!;
    if (len < 2) return null;
    // SOF0..SOF15 except DHT (C4), JPG (C8), DAC (CC)
    if (m >= 0xc0 && m <= 0xcf && m !== 0xc4 && m !== 0xc8 && m !== 0xcc) {
      const h = (b[i + 5]! << 8) | b[i + 6]!;
      const w = (b[i + 7]! << 8) | b[i + 8]!;
      return w > 0 && h > 0 ? { w, h } : null;
    }
    if (m === 0xda || m === 0xd9) return null; // scan/end before a frame header
    i += 2 + len;
  }
  return null;
}

export interface PlanImage {
  bytes: Uint8Array;
  w: number;
  h: number;
  sha256: string;
}

export async function readPlanImage(req: Request): Promise<PlanImage> {
  const ct = (req.headers.get("content-type") ?? "").split(";")[0]!.trim();
  if (ct !== "image/jpeg") throw new HttpError(415, "image/jpeg expected");
  if (req.headers.get("content-encoding")) throw new HttpError(415, "send the JPEG uncompressed");
  const bytes = await readBytes(req, PLAN_MAX_BYTES, PLAN_MAX_BYTES);
  const size = jpegSize(bytes);
  if (!size) throw new HttpError(400, "not a JPEG");
  if (size.w > PLAN_MAX_PX || size.h > PLAN_MAX_PX) throw new HttpError(400, `JPEG larger than ${PLAN_MAX_PX} px`);
  return { bytes, ...size, sha256: await sha256bytes(bytes) };
}

export function planName(v: string | null | undefined): string {
  const s = (v ?? "").replace(/[\x00-\x1f\x7f]/g, "").trim().slice(0, 60);
  if (!s) throw new HttpError(400, "name required");
  return s;
}

export function planScale(v: string | null | undefined): number | null {
  if (v === null || v === undefined || v === "" || v === "None") return null;
  const n = Number(v);
  if (!Number.isFinite(n) || n < 0.0001 || n > 10) throw new HttpError(400, "m_per_px: 0.0001-10");
  return n;
}

function meter(env: Env, rows: number): D1PreparedStatement {
  return env.DB.prepare(
    "INSERT INTO usage_meter(day, requests, rows_written) VALUES (?1, 1, ?2) ON CONFLICT(day) DO UPDATE" +
      " SET requests = requests + 1, rows_written = rows_written + ?2",
  ).bind(nowIso().slice(0, 10), rows);
}

/** PUT /api/v1/floorplans/:id?name=&m_per_px= — a device's plan (2 statements). */
export async function handlePlanPut(req: Request, env: Env, dev: Device, id: string): Promise<Response> {
  if (!UUID_RE.test(id)) throw new HttpError(400, "plan id must be a UUID");
  const url = new URL(req.url);
  const name = planName(url.searchParams.get("name"));
  const mpp = planScale(url.searchParams.get("m_per_px"));
  const m = await env.DB.prepare("SELECT rows_written FROM usage_meter WHERE day = ?")
    .bind(nowIso().slice(0, 10))
    .first<{ rows_written: number }>();
  if (budgetLevel(m?.rows_written ?? 0, Number(env.DAILY_ROW_BUDGET) || 100_000) >= 2)
    throw new HttpError(429, "daily write budget nearly used; try tomorrow");
  const img = await readPlanImage(req);
  const [r] = await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO floorplans(id, site_id, device_id, name, w, h, m_per_px, sha256, image, updated_at)" +
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET name = excluded.name," +
        " w = excluded.w, h = excluded.h, m_per_px = excluded.m_per_px, sha256 = excluded.sha256," +
        " image = excluded.image, updated_at = excluded.updated_at, site_id = excluded.site_id" +
        " WHERE floorplans.device_id = excluded.device_id",
    ).bind(id, dev.site_id, dev.id, name, img.w, img.h, mpp, img.sha256, img.bytes, nowIso()),
    meter(env, 2),
  ]);
  if (!r!.meta.changes) throw new HttpError(409, "that plan id belongs to another device or the dashboard");
  return Response.json({ id, sha256: img.sha256, w: img.w, h: img.h });
}

export function imageResponse(req: Request, row: { image: ArrayBuffer | Uint8Array | number[]; sha256: string }): Response {
  const etag = `"${row.sha256}"`;
  const headers = { etag, "content-type": "image/jpeg", "cache-control": "private, no-cache" };
  if (req.headers.get("if-none-match") === etag) return new Response(null, { status: 304, headers });
  const body = row.image instanceof Uint8Array || row.image instanceof ArrayBuffer ? row.image : new Uint8Array(row.image);
  return new Response(body, { headers });
}

/** GET /api/v1/floorplans/:id — the device's own plans and the dashboard plans of its site. */
export async function handlePlanGet(req: Request, env: Env, dev: Device, id: string): Promise<Response> {
  if (!UUID_RE.test(id)) throw new HttpError(400, "plan id must be a UUID");
  const row = await env.DB.prepare(
    "SELECT image, sha256 FROM floorplans WHERE id = ?1 AND (device_id = ?2" +
      " OR (device_id IS NULL AND (site_id IS NULL OR site_id = ?3)))",
  )
    .bind(id, dev.id, dev.site_id ?? "")
    .first<{ image: ArrayBuffer; sha256: string }>();
  if (!row) throw new HttpError(404, "no such floor plan");
  return imageResponse(req, row);
}
