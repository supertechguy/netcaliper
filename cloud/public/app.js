// SPDX-License-Identifier: GPL-3.0-only
// netcaliper dashboard. No framework, no build. Everything coming from devices is rendered with
// textContent (SSIDs, hostnames, messages are attacker-controllable); only the generated icon
// constants are inserted as markup.
import * as hm from "./heatmap.js";
import { ICONS, WORDMARK } from "./icons.js";

const $ = (s) => document.querySelector(s);
const main = $("#main");

/** h("tag.cls", {attr}, ...children) — children: string | Node | null | array. */
function h(spec, attrs, ...kids) {
  const [tag, ...cls] = spec.split(".");
  const el = document.createElement(tag || "div");
  if (cls.length) el.className = cls.join(" ");
  if (attrs && (typeof attrs !== "object" || attrs instanceof Node || Array.isArray(attrs))) {
    kids.unshift(attrs);
    attrs = null;
  }
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "style") el.style.cssText = v;
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  const add = (c) => {
    if (c == null || c === false) return;
    if (Array.isArray(c)) c.forEach(add);
    else el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  };
  kids.forEach(add);
  return el;
}

function icon(name) {
  const t = document.createElement("template");
  t.innerHTML = ICONS[name] || ""; // generated constants only
  return t.content.firstChild || document.createTextNode("");
}

function toast(msg, err = false) {
  const el = h("div" + (err ? ".err" : ""), msg);
  $("#toast").append(el);
  setTimeout(() => el.remove(), err ? 8000 : 4000);
}

async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: {} };
  if (opts.json !== undefined) {
    init.headers["content-type"] = "application/json";
    init.body = JSON.stringify(opts.json);
  }
  const r = await fetch("/api/v1/admin" + path, init);
  const body = r.headers.get("content-type")?.includes("json") ? await r.json() : {};
  if (!r.ok) throw new Error(body.error || `${r.status} ${r.statusText}`);
  return body;
}

// ---- formatting

const status = (s) => h("span.st.st-" + (s || "skipped"), s || "?");
const sev = (s) => h("span.sev-" + s, s);
function ago(iso) {
  if (!iso) return "never";
  const s = (Date.now() - Date.parse(iso)) / 1000;
  if (s < 90) return "just now";
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 129600) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
}
const when = (iso) => (iso ? new Date(iso).toLocaleString(undefined, { dateStyle: "short", timeStyle: "short" }) : "");
const short = (id) => (id || "").slice(-8);
function fmt(v) {
  if (v == null) return "—";
  if (typeof v === "number") return Number.isInteger(v) ? String(v) : v.toFixed(2);
  if (typeof v === "boolean") return v ? "yes" : "no";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

/** Generic table of objects (used for e.g. wifi.scan BSS lists and client lists in result details). */
// columns worth seeing first for known detail lists (the rest follow, up to maxCols)
const PREFERRED_COLS = {
  bss: ["ssid", "bssid", "band", "channel", "signal_dbm", "security", "pairwise", "pmf", "wps", "wps_locked", "standards"],
  hosts: ["ip", "name", "category", "vendor", "mac", "switch", "port", "services"],
  devices: ["target", "sys_name", "version", "credential", "sys_descr", "uptime_s", "default_community"],
  interfaces: ["name", "oper_up", "speed_mbps", "duplex", "in_util_pct", "out_util_pct", "errors_per_min", "fdb_macs", "alias"],
  problems: ["severity", "title", "subject", "rule"],
  services: ["ip", "port", "proto", "service", "product", "tls", "cpe"],
  cves: ["cve", "cvss", "kev", "where", "summary"],
  segments: ["source", "probe", "expect", "reachable", "verdict", "detail"],
  violations: ["severity", "title", "rule", "count", "subjects"],
  ssids: ["grade", "ssid", "security", "bssids", "pmf", "reasons", "authorized"],
  rogues: ["severity", "title", "subject", "detail"],
};

/** Spreadsheet-safe CSV (cells starting with = + - @ would be formulas). */
function toCsv(rows, cols) {
  const cell = (v) => {
    let s = v == null ? "" : typeof v === "object" ? JSON.stringify(v) : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  return [cols.join(","), ...rows.map((r) => cols.map((c) => cell(r[c])).join(","))].join("\r\n") + "\r\n";
}

function download(name, text, type = "text/csv") {
  const a = h("a", { href: URL.createObjectURL(new Blob([text], { type })), download: name });
  document.body.append(a);
  a.click();
  a.remove();
}

function objTable(rows, maxCols = 10, prefer = []) {
  maxCols = Math.max(maxCols, prefer.length);
  const cols = [...prefer];
  for (const r of rows.slice(0, 50)) for (const k of Object.keys(r)) if (!cols.includes(k) && cols.length < maxCols) cols.push(k);
  return h(
    "table",
    h("thead", h("tr", cols.map((c) => h("th", c)))),
    h("tbody", rows.slice(0, 500).map((r) => h("tr", cols.map((c) => h("td", fmt(r[c])))))),
  );
}

const devName = new Map();
async function loadDevices() {
  const ov = await api("/overview");
  for (const d of ov.devices) devName.set(d.id, d.name);
  return ov;
}

// ---- views

const VIEWS = {};

VIEWS[""] = async () => {
  const ov = await loadDevices();
  const today = ov.usage.at(-1) || { rows_written: 0, requests: 0 };
  const isToday = today.day === new Date().toISOString().slice(0, 10);
  const used = isToday ? today.rows_written : 0;
  const pct = Math.min(100, (100 * used) / ov.budget);
  const maxDay = Math.max(1, ...ov.usage.map((u) => u.rows_written));
  return [
    h("h1", icon("results"), "Overview"),
    h(
      "div.cards",
      h("div.card", h("div.dim.small", "devices"), h("div.big", String(ov.devices.filter((d) => !d.revoked_at).length))),
      h(
        "div.card",
        h("div.dim.small", "D1 rows written today (free-tier budget)"),
        h("div.big", `${used.toLocaleString()} / ${ov.budget.toLocaleString()}`),
        h("div.meter" + (pct > 90 ? ".fail" : pct > 70 ? ".warn" : ""), h("i", { style: `width:${pct.toFixed(1)}%` })),
      ),
      h(
        "div.card",
        h("div.dim.small", "last 14 days"),
        h("div.spark", ov.usage.map((u) => h("i", { title: `${u.day}: ${u.rows_written} rows, ${u.requests} requests`, style: `height:${(100 * u.rows_written) / maxDay}%` }))),
      ),
    ),
    h("h2", "Devices"),
    ov.devices.length
      ? h(
          "table",
          h("thead", h("tr", ["Name", "Site", "Version", "Enrolled", "Last seen", ""].map((c) => h("th", c)))),
          h(
            "tbody",
            ov.devices.map((d) =>
              h(
                "tr",
                h("td", h("a", { href: `#/runs?device=${d.id}` }, d.name), d.revoked_at ? h("span.fail.small", " revoked") : null),
                h("td", d.site || h("span.dim", "—")),
                h("td.dim", d.info?.version || ""),
                h("td.dim", when(d.created_at)),
                h("td", ago(d.last_seen_at)),
                h(
                  "td",
                  h("a.small", { href: `#/audit?device=${d.id}` }, "audit"),
                  " ",
                  d.revoked_at
                    ? null
                    : h(
                        "button.btn.danger.small",
                        {
                          onclick: async () => {
                            if (!confirm(`Revoke ${d.name}? It will stop syncing immediately and must be re-enrolled.`)) return;
                            await api(`/devices/${d.id}/revoke`, { method: "POST", json: {} });
                            toast(`${d.name} revoked`);
                            route();
                          },
                        },
                        "revoke",
                      ),
                ),
              ),
            ),
          ),
        )
      : h("p.dim", "No devices yet. ", h("a", { href: "#/enroll" }, "Enroll one.")),
    h("h2", "Recent runs"),
    runsTable(ov.recent),
  ];
};

function runsTable(runs) {
  if (!runs.length) return h("p.dim", "No runs synced yet.");
  return h(
    "table",
    h("thead", h("tr", ["Started", "Device", "Profile", "Status", "Steps"].map((c) => h("th", c)))),
    h(
      "tbody",
      runs.map((r) =>
        h(
          "tr.click",
          { tabindex: 0, onclick: () => (location.hash = `#/run/${r.id}`), onkeydown: (e) => e.key === "Enter" && (location.hash = `#/run/${r.id}`) },
          h("td", when(r.started_at), r.clock_synced === 0 ? h("span.warn.small", " (clock?)") : null),
          h("td", devName.get(r.device_id) || short(r.device_id)),
          h("td", r.profile_id || "—"),
          h("td", status(r.status)),
          h("td.dim", r.summary?.steps ? fmt(r.summary.steps.length ?? r.summary.steps) : ""),
        ),
      ),
    ),
  );
}

VIEWS.runs = async (q) => {
  if (!devName.size) await loadDevices();
  const p = new URLSearchParams({ limit: "50" });
  if (q.get("device")) p.set("device_id", q.get("device"));
  if (q.get("before")) p.set("before", q.get("before"));
  const r = await api(`/runs?${p}`);
  const next = new URLSearchParams(q);
  if (r.next) next.set("before", r.next);
  return [
    h("h1", icon("autotest"), "Runs", q.get("device") ? h("span.dim", `· ${devName.get(q.get("device")) || short(q.get("device"))}`) : null),
    runsTable(r.runs),
    h("div.pager", q.get("before") ? h("a.btn.alt", { href: "#/runs" + (q.get("device") ? `?device=${q.get("device")}` : "") }, "newest") : null, r.next ? h("a.btn.alt", { href: `#/runs?${next}` }, "older →") : null),
  ];
};

/** What a finding is about: `evidence.suspects` (e.g. "SSID (bssid)") as lines, other keys as k: v. */
function evidence(f) {
  const ev = f.evidence && typeof f.evidence === "object" ? f.evidence : {};
  const lines = [];
  for (const [k, v] of Object.entries(ev)) {
    if (k === "suspects" && Array.isArray(v)) lines.push(...v.map(String));
    else lines.push(`${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`);
  }
  if (!lines.length) return null;
  const shown = lines.slice(0, 6);
  return h(
    "div.evidence",
    shown.map((l) => h("div", l)),
    lines.length > shown.length
      ? h("details", h("summary", `+${lines.length - shown.length} more`), lines.slice(shown.length).map((l) => h("div", l)))
      : null,
  );
}

VIEWS.run = async (_q, id) => {
  if (!devName.size) await loadDevices();
  const d = await api(`/runs/${encodeURIComponent(id)}`);
  const run = d.run;
  return [
    h("h1", icon("autotest"), run.profile_id || "run", status(run.status)),
    h(
      "p.dim",
      `${devName.get(run.device_id) || short(run.device_id)} · ${when(run.started_at)}`,
      run.finished_at ? ` → ${when(run.finished_at)}` : "",
      run.clock_synced ? "" : " · device clock was not synced",
      run.results_pruned ? " · result details expired (retention)" : "",
    ),
    d.findings.length
      ? [
          h("h2", icon("security"), " Findings"),
          h("table", h("tbody", d.findings.map((f) => h("tr", h("td", sev(f.severity)), h("td", f.title, evidence(f)), h("td.dim", f.rule_id))))),
        ]
      : null,
    h("h2", "Results"),
    d.results.map((res) =>
      h(
        "details",
        h(
          "summary",
          status(res.status),
          " ",
          h("b", res.module_id),
          " ",
          h("span", res.message || ""),
        ),
        Object.keys(res.metrics || {}).length
          ? h("table", h("tbody", Object.entries(res.metrics).map(([k, v]) => h("tr", h("td.dim", k), h("td", fmt(v))))))
          : null,
        Object.entries(res.details || {}).map(([k, v]) =>
          Array.isArray(v) && v.length && typeof v[0] === "object"
            ? [
                h(
                  "h2.small",
                  `${k} (${v.length}) `,
                  h(
                    "button.btn.alt.small",
                    {
                      onclick: () => {
                        const cols = [...new Set([...(PREFERRED_COLS[k] || []), ...v.flatMap((r) => Object.keys(r))])];
                        download(`netcaliper-${run.id.slice(0, 13)}-${res.module_id}-${k}.csv`, toCsv(v, cols));
                      },
                    },
                    icon("save"),
                    "CSV",
                  ),
                ),
                objTable(v, 10, PREFERRED_COLS[k]),
              ]
            : null,
        ),
        h("details", h("summary", "raw JSON"), h("pre", JSON.stringify(res, null, 2))),
      ),
    ),
  ];
};

VIEWS.findings = async (q) => {
  if (!devName.size) await loadDevices();
  const p = new URLSearchParams({ limit: "50" });
  if (q.get("before")) p.set("before", q.get("before"));
  const r = await api(`/findings?${p}`);
  return [
    h("h1", icon("security"), "Findings"),
    r.findings.length
      ? h(
          "table",
          h("thead", h("tr", ["When", "Severity", "Finding", "Rule", "Device", "Run"].map((c) => h("th", c)))),
          h(
            "tbody",
            r.findings.map((f) =>
              h(
                "tr",
                h("td", when(f.created_at)),
                h("td", sev(f.severity)),
                h("td", f.title, evidence(f)),
                h("td.dim", f.rule_id),
                h("td", devName.get(f.device_id) || short(f.device_id)),
                h("td", f.run_id ? h("a", { href: `#/run/${f.run_id}` }, "run") : ""),
              ),
            ),
          ),
        )
      : h("p.dim", "No findings."),
    r.next ? h("div.pager", h("a.btn.alt", { href: `#/findings?before=${encodeURIComponent(r.next)}` }, "older →")) : null,
  ];
};

VIEWS.audit = async (q) => {
  if (!devName.size) await loadDevices();
  const dev = q.get("device");
  if (!dev) return [h("h1", icon("security"), "Audit log"), h("p.dim", "Pick a device on the overview.")];
  const p = new URLSearchParams({ device_id: dev, limit: "100" });
  if (q.get("before")) p.set("before", q.get("before"));
  const r = await api(`/audit?${p}`);
  const broken = r.linked.filter((x) => x === false).length;
  return [
    h("h1", icon("security"), "Audit log", h("span.dim", `· ${devName.get(dev) || short(dev)}`)),
    h("p", broken ? h("span.fail", `${broken} break(s) in the hash chain on this page`) : h("span.dim", "hash chain linked on this page")),
    h(
      "table",
      h("thead", h("tr", ["When", "Actor", "Action", "Detail", "Chain"].map((c) => h("th", c)))),
      h(
        "tbody",
        r.entries.map((e, i) =>
          h(
            "tr",
            h("td", when(e.ts)),
            h("td", e.actor),
            h("td", e.action),
            h("td.small", JSON.stringify(e.detail)),
            h("td", r.linked[i] === false ? h("span.fail", "BROKEN") : r.linked[i] ? "✓" : h("span.dim", "…")),
          ),
        ),
      ),
    ),
    r.next ? h("div.pager", h("a.btn.alt", { href: `#/audit?device=${dev}&before=${encodeURIComponent(r.next)}` }, "older →")) : null,
  ];
};

VIEWS.enroll = async () => {
  const { sites } = await api("/sites");
  const out = h("div");
  const form = h(
    "form.row",
    {
      onsubmit: async (e) => {
        e.preventDefault();
        const fd = new FormData(form);
        const r = await api("/enroll-codes", { method: "POST", json: { name: fd.get("name"), site_id: fd.get("site") || null } });
        out.replaceChildren(
          h("p", "Enter this code on the device (Settings → Cloud) within 15 minutes. It works once and is not shown again:"),
          h("div.code", r.code),
          h("p.dim", `for ${r.name} · expires ${when(r.expires_at)}`),
        );
        form.reset();
      },
    },
    h("label", "Device name", h("input", { name: "name", required: true, maxlength: 64, placeholder: "uconsole-1" })),
    h("label", "Site", h("select", { name: "site" }, h("option", { value: "" }, "— none —"), sites.map((s) => h("option", { value: s.id }, s.name)))),
    h("button.btn", { type: "submit" }, icon("import"), "Create code"),
  );
  return [h("h1", icon("import"), "Enroll a device"), form, out];
};

VIEWS.sites = async () => {
  const { sites } = await api("/sites");
  const form = h(
    "form.row",
    {
      onsubmit: async (e) => {
        e.preventDefault();
        await api("/sites", { method: "POST", json: { name: new FormData(form).get("name") } });
        toast("site added");
        route();
      },
    },
    h("label", "New site", h("input", { name: "name", required: true, maxlength: 80 })),
    h("button.btn", { type: "submit" }, icon("save"), "Add"),
  );
  return [
    h("h1", icon("airmapper"), "Sites"),
    form,
    sites.length ? h("table", h("tbody", sites.map((s) => h("tr", h("td", s.name), h("td.dim", when(s.created_at)))))) : h("p.dim", "No sites."),
  ];
};

const PROFILE_TEMPLATE = {
  id: "my-profile",
  name: "My profile",
  description: "",
  interface: "test-wired",
  steps: [{ module: "wired.link" }, { module: "wired.dhcp" }, { module: "net.dns", config: { names: ["example.com"] } }, { module: "net.gateway" }],
};

VIEWS.profiles = async () => {
  const { profiles } = await api("/profiles");
  const ta = h("textarea", { spellcheck: "false", "aria-label": "profile JSON" });
  ta.value = JSON.stringify(PROFILE_TEMPLATE, null, 2);
  const save = async () => {
    let p;
    try {
      p = JSON.parse(ta.value);
    } catch (e) {
      return toast(`not valid JSON: ${e.message}`, true);
    }
    await api(`/profiles/${encodeURIComponent(p.id)}`, { method: "PUT", json: p });
    toast(`saved ${p.id} — devices pick it up on their next config pull`);
    route();
  };
  return [
    h("h1", icon("details"), "Profiles"),
    h("p.dim", "Profiles here are pushed to every device (built-in ones with the same id are overridden). Credentials never go in a profile — they stay on the device."),
    profiles.length
      ? h(
          "table",
          h("thead", h("tr", ["Id", "Name", "Interface", "Steps", "Updated", ""].map((c) => h("th", c)))),
          h(
            "tbody",
            profiles.map((p) =>
              h(
                "tr",
                h("td", p.id),
                h("td", p.name),
                h("td.dim", p.interface),
                h("td.dim", p.steps.map((s) => s.module).join(" → ")),
                h("td.dim", when(p.updated_at)),
                h(
                  "td",
                  h("button.btn.alt.small", { onclick: () => { const { updated_at, ...x } = p; ta.value = JSON.stringify(x, null, 2); ta.focus(); } }, "edit"),
                  " ",
                  h(
                    "button.btn.danger.small",
                    {
                      onclick: async () => {
                        if (!confirm(`Delete profile ${p.id}?`)) return;
                        await api(`/profiles/${encodeURIComponent(p.id)}`, { method: "DELETE", json: {} });
                        route();
                      },
                    },
                    "delete",
                  ),
                ),
              ),
            ),
          ),
        )
      : h("p.dim", "No cloud profiles."),
    h("h2", "Edit"),
    ta,
    h("p", h("button.btn", { onclick: save }, icon("save"), "Save profile")),
  ];
};

const POLICY_TEMPLATE = {
  id: "site-rules",
  name: "Site rules",
  description: "Pushed to every device. Format: docs/POLICIES.md",
  rules: [
    {
      id: "svc.snmp-exposed",
      title: "SNMP reachable",
      severity: "medium",
      entity: "service",
      when: { all: [{ field: "port", op: "eq", value: 161 }] },
    },
  ],
  disable: [],
  known: { ssids: { CorpNet: { ouis: ["00:00:5e"], min_security: "wpa2" } }, dhcp_servers: ["192.168.1.1"] },
};

VIEWS.policies = async () => {
  const { policies } = await api("/policies");
  const ta = h("textarea", { spellcheck: "false", "aria-label": "policy JSON" });
  ta.value = JSON.stringify(POLICY_TEMPLATE, null, 2);
  const save = async () => {
    let p;
    try {
      p = JSON.parse(ta.value);
    } catch (e) {
      return toast(`not valid JSON: ${e.message}`, true);
    }
    await api(`/policies/${encodeURIComponent(p.id)}`, { method: "PUT", json: p });
    toast(`saved ${p.id} — devices pick it up on their next config pull`);
    route();
  };
  return [
    h("h1", icon("policy"), "Policies"),
    h(
      "p.dim",
      "Rules and the known-infrastructure baseline (your SSIDs/APs, DHCP servers, IPv6 routers, switches) pushed to every device. " +
        "A rule with the id of a built-in rule replaces it; `disable` turns rules off. A device's own files still win. " +
        "Devices re-check every rule and list the ones they skip on their Security → Policy screen.",
    ),
    policies.length
      ? h(
          "table",
          h("thead", h("tr", ["Id", "Name", "Rules", "Disables", "Baseline", "Updated", ""].map((c) => h("th", c)))),
          h(
            "tbody",
            policies.map((p) =>
              h(
                "tr",
                h("td", p.id),
                h("td", p.name),
                h("td.dim", (p.rules || []).map((r) => r.id).join(", ") || "—"),
                h("td.dim", (p.disable || []).join(", ") || "—"),
                h("td.dim", p.known ? Object.entries(p.known).map(([k, v]) => `${k} ${Array.isArray(v) ? v.length : Object.keys(v).length}`).join(", ") : "—"),
                h("td.dim", when(p.updated_at)),
                h(
                  "td",
                  h("button.btn.alt.small", { onclick: () => { const { updated_at, ...x } = p; ta.value = JSON.stringify(x, null, 2); ta.focus(); } }, "edit"),
                  " ",
                  h(
                    "button.btn.danger.small",
                    {
                      onclick: async () => {
                        if (!confirm(`Delete policy ${p.id}?`)) return;
                        await api(`/policies/${encodeURIComponent(p.id)}`, { method: "DELETE", json: {} });
                        route();
                      },
                    },
                    "delete",
                  ),
                ),
              ),
            ),
          ),
        )
      : h("p.dim", "No cloud policies — devices use their built-in rules."),
    h("h2", "Edit"),
    ta,
    h("p", h("button.btn", { onclick: save }, icon("save"), "Save policy")),
  ];
};

VIEWS.settings = async () => {
  const s = await api("/settings");
  const field = (k, label) => h("label", label, h("input", { name: k, type: "number", min: 7, max: 3650, value: s[k] }));
  const form = h(
    "form.row",
    {
      onsubmit: async (e) => {
        e.preventDefault();
        await api("/settings", { method: "POST", json: Object.fromEntries(new FormData(form)) });
        toast("saved");
      },
    },
    field("retention_result_days", "Result details kept (days)"),
    field("retention_finding_days", "Findings kept (days)"),
    field("retention_usage_days", "Usage history kept (days)"),
    h("button.btn", { type: "submit" }, icon("save"), "Save"),
  );
  return [
    h("h1", icon("settings"), "Settings"),
    h("p.dim", "A daily job prunes old data so the free D1 database stays small. Runs and their summaries are kept; audit logs are never pruned."),
    form,
  ];
};

// ---- AirMapper: floor plans (pushed to devices) and the survey viewer (same heatmap.js as the device)

const PLAN_MAX_PX = 2048;
const PLAN_MAX_BYTES = 512 * 1024;

/** Any image the browser can decode → JPEG ≤ 2048 px, ≤ 512 KB (the Worker can't resize). */
async function planJpeg(file) {
  const bmp = await createImageBitmap(file, { imageOrientation: "from-image" });
  let scale = Math.min(1, PLAN_MAX_PX / Math.max(bmp.width, bmp.height));
  for (let attempt = 0; attempt < 8; attempt++) {
    const c = document.createElement("canvas");
    c.width = Math.max(1, Math.round(bmp.width * scale));
    c.height = Math.max(1, Math.round(bmp.height * scale));
    const ctx = c.getContext("2d");
    ctx.fillStyle = "#fff"; // transparent PNGs: white paper, not black
    ctx.fillRect(0, 0, c.width, c.height);
    ctx.drawImage(bmp, 0, 0, c.width, c.height);
    for (const q of [0.85, 0.7, 0.55]) {
      const blob = await new Promise((ok) => c.toBlob(ok, "image/jpeg", q));
      if (blob && blob.size <= PLAN_MAX_BYTES) return { blob, w: c.width, h: c.height };
    }
    scale *= 0.75;
  }
  throw new Error("couldn't make that image small enough");
}

const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;

VIEWS.floorplans = async () => {
  const [{ floorplans }, { sites }] = await Promise.all([api("/floorplans"), api("/sites"), devName.size ? null : loadDevices()]);
  const form = h(
    "form.row",
    {
      onsubmit: async (e) => {
        e.preventDefault();
        const fd = new FormData(form);
        const file = fd.get("file");
        const width = Number(fd.get("width_m"));
        if (!(file instanceof File) || !file.size) return toast("choose an image", true);
        if (!(width >= 1 && width <= 10000)) return toast("width: 1-10000 m", true);
        const btn = form.querySelector("button");
        btn.disabled = true;
        try {
          const img = await planJpeg(file);
          const q = new URLSearchParams({ name: String(fd.get("name") || file.name.replace(/\.[^.]+$/, "")).slice(0, 60), m_per_px: String(width / img.w) });
          if (fd.get("site")) q.set("site_id", String(fd.get("site")));
          const r = await fetch(`/api/v1/admin/floorplans/${crypto.randomUUID()}?${q}`, {
            method: "PUT",
            headers: { "content-type": "image/jpeg" },
            body: img.blob,
          });
          const body = await r.json().catch(() => ({}));
          if (!r.ok) throw new Error(body.error || `${r.status}`);
          toast(`added ${body.name} (${img.w}×${img.h} px, ${Math.round(img.blob.size / 1024)} KB) — devices pick it up on their next config pull`);
          route();
        } catch (err) {
          toast(err.message || String(err), true);
        } finally {
          btn.disabled = false;
        }
      },
    },
    h("label", "Image (PNG, JPEG, WebP)", h("input", { type: "file", name: "file", accept: "image/png,image/jpeg,image/webp", required: true })),
    h("label", "Name", h("input", { name: "name", maxlength: 60, placeholder: "2nd floor" })),
    h("label", "Plan width (m)", h("input", { name: "width_m", type: "number", min: 1, max: 10000, step: 0.1, required: true, size: 7 })),
    h("label", "Site", h("select", { name: "site" }, h("option", { value: "" }, "— every device —"), sites.map((x) => h("option", { value: x.id }, x.name)))),
    h("button.btn", { type: "submit" }, icon("import"), "Upload"),
  );
  return [
    h("h1", icon("plan"), "Floor plans"),
    h("p.dim", "Plans added here go to the devices of their site for AirMapper surveys. Plans that devices uploaded with their surveys are listed too. PDFs: export a page as PNG first."),
    form,
    floorplans.length
      ? h(
          "div.plans",
          floorplans.map((p) =>
            h(
              "figure.plan",
              h("img", { src: `/api/v1/admin/floorplans/${p.id}/image`, alt: p.name, loading: "lazy" }),
              h(
                "figcaption",
                h("b", p.name),
                h(
                  "div.dim.small",
                  p.m_per_px ? `${(p.w * p.m_per_px).toFixed(1)} × ${(p.h * p.m_per_px).toFixed(1)} m` : "not calibrated",
                  ` · ${p.device_id ? "from " + (devName.get(p.device_id) || short(p.device_id)) : p.site || "every device"}`,
                  ` · ${Math.round(p.bytes / 1024)} KB · ${when(p.updated_at)}`,
                ),
                h(
                  "button.btn.danger.small",
                  {
                    onclick: async () => {
                      if (!confirm(`Delete floor plan ${p.name}?${p.device_id ? "" : " Devices remove their copy unless a survey uses it."}`)) return;
                      await api(`/floorplans/${p.id}`, { method: "DELETE", json: {} });
                      route();
                    },
                  },
                  "delete",
                ),
              ),
            ),
          ),
        )
      : h("p.dim", "No floor plans yet."),
  ];
};

VIEWS.surveys = async (q, id) => {
  await loadDevices();
  if (id) return surveyView(await api(`/surveys/${encodeURIComponent(id)}`));
  const r = await api(`/surveys?${new URLSearchParams(q.get("before") ? { before: q.get("before") } : {})}`);
  return [
    h("h1", icon("heatmap"), "Surveys"),
    h("p.dim", "AirMapper surveys sent by devices: grid-aggregated (raw samples stay on the device), re-sent while a survey runs."),
    r.surveys.length
      ? h(
          "table",
          h("thead", h("tr", ["Survey", "Floor plan", "Mode", "Samples", "Meets req.", "Device", "Updated", ""].map((c) => h("th", c)))),
          h(
            "tbody",
            r.surveys.map((v) =>
              h(
                "tr.click",
                { onclick: () => (location.hash = `#/surveys/${v.id}`) },
                h("td", h("a", { href: `#/surveys/${v.id}` }, v.name), v.ended_at ? null : h("span.dim.small", " (in progress)")),
                h("td.dim", v.plan || "—"),
                h("td.dim", v.mode),
                h("td.num", v.samples ?? ""),
                h("td.num", v.ok_pct == null ? "" : `${v.ok_pct} % (${v.preset || "?"})`),
                h("td.dim", devName.get(v.device_id) || short(v.device_id)),
                h("td.dim", when(v.updated_at)),
                h(
                  "td",
                  h(
                    "button.btn.danger.small",
                    {
                      onclick: async (e) => {
                        e.stopPropagation();
                        if (!confirm(`Delete survey ${v.name} from the cloud? (The device keeps its copy.)`)) return;
                        await api(`/surveys/${v.id}`, { method: "DELETE", json: {} });
                        route();
                      },
                    },
                    "delete",
                  ),
                ),
              ),
            ),
          ),
        )
      : h("p.dim", "No surveys yet."),
    r.next ? h("div.pager", h("a.btn.alt", { href: `#/surveys?before=${encodeURIComponent(r.next)}` }, "older →")) : null,
  ];
};

const LAYER_NAMES = {
  signal: "best AP signal", snr: "SNR", aps: "APs above the requirement", cochannel: "co-channel radios", ap: "one AP",
  rate: "TX rate", rtt: "gateway latency", loss: "ping loss", roam: "connected AP",
};
const chan = (f) => (f === 2484 ? 14 : f < 2500 ? (f - 2407) / 5 : f < 5925 ? (f - 5000) / 5 : (f - 5950) / 5);

function surveyView(v) {
  const body = v.body || {};
  if (!body.size_m || !Array.isArray(body.cells)) return [h("h1", icon("heatmap"), v.name), h("p.dim", "This survey has no data yet.")];
  const req0 = body.requirement?.preset && hm.PRESETS[body.requirement.preset] ? body.requirement.preset : "data";
  const active = v.mode === "active";
  const layers = ["signal", "snr", "aps", "cochannel", "ap", ...(active ? ["rate", "rtt", "loss", "roam"] : [])];
  const sel = (name, opts, val) => h("select", { name, "aria-label": name }, opts.map(([k, t]) => h("option", { value: k, selected: k === val }, t)));
  const layer = sel("layer", layers.map((l) => [l, LAYER_NAMES[l]]), "signal");
  const band = sel("band", [["", "all bands"], ["2.4", "2.4 GHz"], ["5", "5 GHz"], ["6", "6 GHz"]], "");
  const preset = sel("preset", Object.entries(hm.PRESETS).map(([k, p]) => [k, `${k} (${p.min_dbm} dBm, SNR ${p.min_snr}, ${p.min_aps} AP)`]), req0);
  const ssids = h("input", { name: "ssids", placeholder: "all networks", value: (body.filter?.ssids || []).join(", "), size: 22, spellcheck: "false" });
  const bss = body.bss || [];
  const apLabel = (bi) => (bss[bi] ? `${bss[bi][1] || "(hidden)"} · ${bss[bi][0]} · ch ${chan(bss[bi][2])}` : "?");
  const ap = h("select", { name: "ap", "aria-label": "access point" });
  const legend = h("div.legend");
  const cover = h("p");
  const canvas = h("canvas.heat", { width: 1000, height: 600, "aria-label": `heatmap of ${v.name}` });
  const ctx = canvas.getContext("2d");
  let img = null;

  const filt = () => {
    const s = ssids.value.split(",").map((x) => x.trim()).filter(Boolean);
    return { ssids: s, band: band.value, bss_index: Number(ap.value), min_dbm: hm.PRESETS[preset.value].min_dbm };
  };
  const fillAps = () => {
    const best = new Map();
    for (const c of body.cells) for (const [bi, d] of c.b || []) best.set(bi, Math.max(best.get(bi) ?? -999, d));
    const f = filt();
    const keep = ap.value;
    ap.replaceChildren(
      ...[...best.entries()]
        .filter(([bi]) => bss[bi] && (!f.ssids.length || f.ssids.includes(bss[bi][1])))
        .sort((a, b) => b[1] - a[1])
        .map(([bi]) => h("option", { value: bi, selected: String(bi) === keep }, apLabel(bi))),
    );
  };
  const swatch = (rgb, t) => h("span", h("i", { style: `background: rgb(${rgb.join(",")})` }), t);
  const render = () => {
    const [W, H] = body.size_m;
    const box = canvas.parentElement?.clientWidth || 1000;
    canvas.width = Math.min(1400, Math.max(400, box));
    const scale = canvas.width / W;
    canvas.height = Math.round(H * scale);
    const view = { scale, ox: 0, oy: 0 };
    ctx.fillStyle = "#0c140c";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    if (img) ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
    ap.parentElement.hidden = layer.value !== "ap";
    hm.draw(ctx, body, layer.value, filt(), view);
    ctx.fillStyle = "rgba(0,0,0,.6)";
    const cs = (body.cell_m || 1) * scale;
    for (const c of body.cells) {
      ctx.beginPath();
      ctx.arc((c.x + 0.5 * (body.cell_m || 1)) * scale, (c.y + 0.5 * (body.cell_m || 1)) * scale, Math.max(1.5, Math.min(3, cs / 6)), 0, 2 * Math.PI);
      ctx.fill();
    }
    legend.replaceChildren(h("b", LAYER_NAMES[layer.value]));
    if (layer.value === "roam") {
      const seen = new Set();
      for (const c of body.cells) {
        const bi = c.l?.bi;
        if (bi == null || seen.has(bi) || !bss[bi]) continue;
        seen.add(bi);
        legend.append(swatch(hm.apHue(bss[bi][6]), apLabel(bi)));
      }
    } else {
      for (const [x, r, g, b] of hm.SCALES[layer.value].stops) legend.append(swatch([r, g, b], `${x} ${hm.SCALES[layer.value].unit}`));
    }
    const f = filt();
    const c = hm.coverage(body, hm.PRESETS[preset.value], { ssids: f.ssids, band: f.band });
    cover.textContent = c.ok_pct == null ? "" : `${preset.value}: ${c.ok_pct} % of ${c.area_m2} m² surveyed meets the requirement`;
  };
  for (const el of [layer, band, preset]) el.addEventListener("change", render);
  ap.addEventListener("change", render);
  ssids.addEventListener("change", () => { fillAps(); render(); });
  fillAps();
  if (v.floorplan_id && v.plan_w) {
    const im = new Image();
    im.onload = () => { img = im; render(); };
    im.src = `/api/v1/admin/floorplans/${v.floorplan_id}/image`;
  }
  requestAnimationFrame(render);
  const png = () =>
    canvas.toBlob((b) => {
      const a = h("a", { href: URL.createObjectURL(b), download: `${v.name.replace(/[^\w.-]+/g, "_")}-${layer.value}.png` });
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    }, "image/png");
  return [
    h("h1", icon("heatmap"), v.name),
    h(
      "p.dim",
      `${v.mode} · ${v.plan || "no floor plan"} · ${body.size_m[0]} × ${body.size_m[1]} m · ${plural(body.samples ?? 0, "sample")}`,
      body.walks ? ` · ${plural(body.walks, "walk")}` : "",
      active ? ` · ${plural(body.roams ?? 0, "roam")}` : "",
      ` · ${devName.get(v.device_id) || short(v.device_id)} · updated ${when(v.updated_at)}`,
      v.ended_at ? "" : " · in progress",
      body.coarse ? ` · coarse grid (${body.cell_m} m) to fit the size limit` : "",
    ),
    h(
      "div.row.controls",
      h("label", "Layer", layer),
      h("label", { hidden: true }, "Access point", ap),
      h("label", "Band", band),
      h("label", "Networks", ssids),
      h("label", "Requirement", preset),
      h("button.btn.alt", { onclick: png }, icon("save"), "PNG"),
      h("a.btn.alt", { href: "#/surveys" }, "← surveys"),
    ),
    cover,
    h("div.heatwrap", canvas),
    legend,
  ];
}

// ---- router

const NAV = [
  ["", "results", "Overview"],
  ["runs", "autotest", "Runs"],
  ["findings", "security", "Findings"],
  ["enroll", "import", "Enroll"],
  ["profiles", "details", "Profiles"],
  ["policies", "policy", "Policies"],
  ["surveys", "heatmap", "Surveys"],
  ["floorplans", "plan", "Floor plans"],
  ["sites", "airmapper", "Sites"],
  ["settings", "settings", "Settings"],
];

async function route() {
  const [path, query] = location.hash.replace(/^#\/?/, "").split("?");
  const [view, arg] = (path || "").split("/");
  for (const a of document.querySelectorAll("nav a")) a.classList.toggle("on", a.dataset.view === view);
  const fn = VIEWS[view] || VIEWS[""];
  try {
    const out = await fn(new URLSearchParams(query || ""), arg ? decodeURIComponent(arg) : "");
    main.replaceChildren(...[out].flat(3).filter(Boolean));
  } catch (e) {
    main.replaceChildren(h("h1", icon("cancel"), "Error"), h("p.fail", e.message));
  }
}

function boot() {
  const t = document.createElement("template");
  t.innerHTML = WORDMARK; // generated constant
  $("#brand").append(t.content);
  $("#nav").append(...NAV.map(([v, ic, label]) => h("a", { href: `#/${v}`, "data-view": v }, icon(ic), label)));
  api("/me").then((m) => ($("#who").textContent = m.email), () => {});
  addEventListener("hashchange", route);
  addEventListener("unhandledrejection", (e) => toast(e.reason?.message || String(e.reason), true));
  route();
}
boot();
