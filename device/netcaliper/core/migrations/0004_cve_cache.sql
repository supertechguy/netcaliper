-- SPDX-License-Identifier: GPL-3.0-only
-- NVD lookups per CPE (Phase 6), cached so repeat scans don't re-query NIST. Local only.
CREATE TABLE IF NOT EXISTS cve_cache (
  cpe TEXT PRIMARY KEY, fetched_at TEXT NOT NULL, body TEXT NOT NULL
);
