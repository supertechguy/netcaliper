-- SPDX-License-Identifier: GPL-3.0-only
-- AirMapper (Phase 7). Surveys arrive grid-aggregated from devices (raw samples stay local) and are
-- re-sent as they grow: upserted, only by the device that created them. Floor plans are downscaled
-- JPEGs (≤ 512 KB) uploaded by a device or from the dashboard (device_id NULL); devices of the same
-- site pull dashboard plans via /api/v1/config. Neither table is pruned by the retention cron.
CREATE TABLE floorplans (
  id TEXT PRIMARY KEY,
  site_id TEXT,
  device_id TEXT,
  name TEXT NOT NULL,
  w INTEGER NOT NULL,
  h INTEGER NOT NULL,
  m_per_px REAL,
  sha256 TEXT NOT NULL,
  image BLOB NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX ix_floorplans_site ON floorplans(site_id);

CREATE TABLE surveys (
  id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL,
  site_id TEXT,
  floorplan_id TEXT,
  name TEXT NOT NULL,
  mode TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  ended_at TEXT,
  clock_synced INTEGER NOT NULL,
  body TEXT NOT NULL,
  received_at TEXT NOT NULL
);
CREATE INDEX ix_surveys_site ON surveys(site_id, updated_at);
CREATE INDEX ix_surveys_updated ON surveys(updated_at);
