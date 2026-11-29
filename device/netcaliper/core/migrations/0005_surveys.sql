-- SPDX-License-Identifier: GPL-3.0-only
-- AirMapper (Phase 7): floor plans, surveys and their raw samples. Samples are local only; the cloud
-- gets a grid-aggregated Survey record.
CREATE TABLE IF NOT EXISTS floorplans (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  file TEXT,                 -- under data_dir/floorplans/; NULL = blank grid
  w INTEGER NOT NULL,        -- pixels (blank grid: 10 px per metre)
  h INTEGER NOT NULL,
  m_per_px REAL,             -- NULL until calibrated
  origin TEXT NOT NULL DEFAULT 'local',  -- local | cloud
  sha256 TEXT,
  cloud_sha256 TEXT,         -- what the cloud has (local plans: last upload; cloud plans: last pull)
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS surveys (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  floorplan_id TEXT NOT NULL,
  mode TEXT NOT NULL,
  options TEXT NOT NULL DEFAULT '{}',   -- ssid filter, requirement preset, channel limit
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  ended_at TEXT,
  synced_at TEXT
);
CREATE TABLE IF NOT EXISTS survey_samples (
  survey_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  x_m REAL NOT NULL,
  y_m REAL NOT NULL,
  ts TEXT NOT NULL,
  kind TEXT NOT NULL,        -- point | walk
  walk INTEGER,              -- walk number (undo removes a whole walk)
  data TEXT NOT NULL,
  PRIMARY KEY (survey_id, seq)
);
