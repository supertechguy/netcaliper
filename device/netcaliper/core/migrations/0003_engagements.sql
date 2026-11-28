-- SPDX-License-Identifier: GPL-3.0-only
-- Engagements become usable (Phase 5): one active at a time, ended explicitly or by expiry.
ALTER TABLE engagements ADD COLUMN ended_at TEXT;
