-- Policy documents pushed down to devices (GET /api/v1/config → device data_dir/cloud-policies).
-- Body = {id, name, description, rules[], disable[], known{}} as JSON; the device re-validates every rule.
CREATE TABLE policies (
  id TEXT PRIMARY KEY,
  body TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
