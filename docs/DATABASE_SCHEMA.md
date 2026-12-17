# Database schema

Tables: `events` (unique event_uid plus timestamp/source/type/user/IP/host/severity/message), `alerts` (unique alert_uid, rule metadata/status), `alert_events` (many-to-many links), `scan_runs` (started/finished time, counts and outcome), and `sources` (registered source metadata). Indexes cover time, source IP and username. SQLite foreign keys are enabled.
