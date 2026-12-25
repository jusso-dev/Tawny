-- Platform facts and per-sensor source, from agent_health (WESP readiness).
-- Applied as one simple-query script in a transaction. Additive only.

-- Client or server Windows. Build 26100 is both Windows 11 24H2 and Windows
-- Server 2025, and only client releases have WESP.
ALTER TABLE agents ADD COLUMN os_product_type text
    CHECK (os_product_type IS NULL OR os_product_type IN ('workstation', 'domain_controller', 'server'));
-- espclient.dll and wesp.sys are on the endpoint. Null when not reported.
ALTER TABLE agents ADD COLUMN wesp_runtime boolean;
-- When the agent last reported these facts. Null: version is from enrolment.
ALTER TABLE agents ADD COLUMN platform_reported_at timestamptz;

-- `sensor` id the channel's events carry (schemas/events/sensors.json) and
-- how many events it has lost since the agent started.
ALTER TABLE sensor_status ADD COLUMN source text;
ALTER TABLE sensor_status ADD COLUMN events_dropped bigint NOT NULL DEFAULT 0;
