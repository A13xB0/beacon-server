-- When a region scope was last reported, so a reader can tell a fresh declaration from a stale one.
-- node_neighbors.region_scope comes from a neighbour's answer to an OTA scope query in an observer's /neighbors
-- report, observers.region_scope from that report's own "self" field. Both stay NULL until the next report.
ALTER TABLE node_neighbors ADD COLUMN IF NOT EXISTS region_scope_at timestamp with time zone;
ALTER TABLE observers ADD COLUMN IF NOT EXISTS region_scope_at timestamp with time zone;
