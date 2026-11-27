// GhostPrint v2 — Gate 1 Neo4j Identity Graph Schema & Uniqueness Constraints
// Execute via: cypher-shell -f /var/lib/neo4j/import/init.cypher

CREATE CONSTRAINT alias_id_unique IF NOT EXISTS
FOR (a:Alias) REQUIRE a.id IS UNIQUE;

CREATE CONSTRAINT pgpkey_fingerprint_unique IF NOT EXISTS
FOR (k:PGPKey) REQUIRE k.fingerprint IS UNIQUE;

CREATE CONSTRAINT wallet_address_unique IF NOT EXISTS
FOR (w:Wallet) REQUIRE w.address IS UNIQUE;

CREATE CONSTRAINT device_sensor_id_unique IF NOT EXISTS
FOR (s:DeviceSensor) REQUIRE s.id IS UNIQUE;

CREATE CONSTRAINT evidence_artifact_sha256_unique IF NOT EXISTS
FOR (e:EvidenceArtifact) REQUIRE e.sha256 IS UNIQUE;

CREATE CONSTRAINT market_id_unique IF NOT EXISTS
FOR (m:Market) REQUIRE m.id IS UNIQUE;

CREATE CONSTRAINT logistics_hub_id_unique IF NOT EXISTS
FOR (h:LogisticsHub) REQUIRE h.id IS UNIQUE;

CREATE INDEX alias_platform_idx IF NOT EXISTS
FOR (a:Alias) ON (a.platform);

CREATE INDEX evidence_utc_idx IF NOT EXISTS
FOR (e:EvidenceArtifact) ON (e.utc_timestamp);
