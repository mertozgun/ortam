-- Measured on the schema of 517f36c6 with this change's GC indexes; packs now also need
-- chunks_per_object (8 here).
-- Synthetic GC state: W heavy Sandboxes, N saves each, one save every 300 s (N=5000: 17 days).
-- Pack (s,n) and manifest/restore point (s,n). Restore point (s,n) references packs n-29..n.
-- n < 0.2N: pack and manifest GC'd ('deleted', rows still there, no restore point row).
-- Packs n < N-30 unreferenced; manifests n < N-1 unreferenced (except Snapshot-held).
SET session_replication_role = replica;
\set W 200
\set N 5000
INSERT INTO organizations(id, name) VALUES ('00000000-0000-0000-0000-000000000001', 'o') ON CONFLICT DO NOTHING;
INSERT INTO cluster_state(id, restored_at) VALUES (1, now() - interval '60 days') ON CONFLICT DO NOTHING;

CREATE TEMP TABLE sn AS
SELECT s, n,
       md5('p' || s || '-' || n)::uuid AS pack_id,
       md5('m' || s || '-' || n)::uuid AS rp_id,
       now() - ((:N - n) * interval '300 seconds') AS created
FROM generate_series(1, :W) s, generate_series(0, :N - 1) n;

INSERT INTO packs(id, s3_prefix, chunk_count, object_count, max_objects, chunks_per_object, packed_bytes, kek_version,
                  key_wrapped, gc_state, committed_at, created_at, unreferenced_at, unreferenced_seen_at, deleted_at)
SELECT pack_id, 'packs/n1/' || pack_id, 1080, 136, 10240, 8, 140000000, 1, '\x00',
       CASE WHEN n < :N * 0.2 THEN 'deleted' ELSE 'live' END,
       created, created,
       CASE WHEN n < :N - 30 THEN created + interval '9000 seconds' END,
       CASE WHEN n < :N - 30 THEN created + interval '9000 seconds' + interval '1 hour' END,
       CASE WHEN n < :N * 0.2 THEN created + interval '15 days' END
FROM sn;

INSERT INTO allocated_manifests(id, s3_key, max_slots, kek_version, key_wrapped, gc_state, committed_at, created_at,
                                unreferenced_at, deleted_at)
SELECT rp_id, 'manifests/' || rp_id, 81920, 1, '\x00',
       CASE WHEN n < :N * 0.2 THEN 'deleted' ELSE 'live' END,
       created, created,
       CASE WHEN n < :N - 1 THEN created + interval '300 seconds' END,
       CASE WHEN n < :N * 0.2 THEN created + interval '15 days' END
FROM sn;

INSERT INTO restore_points(id, sandbox_id, base_version, disk_bytes, generation, manifest_s3_key, manifest_sha256,
                           manifest_size_bytes, manifest_kek_version, manifest_key_wrapped, referenced_pack_ids, captured_at)
SELECT rp_id, md5('s' || s)::uuid, 'b1', 85899345920, n, 'manifests/' || rp_id, '', 0, 1, '\x00',
       ARRAY(SELECT md5('p' || s || '-' || k)::uuid FROM generate_series(greatest(0, n - 29), n) k), created
FROM sn WHERE n >= :N * 0.2;

-- Heavy Sandboxes on their latest restore point, 4,800 others without one, 1,000 Deleted.
INSERT INTO sandboxes(id, organization_id, name, size_name, vcpus, ram_mib, disk_gib, base_version, kernel_version,
                      state, restore_point_id)
SELECT md5('s' || s)::uuid, '00000000-0000-0000-0000-000000000001', 's' || s, 'small', 1, 1024, 80, 'b1', 'k1',
       'Running', md5('m' || s || '-' || (:N - 1))::uuid
FROM generate_series(1, :W) s;
INSERT INTO sandboxes(id, organization_id, name, size_name, vcpus, ram_mib, disk_gib, base_version, kernel_version, state)
SELECT gen_random_uuid(), '00000000-0000-0000-0000-000000000001', 'x' || i, 'small', 1, 1024, 80, 'b1', 'k1',
       CASE WHEN i <= 1000 THEN 'Deleted' ELSE 'Stopped' END
FROM generate_series(1, 5800) i;

-- 20,000 Completed Snapshots on recent restore points (n >= 0.6N), 5,000 Deleted ones.
INSERT INTO snapshots(id, organization_id, base_version, disk_bytes, restore_point_id, state)
SELECT gen_random_uuid(), '00000000-0000-0000-0000-000000000001', 'b1', 0,
       md5('m' || (1 + (i % :W)) || '-' || (:N * 0.6 + (i * 7919) % (:N * 0.4 - 1))::int)::uuid,
       CASE WHEN i <= 20000 THEN 'Completed' ELSE 'Deleted' END
FROM generate_series(1, 25000) i;

-- References: each heavy Sandbox holds its latest 30 packs; each Completed Snapshot its 30.
INSERT INTO pack_references(pack_id, owner_kind, owner_id)
SELECT pack_id, 'sandbox', md5('s' || s)::uuid FROM sn WHERE n >= :N - 30;
INSERT INTO pack_references(pack_id, owner_kind, owner_id)
SELECT DISTINCT unnest(rp.referenced_pack_ids), 'snapshot', sn.id
FROM snapshots sn JOIN restore_points rp ON rp.id = sn.restore_point_id WHERE sn.state = 'Completed'
ON CONFLICT DO NOTHING;
UPDATE packs p SET unreferenced_at = NULL, unreferenced_seen_at = NULL
WHERE EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id);
UPDATE allocated_manifests am SET unreferenced_at = NULL
WHERE EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = am.id AND sn.state = 'Completed');

-- Open allocations of the saves under way, abandoned ones retired a day ago.
INSERT INTO packs(id, s3_prefix, chunk_count, object_count, max_objects, chunks_per_object, packed_bytes, kek_version, key_wrapped, created_at, retired_at)
SELECT gen_random_uuid(), 'packs/n1/x' || i, 0, 0, 10240, 8, 0, 1, '\x00', now() - interval '1 day',
       CASE WHEN i <= 2000 THEN now() - interval '1 day' END
FROM generate_series(1, 2200) i;
INSERT INTO allocated_manifests(id, s3_key, max_slots, kek_version, key_wrapped, created_at, retired_at)
SELECT gen_random_uuid(), 'manifests/x' || i, 81920, 1, '\x00', now() - interval '1 day',
       CASE WHEN i <= 2000 THEN now() - interval '1 day' END
FROM generate_series(1, 2200) i;

SET session_replication_role = origin;
VACUUM ANALYZE;
SELECT relname, n_live_tup, pg_size_pretty(pg_total_relation_size(relid)) FROM pg_stat_user_tables
WHERE relname IN ('packs', 'allocated_manifests', 'restore_points', 'pack_references', 'sandboxes', 'snapshots') ORDER BY 1;
