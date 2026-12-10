-- Run after fill.sql: the populations review round 1 found missing.
SET session_replication_role = replica;
\set W 200
\set N 5000
ALTER TABLE packs ADD COLUMN IF NOT EXISTS gc_attempts INT NOT NULL DEFAULT 0;
ALTER TABLE packs ADD COLUMN IF NOT EXISTS gc_next_attempt_at TIMESTAMPTZ;
ALTER TABLE allocated_manifests ADD COLUMN IF NOT EXISTS gc_attempts INT NOT NULL DEFAULT 0;
ALTER TABLE allocated_manifests ADD COLUMN IF NOT EXISTS gc_next_attempt_at TIMESTAMPTZ;

-- Pinned history: 5,000 Deleted Snapshots on restore points (n 500..524) whose manifests and packs
-- GC deleted; their restore point rows stay, and so do those manifest and pack rows.
INSERT INTO restore_points(id, sandbox_id, base_version, disk_bytes, generation, manifest_s3_key, manifest_sha256,
                           manifest_size_bytes, manifest_kek_version, manifest_key_wrapped, referenced_pack_ids, captured_at)
SELECT md5('m' || s || '-' || n)::uuid, md5('s' || s)::uuid, 'b1', 0, n, 'manifests/x', '', 0, 1, '\x00',
       ARRAY(SELECT md5('p' || s || '-' || k)::uuid FROM generate_series(greatest(0, n - 29), n) k), now() - interval '16 days'
FROM generate_series(1, :W) s, generate_series(500, 524) n;
UPDATE snapshots sn SET restore_point_id = md5('m' || (1 + x.i % :W) || '-' || (500 + (x.i / :W) % 25))::uuid
FROM (SELECT id, row_number() OVER (ORDER BY id) AS i FROM snapshots WHERE state = 'Deleted') x
WHERE sn.id = x.id;
-- Prunable: restore points n 900..999 (20,000) whose manifests are deleted and nothing names.
INSERT INTO restore_points(id, sandbox_id, base_version, disk_bytes, generation, manifest_s3_key, manifest_sha256,
                           manifest_size_bytes, manifest_kek_version, manifest_key_wrapped, referenced_pack_ids, captured_at)
SELECT md5('m' || s || '-' || n)::uuid, md5('s' || s)::uuid, 'b1', 0, n, 'manifests/x', '', 0, 1, '\x00',
       ARRAY(SELECT md5('p' || s || '-' || k)::uuid FROM generate_series(greatest(0, n - 29), n) k), now() - interval '14 days'
FROM generate_series(1, :W) s, generate_series(900, 999) n;

-- Stamping: the last hour's newly unreferenced packs (2,400) and manifests (2,400) not yet stamped.
UPDATE packs SET unreferenced_seen_at = NULL
WHERE id IN (SELECT md5('p' || s || '-' || n)::uuid FROM generate_series(1, :W) s, generate_series(:N - 42, :N - 31) n);
UPDATE allocated_manifests SET unreferenced_at = NULL
WHERE id IN (SELECT md5('m' || s || '-' || n)::uuid FROM generate_series(1, :W) s, generate_series(:N - 13, :N - 2) n);

-- Retries: 20,000 committed packs and manifests in `deleting` (n 1000..1099), a third claimed and
-- not tried (due now), a third failed and due, a third failed and waiting; 1,000 abandoned of each.
UPDATE packs SET gc_state = 'deleting', gc_attempts = (n % 3), gc_next_attempt_at = now() + ((n % 3) - 1) * interval '30 minutes'
FROM (SELECT md5('p' || s || '-' || n)::uuid AS id, n FROM generate_series(1, :W) s, generate_series(1000, 1099) n) d
WHERE packs.id = d.id;
UPDATE allocated_manifests SET gc_state = 'deleting', gc_attempts = (n % 3), gc_next_attempt_at = now() + ((n % 3) - 1) * interval '30 minutes'
FROM (SELECT md5('m' || s || '-' || n)::uuid AS id, n FROM generate_series(1, :W) s, generate_series(1000, 1099) n) d
WHERE allocated_manifests.id = d.id;
UPDATE packs SET gc_state = 'deleting', gc_next_attempt_at = now() - interval '1 minute'
WHERE id IN (SELECT id FROM packs WHERE committed_at IS NULL AND retired_at IS NOT NULL LIMIT 1000);
UPDATE allocated_manifests SET gc_state = 'deleting', gc_next_attempt_at = now() - interval '1 minute'
WHERE id IN (SELECT id FROM allocated_manifests WHERE committed_at IS NULL AND retired_at IS NOT NULL LIMIT 1000);

SET session_replication_role = origin;
VACUUM ANALYZE;
SELECT 'packs' AS t, gc_state, (committed_at IS NULL) AS uncommitted, count(*) FROM packs GROUP BY 1, 2, 3
UNION ALL SELECT 'manifests', gc_state, (committed_at IS NULL), count(*) FROM allocated_manifests GROUP BY 1, 2, 3
UNION ALL SELECT 'restore_points', '', false, count(*) FROM restore_points
ORDER BY 1, 2, 3;
