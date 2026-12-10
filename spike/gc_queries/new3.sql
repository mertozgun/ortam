-- Round 3: the statements revision 3 adds or changes, on fill.sql + extra.sql + the lines below,
-- schema from the edited migrations/0001_init.sql. Each in a rolled-back transaction.
SET session_replication_role = replica;
-- 6,000 quarantined disks (a restore of a large cluster), half naming a restore point, half a
-- promoted one, a third discarded.
INSERT INTO quarantined_disks(id, sandbox_id, node_id, lv_name, restore_epoch, restore_point_id, promoted_restore_point_id, status)
SELECT gen_random_uuid(), gen_random_uuid(), 'n1', 'lv' || i, 1,
       CASE WHEN i % 2 = 0 THEN md5('m' || (1 + i % 200) || '-' || (1000 + i % 4000))::uuid END,
       CASE WHEN i % 2 = 1 THEN md5('m' || (1 + i % 200) || '-' || (1000 + i % 4000))::uuid END,
       CASE WHEN i % 3 = 0 THEN 'discarded' ELSE 'quarantined' END
FROM generate_series(1, 6000) i;
-- A third of the committed rows in `deleting` claimed and not tried yet.
UPDATE packs SET gc_next_attempt_at = '-infinity', gc_attempts = 0 WHERE gc_state = 'deleting' AND gc_attempts = 0;
UPDATE allocated_manifests SET gc_next_attempt_at = '-infinity', gc_attempts = 0 WHERE gc_state = 'deleting' AND gc_attempts = 0;
SET session_replication_role = origin;
VACUUM ANALYZE;
SELECT 'packs untried', count(*) FROM packs WHERE gc_next_attempt_at = '-infinity'
UNION ALL SELECT 'packs retries due', count(*) FROM packs WHERE gc_state = 'deleting' AND gc_next_attempt_at > '-infinity' AND gc_next_attempt_at <= now()
UNION ALL SELECT 'manifests untried', count(*) FROM allocated_manifests WHERE gc_next_attempt_at = '-infinity'
UNION ALL SELECT 'quarantined', count(*) FROM quarantined_disks;
\timing on

\echo == untried and retries, committed
BEGIN;
EXPLAIN (ANALYZE, SUMMARY) SELECT id, s3_prefix, object_count FROM packs
 WHERE gc_state = 'deleting' AND committed_at IS NOT NULL AND gc_next_attempt_at > '-infinity' AND gc_next_attempt_at <= now()
 ORDER BY gc_next_attempt_at ASC, id ASC LIMIT 64 FOR UPDATE SKIP LOCKED;
EXPLAIN (ANALYZE, SUMMARY) SELECT id, s3_prefix, object_count FROM packs
 WHERE gc_state = 'deleting' AND committed_at IS NOT NULL AND gc_next_attempt_at = '-infinity'
 ORDER BY id ASC LIMIT 192 FOR UPDATE SKIP LOCKED;
EXPLAIN (ANALYZE, SUMMARY) SELECT id, s3_key FROM allocated_manifests
 WHERE gc_state = 'deleting' AND committed_at IS NOT NULL AND gc_next_attempt_at > '-infinity' AND gc_next_attempt_at <= now()
 ORDER BY gc_next_attempt_at ASC, id ASC LIMIT 250 FOR UPDATE SKIP LOCKED;
EXPLAIN (ANALYZE, SUMMARY) SELECT id, s3_key FROM allocated_manifests
 WHERE gc_state = 'deleting' AND committed_at IS NOT NULL AND gc_next_attempt_at = '-infinity'
 ORDER BY id ASC LIMIT 750 FOR UPDATE SKIP LOCKED;
ROLLBACK;

\echo == re-reference with rows to clear: 2,000 manifests Sandboxes or Snapshots name, stamped
BEGIN;
UPDATE allocated_manifests SET unreferenced_at = now()
WHERE id IN (SELECT restore_point_id FROM snapshots WHERE state = 'Completed' LIMIT 2000);
EXPLAIN (ANALYZE, SUMMARY) WITH s AS (SELECT am.id FROM allocated_manifests am WHERE am.gc_state = 'live' AND am.unreferenced_at IS NOT NULL
 AND am.id IN (SELECT s.restore_point_id FROM sandboxes s WHERE s.state <> 'Deleted'
               UNION SELECT sn.restore_point_id FROM snapshots sn WHERE sn.state = 'Completed')
 ORDER BY am.id FOR UPDATE SKIP LOCKED)
UPDATE allocated_manifests SET unreferenced_at = NULL WHERE id IN (SELECT id FROM s);
ROLLBACK;

\echo == pruning steps: candidates then delete by id; chunk 1 from the start, chunk 2 after it
BEGIN;
CREATE TEMP TABLE c1 AS SELECT am.deleted_at, am.id FROM allocated_manifests am
 WHERE am.gc_state = 'deleted' AND (am.deleted_at, am.id) > ('-infinity'::timestamptz, '00000000-0000-0000-0000-000000000000'::uuid)
   AND am.deleted_at <= now() - (0 * interval '1 second')
 ORDER BY am.deleted_at ASC, am.id ASC LIMIT 5000;
EXPLAIN (ANALYZE, SUMMARY) SELECT am.deleted_at, am.id FROM allocated_manifests am
 WHERE am.gc_state = 'deleted' AND (am.deleted_at, am.id) > ('-infinity'::timestamptz, '00000000-0000-0000-0000-000000000000'::uuid)
   AND am.deleted_at <= now() - (0 * interval '1 second')
 ORDER BY am.deleted_at ASC, am.id ASC LIMIT 5000;
EXPLAIN (ANALYZE, SUMMARY) DELETE FROM restore_points rp WHERE rp.id = ANY(ARRAY(SELECT id FROM c1))
   AND NOT EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = rp.id)
   AND NOT EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = rp.id)
   AND NOT EXISTS (SELECT 1 FROM quarantined_disks q WHERE q.restore_point_id = rp.id)
   AND NOT EXISTS (SELECT 1 FROM quarantined_disks q WHERE q.promoted_restore_point_id = rp.id);
CREATE TEMP TABLE c2 AS SELECT am.deleted_at, am.id FROM allocated_manifests am
 WHERE am.gc_state = 'deleted' AND (am.deleted_at, am.id) > (SELECT deleted_at, id FROM c1 ORDER BY deleted_at DESC, id DESC LIMIT 1)
   AND am.deleted_at <= now() - (0 * interval '1 second')
 ORDER BY am.deleted_at ASC, am.id ASC LIMIT 5000;
EXPLAIN (ANALYZE, SUMMARY) DELETE FROM restore_points rp WHERE rp.id = ANY(ARRAY(SELECT id FROM c2))
   AND NOT EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = rp.id)
   AND NOT EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = rp.id)
   AND NOT EXISTS (SELECT 1 FROM quarantined_disks q WHERE q.restore_point_id = rp.id)
   AND NOT EXISTS (SELECT 1 FROM quarantined_disks q WHERE q.promoted_restore_point_id = rp.id);
SELECT 'restore points left', count(*) FROM restore_points;
ROLLBACK;

BEGIN;
CREATE TEMP TABLE p1 AS SELECT p.deleted_at, p.id FROM packs p
 WHERE p.gc_state = 'deleted' AND (p.deleted_at, p.id) > ('-infinity'::timestamptz, '00000000-0000-0000-0000-000000000000'::uuid)
   AND p.deleted_at <= now() - (3660 * interval '1 second')
 ORDER BY p.deleted_at ASC, p.id ASC LIMIT 5000;
EXPLAIN (ANALYZE, SUMMARY) SELECT p.deleted_at, p.id FROM packs p
 WHERE p.gc_state = 'deleted' AND (p.deleted_at, p.id) > ('-infinity'::timestamptz, '00000000-0000-0000-0000-000000000000'::uuid)
   AND p.deleted_at <= now() - (3660 * interval '1 second')
 ORDER BY p.deleted_at ASC, p.id ASC LIMIT 5000;
EXPLAIN (ANALYZE, SUMMARY) DELETE FROM packs p WHERE p.id = ANY(ARRAY(SELECT id FROM p1))
   AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id)
   AND NOT EXISTS (SELECT 1 FROM restore_points rp WHERE rp.referenced_pack_ids @> ARRAY[p.id]);
CREATE TEMP TABLE m1 AS SELECT am.deleted_at, am.id FROM allocated_manifests am
 WHERE am.gc_state = 'deleted' AND (am.deleted_at, am.id) > ('-infinity'::timestamptz, '00000000-0000-0000-0000-000000000000'::uuid)
   AND am.deleted_at <= now() - (3660 * interval '1 second')
 ORDER BY am.deleted_at ASC, am.id ASC LIMIT 5000;
EXPLAIN (ANALYZE, SUMMARY) DELETE FROM allocated_manifests am WHERE am.id = ANY(ARRAY(SELECT id FROM m1))
   AND NOT EXISTS (SELECT 1 FROM restore_points rp WHERE rp.id = am.id);
ROLLBACK;
