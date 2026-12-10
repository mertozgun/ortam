-- Round 2: the GC statements as the code runs them (snapshots_gc.rs), on fill.sql + extra.sql, schema
-- from the edited migrations/0001_init.sql. Each in a rolled-back transaction; statement_timeout 120 s.
\set before '(now() - interval ''7 days'')'
\set ttl 3660
\timing on

\echo == retries (due rows in deleting, by class)
BEGIN;
EXPLAIN (ANALYZE, SUMMARY) SELECT id, s3_prefix, object_count FROM packs
 WHERE gc_state = 'deleting' AND committed_at IS NOT NULL AND gc_next_attempt_at <= now()
 ORDER BY gc_next_attempt_at ASC, id ASC LIMIT 64 FOR UPDATE SKIP LOCKED;
EXPLAIN (ANALYZE, SUMMARY) SELECT id, s3_prefix, object_count FROM packs
 WHERE gc_state = 'deleting' AND committed_at IS NULL AND gc_next_attempt_at <= now()
 ORDER BY gc_next_attempt_at ASC, id ASC LIMIT 64 FOR UPDATE SKIP LOCKED;
EXPLAIN (ANALYZE, SUMMARY) SELECT id, s3_key FROM allocated_manifests
 WHERE gc_state = 'deleting' AND committed_at IS NOT NULL AND gc_next_attempt_at <= now()
 ORDER BY gc_next_attempt_at ASC, id ASC LIMIT 250 FOR UPDATE SKIP LOCKED;
EXPLAIN (ANALYZE, SUMMARY) SELECT id, s3_key FROM allocated_manifests
 WHERE gc_state = 'deleting' AND committed_at IS NULL AND gc_next_attempt_at <= now()
 ORDER BY gc_next_attempt_at ASC, id ASC LIMIT 250 FOR UPDATE SKIP LOCKED;
ROLLBACK;

\echo == claims
BEGIN;
EXPLAIN (ANALYZE, SUMMARY) SELECT p.id, p.s3_prefix, p.object_count FROM packs p
 WHERE p.gc_state = 'live' AND p.deleted_at IS NULL AND p.committed_at IS NOT NULL AND p.unreferenced_at IS NOT NULL
   AND p.unreferenced_seen_at < :before
   AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id)
   AND NOT EXISTS (SELECT 1 FROM restore_points rp WHERE rp.referenced_pack_ids @> ARRAY[p.id]
        AND (EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = rp.id AND s.state <> 'Deleted')
             OR EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = rp.id AND sn.state = 'Completed')))
 ORDER BY p.unreferenced_seen_at ASC, p.id ASC LIMIT 192 FOR UPDATE SKIP LOCKED;
EXPLAIN (ANALYZE, SUMMARY) SELECT p.id, p.s3_prefix, p.object_count FROM packs p
 WHERE p.gc_state = 'live' AND p.deleted_at IS NULL AND p.committed_at IS NULL AND p.retired_at IS NOT NULL
   AND p.retired_at <= now() - (:ttl * interval '1 second')
   AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id)
   AND NOT EXISTS (SELECT 1 FROM cluster_state cs WHERE p.retired_at <= cs.restored_at AND cs.restored_at >= :before)
 ORDER BY p.retired_at ASC, p.id ASC LIMIT 192 FOR UPDATE SKIP LOCKED;
EXPLAIN (ANALYZE, SUMMARY) SELECT am.id FROM allocated_manifests am
 WHERE am.gc_state = 'live' AND am.deleted_at IS NULL AND am.committed_at IS NOT NULL AND am.unreferenced_at IS NOT NULL
   AND am.unreferenced_at < :before
   AND NOT EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = am.id AND s.state <> 'Deleted')
   AND NOT EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = am.id AND sn.state = 'Completed')
   AND NOT EXISTS (SELECT 1 FROM allocated_manifests op WHERE op.builds_on_manifest_id = am.id AND op.committed_at IS NULL AND op.retired_at IS NULL)
   AND NOT EXISTS (SELECT 1 FROM activations a JOIN sandboxes s ON s.id = a.sandbox_id WHERE s.restore_point_id = am.id
                   AND a.phase IN ('Starting', 'Stopping', 'Promoting') AND a.ended_at IS NULL)
 ORDER BY am.unreferenced_at ASC, am.id ASC LIMIT 750 FOR UPDATE SKIP LOCKED;
EXPLAIN (ANALYZE, SUMMARY) SELECT am.id FROM allocated_manifests am
 WHERE am.gc_state = 'live' AND am.deleted_at IS NULL AND am.committed_at IS NULL AND am.retired_at IS NOT NULL
   AND am.retired_at <= now() - (:ttl * interval '1 second')
   AND NOT EXISTS (SELECT 1 FROM cluster_state cs WHERE am.retired_at <= cs.restored_at AND cs.restored_at >= :before)
 ORDER BY am.retired_at ASC, am.id ASC LIMIT 750 FOR UPDATE SKIP LOCKED;
ROLLBACK;

\echo == settle 256 failed and 256 done packs, 1000 of each manifests
BEGIN;
EXPLAIN (ANALYZE, SUMMARY) UPDATE packs SET gc_attempts = gc_attempts + 1,
   gc_next_attempt_at = now() + LEAST(3600, 60 * power(2, LEAST(gc_attempts, 6))) * interval '1 second'
 WHERE id = ANY(ARRAY(SELECT id FROM packs WHERE gc_state = 'deleting' LIMIT 256)) AND gc_state = 'deleting';
EXPLAIN (ANALYZE, SUMMARY) UPDATE packs SET gc_state = 'deleted', deleted_at = now()
 WHERE id = ANY(ARRAY(SELECT id FROM packs WHERE gc_state = 'deleting' OFFSET 256 LIMIT 256)) AND gc_state = 'deleting';
EXPLAIN (ANALYZE, SUMMARY) UPDATE allocated_manifests SET gc_state = 'deleted', deleted_at = now()
 WHERE id = ANY(ARRAY(SELECT id FROM allocated_manifests WHERE gc_state = 'deleting' LIMIT 1000)) AND gc_state = 'deleting';
ROLLBACK;

\echo == noting changes, a full pass: each select and its update (2,400 packs, 2,400 manifests to stamp)
BEGIN;
EXPLAIN (ANALYZE, SUMMARY) WITH s AS (SELECT p.id FROM packs p WHERE p.gc_state = 'live' AND p.deleted_at IS NULL AND p.committed_at IS NULL
   AND p.retired_at IS NULL AND p.created_at < now() - interval '2 hours'
   AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id) ORDER BY p.id FOR UPDATE SKIP LOCKED)
 UPDATE packs SET retired_at = COALESCE(retired_at, now()), unreferenced_at = COALESCE(unreferenced_at, now()) WHERE id IN (SELECT id FROM s);
EXPLAIN (ANALYZE, SUMMARY) WITH s AS (SELECT am.id FROM allocated_manifests am WHERE am.gc_state = 'live' AND am.deleted_at IS NULL
   AND am.committed_at IS NULL AND am.retired_at IS NULL
   AND (am.abandoned_at IS NOT NULL OR am.created_at < now() - interval '2 hours') ORDER BY am.id FOR UPDATE SKIP LOCKED)
 UPDATE allocated_manifests SET retired_at = COALESCE(retired_at, now()) WHERE id IN (SELECT id FROM s);
EXPLAIN (ANALYZE, SUMMARY) WITH s AS (SELECT am.id FROM allocated_manifests am WHERE am.gc_state = 'live' AND am.deleted_at IS NULL
   AND am.committed_at IS NOT NULL AND am.unreferenced_at IS NULL
   AND NOT EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = am.id AND s.state <> 'Deleted')
   AND NOT EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = am.id AND sn.state = 'Completed')
   ORDER BY am.id FOR UPDATE SKIP LOCKED)
 UPDATE allocated_manifests SET unreferenced_at = COALESCE(unreferenced_at, clock_timestamp()) WHERE id IN (SELECT id FROM s);
EXPLAIN (ANALYZE, SUMMARY) WITH s AS (SELECT p.id FROM packs p WHERE p.gc_state = 'live' AND p.deleted_at IS NULL
   AND p.committed_at IS NOT NULL AND p.unreferenced_at IS NOT NULL AND p.unreferenced_seen_at IS NULL ORDER BY p.id FOR UPDATE SKIP LOCKED)
 UPDATE packs SET unreferenced_seen_at = clock_timestamp() WHERE id IN (SELECT id FROM s);
\echo reref, as today
EXPLAIN (ANALYZE, SUMMARY) SELECT am.id FROM allocated_manifests am WHERE am.gc_state = 'live' AND am.unreferenced_at IS NOT NULL
 AND (EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = am.id AND s.state <> 'Deleted')
      OR EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = am.id AND sn.state = 'Completed'))
 ORDER BY am.id FOR UPDATE SKIP LOCKED;
\echo reref, rewritten
EXPLAIN (ANALYZE, SUMMARY) SELECT am.id FROM allocated_manifests am WHERE am.gc_state = 'live' AND am.unreferenced_at IS NOT NULL
 AND am.id IN (SELECT s.restore_point_id FROM sandboxes s WHERE s.state <> 'Deleted'
               UNION SELECT sn.restore_point_id FROM snapshots sn WHERE sn.state = 'Completed')
 ORDER BY am.id FOR UPDATE SKIP LOCKED;
EXPLAIN (ANALYZE, SUMMARY) SELECT count(*) FROM packs WHERE gc_state = 'live' AND deleted_at IS NULL;
ROLLBACK;

\echo == pruning: one chunk of 5,000 of each, then the same again (pinned rows ahead)
BEGIN;
EXPLAIN (ANALYZE, SUMMARY) DELETE FROM restore_points WHERE id IN (
 SELECT rp.id FROM restore_points rp JOIN allocated_manifests am ON am.id = rp.id AND am.gc_state = 'deleted'
 WHERE NOT EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = rp.id)
   AND NOT EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = rp.id)
   AND NOT EXISTS (SELECT 1 FROM quarantined_disks q WHERE q.restore_point_id = rp.id OR q.promoted_restore_point_id = rp.id)
 LIMIT 5000);
EXPLAIN (ANALYZE, SUMMARY) DELETE FROM packs WHERE id IN (
 SELECT p.id FROM packs p WHERE p.gc_state = 'deleted' AND p.deleted_at <= now() - (:ttl * interval '1 second')
   AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id)
   AND NOT EXISTS (SELECT 1 FROM restore_points rp WHERE rp.referenced_pack_ids @> ARRAY[p.id])
 LIMIT 5000);
EXPLAIN (ANALYZE, SUMMARY) DELETE FROM allocated_manifests WHERE id IN (
 SELECT am.id FROM allocated_manifests am WHERE am.gc_state = 'deleted' AND am.deleted_at <= now() - (:ttl * interval '1 second')
   AND NOT EXISTS (SELECT 1 FROM restore_points rp WHERE rp.id = am.id)
 LIMIT 5000);
EXPLAIN (ANALYZE, SUMMARY) DELETE FROM restore_points WHERE id IN (
 SELECT rp.id FROM restore_points rp JOIN allocated_manifests am ON am.id = rp.id AND am.gc_state = 'deleted'
 WHERE NOT EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = rp.id)
   AND NOT EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = rp.id)
   AND NOT EXISTS (SELECT 1 FROM quarantined_disks q WHERE q.restore_point_id = rp.id OR q.promoted_restore_point_id = rp.id)
 LIMIT 5000);
EXPLAIN (ANALYZE, SUMMARY) DELETE FROM packs WHERE id IN (
 SELECT p.id FROM packs p WHERE p.gc_state = 'deleted' AND p.deleted_at <= now() - (:ttl * interval '1 second')
   AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id)
   AND NOT EXISTS (SELECT 1 FROM restore_points rp WHERE rp.referenced_pack_ids @> ARRAY[p.id])
 LIMIT 5000);
EXPLAIN (ANALYZE, SUMMARY) DELETE FROM allocated_manifests WHERE id IN (
 SELECT am.id FROM allocated_manifests am WHERE am.gc_state = 'deleted' AND am.deleted_at <= now() - (:ttl * interval '1 second')
   AND NOT EXISTS (SELECT 1 FROM restore_points rp WHERE rp.id = am.id)
 LIMIT 5000);
ROLLBACK;
