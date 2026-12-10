-- The fresh claims of take_packs and take_manifests with their UPDATEs to `deleting`, each class's
-- as one statement: 192 committed packs, 192 abandoned packs, 750 committed manifests, 750 abandoned
-- manifests (the fresh share when retries take their quarter), then COMMIT. The retry and not-tried
-- selections are timed in new3.sql; full claims of 256 packs and 1,000 manifests were not timed.
\set before '(now() - interval ''7 days'')'
\set ttl 3660
\timing on
BEGIN;
SELECT pg_advisory_xact_lock_shared(1);
EXPLAIN (ANALYZE, SUMMARY) WITH c AS (
  SELECT p.id FROM packs p
   WHERE p.gc_state = 'live' AND p.deleted_at IS NULL AND p.committed_at IS NOT NULL AND p.unreferenced_at IS NOT NULL
     AND p.unreferenced_seen_at < :before
     AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id)
     AND NOT EXISTS (SELECT 1 FROM restore_points rp WHERE rp.referenced_pack_ids @> ARRAY[p.id]
          AND (EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = rp.id AND s.state <> 'Deleted')
               OR EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = rp.id AND sn.state = 'Completed')))
   ORDER BY p.unreferenced_seen_at ASC, p.id ASC LIMIT 192 FOR UPDATE SKIP LOCKED)
UPDATE packs p SET gc_state = 'deleting', gc_next_attempt_at = '-infinity'
 WHERE p.id IN (SELECT id FROM c) AND p.gc_state = 'live'
   AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id);
EXPLAIN (ANALYZE, SUMMARY) WITH c AS (
  SELECT p.id FROM packs p
   WHERE p.gc_state = 'live' AND p.deleted_at IS NULL AND p.committed_at IS NULL AND p.retired_at IS NOT NULL
     AND p.retired_at <= now() - (:ttl * interval '1 second')
     AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id)
     AND NOT EXISTS (SELECT 1 FROM cluster_state cs WHERE p.retired_at <= cs.restored_at AND cs.restored_at >= :before)
   ORDER BY p.retired_at ASC, p.id ASC LIMIT 192 FOR UPDATE SKIP LOCKED)
UPDATE packs p SET gc_state = 'deleting', gc_next_attempt_at = '-infinity'
 WHERE p.id IN (SELECT id FROM c) AND p.gc_state = 'live'
   AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id);
EXPLAIN (ANALYZE, SUMMARY) WITH c AS (
  SELECT am.id FROM allocated_manifests am
   WHERE am.gc_state = 'live' AND am.deleted_at IS NULL AND am.committed_at IS NOT NULL AND am.unreferenced_at IS NOT NULL
     AND am.unreferenced_at < :before
     AND NOT EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = am.id AND s.state <> 'Deleted')
     AND NOT EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = am.id AND sn.state = 'Completed')
     AND NOT EXISTS (SELECT 1 FROM allocated_manifests op WHERE op.builds_on_manifest_id = am.id AND op.committed_at IS NULL AND op.retired_at IS NULL)
     AND NOT EXISTS (SELECT 1 FROM activations a JOIN sandboxes s ON s.id = a.sandbox_id WHERE s.restore_point_id = am.id
                     AND a.phase IN ('Starting', 'Stopping', 'Promoting') AND a.ended_at IS NULL)
   ORDER BY am.unreferenced_at ASC, am.id ASC LIMIT 750 FOR UPDATE SKIP LOCKED)
UPDATE allocated_manifests SET gc_state = 'deleting', gc_next_attempt_at = '-infinity'
 WHERE id IN (SELECT id FROM c) AND gc_state = 'live';
EXPLAIN (ANALYZE, SUMMARY) WITH c AS (
  SELECT am.id FROM allocated_manifests am
   WHERE am.gc_state = 'live' AND am.deleted_at IS NULL AND am.committed_at IS NULL AND am.retired_at IS NOT NULL
     AND am.retired_at <= now() - (:ttl * interval '1 second')
     AND NOT EXISTS (SELECT 1 FROM cluster_state cs WHERE am.retired_at <= cs.restored_at AND cs.restored_at >= :before)
   ORDER BY am.retired_at ASC, am.id ASC LIMIT 750 FOR UPDATE SKIP LOCKED)
UPDATE allocated_manifests SET gc_state = 'deleting', gc_next_attempt_at = '-infinity'
 WHERE id IN (SELECT id FROM c) AND gc_state = 'live';
COMMIT;
