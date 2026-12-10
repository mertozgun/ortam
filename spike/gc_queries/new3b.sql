-- 5,000 restore points that pruning removes (n 900..999), with 6,000 quarantined disks present.
BEGIN;
CREATE TEMP TABLE c AS SELECT am.deleted_at, am.id FROM allocated_manifests am JOIN restore_points rp ON rp.id = am.id
 WHERE am.gc_state = 'deleted' AND rp.generation BETWEEN 900 AND 999 ORDER BY am.deleted_at, am.id LIMIT 5000;
\timing on
EXPLAIN (ANALYZE, SUMMARY) DELETE FROM restore_points rp WHERE rp.id = ANY(ARRAY(SELECT id FROM c))
   AND NOT EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = rp.id)
   AND NOT EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = rp.id)
   AND NOT EXISTS (SELECT 1 FROM quarantined_disks q WHERE q.restore_point_id = rp.id)
   AND NOT EXISTS (SELECT 1 FROM quarantined_disks q WHERE q.promoted_restore_point_id = rp.id);
ROLLBACK;
