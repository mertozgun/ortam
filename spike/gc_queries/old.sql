-- Today's GC queries (snapshots_gc.rs at 517f36c6), each EXPLAIN ANALYZEd inside a rolled-back transaction.
\set before '(now() - interval ''7 days'')'
\set ttl 3660
\echo stale_inflight
BEGIN;
EXPLAIN (ANALYZE, SUMMARY) SELECT DISTINCT pack_id FROM pack_references
 WHERE owner_kind IN ('snapshot_inflight', 'stop_inflight', 'promote_inflight') AND created_at < now() - interval '2 hours' ORDER BY pack_id;
ROLLBACK;
\echo retire_pack_ids
BEGIN;
EXPLAIN (ANALYZE, SUMMARY) SELECT p.id FROM packs p WHERE p.gc_state = 'live' AND p.deleted_at IS NULL AND p.committed_at IS NULL
 AND p.retired_at IS NULL AND p.created_at < now() - interval '2 hours'
 AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id) ORDER BY p.id FOR UPDATE SKIP LOCKED;
ROLLBACK;
\echo retire_manifest_ids
BEGIN;
EXPLAIN (ANALYZE, SUMMARY) SELECT am.id FROM allocated_manifests am WHERE am.gc_state = 'live' AND am.deleted_at IS NULL
 AND am.committed_at IS NULL AND am.retired_at IS NULL
 AND (am.abandoned_at IS NOT NULL OR am.created_at < now() - interval '2 hours') ORDER BY am.id FOR UPDATE SKIP LOCKED;
ROLLBACK;
\echo unref_manifest_ids
BEGIN;
EXPLAIN (ANALYZE, SUMMARY) SELECT am.id FROM allocated_manifests am WHERE am.gc_state = 'live' AND am.deleted_at IS NULL
 AND am.committed_at IS NOT NULL AND am.unreferenced_at IS NULL
 AND NOT EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = am.id AND s.state <> 'Deleted')
 AND NOT EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = am.id AND sn.state = 'Completed')
 ORDER BY am.id FOR UPDATE SKIP LOCKED;
ROLLBACK;
\echo seen_pack_ids
BEGIN;
EXPLAIN (ANALYZE, SUMMARY) SELECT p.id FROM packs p WHERE p.gc_state = 'live' AND p.deleted_at IS NULL
 AND p.committed_at IS NOT NULL AND p.unreferenced_at IS NOT NULL AND p.unreferenced_seen_at IS NULL
 ORDER BY p.id FOR UPDATE SKIP LOCKED;
ROLLBACK;
\echo reref_manifest_ids
BEGIN;
EXPLAIN (ANALYZE, SUMMARY) SELECT am.id FROM allocated_manifests am WHERE am.gc_state = 'live' AND am.unreferenced_at IS NOT NULL
 AND (EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = am.id AND s.state <> 'Deleted')
      OR EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = am.id AND sn.state = 'Completed'))
 ORDER BY am.id FOR UPDATE SKIP LOCKED;
ROLLBACK;
\echo claim_packs
BEGIN;
EXPLAIN (ANALYZE, SUMMARY) SELECT p.id FROM packs p WHERE p.gc_state = 'live' AND p.deleted_at IS NULL
 AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id)
 AND ((p.committed_at IS NOT NULL AND p.unreferenced_at IS NOT NULL AND p.unreferenced_seen_at < :before
       AND NOT EXISTS (SELECT 1 FROM restore_points rp WHERE p.id = ANY(rp.referenced_pack_ids)
            AND (EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = rp.id AND s.state <> 'Deleted')
                 OR EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = rp.id AND sn.state = 'Completed'))))
   OR (p.committed_at IS NULL AND p.retired_at IS NOT NULL AND p.retired_at <= now() - (:ttl * interval '1 second')
       AND NOT EXISTS (SELECT 1 FROM cluster_state cs WHERE p.retired_at <= cs.restored_at AND cs.restored_at >= :before)))
 ORDER BY p.id FOR UPDATE SKIP LOCKED;
ROLLBACK;
\echo claim_manifests
BEGIN;
EXPLAIN (ANALYZE, SUMMARY) SELECT am.id FROM allocated_manifests am WHERE am.gc_state = 'live' AND am.deleted_at IS NULL
 AND ((am.committed_at IS NULL AND am.retired_at IS NOT NULL AND am.retired_at <= now() - (:ttl * interval '1 second')
       AND NOT EXISTS (SELECT 1 FROM cluster_state cs WHERE am.retired_at <= cs.restored_at AND cs.restored_at >= :before))
   OR (am.committed_at IS NOT NULL AND am.unreferenced_at IS NOT NULL AND am.unreferenced_at < :before
       AND NOT EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = am.id AND s.state <> 'Deleted')
       AND NOT EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = am.id AND sn.state = 'Completed')
       AND NOT EXISTS (SELECT 1 FROM allocated_manifests op WHERE op.builds_on_manifest_id = am.id AND op.committed_at IS NULL AND op.retired_at IS NULL)
       AND NOT EXISTS (SELECT 1 FROM activations a JOIN sandboxes s ON s.id = a.sandbox_id WHERE s.restore_point_id = am.id
                       AND a.phase IN ('Starting', 'Stopping', 'Promoting') AND a.ended_at IS NULL)))
 ORDER BY am.id FOR UPDATE SKIP LOCKED;
ROLLBACK;
\echo prune_restore_points
BEGIN;
EXPLAIN (ANALYZE, SUMMARY) DELETE FROM restore_points rp
 WHERE EXISTS (SELECT 1 FROM allocated_manifests am WHERE am.id = rp.id AND am.gc_state = 'deleted')
   AND NOT EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = rp.id)
   AND NOT EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = rp.id)
   AND NOT EXISTS (SELECT 1 FROM quarantined_disks q WHERE q.restore_point_id = rp.id OR q.promoted_restore_point_id = rp.id);
ROLLBACK;
\echo prune_packs
BEGIN;
EXPLAIN (ANALYZE, SUMMARY) DELETE FROM packs p WHERE p.gc_state = 'deleted' AND p.deleted_at <= now() - (:ttl * interval '1 second')
   AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id)
   AND NOT EXISTS (SELECT 1 FROM restore_points rp WHERE p.id = ANY(rp.referenced_pack_ids));
ROLLBACK;
\echo prune_manifests
BEGIN;
EXPLAIN (ANALYZE, SUMMARY) DELETE FROM allocated_manifests am WHERE am.gc_state = 'deleted'
   AND am.deleted_at <= now() - (:ttl * interval '1 second') AND NOT EXISTS (SELECT 1 FROM restore_points rp WHERE rp.id = am.id);
ROLLBACK;
\echo count_live
BEGIN;
EXPLAIN (ANALYZE, SUMMARY) SELECT count(*) FROM packs WHERE gc_state = 'live' AND deleted_at IS NULL;
ROLLBACK;
