//! How full the Sandbox bucket is, as far as Control's database knows what it stored, against
//! the provider's limits per bucket (`--bucket-max-bytes`, `--bucket-max-objects`). A bucket at
//! its limit refuses new objects: saves fail and are retried, nothing committed is lost, garbage
//! collection and restores go on (docs/operations/capacity.md). This only warns before that.
//!
//! Counted: every committed pack that is not deleted yet (its objects and bytes, as Control
//! checked them before the commit), every committed manifest not deleted yet (one object, its
//! bytes), and every base image and kernel archive not removed (one object each). Not counted
//! (`NOT_COUNTED`): what the database does not know the size of.

use serde_json::json;
use sqlx::PgPool;
use std::time::{Duration, Instant};

/// From this share of a limit on, the bucket is `warning`, and from `CRITICAL_PCT` on `critical`.
pub const WARNING_PCT: u64 = 80;
pub const CRITICAL_PCT: u64 = 90;

/// What the counts leave out, in the words `ortam-control check` uses.
pub const NOT_COUNTED: &str = "not counted: the objects of uploads not committed (in flight, or failed and waiting for \
     garbage collection), the bytes of base image and kernel archives, and objects the database does not know \
     (another program's, or left by a database restore)";

/// Hetzner Object Storage's limits per bucket, the defaults: of the stores Ortam is qualified on
/// the only one with limits, and the one its install guide uses.
pub const HETZNER_MAX_BYTES: u64 = 100_000_000_000_000;
pub const HETZNER_MAX_OBJECTS: u64 = 50_000_000;

/// Cluster status counts again once its last count is this old: a count reads every pack and
/// manifest row.
pub const RECOUNT_AFTER: Duration = Duration::from_secs(60);

/// The bucket's limits; 0: none.
#[derive(Clone, Copy, Debug)]
pub struct BucketLimits {
    pub max_bytes: u64,
    pub max_objects: u64,
}

/// What the database says is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stored {
    pub objects: i64,
    pub bytes: i64,
}

/// How close the bucket is to its limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum BucketLevel {
    /// Below 80% of every limit, or no limit set.
    Ok,
    /// At 80% of a limit or more.
    Warning,
    /// At 90% of a limit or more.
    Critical,
}

pub async fn stored(db: &PgPool) -> Result<Stored, sqlx::Error> {
    let (objects, bytes) = sqlx::query_as(
        "WITH packs_kept AS (
             SELECT COALESCE(sum(object_count), 0)::bigint AS objects, COALESCE(sum(packed_bytes), 0)::bigint AS bytes
             FROM packs WHERE committed_at IS NOT NULL AND gc_state <> 'deleted'),
         manifests_kept AS (
             SELECT count(*) AS objects, COALESCE(sum(rp.manifest_size_bytes), 0)::bigint AS bytes
             FROM allocated_manifests am JOIN restore_points rp ON rp.id = am.id
             WHERE am.committed_at IS NOT NULL AND am.gc_state <> 'deleted')
         SELECT p.objects + m.objects + (SELECT count(*) FROM bases WHERE NOT archive_removed), p.bytes + m.bytes
         FROM packs_kept p, manifests_kept m",
    )
    .fetch_one(db)
    .await?;
    Ok(Stored { objects, bytes })
}

/// The last count, for cluster status: at most `RECOUNT_AFTER` old.
#[derive(Default)]
pub struct LastCount(tokio::sync::Mutex<Option<(Instant, Stored)>>);

impl LastCount {
    pub async fn recent(&self, db: &PgPool) -> Result<Stored, sqlx::Error> {
        // Held while counting: callers at the same moment wait for the one count.
        let mut last = self.0.lock().await;
        if let Some((at, counted)) = *last
            && at.elapsed() < RECOUNT_AFTER
        {
            return Ok(counted);
        }
        let counted = stored(db).await?;
        *last = Some((Instant::now(), counted));
        Ok(counted)
    }
}

/// `used` of `limit` in percent, cut to a tenth as the levels count (79.96% is 79.9%, not 80%);
/// `None` without a limit.
fn used_pct(used: i64, limit: u64) -> Option<f64> {
    (limit > 0).then(|| (used.max(0) as u128 * 1000 / limit as u128) as f64 / 10.0)
}

/// At or above `pct` percent of `limit`, counted exactly.
fn at_least(used: i64, limit: u64, pct: u64) -> bool {
    limit > 0 && used.max(0) as u128 * 100 >= limit as u128 * pct as u128
}

pub fn level(stored: &Stored, limits: BucketLimits) -> BucketLevel {
    let reached = |pct| at_least(stored.objects, limits.max_objects, pct) || at_least(stored.bytes, limits.max_bytes, pct);
    if reached(CRITICAL_PCT) {
        BucketLevel::Critical
    } else if reached(WARNING_PCT) {
        BucketLevel::Warning
    } else {
        BucketLevel::Ok
    }
}

/// The `bucket` part of cluster status.
pub fn status_json(stored: &Stored, limits: BucketLimits) -> serde_json::Value {
    let limit = |l: u64| (l > 0).then_some(l);
    json!({
        "stored_objects": stored.objects,
        "stored_bytes": stored.bytes,
        "max_objects": limit(limits.max_objects),
        "max_bytes": limit(limits.max_bytes),
        "objects_used_pct": used_pct(stored.objects, limits.max_objects),
        "bytes_used_pct": used_pct(stored.bytes, limits.max_bytes),
        "level": level(stored, limits),
    })
}

/// One line for a person: both figures against their limits, and what they leave out.
pub fn describe(stored: &Stored, limits: BucketLimits) -> String {
    let of = |used: i64, limit: u64, unit: &str| match used_pct(used, limit) {
        Some(pct) => format!("{used} {unit} of {limit} ({pct}%)"),
        None => format!("{used} {unit} (no limit set)"),
    };
    format!("{}, {}; {NOT_COUNTED}", of(stored.objects, limits.max_objects, "objects"), of(stored.bytes, limits.max_bytes, "bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: BucketLimits = BucketLimits { max_bytes: 1000, max_objects: 100 };

    fn at(objects: i64, bytes: i64) -> BucketLevel {
        level(&Stored { objects, bytes }, LIMITS)
    }

    #[test]
    fn the_level_is_the_fuller_limits() {
        assert_eq!(at(0, 0), BucketLevel::Ok);
        assert_eq!(at(79, 799), BucketLevel::Ok);
        assert_eq!(at(80, 0), BucketLevel::Warning);
        assert_eq!(at(0, 800), BucketLevel::Warning);
        assert_eq!(at(89, 899), BucketLevel::Warning);
        assert_eq!(at(90, 0), BucketLevel::Critical);
        assert_eq!(at(0, 900), BucketLevel::Critical);
        assert_eq!(at(150, 5000), BucketLevel::Critical);
    }

    #[test]
    fn no_limit_is_no_level() {
        let none = BucketLimits { max_bytes: 0, max_objects: 0 };
        let full = Stored { objects: i64::MAX, bytes: i64::MAX };
        assert_eq!(level(&full, none), BucketLevel::Ok);
        let status = status_json(&full, none);
        assert!(status["max_bytes"].is_null() && status["bytes_used_pct"].is_null(), "{status}");
        assert!(describe(&full, none).contains("bytes (no limit set)"));
        // One limit set: that one alone decides.
        let objects_only = BucketLimits { max_bytes: 0, max_objects: 100 };
        assert_eq!(level(&Stored { objects: 85, bytes: i64::MAX }, objects_only), BucketLevel::Warning);
    }

    #[test]
    fn the_shares_are_cut_to_a_tenth_of_a_percent() {
        let short_of_warning = Stored { objects: 7996, bytes: 0 };
        let tenth = BucketLimits { max_bytes: 0, max_objects: 10_000 };
        assert_eq!((status_json(&short_of_warning, tenth)["objects_used_pct"].clone(), level(&short_of_warning, tenth)), (79.9.into(), BucketLevel::Ok));
        let status = status_json(&Stored { objects: 1, bytes: 333 }, LIMITS);
        assert_eq!(status["objects_used_pct"], 1.0);
        assert_eq!(status["bytes_used_pct"], 33.3);
        assert_eq!(status["level"], "ok");
        assert_eq!(describe(&Stored { objects: 1, bytes: 333 }, LIMITS).split(';').next().unwrap(), "1 objects of 100 (1%), 333 bytes of 1000 (33.3%)");
        // Hetzner's limits are exact at their own size.
        let hetzner = BucketLimits { max_bytes: HETZNER_MAX_BYTES, max_objects: HETZNER_MAX_OBJECTS };
        assert_eq!(level(&Stored { objects: 40_000_000, bytes: 0 }, hetzner), BucketLevel::Warning);
        assert_eq!(level(&Stored { objects: 39_999_999, bytes: 79_999_999_999_999 }, hetzner), BucketLevel::Ok);
    }
}
