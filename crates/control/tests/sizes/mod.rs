//! A Sandbox's compute size and disk are chosen separately and change while it is Stopped
//! (ADR 0027): what can change when, that a Start is admitted and sent with the values it read,
//! and what saves, Snapshots, clones and promoted disks have to do with the size of a disk.

use super::*;
use serde_json::{Value, json};

const GIB: i64 = 1 << 30;

impl TestCluster {
    async fn patch(&self, id: Uuid, body: Value) -> (u16, Value) {
        send(self.http.patch(self.url(&format!("/v1/sandboxes/{id}"))).json(&body)).await
    }

    async fn snapshot(&self, id: Uuid) -> (u16, Value) {
        send(self.http.post(self.url(&format!("/v1/sandboxes/{id}/snapshots")))).await
    }

    /// The bytes of the disk in the Sandbox's restore point.
    async fn saved_bytes(&self, id: Uuid) -> i64 {
        sqlx::query_scalar("SELECT rp.disk_bytes FROM sandboxes s JOIN restore_points rp ON rp.id = s.restore_point_id WHERE s.id = $1")
            .bind(id)
            .fetch_one(&self.db)
            .await
            .unwrap()
    }

    /// What the open activation reserves: vCPUs, memory, disk, and the disk of the run.
    async fn reserved(&self, id: Uuid) -> (i32, i64, i64, Option<i32>) {
        sqlx::query_as("SELECT reserved_vcpus, reserved_ram_mib, reserved_disk_mib, disk_gib FROM activations WHERE sandbox_id = $1 AND ended_at IS NULL")
            .bind(id)
            .fetch_one(&self.db)
            .await
            .unwrap()
    }

    /// The same Control with other disk limits, on a listener of its own.
    async fn with_disk_limits(&self, default_gib: i32, max_gib: i32) -> String {
        let st = ControlState { disk_limits: DiskLimits { default_gib, max_gib }, ..self.control.clone() };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(ortam_pki::serve(listener, None, PUBLIC_LIMITS, build_router(st)));
        url
    }
}

fn size_of(view: &Value) -> (String, i64, i64, i64) {
    let number = |field: &str| view[field].as_i64().unwrap_or_else(|| panic!("{field}: {view}"));
    (view["size"].as_str().unwrap().to_owned(), number("vcpus"), number("ram_mib"), number("disk_gib"))
}

fn size(name: &str, vcpus: i64, ram_mib: i64, disk_gib: i64) -> (String, i64, i64, i64) {
    (name.to_owned(), vcpus, ram_mib, disk_gib)
}

fn error_of(body: &Value) -> &str {
    body["error"].as_str().unwrap_or_else(|| panic!("no error: {body}"))
}

#[tokio::test]
async fn a_stopped_sandbox_changes_size_and_disk_and_its_next_start_has_them() {
    let c = TestCluster::start(0, 0).await;
    // Every answer says what the Sandbox has.
    let (status, made) = c.create_sandbox(json!({"name": "s", "size": "small"})).await;
    assert_eq!((status, size_of(&made)), (201, size("small", 2, 2048, 20)), "{made}");
    let id = json_uuid(&made["id"]);
    let list = || async { send(c.http.get(c.url("/v1/sandboxes?name=s"))).await.1["sandboxes"][0].clone() };
    assert_eq!(size_of(&list().await), size("small", 2, 2048, 20));
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    assert_eq!(c.reserved(id).await, (2, ortam_proto::sizing::vm_memory_max_mib(2048) as i64, 20 * 1024, Some(20)));
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    assert_eq!(c.saved_bytes(id).await, 20 * GIB);
    c.report_disks("node-1", vec![], vec![]).await;
    let before = c.get_sandbox(id).await;
    assert_eq!(before["next_start"], "warm");

    let (status, changed) = c.patch(id, json!({"size": "large", "disk_gib": 40})).await;
    assert_eq!((status, size_of(&changed)), (200, size("large", 4, 8192, 40)), "{changed}");
    // Nothing but the size and the disk: no run, no generation, no reservation, and the saved
    // disk on its server still is what the next Start boots from.
    let mut after = c.get_sandbox(id).await;
    assert_eq!(size_of(&after), size("large", 4, 8192, 40));
    assert_eq!(size_of(&list().await), size("large", 4, 8192, 40));
    for (field, age) in [("size", None), ("vcpus", None), ("ram_mib", None), ("disk_gib", None), ("restore_point", Some("age_secs"))] {
        match age {
            Some(age) => after[field][age] = before[field][age].clone(),
            None => after[field] = before[field].clone(),
        }
    }
    assert_eq!(after, before);
    assert_eq!(c.reserved_disk_mib("node-1").await, 0);
    assert_eq!(c.start_calls(), 1);

    let (status, started) = c.start_sandbox(id, None).await;
    assert_eq!((status, &started["restored_from_s3"], &started["node_id"]), (200, &json!(false), &json!("node-1")), "{started}");
    let sent = c.n1.last_start_req.lock().unwrap().clone().unwrap();
    assert_eq!((sent.vcpus, sent.ram_mib, sent.disk_gib, sent.expected_cache_generation), (4, 8192, 40, None), "a saved disk is named by its restore point");
    assert_eq!(c.reserved(id).await, (4, ortam_proto::sizing::vm_memory_max_mib(8192) as i64, 40 * 1024, Some(40)));

    // What is saved from now on is the grown disk, on top of what was saved before.
    assert_eq!(autosave_sandbox(&c.control, id).await, "saved");
    assert_eq!(c.saved_bytes(id).await, 40 * GIB);
    let (status, snapshot) = c.snapshot(id).await;
    assert!(status < 300, "{snapshot}");
    let snapshots = send(c.http.get(c.url("/v1/snapshots"))).await.1;
    assert_eq!(snapshots["snapshots"][0]["disk_bytes"], 40 * GIB);
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    assert_eq!(c.saved_bytes(id).await, 40 * GIB);

    // Compute alone, down again. The disk stays.
    let (status, changed) = c.patch(id, json!({"size": "medium"})).await;
    assert_eq!((status, size_of(&changed)), (200, size("medium", 2, 4096, 40)), "{changed}");
    // And the disk alone, restored on another server.
    let (status, changed) = c.patch(id, json!({"disk_gib": 41})).await;
    assert_eq!((status, size_of(&changed)), (200, size("medium", 2, 4096, 41)), "{changed}");
    let (status, started) = c.start_sandbox(id, Some("node-2")).await;
    assert_eq!((status, &started["restored_from_s3"]), (200, &json!(true)), "{started}");
    let sent = c.n2.last_start_req.lock().unwrap().clone().unwrap();
    assert_eq!((sent.vcpus, sent.ram_mib, sent.disk_gib), (2, 4096, 41));
    assert_eq!(sent.restore_manifest.unwrap().disk_bytes, 40 << 30, "the save is of the disk as it was");
    c.assert_no_open_saves().await;
}

/// A retried Create finds the Sandbox an earlier attempt made and answers with its size as it
/// is now.
#[tokio::test]
async fn a_create_whose_answer_was_lost_answers_with_the_size_the_sandbox_has() {
    let c = TestCluster::start(0, 0).await;
    let create = || c.http.post(c.url("/v1/sandboxes")).header("Idempotency-Key", "k").json(&json!({"size": "medium", "disk_gib": 33}));
    let (status, made) = send(create()).await;
    assert_eq!((status, size_of(&made)), (201, size("medium", 2, 4096, 33)), "{made}");
    // The answer never was kept, and the Sandbox grew since.
    sqlx::query("UPDATE idempotency_keys SET status_code = NULL, response_body = NULL").execute(&c.db).await.unwrap();
    assert_eq!(c.patch(json_uuid(&made["id"]), json!({"disk_gib": 34})).await.0, 200);
    let (status, again) = send(create()).await;
    assert_eq!((status, &again["id"], size_of(&again)), (201, &made["id"], size("medium", 2, 4096, 34)), "{again}");
    assert_eq!(c.count("SELECT count(*) FROM sandboxes").await, 1);
}

#[tokio::test]
async fn size_and_disk_change_only_while_the_sandbox_is_stopped_and_all_of_a_request_or_nothing() {
    let c = TestCluster::start(0, 0).await;
    let id = c.new_sandbox_with(json!({"name": "s", "size": "small", "idle_stop_secs": null})).await;
    // In this state a change is refused, whatever else the request holds, and changes nothing.
    // What equals what is there is no change, and neither is in the way of other settings.
    let refused_now = |state: &'static str| {
        let c = &c;
        async move {
            let before = c.get_sandbox(id).await;
            assert_eq!(before["state"], state);
            for change in [json!({"size": "large"}), json!({"disk_gib": 30}), json!({"size": "small", "disk_gib": 30}), json!({"size": "medium", "disk_gib": 20, "name": "other", "protected": true, "idle_stop_secs": 100})] {
                let (status, body) = c.patch(id, change.clone()).await;
                assert_eq!(status, 409, "{state}: {change}: {body}");
                assert!(error_of(&body).starts_with(&format!("sandbox_not_stopped: size and disk_gib change only while the Sandbox is Stopped, and it is {state}")), "{body}");
            }
            let after = c.get_sandbox(id).await;
            for field in ["name", "protected", "idle_stop_secs", "size", "vcpus", "ram_mib", "disk_gib", "state", "authoritative_generation"] {
                assert_eq!(after[field], before[field], "{field}");
            }
            // No stopping helps a disk that cannot have that size: that is what is said.
            for (gib, status, says) in [(19, 409, "disk_cannot_shrink"), (51, 400, "disk_gib must be from 10 to 50"), (0, 400, "disk_gib must be"), (-5, 400, "disk_gib must be")] {
                let (got, body) = c.patch(id, json!({"disk_gib": gib})).await;
                assert_eq!(got, status, "{state}: {gib}: {body}");
                assert!(error_of(&body).starts_with(says), "{body}");
            }
            let (status, same) = c.patch(id, json!({"size": "small", "disk_gib": 20, "protected": false})).await;
            assert_eq!((status, size_of(&same)), (200, size("small", 2, 2048, 20)), "{state}: {same}");
        }
    };

    c.n1.behavior.lock().unwrap().start_delay_ms = 1500;
    let starting = tokio::spawn({
        let (http, url) = (c.http.clone(), c.url(&format!("/v1/sandboxes/{id}/start")));
        async move { send(http.post(url).json(&json!({"preferred_node_id": "node-1"}))).await }
    });
    wait_for("Starting", || async { c.get_sandbox(id).await["state"] == "Starting" }).await;
    refused_now("Starting").await;
    let (status, started) = starting.await.unwrap();
    assert_eq!(status, 200, "{started}");
    c.n1.behavior.lock().unwrap().start_delay_ms = 0;
    assert_eq!(c.reserved(id).await.3, Some(20));
    refused_now("Running").await;

    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    c.n1.behavior.lock().unwrap().stop_hold = Some(hold.clone());
    let stopping = tokio::spawn({
        let (http, url) = (c.http.clone(), c.url(&format!("/v1/sandboxes/{id}/stop")));
        async move { send(http.post(url)).await }
    });
    wait_for("Stopping", || async { c.get_sandbox(id).await["state"] == "Stopping" }).await;
    refused_now("Stopping").await;
    hold.add_permits(1);
    assert_eq!(stopping.await.unwrap().0, 200);
    c.n1.behavior.lock().unwrap().stop_hold = None;

    // A promotion of a quarantined disk is under way: Stopped, with an open activation.
    sqlx::query("INSERT INTO activations (sandbox_id, generation, node_id, phase, op_id) VALUES ($1, 2, 'node-1', 'Promoting', $2)")
        .bind(id)
        .bind(Uuid::new_v4())
        .execute(&c.db)
        .await
        .unwrap();
    for change in [json!({"size": "large"}), json!({"disk_gib": 30})] {
        let (status, body) = c.patch(id, change).await;
        assert_eq!(status, 409, "{body}");
        assert!(error_of(&body).contains("it has an operation in progress"), "{body}");
    }
    assert_eq!(c.patch(id, json!({"name": "renamed"})).await.0, 200);
    sqlx::query("UPDATE activations SET ended_at = now() WHERE phase = 'Promoting'").execute(&c.db).await.unwrap();

    sqlx::query("UPDATE sandboxes SET state = 'Lost' WHERE id = $1").bind(id).execute(&c.db).await.unwrap();
    refused_now("Lost").await;
    sqlx::query("UPDATE sandboxes SET state = 'Stopped' WHERE id = $1").bind(id).execute(&c.db).await.unwrap();

    // Stopped: with everything else the request says. A name that is taken takes it all back.
    c.new_sandbox_with(json!({"name": "taken"})).await;
    let (status, body) = c.patch(id, json!({"size": "large", "disk_gib": 30, "name": "taken"})).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(size_of(&c.get_sandbox(id).await), size("small", 2, 2048, 20));
    let (status, body) = c.patch(id, json!({"size": "large", "disk_gib": 30, "name": "grown", "idle_stop_secs": 90})).await;
    assert_eq!((status, size_of(&body), &body["name"], &body["idle_stop_secs"]), (200, size("large", 4, 8192, 30), &json!("grown"), &json!(90)), "{body}");
    for bad in [json!({"size": "huge"}), json!({"size": ""}), json!({"disk_gib": 30.5}), json!({"disk_gib": "40"}), json!({"disk_gib": 1u64 << 40})] {
        let (status, body) = c.patch(id, bad.clone()).await;
        assert_eq!(status, 400, "{bad}: {body}");
    }
    // `null` is the same as leaving it out, and nothing else left is nothing to change.
    assert_eq!(c.patch(id, json!({"size": null, "disk_gib": null})).await.0, 400);

    // A deleted Sandbox changes in nothing, not even to what it has.
    assert_eq!(send(c.http.delete(c.url(&format!("/v1/sandboxes/{id}")))).await.0, 200);
    for change in [json!({"size": "large", "disk_gib": 30}), json!({"disk_gib": 10}), json!({"disk_gib": 51})] {
        let (status, body) = c.patch(id, change).await;
        assert_eq!((status, error_of(&body)), (409, "cannot change a Deleted sandbox"));
    }
    // What no Sandbox can have is refused before any is looked at.
    for never in [0, -1, ortam_proto::sizing::LARGEST_DISK_GIB_ALLOWED + 1, 1025] {
        let (status, body) = c.patch(id, json!({"disk_gib": never})).await;
        assert_eq!((status, error_of(&body)), (400, "disk_gib must be from 10 to 50"));
    }
    assert_eq!(c.patch(id, json!({"size": "huge"})).await.0, 400);
    // Another organization's Sandbox is not there.
    let (_, stranger) = c.new_organization("stranger").await;
    let theirs = c.new_sandbox_with(json!({"name": "theirs"})).await;
    assert_eq!(send(stranger.patch(c.url(&format!("/v1/sandboxes/{theirs}"))).json(&json!({"disk_gib": 30}))).await.0, 404);
}

#[tokio::test]
async fn a_clone_has_its_snapshots_disk_or_a_larger_one() {
    let c = TestCluster::start(0, 0).await;
    let (status, source) = c.create_sandbox(json!({"name": "source", "size": "large", "disk_gib": 40})).await;
    assert_eq!((status, size_of(&source)), (201, size("large", 4, 8192, 40)), "{source}");
    let id = json_uuid(&source["id"]);
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    let (status, snapshot) = c.snapshot(id).await;
    assert!(status < 300, "{snapshot}");
    let clone_at = |base: &str, name: &str, mut body: Value| {
        body["name"] = name.into();
        body["snapshot_id"] = snapshot["id"].clone();
        send(c.http.post(format!("{base}/v1/sandboxes")).json(&body))
    };
    let clone = |name: &'static str, body: Value| clone_at(&c.base_url, name, body);

    // The compute size is the clone's own: without one, the default.
    let (status, same) = clone("same", json!({})).await;
    assert_eq!((status, size_of(&same)), (201, size("medium", 2, 4096, 40)), "{same}");
    let (status, larger) = clone("larger", json!({"disk_gib": 50, "size": "small"})).await;
    assert_eq!((status, size_of(&larger)), (201, size("small", 2, 2048, 50)), "{larger}");
    for (gib, refused) in [(39, 409), (20, 409), (10, 409), (9, 400), (0, 400), (51, 400)] {
        let (status, body) = clone("refused", json!({"disk_gib": gib})).await;
        assert_eq!(status, refused, "{gib}: {body}");
    }
    assert!(error_of(&clone("refused", json!({"disk_gib": 39})).await.1).starts_with("disk_cannot_shrink: the Snapshot's disk has 40 GiB"));
    let started = c.start_sandbox(json_uuid(&larger["id"]), Some("node-2")).await;
    assert_eq!(started.0, 200, "{}", started.1);
    let sent = c.n2.last_start_req.lock().unwrap().clone().unwrap();
    assert_eq!((sent.disk_gib, sent.restore_manifest.unwrap().disk_bytes), (50, 40 << 30));
    assert_eq!(c.stop_sandbox(json_uuid(&larger["id"])).await.0, 200);
    assert_eq!(c.saved_bytes(json_uuid(&larger["id"])).await, 50 * GIB);

    // The operator allows less from now on. What exists stays: its Snapshot is cloned as it is,
    // it starts, changes in other things and repeats what it has. It grows no further.
    let strict = c.with_disk_limits(15, 30).await;
    let (status, same) = clone_at(&strict, "still", json!({})).await;
    assert_eq!((status, size_of(&same).3), (201, 40), "{same}");
    assert_eq!(clone_at(&strict, "said", json!({"disk_gib": 40})).await.0, 201);
    assert_eq!(clone_at(&strict, "more", json!({"disk_gib": 41})).await.0, 400);
    for less in [10, 30, 31, 39] {
        assert_eq!(clone_at(&strict, "less", json!({"disk_gib": less})).await.0, 409, "{less}");
    }
    let of_still = format!("{strict}/v1/sandboxes/{}", same["id"].as_str().unwrap());
    let patch = |body: Value| send(c.http.patch(&of_still).json(&body));
    let (status, body) = patch(json!({"disk_gib": 40, "size": "small"})).await;
    assert_eq!((status, size_of(&body)), (200, size("small", 2, 2048, 40)), "{body}");
    assert_eq!(patch(json!({"disk_gib": 41})).await.0, 400);
    assert_eq!(patch(json!({"disk_gib": 30})).await.0, 409);
    assert_eq!(send(c.http.post(format!("{of_still}/start")).json(&json!({"preferred_node_id": "node-1"}))).await.0, 200);
    // New ones get the operator's default and maximum.
    let create = |body: Value| send(c.http.post(format!("{strict}/v1/sandboxes")).json(&body));
    assert_eq!(size_of(&create(json!({})).await.1).3, 15);
    assert_eq!(size_of(&create(json!({"disk_gib": 30})).await.1).3, 30);
    assert_eq!(create(json!({"disk_gib": 31})).await.0, 400);

    // The most an operator can allow.
    let most = c.with_disk_limits(20, 80).await;
    let create = |gib: i32| send(c.http.post(format!("{most}/v1/sandboxes")).json(&json!({"disk_gib": gib})));
    assert_eq!(size_of(&create(80).await.1).3, 80);
    assert_eq!(create(81).await.0, 400);
}

#[tokio::test]
async fn a_disk_holds_its_base_image() {
    let c = TestCluster::start(0, 0).await;
    sqlx::query("UPDATE bases SET disk_bytes = $1 WHERE kind = 'base'").bind(21 * GIB + 1).execute(&c.db).await.unwrap();
    for body in [json!({}), json!({"disk_gib": 21})] {
        let (status, refused) = c.create_sandbox(body).await;
        assert_eq!(status, 400, "{refused}");
        assert_eq!(error_of(&refused), "disk_gib must be at least 22, the size of the base image");
    }
    assert_eq!(c.create_sandbox(json!({"disk_gib": 22})).await.0, 201);
}

/// A stopped Sandbox reserves nothing, so a grown disk is first counted where it starts, whole,
/// and it starts only where there is the room.
#[tokio::test]
async fn a_grown_sandbox_is_admitted_with_its_new_size_wherever_it_starts() {
    let c = TestCluster::start(0, 0).await;
    let id = c.stopped_sandbox("s", "node-1", 2048).await;
    // Both servers have room for 20 GiB and not for 50; what its own disk holds on node-1
    // counts for it there.
    let room_for_50 = room(&[50 * 1024]);
    c.set_pool_free("node-1", room_for_50 - 2048 - 1);
    c.set_pool_free("node-2", room_for_50 - 1);
    let report = || async {
        c.report_disks("node-1", vec![], vec![]).await;
        c.report_disks("node-2", vec![], vec![]).await;
    };
    report().await;
    assert_eq!(c.patch(id, json!({"disk_gib": 50})).await.0, 200);
    for node in [None, Some("node-1"), Some("node-2")] {
        let (status, refused) = c.start_sandbox(id, node).await;
        assert_eq!(status, 507, "{node:?}: {refused}");
        assert!(error_of(&refused).contains("need=51200 MiB"), "{refused}");
    }
    // Refused, it is Stopped as before, with the size it was given.
    let after = c.get_sandbox(id).await;
    assert_eq!((after["state"].as_str(), size_of(&after)), (Some("Stopped"), size("small", 2, 2048, 50)));

    // One MiB more on the other server is the room: it starts there, and is counted there.
    c.set_pool_free("node-2", room_for_50);
    report().await;
    let (status, started) = c.start_sandbox(id, None).await;
    assert_eq!((status, &started["node_id"]), (200, &json!("node-2")), "{started}");
    assert_eq!((c.reserved_disk_mib("node-1").await, c.reserved_disk_mib("node-2").await), (0, 50 * 1024));
    let other = c.new_sandbox("other", "small").await;
    assert_eq!(c.start_sandbox(other, Some("node-2")).await.0, 507);

    // And memory and vCPUs the same: a server with room for a `small` refuses a `large`.
    let compute = c.new_sandbox("compute", "small").await;
    sqlx::query("UPDATE nodes SET total_ram_mib = 4096 + $1, free_ram_mib = 60000, free_disk_mib = 400000 WHERE id = 'node-1'")
        .bind(ortam_proto::sizing::vm_memory_max_mib(8192) as i64 - 1)
        .execute(&c.db)
        .await
        .unwrap();
    assert_eq!(c.patch(compute, json!({"size": "large"})).await.0, 200);
    assert_eq!(c.start_sandbox(compute, Some("node-1")).await.0, 503);
    sqlx::query("UPDATE nodes SET total_ram_mib = total_ram_mib + 1, total_vcpus = 1 WHERE id = 'node-1'").execute(&c.db).await.unwrap();
    let (status, refused) = c.start_sandbox(compute, Some("node-1")).await;
    assert_eq!(status, 503);
    assert!(error_of(&refused).contains("need_vcpus=4"), "{refused}");
    sqlx::query("UPDATE nodes SET total_vcpus = 2 WHERE id = 'node-1'").execute(&c.db).await.unwrap();
    assert_eq!(c.start_sandbox(compute, Some("node-1")).await.0, 200);
}

/// Changes and Starts at once, in every order: what the node was told is what the activation
/// reserves and what the Sandbox has, and a change that came too late is refused. Two changes
/// at once never leave a smaller disk than either answer promised.
#[tokio::test]
async fn a_change_and_a_start_at_once_never_leave_a_run_with_another_size_than_it_reserved() {
    let c = TestCluster::start(0, 0).await;
    let (mut before_the_start, mut after_it) = (0, 0);
    for round in 0..24u64 {
        let id = c.new_sandbox_with(json!({"name": format!("race-{round}"), "size": "small"})).await;
        // One round both changes before the Start, one round after it, and many in between.
        let (start_at, a_at, b_at) = match round {
            0 => (300, 0, 0),
            1 => (0, 300, 300),
            _ => (6, round % 12, round / 2),
        };
        c.n1.behavior.lock().unwrap().start_delay_ms = if round == 1 { 1500 } else { 30 };
        let wait = |ms: u64| tokio::time::sleep(Duration::from_millis(ms));
        let grow = |ms: u64, gib: i32, size: &'static str| {
            let c = &c;
            async move {
                wait(ms).await;
                c.patch(id, json!({"disk_gib": gib, "size": size})).await
            }
        };
        let start = async {
            wait(start_at).await;
            c.start_sandbox(id, Some("node-1")).await
        };
        let ((started, _), (a, a_body), (b, b_body)) = tokio::join!(start, grow(a_at, 30, "medium"), grow(b_at, 40, "large"));
        assert_eq!(started, 200);
        for (status, body, other) in [(a, &a_body, b), (b, &b_body, 0)] {
            match status {
                200 => before_the_start += 1,
                409 if error_of(body).starts_with("sandbox_not_stopped") => after_it += 1,
                // The larger disk came first.
                409 if error_of(body).starts_with("disk_cannot_shrink") && other == 200 => {}
                _ => panic!("{status}: {body}"),
            }
        }
        match round {
            0 => assert_eq!((before_the_start > 0, after_it), (true, 0)),
            1 => assert_eq!(after_it, 2),
            _ => {}
        }
        let view = c.get_sandbox(id).await;
        let (name, vcpus, ram_mib, disk_gib) = size_of(&view);
        let sent = c.n1.last_start_req.lock().unwrap().clone().unwrap();
        assert_eq!((sent.sandbox_id, i64::from(sent.vcpus), i64::from(sent.ram_mib), i64::from(sent.disk_gib)), (id, vcpus, ram_mib, disk_gib), "{view}");
        assert_eq!(c.reserved(id).await, (vcpus as i32, ortam_proto::sizing::vm_memory_max_mib(ram_mib as u64) as i64, disk_gib * 1024, Some(disk_gib as i32)));
        // The larger disk is never taken back, so when both changes were made it was made last.
        let expected = if b == 200 { ("large", 40) } else if a == 200 { ("medium", 30) } else { ("small", 20) };
        assert_eq!((name.as_str(), disk_gib), expected, "{a} {b}");
        c.n1.behavior.lock().unwrap().start_delay_ms = 0;
        assert_eq!(c.stop_sandbox(id).await.0, 200);
    }
    assert!(before_the_start > 0 && after_it >= 2, "both orders happened: {before_the_start} before, {after_it} after");
}

/// A save of a run is of the whole disk that run had: a server that saves a shorter one is not
/// believed, whatever was saved before.
#[tokio::test]
async fn a_save_is_of_no_smaller_a_disk_than_its_run_had() {
    let c = TestCluster::start_save_retry(Duration::from_secs(3600), false).await;
    let id = c.running_sandbox("s", "node-1").await;
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    assert_eq!(c.patch(id, json!({"disk_gib": 40})).await.0, 200);
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    let saved_as = c.get_sandbox(id).await["restore_point_id"].clone();
    let saves = |change: Option<fn(&mut RootManifest)>| c.n1.behavior.lock().unwrap().change_manifest = change;

    // Larger than what was saved before, and short of what the run has; or beyond it.
    for wrong in [(|m: &mut RootManifest| m.slots.truncate(40 * 1024 - 1)) as fn(&mut RootManifest), |m| m.slots.push(Slot::Base), |m| m.slots.truncate(20 * 1024)] {
        saves(Some(wrong));
        assert_eq!(autosave_sandbox(&c.control, id).await, "failed");
        assert_eq!(c.snapshot(id).await.0, 502);
        assert_eq!(c.get_sandbox(id).await["restore_point_id"], saved_as);
    }
    saves(Some(|m| m.slots.truncate(40 * 1024 - 1)));
    assert_eq!(c.stop_sandbox(id).await.0, 502);
    saves(None);
    // The Stop's answer was not believed: the disk is ahead of storage until it is saved.
    c.heartbeat("node-1", vec![], vec![]).await;
    c.heartbeat("node-1", vec![], vec![]).await;
    let lost = c.get_sandbox(id).await;
    assert_eq!((lost["state"].as_str(), lost["recovery_state"].as_str(), &lost["restore_point_id"]), (Some("Lost"), Some("local_disk_intact"), &saved_as), "{lost}");
    saves(Some(|m| m.slots.truncate(40 * 1024 - 1)));
    assert_eq!(retry_stopped_save(&c.control, id).await, "failed");
    assert_eq!(c.saved_bytes(id).await, 20 * GIB);
    saves(None);
    assert_eq!(retry_stopped_save(&c.control, id).await, "saved");
    assert_eq!(c.saved_bytes(id).await, 40 * GIB);
    c.assert_no_open_saves().await;
}

/// A stopped Sandbox whose disk is ahead of storage grows like any other: its pending save is
/// of the disk as it is, and a Start grows that disk where it is.
#[tokio::test]
async fn an_unsaved_stopped_disk_is_saved_at_its_size_and_grown_where_it_is() {
    let c = TestCluster::start_save_retry(Duration::from_secs(3600), false).await;
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    let (saved, _) = c.stopped_with_failed_final_upload("saved", "node-1").await;
    // The save is on its way when the disk is grown.
    c.n1.behavior.lock().unwrap().stopped_save_hold = Some(hold.clone());
    let retry = c.inflight_stopped_save_retry(saved).await;
    assert_eq!(c.patch(saved, json!({"disk_gib": 30})).await.0, 200);
    hold.add_permits(1);
    assert_eq!(retry.await.unwrap(), "saved");
    c.n1.behavior.lock().unwrap().stopped_save_hold = None;
    assert_eq!(c.saved_bytes(saved).await, 20 * GIB);
    assert_eq!(size_of(&c.get_sandbox(saved).await).3, 30);

    // Grown first, then saved: still the disk as it is.
    let (grown, _) = c.stopped_with_failed_final_upload("grown", "node-1").await;
    assert_eq!(c.patch(grown, json!({"disk_gib": 30})).await.0, 200);
    assert_eq!(retry_stopped_save(&c.control, grown).await, "saved");
    assert_eq!(c.saved_bytes(grown).await, 20 * GIB);

    // Started before it was saved: only where its disk is, with the new size. The Start is
    // refused after the server grew the disk; the save that follows is of the grown disk.
    let (ahead, generation) = c.stopped_with_failed_final_upload("ahead", "node-1").await;
    assert_eq!(c.patch(ahead, json!({"disk_gib": 30})).await.0, 200);
    c.n1.behavior.lock().unwrap().start_fail = true;
    assert_eq!(c.start_sandbox(ahead, None).await.0, 502);
    c.n1.behavior.lock().unwrap().start_fail = false;
    let sent = c.n1.last_start_req.lock().unwrap().clone().unwrap();
    assert_eq!((sent.disk_gib, sent.must_use_local_cache, sent.expected_cache_generation), (30, true, Some(generation)));
    assert_eq!(c.get_sandbox(ahead).await["state"], "Stopped");
    c.n1.disk_gib.lock().unwrap().insert(ahead, 30);
    assert_eq!(retry_stopped_save(&c.control, ahead).await, "saved");
    assert_eq!(c.saved_bytes(ahead).await, 30 * GIB);

    // Refused before the server grew it: the disk still has what its last run had.
    let (refused, _) = c.stopped_with_failed_final_upload("refused", "node-1").await;
    assert_eq!(c.patch(refused, json!({"disk_gib": 30})).await.0, 200);
    c.n1.behavior.lock().unwrap().start_fail = true;
    assert_eq!(c.start_sandbox(refused, None).await.0, 502);
    c.n1.behavior.lock().unwrap().start_fail = false;
    assert_eq!(retry_stopped_save(&c.control, refused).await, "saved");
    assert_eq!(c.saved_bytes(refused).await, 20 * GIB);
    c.assert_no_open_saves().await;
}

/// A quarantined disk can be larger than the Sandbox the restored database knows: it was grown
/// after the backup. Promoting it makes the Sandbox's disk that large; a smaller one leaves it
/// as it is, and no size is believed that a disk cannot have.
#[tokio::test]
async fn promoting_a_larger_quarantined_disk_makes_the_sandboxs_disk_that_large() {
    let c = TestCluster::start(0, 0).await;
    let id = c.running_sandbox("s", "node-1").await;
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    let restored = c.mark_restored().await;
    let (epoch, token) = (restored.cluster_epoch, restored.barrier_token);
    let disks = [
        ("larger", 40 << 30),
        ("smaller", 10 << 30),
        ("not-whole", (41 << 30) - (1 << 20)),
        ("too-large", ((ortam_proto::sizing::LARGEST_DISK_GIB_ALLOWED as u64) << 30) + (1 << 20)),
        ("none", 0),
        ("wraps", (1 << 63) + (40 << 30)),
        ("most", u64::MAX),
    ]
    .map(|(name, size_bytes)| (name, Uuid::new_v4(), size_bytes));
    let reports = disks.map(|(name, quarantine_id, size_bytes)| QuarantinedDiskReport {
        quarantine_id,
        sandbox_id: id,
        lv_name: format!("n1_quar_{name}"),
        size_bytes,
        restore_epoch: epoch,
        source_epoch: 1,
        source_generation: 2,
        restore_point_id: None,
        base_version: TEST_BASE.into(),
    });
    c.heartbeat_custom("node-1", 400_000, vec![], vec![], reports.to_vec(), BTreeMap::new(), epoch, Some(token), vec![]).await;
    c.heartbeat_with_epoch_token("node-2", vec![], vec![], BTreeMap::new(), epoch, Some(token), vec![]).await;
    // Each disk replaces the restore point the one promoted before it made, which a promotion
    // does only when asked to (`force`).
    let promote = |name: &'static str| {
        let quarantine_id = disks.iter().find(|(n, ..)| *n == name).unwrap().1;
        send(c.http.post(c.url(&format!("/v1/quarantined-disks/{quarantine_id}/promote"))).json(&json!({"force": true})))
    };
    let disk_gib = || async { size_of(&c.get_sandbox(id).await).3 };
    // What is listed of them is what was reported, or the most there is a number for.
    let listed = send(c.http.get(c.url("/v1/quarantined-disks"))).await.1;
    for (name, quarantine_id, size_bytes) in disks {
        let disk = listed["quarantined_disks"].as_array().unwrap().iter().find(|d| d["id"] == quarantine_id.to_string()).unwrap();
        assert_eq!(disk["size_bytes"].as_u64(), Some(size_bytes.min(i64::MAX as u64)), "{name}");
    }

    for refused in ["too-large", "none", "wraps", "most"] {
        let (status, body) = promote(refused).await;
        assert_eq!(status, 409, "{refused}: {body}");
        let most = format!("a disk has at most {} GiB", ortam_proto::sizing::LARGEST_DISK_GIB_ALLOWED);
        assert!(error_of(&body).contains(&most), "{body}");
    }
    // The server saves less than the disk it reported, or the upload fails: nothing is promoted,
    // and the Sandbox's disk stays as it was.
    c.n1.disk_gib.lock().unwrap().insert(id, 39);
    assert_eq!(promote("larger").await.0, 502);
    assert_eq!(disk_gib().await, 20);
    // Its manifest may be as large as one of that disk: more than one of 20 GiB could be.
    c.n1.disk_gib.lock().unwrap().insert(id, 40);
    let (status, body) = promote("larger").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!((disk_gib().await, c.saved_bytes(id).await), (40, 40 * GIB));
    let slots: Vec<i32> = sqlx::query_scalar("SELECT max_slots FROM allocated_manifests WHERE committed_at IS NOT NULL ORDER BY created_at DESC LIMIT 1").fetch_all(&c.db).await.unwrap();
    assert_eq!(slots, [40 * 1024]);

    // A smaller one: what it holds, on the disk the Sandbox has. It replaces the restore point
    // the promotion before it made, so only when asked to.
    c.n1.disk_gib.lock().unwrap().insert(id, 10);
    let smaller = disks.iter().find(|(n, ..)| *n == "smaller").unwrap().1;
    let (status, body) = send(c.http.post(c.url(&format!("/v1/quarantined-disks/{smaller}/promote")))).await;
    assert_eq!(status, 409, "{body}");
    assert!(error_of(&body).starts_with("newer_restore_point_exists:"), "{body}");
    assert_eq!((disk_gib().await, c.saved_bytes(id).await), (40, 40 * GIB));
    let (status, body) = promote("smaller").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!((disk_gib().await, c.saved_bytes(id).await), (40, 10 * GIB));
    // One that is no whole GiB: the Sandbox gets the next one.
    c.n1.disk_gib.lock().unwrap().insert(id, 41);
    c.n1.behavior.lock().unwrap().change_manifest = Some(|m| m.slots.truncate(41 * 1024 - 1));
    let (status, body) = promote("not-whole").await;
    assert_eq!(status, 200, "{body}");
    c.n1.behavior.lock().unwrap().change_manifest = None;
    assert_eq!((disk_gib().await, c.saved_bytes(id).await), (41, 41 * GIB - (1 << 20)));
    // node-1 still holds its copy of the Stop's restore point, and no report of it came since the
    // Stop: the Start replaces it at once, as Control committed that Stop.
    let (status, started) = c.start_sandbox(id, Some("node-1")).await;
    assert_eq!(status, 200, "{started}");
    assert_eq!(c.n1.last_start_req.lock().unwrap().clone().unwrap().disk_gib, 41);
}

/// A manifest's upload link is for the disk the save was allocated for: what the Sandbox has
/// since does not matter.
#[tokio::test]
async fn a_manifest_link_is_bounded_by_the_disk_its_save_was_allocated_for() {
    let c = TestCluster::start(0, 0).await;
    let id = c.running_sandbox("s", "node-1").await;
    let (manifest_id, op_id) = (Uuid::new_v4(), Uuid::new_v4());
    let mut tx = c.db.begin().await.unwrap();
    allocate_manifest_tx(&mut tx, &c.master_keys, manifest_id, "node-1", 20, Some((id, 1, op_id))).await.unwrap();
    sqlx::query("UPDATE activations SET phase = 'Stopping', op_id = $2 WHERE sandbox_id = $1").bind(id).bind(op_id).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    sqlx::query("UPDATE sandboxes SET disk_gib = 50 WHERE id = $1").bind(id).execute(&c.db).await.unwrap();
    let most = ortam_storage::max_manifest_bytes(20 * 1024) as u64;
    for (size_bytes, expected) in [(1, 200), (most, 200), (most + 1, 400)] {
        let ask = PresignManifestPutReq { sandbox_id: id, generation: 1, op_id, manifest_id, size_bytes };
        assert_eq!(c.internal("node-1", "/internal/v1/uploads/presign-manifest").json(&ask).send().await.unwrap().status(), expected, "{size_bytes}");
    }
}

/// Gate 14K of exp14 at the moment its second saved Sandbox stopped, with the numbers the
/// node reported there (fresh-2, 2026-12-04): a pool of 68 GiB with 60,738 MiB free, the older
/// disk holding 6,020 MiB and the newer 1,920. With the cluster's free target of 10%, the loop
/// asks for room for one Start of the default disk, 62,464 MiB, which evicting the older disk
/// gives. With the old aim, a Start of the largest size (60 GiB: 185,344 MiB), no eviction could
/// give that, and the 10% were there: nothing was evicted.
#[tokio::test]
async fn on_a_pool_short_of_room_for_one_default_start_the_background_eviction_makes_it() {
    for (default_gib, evicts_older) in [(20, true), (60, false)] {
        let c = TestCluster::start(0, 0).await;
        let older = c.stopped_sandbox("older", "node-1", 6_020).await;
        let newer = c.stopped_sandbox("newer", "node-1", 1_920).await;
        c.n1.pool_total_mib.store(68 * 1024, Ordering::SeqCst);
        c.set_pool_free("node-1", 60_738);
        c.report_disks("node-1", vec![], vec![]).await;
        let control = ControlState { disk_limits: DiskLimits { default_gib, max_gib: 80 }, ..c.control.clone() };
        assert_eq!(control.disk_free_target_pct, 10);
        keep_groups_above_low_water(&control).await;
        let kept = c.disks_on("node-1");
        assert_eq!((kept.contains(&older), kept.contains(&newer)), (!evicts_older, true), "default {default_gib} GiB");
        let asked: Vec<i64> = c.n1.evict_reqs.lock().unwrap().iter().map(|r| r.want_free_mib).collect();
        assert_eq!(asked, if evicts_older { vec![62_464] } else { vec![] });
    }
}

/// The background eviction keeps room for a Start with the cluster's default disk.
#[tokio::test]
async fn the_background_eviction_makes_room_for_a_default_disk() {
    let c = TestCluster::start(0, 0).await;
    c.stopped_sandbox("cached", "node-1", 30_000).await;
    // Beyond ten percent of the pool (48,000 MiB), a disk of 15 GiB needs less and one of 20 more.
    let (need_15, need_20) = (room(&[15 * 1024]), room(&[20 * 1024]));
    assert!(need_15 < 48_000 && 48_000 < need_20);
    c.set_pool_free("node-1", need_20 - 1);
    c.report_disks("node-1", vec![], vec![]).await;
    let of_default = |default_gib| ControlState { disk_limits: DiskLimits { default_gib, max_gib: 50 }, ..c.control.clone() };
    keep_groups_above_low_water(&of_default(15)).await;
    assert!(c.evictions_asked("node-1").is_empty());
    keep_groups_above_low_water(&of_default(20)).await;
    assert_eq!(c.evictions_asked("node-1").len(), 1);
    assert_eq!(c.n1.evict_reqs.lock().unwrap()[0].want_free_mib, need_20);
}

/// During an upgrade a server of the release before gives a save up at 540 s: a disk above what
/// that release allowed starts only on a server that saves by progress, wherever it is placed
/// (by Control, or on a server asked for), and one of 80 GiB still starts on any server.
#[tokio::test]
async fn a_disk_above_eighty_gib_starts_only_on_a_server_that_saves_by_progress() {
    use ortam_proto::sizing::LARGEST_DISK_GIB_SAVED_BY_TIME;
    let c = TestCluster::start(0, 0).await;
    let control = c.with_disk_limits(20, ortam_proto::sizing::LARGEST_DISK_GIB_ALLOWED).await;
    let older = ortam_proto::protocol::SAVES_BY_PROGRESS as i32 - 1;
    let set_protocol = |node: &'static str, protocol: i32| {
        let db = c.db.clone();
        async move { sqlx::query("UPDATE nodes SET protocol = $1 WHERE id = $2").bind(protocol).bind(node).execute(&db).await.unwrap() }
    };
    for node in ["node-1", "node-2"] {
        set_protocol(node, older).await;
    }
    let create = |name: &'static str, gib: i32| send(c.http.post(format!("{control}/v1/sandboxes")).json(&json!({"name": name, "size": "small", "disk_gib": gib})));
    let (status, large) = create("large", LARGEST_DISK_GIB_SAVED_BY_TIME + 1).await;
    assert_eq!(status, 201, "{large}");
    let large = json_uuid(&large["id"]);
    let (status, refused) = c.start_sandbox(large, None).await;
    assert_eq!(status, 503, "{refused}");
    assert!(error_of(&refused).contains("starts only on a server of this release"), "{refused}");
    let (status, refused) = c.start_sandbox(large, Some("node-1")).await;
    assert_eq!(status, 409, "{refused}");
    assert!(error_of(&refused).contains("upgrade the server"), "{refused}");
    assert_eq!(c.get_sandbox(large).await["state"], "Stopped");

    let (status, at_the_bound) = create("at-the-bound", LARGEST_DISK_GIB_SAVED_BY_TIME).await;
    assert_eq!(status, 201, "{at_the_bound}");
    assert_eq!(c.start_sandbox(json_uuid(&at_the_bound["id"]), Some("node-1")).await.0, 200);

    // A disk ahead of storage on the older server, grown above the bound, starts only there: no.
    let (ahead, _) = c.stopped_with_failed_final_upload("ahead", "node-1").await;
    let grown = send(c.http.patch(format!("{control}/v1/sandboxes/{ahead}")).json(&json!({"disk_gib": LARGEST_DISK_GIB_SAVED_BY_TIME + 1}))).await;
    assert_eq!(grown.0, 200, "{grown:?}");
    let (status, refused) = c.start_sandbox(ahead, None).await;
    assert_eq!(status, 409, "{refused}");
    assert!(error_of(&refused).contains("upgrade the server"), "{refused}");

    set_protocol("node-2", ortam_proto::protocol::SAVES_BY_PROGRESS as i32).await;
    assert_eq!(c.start_sandbox(large, Some("node-1")).await.0, 409, "not on the older server it is asked for");
    let (status, started) = c.start_sandbox(large, None).await;
    assert_eq!((status, &started["node_id"]), (200, &json!("node-2")), "{started}");
}
