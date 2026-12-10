//! What the command-line tool, and any client that works by name, relies on the API for:
//! unique Sandbox names and lookup by name, SSH keys added and removed one at a time, who
//! the caller is, and that only a Start that says so rolls a Lost Sandbox back.

use super::*;

fn new_ssh_key() -> String {
    ortam_ssh::generate_ed25519_key().unwrap().public_key().to_openssh().unwrap()
}

/// A fingerprint as one path segment: it is base64, which can hold `/`.
fn as_path_segment(fingerprint: &str) -> String {
    fingerprint.replace('/', "%2F")
}

#[tokio::test]
async fn sandbox_names_are_dns_labels_unique_in_an_organization_among_sandboxes_not_deleted() {
    let c = &TestCluster::start(0, 0).await;
    let (_, other) = c.new_organization("other").await;
    let sandboxes = c.url("/v1/sandboxes");
    let create = |client: &reqwest::Client, body: serde_json::Value| send(client.post(&sandboxes).json(&body));

    // A name is one DNS label, because `ssh <name>.ortam` uses it, and never reads as an id.
    let longest = "x".repeat(63);
    for good in ["a", "0day", "ci-2", longest.as_str()] {
        let (status, made) = create(&c.http, serde_json::json!({"name": good})).await;
        assert_eq!((status, made["name"].as_str()), (201, Some(good)), "{made}");
    }
    let too_long = "x".repeat(64);
    let an_id = Uuid::new_v4().to_string();
    for bad in ["", "Dev", "-dev", "dev-", "my dev", "dev.ortam", "dev_1", "ünï", too_long.as_str(), an_id.as_str()] {
        let (status, refused) = create(&c.http, serde_json::json!({"name": bad})).await;
        assert_eq!(status, 400, "{bad:?}: {refused}");
        assert!(refused["error"].as_str().unwrap().starts_with("name must"), "{refused}");
    }
    assert_eq!(c.count("SELECT count(*) FROM sandboxes").await, 4, "a refused name creates nothing");

    // A name is taken once in an organization. Another organization has its own names.
    let (status, dev) = create(&c.http, serde_json::json!({"name": "dev"})).await;
    assert_eq!(status, 201, "{dev}");
    let dev = json_uuid(&dev["id"]);
    let (status, taken) = create(&c.http, serde_json::json!({"name": "dev", "size": "medium"})).await;
    assert_eq!(status, 409, "{taken}");
    assert_eq!(taken["error"], "a Sandbox named 'dev' exists already in your organization; pick another name");
    let (status, theirs) = create(&other, serde_json::json!({"name": "dev"})).await;
    assert_eq!(status, 201, "{theirs}");
    let theirs = json_uuid(&theirs["id"]);

    // Of many Creates at once with one name, exactly one gets it.
    let together = (0..20).map(|_| create(&c.http, serde_json::json!({"name": "race"})));
    let answers = futures_util::future::join_all(together).await;
    let statuses: Vec<u16> = answers.iter().map(|(status, _)| *status).collect();
    assert_eq!(statuses.iter().filter(|status| **status == 201).count(), 1, "{statuses:?}");
    assert_eq!(statuses.iter().filter(|status| **status == 409).count(), 19, "{statuses:?}");
    assert_eq!(c.count("SELECT count(*) FROM sandboxes WHERE name = 'race'").await, 1);

    // Without a name Ortam picks one, a different one each time.
    let (_, first) = create(&c.http, serde_json::json!({})).await;
    let (_, second) = create(&c.http, serde_json::json!({"size": "small"})).await;
    for picked in [&first, &second] {
        let name = picked["name"].as_str().unwrap();
        let suffix = name.strip_prefix("sandbox-").unwrap_or_else(|| panic!("{name}"));
        assert!(suffix.len() == 8 && suffix.bytes().all(|b| b.is_ascii_hexdigit()), "{name}");
    }
    assert_ne!(first["name"], second["name"]);

    // The name is on the Sandbox, and a lookup by name finds exactly that Sandbox, in the
    // caller's organization only.
    assert_eq!(c.get_sandbox(dev).await["name"], "dev");
    let by_name = |client: &reqwest::Client, query: &str| send(client.get(format!("{sandboxes}?{query}")));
    let ids = |listed: &serde_json::Value| -> Vec<Uuid> {
        listed["sandboxes"].as_array().unwrap().iter().map(|row| json_uuid(&row["id"])).collect()
    };
    let (status, mine) = by_name(&c.http, "name=dev").await;
    assert_eq!((status, ids(&mine)), (200, vec![dev]), "{mine}");
    assert_eq!(mine["next_after"], serde_json::Value::Null);
    assert_eq!(ids(&by_name(&other, "name=dev").await.1), vec![theirs]);
    assert_eq!(ids(&by_name(&other, "name=race").await.1), Vec::<Uuid>::new(), "another organization's name");
    for no_such in ["name=nope", "name=de", "name=Dev", "name=", "name=dev%25"] {
        assert_eq!(ids(&by_name(&c.http, no_such).await.1), Vec::<Uuid>::new(), "{no_such}");
    }

    // A list row says where to connect; only an operator key is told which server that is.
    assert_eq!(mine["sandboxes"][0]["ssh_host"], serde_json::Value::Null, "it never ran");
    assert_eq!(c.start_sandbox(dev, Some("node-1")).await.0, 200);
    assert_eq!(send(other.post(c.url(&format!("/v1/sandboxes/{theirs}/start")))).await.0, 200);
    let (_, mine) = by_name(&c.http, "name=dev").await;
    let (_, theirs_row) = by_name(&other, "name=dev").await;
    assert_eq!(mine["sandboxes"][0]["ssh_host"], c.get_sandbox(dev).await["ssh_host"]);
    assert_eq!(mine["sandboxes"][0]["node_id"], "node-1");
    assert!(theirs_row["sandboxes"][0]["ssh_host"].is_string(), "{theirs_row}");
    assert!(theirs_row["sandboxes"][0].get("node_id").is_none(), "{theirs_row}");

    // PATCH renames, under the same rules.
    let patch = |id: Uuid, body: serde_json::Value| send(c.http.patch(c.url(&format!("/v1/sandboxes/{id}"))).json(&body));
    let (status, renamed) = patch(dev, serde_json::json!({"name": "prod"})).await;
    let settings = |name: &str, protected: bool| {
        serde_json::json!({"id": dev, "name": name, "protected": protected, "idle_stop_secs": 600, "size": "medium", "vcpus": 2, "ram_mib": 4096, "disk_gib": 20})
    };
    assert_eq!((status, renamed), (200, settings("prod", false)));
    assert_eq!(ids(&by_name(&c.http, "name=prod").await.1), vec![dev]);
    assert_eq!(ids(&by_name(&c.http, "name=dev").await.1), Vec::<Uuid>::new());
    let (status, taken) = patch(dev, serde_json::json!({"name": "race"})).await;
    assert_eq!(status, 409, "{taken}");
    assert_eq!(taken["error"], "a Sandbox named 'race' exists already in your organization; pick another name");
    assert_eq!(patch(dev, serde_json::json!({"name": "Not_A_Host"})).await.0, 400);
    assert_eq!(patch(dev, serde_json::json!({"name": "prod"})).await.0, 200, "its own name is not taken");
    let (status, both) = patch(dev, serde_json::json!({"name": "dev", "protected": true})).await;
    assert_eq!((status, both), (200, settings("dev", true)));
    assert_eq!(patch(dev, serde_json::json!({"protected": false})).await.1["name"], "dev");

    // Deleting a Sandbox frees its name. The deleted one keeps it, for lists that ask.
    assert_eq!(c.stop_sandbox(dev).await.0, 200);
    assert_eq!(send(c.http.delete(c.url(&format!("/v1/sandboxes/{dev}")))).await.0, 200);
    assert_eq!(ids(&by_name(&c.http, "name=dev").await.1), Vec::<Uuid>::new());
    let (status, again) = create(&c.http, serde_json::json!({"name": "dev"})).await;
    assert_eq!(status, 201, "{again}");
    let again = json_uuid(&again["id"]);
    assert_eq!(ids(&by_name(&c.http, "name=dev").await.1), vec![again]);
    assert_eq!(ids(&by_name(&c.http, "name=dev&include_deleted=true").await.1), vec![again, dev]);
    assert_eq!(patch(dev, serde_json::json!({"name": "gone"})).await.0, 409, "a deleted Sandbox is not renamed");
    assert_eq!(create(&c.http, serde_json::json!({"name": "dev"})).await.0, 409);
}

#[tokio::test]
async fn ssh_keys_are_added_and_removed_one_at_a_time_and_adds_at_once_lose_none() {
    let c = &TestCluster::start(0, 0).await;
    let id = c.running_sandbox("keys", "node-1").await;
    let access = c.url(&format!("/v1/sandboxes/{id}/ssh-access"));
    let keys_url = format!("{access}/keys");
    let add = |user: String, key: String| {
        send(c.http.post(&keys_url).json(&serde_json::json!({"user_id": user, "public_key": key})))
    };
    let listed = || async {
        let (_, list) = send(c.http.get(&access)).await;
        let keys: Vec<(String, String, String)> = list["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|key| {
                let field = |name: &str| key[name].as_str().unwrap().to_owned();
                (field("user_id"), field("public_key"), field("key_fingerprint"))
            })
            .collect();
        keys
    };

    // Fifty adds at once: every key is on the list afterwards, with the one that was there.
    let first = new_ssh_key();
    let put = c.http.put(&access).json(&serde_json::json!({"keys": [{"user_id": "first", "public_key": first}]}));
    assert_eq!(send(put).await.0, 200);
    let keys: Vec<String> = (0..50).map(|_| new_ssh_key()).collect();
    let together = keys.iter().enumerate().map(|(i, key)| add(format!("user-{i}"), key.clone()));
    for (status, added) in futures_util::future::join_all(together).await {
        assert_eq!(status, 201, "{added}");
        assert!(added["key_fingerprint"].as_str().unwrap().starts_with("SHA256:"), "{added}");
    }
    let now = listed().await;
    assert_eq!(now.len(), 51);
    let on_list: BTreeSet<&str> = now.iter().map(|(_, key, _)| key.as_str()).collect();
    assert!(on_list.contains(first.as_str()) && keys.iter().all(|key| on_list.contains(key.as_str())));

    // Adding a key that is there changes nothing and answers with the key as it is listed.
    let (status, again) = add("user-0".into(), keys[0].clone()).await;
    assert_eq!(status, 200, "{again}");
    let (status, with_comment) = add("user-0".into(), format!("{} a comment", keys[0])).await;
    assert_eq!((status, &with_comment), (200, &again));
    assert_eq!(with_comment["public_key"], keys[0]);
    assert_eq!(listed().await.len(), 51);
    // The same key for another user is that user's own entry.
    assert_eq!(add("someone-else".into(), keys[0].clone()).await.0, 201);
    assert_eq!(listed().await.len(), 52);
    let (status, refused) = add("user-x".into(), "not a key".into()).await;
    assert_eq!(status, 400, "{refused}");
    assert_eq!(send(c.http.post(&keys_url).json(&serde_json::json!({"keys": []}))).await.0, 400);

    // Removing a key takes it off the list for every user, leaves the others, and ends its
    // sessions as `PUT` does: the node is told to revoke it, at the latest with a heartbeat.
    let fingerprint_of = |key: &str| now.iter().find(|(_, listed, _)| listed == key).unwrap().2.clone();
    let removed = fingerprint_of(&keys[0]);
    let remove = |fingerprint: &str| send(c.http.delete(format!("{keys_url}/{}", as_path_segment(fingerprint))));
    let (status, answer) = remove(&removed).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["key_fingerprint"], removed.as_str());
    // The stub node takes no pushed revocation, so this one waits for the heartbeat.
    assert_eq!(answer["revocation_delivered"], false);
    let after = listed().await;
    assert_eq!(after.len(), 50);
    assert!(after.iter().all(|(_, key, _)| *key != keys[0]));
    let generation = c.get_sandbox(id).await["authoritative_generation"].as_i64().unwrap();
    let running = vec![act_report(id, generation, "Running", None)];
    let heartbeat = c.heartbeat("node-1", running.clone(), vec![]).await;
    let to_revoke: Vec<&str> = heartbeat.revoked_keys.iter().map(|key| key.key_fingerprint.as_str()).collect();
    assert_eq!(to_revoke, [removed.as_str()]);
    let session = |fingerprint: String| async move {
        c.internal("node-1", "/internal/v1/ssh/verify")
            .json(&ortam_proto::SshVerifySessionReq { sandbox_id: id, key_fingerprint: fingerprint })
            .send()
            .await
            .unwrap()
            .json::<ortam_proto::SshVerifySessionResp>()
            .await
            .unwrap()
            .valid
    };
    assert!(!session(removed.clone()).await, "a session of the removed key is over");
    assert!(session(fingerprint_of(&keys[1])).await);
    // A key that is not on the list: nothing to remove, nothing revoked.
    let revocations = c.count("SELECT count(*) FROM ssh_revocations").await;
    assert_eq!(remove(&removed).await.0, 404);
    assert_eq!(remove("SHA256:nothing").await.0, 404);
    assert_eq!(c.count("SELECT count(*) FROM ssh_revocations").await, revocations);

    // Removes and adds at once do not disturb each other.
    let more: Vec<String> = (0..10).map(|_| new_ssh_key()).collect();
    let going: Vec<String> = keys[1..11].iter().map(|key| fingerprint_of(key)).collect();
    let (added, gone) = tokio::join!(
        futures_util::future::join_all(more.iter().map(|key| add("late".into(), key.clone()))),
        futures_util::future::join_all(going.iter().map(|fingerprint| remove(fingerprint))),
    );
    assert!(added.iter().all(|(status, _)| *status == 201) && gone.iter().all(|(status, _)| *status == 200));
    let after = listed().await;
    assert_eq!(after.len(), 50);
    assert!(more.iter().all(|key| after.iter().any(|(_, listed, _)| listed == key)));
    assert!(going.iter().all(|fingerprint| after.iter().all(|(_, _, listed)| listed != fingerprint)));

    // `PUT` still replaces the whole list.
    let put = c.http.put(&access).json(&serde_json::json!({"keys": [{"user_id": "only", "public_key": first}]}));
    assert_eq!(send(put).await.1["count"], 1);
    assert_eq!(listed().await.len(), 1);

    // A list holds at most 100 keys, exactly, also when more are added at once than fit.
    let max = ortam_control::ssh_access::MAX_SSH_KEYS;
    let many: Vec<String> = (0..max + 20).map(|_| new_ssh_key()).collect();
    let answers = futures_util::future::join_all(many.iter().map(|key| add("crowd".into(), key.clone()))).await;
    let fitted: Vec<&String> = many.iter().zip(&answers).filter(|(_, (status, _))| *status == 201).map(|(key, _)| key).collect();
    assert_eq!(fitted.len(), max - 1, "one key was on the list");
    for (status, refused) in answers.iter().filter(|(status, _)| *status != 201) {
        assert_eq!(*status, 409, "{refused}");
        assert_eq!(
            refused["error"],
            "ssh_key_limit_reached: a Sandbox's SSH access list holds at most 100 keys; remove one first"
        );
    }
    let full = listed().await;
    assert_eq!(full.len(), max);
    // A key that is on the full list is still answered as being there.
    assert_eq!(add("crowd".into(), fitted[0].clone()).await.0, 200);
    assert_eq!(add("another-user".into(), fitted[0].clone()).await.0, 409, "that user's entry would be one more");
    // Removing one makes room for one.
    let leaving = full.iter().find(|(_, key, _)| key == fitted[0]).unwrap().2.clone();
    assert_eq!(remove(&leaving).await.0, 200);
    assert_eq!(add("late".into(), new_ssh_key()).await.0, 201);
    assert_eq!(add("late".into(), new_ssh_key()).await.0, 409);
    assert_eq!(listed().await.len(), max);
    // `PUT` takes a full list and refuses a longer one, which changes nothing.
    let grants = |keys: &[String]| -> serde_json::Value {
        let keys: Vec<_> = keys.iter().map(|key| serde_json::json!({"user_id": "u", "public_key": key})).collect();
        serde_json::json!({ "keys": keys })
    };
    let (status, refused) = send(c.http.put(&access).json(&grants(&many[..max + 1]))).await;
    assert_eq!(status, 400, "{refused}");
    assert_eq!(refused["error"], "a Sandbox's SSH access list holds at most 100 keys; this one has 101");
    assert_eq!(listed().await.len(), max);
    assert_eq!(send(c.http.put(&access).json(&grants(&many[..max]))).await.1["count"], max);
    let put = c.http.put(&access).json(&serde_json::json!({"keys": [{"user_id": "only", "public_key": first}]}));
    assert_eq!(send(put).await.0, 200);

    // A Deleted Sandbox takes no key and gives none up.
    let only = listed().await[0].2.clone();
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    assert_eq!(send(c.http.delete(c.url(&format!("/v1/sandboxes/{id}")))).await.0, 200);
    assert_eq!(add("late".into(), new_ssh_key()).await.0, 409);
    assert_eq!(remove(&only).await.0, 409);
}

#[tokio::test]
async fn whoami_names_the_key_and_the_organization_it_acts_in() {
    let c = TestCluster::start(0, 0).await;
    let bootstrap_organization: Uuid =
        sqlx::query_scalar("SELECT bootstrap_organization_id FROM cluster_state").fetch_one(&c.db).await.unwrap();
    let bootstrap_name: String = sqlx::query_scalar("SELECT name FROM organizations WHERE id = $1")
        .bind(bootstrap_organization)
        .fetch_one(&c.db)
        .await
        .unwrap();
    let (status, operator) = send(c.http.get(c.url("/v1/whoami"))).await;
    assert_eq!(status, 200);
    assert_eq!(
        operator,
        serde_json::json!({
            "key": {"id": key_id_of(&c.bootstrap_key), "name": "bootstrap", "scope": "operator"},
            "organization": {"id": bootstrap_organization, "name": bootstrap_name},
        })
    );

    // An organization key, of another organization and of the operator's own.
    let (acme, acme_key) = c.new_organization("acme").await;
    let (status, org) = send(acme_key.get(c.url("/v1/whoami"))).await;
    assert_eq!(status, 200);
    assert_eq!((&org["key"]["name"], &org["key"]["scope"]), (&serde_json::json!("test"), &serde_json::json!("org")));
    assert_eq!(org["organization"], serde_json::json!({"id": acme, "name": "acme"}));
    let (_, issued) = send(c.http.post(c.url("/v1/api-keys")).json(&serde_json::json!({"name": "agent"}))).await;
    let agent = client_with_key(issued["key"].as_str().unwrap());
    let (_, me) = send(agent.get(c.url("/v1/whoami"))).await;
    assert_eq!(me["key"], serde_json::json!({"id": issued["id"], "name": "agent", "scope": "org"}));
    assert_eq!(me["organization"], operator["organization"]);

    // No answer holds anything of a key's secret.
    for answer in [&operator, &org, &me] {
        let text = answer.to_string();
        assert!(!text.contains("ortam_") && !text.contains(secret_part(&c.bootstrap_key)), "{text}");
    }
    // A revoked key is nobody.
    assert_eq!(send(c.http.delete(c.url(&format!("/v1/api-keys/{}", issued["id"].as_str().unwrap())))).await.0, 200);
    assert_eq!(send(agent.get(c.url("/v1/whoami"))).await.0, 401);
}

fn secret_part(key: &str) -> &str {
    key.splitn(3, '_').nth(2).unwrap()
}

/// A Sandbox on node-1 that is Lost with its disk intact there: its Stop could not be
/// confirmed, and the node then reported the VM gone.
async fn lost_with_intact_disk(c: &TestCluster, name: &str) -> Uuid {
    let id = c.running_sandbox(name, "node-1").await;
    c.n1.behavior.lock().unwrap().stop_http_500 = true;
    assert_eq!(c.stop_sandbox(id).await.0, 502);
    c.n1.behavior.lock().unwrap().stop_http_500 = false;
    c.heartbeat("node-1", vec![], vec![]).await;
    c.heartbeat("node-1", vec![], vec![]).await;
    let lost = c.get_sandbox(id).await;
    assert_eq!((lost["state"].as_str(), lost["recovery_state"].as_str()), (Some("Lost"), Some("local_disk_intact")), "{lost}");
    id
}

#[tokio::test]
async fn a_lost_sandbox_whose_disk_is_intact_on_its_server_starts_without_being_asked() {
    let c = &TestCluster::start(0, 0).await;
    let key = new_ssh_key();
    let n1_starts = || c.n1.start_calls.load(Ordering::SeqCst);

    // It loses nothing by starting, so a plain Start starts it, on its server, from its disk.
    let by_start = lost_with_intact_disk(c, "by-start").await;
    let before = n1_starts();
    let (status, started) = c.start_with(by_start, serde_json::json!({})).await;
    assert_eq!((status, &started["recovered_from"]), (200, &serde_json::json!("local_disk")), "{started}");
    assert_eq!((started["restored_from_s3"].as_bool(), started["node_id"].as_str()), (Some(false), Some("node-1")));
    assert_eq!(n1_starts(), before + 1);
    assert!(c.n1.last_start_req.lock().unwrap().clone().unwrap().restore_manifest.is_none(), "nothing was restored");

    // So does Execute.
    let by_exec = lost_with_intact_disk(c, "by-exec").await;
    let (status, launched) = c.execute(by_exec).await;
    assert_eq!(status, 202, "{launched}");
    assert_eq!(c.get_sandbox(by_exec).await["state"], "Running");

    // So does an SSH login through its server; through another server nothing is started.
    let by_ssh = lost_with_intact_disk(c, "by-ssh").await;
    let access = c.url(&format!("/v1/sandboxes/{by_ssh}/ssh-access/keys"));
    let (_, granted) = send(c.http.post(&access).json(&serde_json::json!({"user_id": "u", "public_key": key}))).await;
    let login = |node: &'static str| {
        c.internal(node, "/internal/v1/ssh/authorize").json(&ortam_proto::SshAuthorizeReq {
            sandbox_id: by_ssh,
            key_fingerprint: granted["key_fingerprint"].as_str().unwrap().to_owned(),
            public_key: key.clone(),
        })
    };
    let before = c.start_calls();
    let (status, elsewhere) = send(login("node-2")).await;
    assert_eq!((status, &elsewhere["allowed"]), (200, &serde_json::json!(false)), "{elsewhere}");
    assert!(elsewhere["reason"].as_str().unwrap().contains("did not run on this server last"), "{elsewhere}");
    assert_eq!((c.start_calls(), c.get_sandbox(by_ssh).await["state"].as_str()), (before, Some("Lost")));
    let allowed: ortam_proto::SshAuthorizeResp = login("node-1").send().await.unwrap().json().await.unwrap();
    assert!(allowed.allowed && allowed.vsock_socket.is_some());
    assert_eq!(c.get_sandbox(by_ssh).await["state"], "Running");

    // While its server does not answer, it is not started anywhere, asked or not: its disk
    // is the newest copy, and nothing may quietly take an older one.
    let waits = lost_with_intact_disk(c, "waits").await;
    sqlx::query("UPDATE nodes SET status = 'unreachable', last_heartbeat_at = now() - interval '1 hour' WHERE id = 'node-1'")
        .execute(&c.db)
        .await
        .unwrap();
    let before = c.start_calls();
    for body in [serde_json::json!({}), serde_json::json!({"recover": true})] {
        let (status, refused) = c.start_with(waits, body).await;
        assert_eq!(status, 409, "{refused}");
        assert!(!is_lost_refusal(&refused), "{refused}");
    }
    assert_eq!(c.start_calls(), before);

    // Once that server is confirmed gone, starting it means going back to its restore point,
    // or to nothing: that is refused until it is asked for, like for any other Lost Sandbox.
    assert_eq!(c.http.post(c.url("/v1/nodes/node-1/fence-confirm")).send().await.unwrap().status(), 200);
    let (status, refused) = c.start_with(waits, serde_json::json!({})).await;
    assert!(status == 409 && is_lost_refusal(&refused), "{refused}");
    assert!(refused["error"].as_str().unwrap().contains("an empty disk: it was never saved"), "{refused}");
    let (status, refused) = c.execute(waits).await;
    assert!(status == 409 && is_lost_refusal(&refused), "{refused}");
    assert_eq!(c.start_calls(), before);
    let (status, recovered) = c.recover_sandbox(waits, Some("node-2")).await;
    assert_eq!((status, &recovered["recovered_from"]), (200, &serde_json::json!("empty")), "{recovered}");
}

static PICKED: AtomicUsize = AtomicUsize::new(0);

/// A name generator whose first two picks are the same name.
fn same_name_twice() -> String {
    match PICKED.fetch_add(1, Ordering::SeqCst) {
        0 | 1 => "sandbox-picked".to_owned(),
        n => format!("sandbox-pick-{n}"),
    }
}

#[tokio::test]
async fn a_picked_name_that_is_taken_is_picked_again_a_few_times() {
    let c = TestCluster::start(0, 0).await;
    // The same Control, with a name generator the test decides.
    let serve_with = |generated_name: fn() -> String| {
        let st = ControlState { generated_name, ..c.control.clone() };
        async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/v1/sandboxes", listener.local_addr().unwrap());
            tokio::spawn(ortam_pki::serve(listener, None, PUBLIC_LIMITS, build_router(st)));
            url
        }
    };
    let create = |url: &str| send(c.http.post(url).json(&serde_json::json!({})));

    // The first pick is free. The next Create picks it again, finds it taken, and picks on.
    let picking = serve_with(same_name_twice).await;
    let (status, first) = create(&picking).await;
    assert_eq!((status, first["name"].as_str()), (201, Some("sandbox-picked")), "{first}");
    let (status, second) = create(&picking).await;
    assert_eq!((status, second["name"].as_str()), (201, Some("sandbox-pick-2")), "{second}");
    assert_eq!(c.get_sandbox(json_uuid(&second["id"])).await["name"], "sandbox-pick-2");

    // A generator that never finds a free name is given up on after a few picks, with an
    // answer that says to try again, and nothing is created.
    static STUCK: AtomicUsize = AtomicUsize::new(0);
    fn always_the_same() -> String {
        STUCK.fetch_add(1, Ordering::SeqCst);
        "sandbox-picked".to_owned()
    }
    let stuck = serve_with(always_the_same).await;
    let (status, refused) = create(&stuck).await;
    assert_eq!(status, 503, "{refused}");
    assert_eq!(refused["error"], "every name Ortam picked is taken; try again, or give a name");
    assert_eq!(STUCK.load(Ordering::SeqCst), ortam_control::sandboxes::GENERATED_NAME_PICKS);
    assert_eq!(c.count("SELECT count(*) FROM sandboxes").await, 2);
    // A name the caller gave is tried once.
    let named = send(c.http.post(&stuck).json(&serde_json::json!({"name": "sandbox-picked"}))).await;
    assert_eq!(named.0, 409, "{}", named.1);
    assert_eq!(STUCK.load(Ordering::SeqCst), ortam_control::sandboxes::GENERATED_NAME_PICKS, "nothing was picked");
}

#[tokio::test]
async fn a_lost_sandbox_is_recovered_only_by_a_start_that_asks_for_it() {
    let c = &TestCluster::start_autosave(Duration::from_secs(3600), false).await;
    let id = c.running_sandbox("lost", "node-1").await;
    assert_eq!(autosave_sandbox(&c.control, id).await, "saved");
    let key = new_ssh_key();
    let access = c.url(&format!("/v1/sandboxes/{id}/ssh-access/keys"));
    let (status, granted) = send(c.http.post(&access).json(&serde_json::json!({"user_id": "u", "public_key": key}))).await;
    assert_eq!(status, 201, "{granted}");
    let login = |sandbox_id: Uuid, fingerprint: &serde_json::Value| {
        c.internal("node-2", "/internal/v1/ssh/authorize").json(&ortam_proto::SshAuthorizeReq {
            sandbox_id,
            key_fingerprint: fingerprint.as_str().unwrap().to_owned(),
            public_key: key.clone(),
        })
    };
    let execute = |sandbox_id: Uuid| {
        c.http
            .post(c.url(&format!("/v1/sandboxes/{sandbox_id}/executions")))
            .json(&serde_json::json!({"argv": ["/bin/true"]}))
    };
    let starts = || c.start_calls();

    // Its server is gone: the Sandbox is Lost, and what it would come back from is older
    // than what was on that server.
    c.time_out("node-1").await;
    assert_eq!(c.http.post(c.url("/v1/nodes/node-1/fence-confirm")).send().await.unwrap().status(), 200);
    let lost = c.get_sandbox(id).await;
    assert_eq!((&lost["state"], &lost["recovery_state"]), (&serde_json::json!("Lost"), &serde_json::json!("rollback_to_restore_point")));
    let saved_at = lost["restore_point"]["captured_at"].as_str().unwrap();
    let started_before = starts();

    // A plain Start does not recover it. The refusal says what recovering means, from when
    // the restore point is, and how to ask for it.
    for body in [serde_json::json!({}), serde_json::json!({"recover": false}), serde_json::json!({"preferred_node_id": "node-2"})] {
        let (status, refused) = c.start_with(id, body).await;
        assert_eq!(status, 409, "{refused}");
        assert!(is_lost_refusal(&refused), "{refused}");
        let saved: DateTime<Utc> = saved_at.parse().unwrap();
        let said = refused["error"].as_str().unwrap();
        let at = saved.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        assert!(said.contains(&format!("its last restore point, saved at {at}")), "{said}");
        assert!(said.contains("changes made after that are not in it"), "{said}");
        assert!(said.ends_with("call Start with {\"recover\": true}"), "{said}");
        assert_eq!(refused["restore_point"]["id"], lost["restore_point"]["id"]);
        assert_eq!(refused["restore_point"]["captured_at"], lost["restore_point"]["captured_at"]);
        assert_eq!(refused["recovery_state"], "rollback_to_restore_point");
    }
    // Nor does a start without a body, an Execute, or an SSH login.
    let (status, refused) = send(c.http.post(c.url(&format!("/v1/sandboxes/{id}/start")))).await;
    assert!(status == 409 && is_lost_refusal(&refused), "{refused}");
    let (status, refused) = send(execute(id)).await;
    assert!(status == 409 && is_lost_refusal(&refused), "{refused}");
    let (status, refused) = send(login(id, &granted["key_fingerprint"])).await;
    assert_eq!((status, &refused["allowed"]), (200, &serde_json::json!(false)), "{refused}");
    // Also not through the server it ran on last (node-2 from here to the login's answer).
    let ran_on = |node: &'static str| sqlx::query("UPDATE sandboxes SET node_id = $2 WHERE id = $1").bind(id).bind(node).execute(&c.db);
    ran_on("node-2").await.unwrap();
    let (status, refused) = send(login(id, &granted["key_fingerprint"])).await;
    assert!(status == 409 && is_lost_refusal(&refused), "{refused}");
    ran_on("node-1").await.unwrap();
    assert_eq!((starts(), c.get_sandbox(id).await["state"].as_str()), (started_before, Some("Lost")));
    assert_eq!(c.count("SELECT count(*) FROM executions").await, 0, "nothing was recorded to run");

    // A Sandbox that is lost between a request's look at it and its start is not recovered
    // either: Start decides under the Sandbox's row lock. Here the row is held while a Start,
    // an Execute and an SSH login arrive that all saw it Stopped.
    let (_, racy) = c.create_sandbox(serde_json::json!({"name": "racy"})).await;
    let racy = json_uuid(&racy["id"]);
    let racy_access = c.url(&format!("/v1/sandboxes/{racy}/ssh-access/keys"));
    let (_, racy_key) = send(c.http.post(&racy_access).json(&serde_json::json!({"user_id": "u", "public_key": key}))).await;
    // The login's node is where it ran last.
    sqlx::query("UPDATE sandboxes SET node_id = 'node-2' WHERE id = $1").bind(racy).execute(&c.db).await.unwrap();
    let mut held = c.db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM sandboxes WHERE id = $1 FOR UPDATE").bind(racy).execute(&mut *held).await.unwrap();
    let arriving = tokio::spawn({
        let (start, exec, ssh) = (
            c.http.post(c.url(&format!("/v1/sandboxes/{racy}/start"))),
            execute(racy),
            login(racy, &racy_key["key_fingerprint"]),
        );
        async move { tokio::join!(send(start), send(exec), send(ssh)) }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!arriving.is_finished(), "the requests wait for the Sandbox's row");
    sqlx::query("UPDATE sandboxes SET state = 'Lost', recovery_state = 'rollback_to_restore_point' WHERE id = $1")
        .bind(racy)
        .execute(&mut *held)
        .await
        .unwrap();
    held.commit().await.unwrap();
    let (start, exec, ssh) = arriving.await.unwrap();
    for (what, (status, refused)) in [("Start", start), ("Execute", exec), ("an SSH login", ssh)] {
        assert!(status == 409 && is_lost_refusal(&refused), "{what}: {status} {refused}");
        // It was never saved, and the refusal says so.
        assert!(refused["error"].as_str().unwrap().contains("an empty disk: it was never saved"), "{refused}");
        assert_eq!(refused["restore_point"], serde_json::Value::Null);
    }
    assert_eq!((starts(), c.get_sandbox(racy).await["state"].as_str()), (started_before, Some("Lost")));

    // A Start that asks for it recovers the Sandbox from its restore point.
    let (status, recovered) = c.recover_sandbox(id, Some("node-2")).await;
    assert_eq!((status, &recovered["restored_from_s3"]), (200, &serde_json::json!(true)), "{recovered}");
    assert_eq!(recovered["recovered_from"], "restore_point");
    assert_eq!(starts(), started_before + 1);
    let restored_from = c.n2.last_start_req.lock().unwrap().clone().unwrap().restore_point_id;
    assert_eq!(restored_from, Some(json_uuid(&lost["restore_point"]["id"])));
    let (status, never_saved) = c.recover_sandbox(racy, None).await;
    assert_eq!((status, &never_saved["recovered_from"]), (200, &serde_json::json!("empty")), "{never_saved}");
    // Asking for it on a Sandbox that is not Lost is a plain Start, which recovered nothing.
    let (status, running) = c.recover_sandbox(id, None).await;
    assert_eq!((status, &running["recovered_from"]), (200, &serde_json::Value::Null), "{running}");
    assert_eq!(starts(), started_before + 2);
}
