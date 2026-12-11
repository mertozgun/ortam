//! Reading an Execution's output: the bytes once, and a read that waits for news instead of
//! being asked again and again.

use super::*;
use base64::Engine as _;

fn decoded(answer: &serde_json::Value, field: &str) -> String {
    let bytes = base64::engine::general_purpose::STANDARD.decode(answer[field].as_str().unwrap()).unwrap();
    String::from_utf8(bytes).unwrap()
}

/// A Running Sandbox with one Execution on the node that keeps output.
async fn running_execution(c: &TestCluster, cli: &Cli, node: &CliNode) -> (Uuid, Uuid) {
    let dev = json_uuid(&cli.ok_json(&["create", "dev"]).await["id"]);
    let detached = cli.ok(&["exec", "--detach", "dev", "sleep", "600"]).await;
    let exec_id: Uuid = detached.trim().parse().unwrap();
    node.spools.launched(exec_id).await;
    assert_eq!(c.executions_of(dev).await, [exec_id]);
    (dev, exec_id)
}

#[tokio::test]
async fn an_output_read_carries_the_bytes_once_and_waits_for_news_within_bounds() {
    let (c, node, cli) = cluster_with_cli().await;
    let (_, exec_id) = running_execution(&c, &cli, &node).await;
    let output = c.url(&format!("/v1/executions/{exec_id}/output"));
    let read = |query: &str| {
        let request = c.http.get(format!("{output}?{query}"));
        async move {
            let asked = Instant::now();
            let (status, answer) = send(request).await;
            (status, answer, asked.elapsed())
        }
    };
    let waiting = || node.spools.waiting.load(Ordering::SeqCst);
    let last_wait = || *node.spools.waits.lock().unwrap().last().unwrap();

    // Both streams from their offsets, each byte once, as base64.
    node.spools.write(exec_id, "out\n", "err\n");
    let (status, answer, _) = read("").await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(
        answer,
        serde_json::json!({
            "stdout_b64": "b3V0Cg==",
            "stderr_b64": "ZXJyCg==",
            "stdout_next_offset": 4,
            "stderr_next_offset": 4,
            "stdout_total_bytes": 4,
            "stderr_total_bytes": 4,
            "finished": false,
        })
    );
    let (_, rest, _) = read("stdout_offset=1&stderr_offset=4&limit=2").await;
    assert_eq!((decoded(&rest, "stdout_b64").as_str(), decoded(&rest, "stderr_b64").as_str()), ("ut", ""));
    assert_eq!((&rest["stdout_next_offset"], &rest["stderr_next_offset"]), (&serde_json::json!(3), &serde_json::json!(4)));

    // Without `wait_ms`, a read that finds nothing new answers at once.
    let (_, nothing, took) = read("stdout_offset=4&stderr_offset=4").await;
    assert_eq!((decoded(&nothing, "stdout_b64").as_str(), &nothing["finished"]), ("", &serde_json::json!(false)));
    assert!(took < Duration::from_secs(3), "{took:?}");
    assert_eq!(last_wait(), 0);

    // With it, the read is held until there is output. While it waits it holds no database
    // connection: every connection of Control's pool is idle at some moment of the wait.
    let held = tokio::spawn(read("stdout_offset=4&stderr_offset=4&wait_ms=30000"));
    wait_for("the read to wait at the node", || async { waiting() == 1 }).await;
    wait_for("the waiting read to hold no database connection", || async {
        waiting() == 1 && c.control.db.num_idle() == c.control.db.size() as usize
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!held.is_finished(), "the read answered before there was anything");
    let written = Instant::now();
    node.spools.write(exec_id, "", "late\n");
    let (status, answer, _) = held.await.unwrap();
    assert_eq!((status, decoded(&answer, "stderr_b64").as_str()), (200, "late\n"));
    assert!(written.elapsed() < Duration::from_secs(2), "{:?}", written.elapsed());

    // At its time, a read that still has nothing answers with nothing.
    let (status, nothing, took) = read("stdout_offset=4&stderr_offset=9&wait_ms=700").await;
    assert_eq!((status, decoded(&nothing, "stdout_b64").as_str(), &nothing["finished"]), (200, "", &serde_json::json!(false)));
    assert!(took >= Duration::from_millis(700) && took < Duration::from_secs(5), "{took:?}");
    // A wait longer than Control's deadline for other node calls (10 seconds in this
    // cluster) is still answered, not failed: a waiting read has a deadline of its own.
    let (status, nothing, took) = read("stdout_offset=4&stderr_offset=9&wait_ms=11000").await;
    assert_eq!((status, &nothing["finished"]), (200, &serde_json::json!(false)), "{nothing}");
    assert!(took >= Duration::from_secs(11), "{took:?}");
    // The longest wait is 30 seconds, whatever is asked for.
    let long = tokio::spawn(read("stdout_offset=4&stderr_offset=9&wait_ms=3600000"));
    wait_for("the read to wait at the node", || async { waiting() == 1 }).await;
    assert_eq!(last_wait(), ortam_control::executions::MAX_OUTPUT_WAIT_MS);

    // Only so many reads wait at once, so that waiting reads cannot fill the listener. One
    // more is answered at once, as if it had not asked to wait.
    let here = std::net::IpAddr::from([127, 0, 0, 1]);
    let all_but_the_one_waiting = ortam_control::executions::MAX_OUTPUT_WAITERS - 1;
    let others: Vec<_> = (0..all_but_the_one_waiting).map(|_| c.control.output_waiters.take_logged_in(here).unwrap()).collect();
    assert!(c.control.output_waiters.take_logged_in(here).is_err(), "the read that waits holds the last slot");
    let (status, nothing, took) = read("stdout_offset=4&stderr_offset=9&wait_ms=30000").await;
    assert_eq!((status, &nothing["finished"]), (200, &serde_json::json!(false)));
    assert!(took < Duration::from_secs(3), "{took:?}");
    assert_eq!(last_wait(), 0);
    drop(others);

    // Nor do the waiting reads of one source take all of that source's connections: beyond
    // half of them a read from there is answered at once, while others still wait. The same
    // Control is reached here as from a network address.
    let office = std::net::IpAddr::from([203, 0, 113, 9]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let from_office = format!("http://{}/v1/executions/{exec_id}/output", listener.local_addr().unwrap());
    tokio::spawn(ortam_pki::serve_seen_from(listener, None, PUBLIC_LIMITS, build_router(c.control.clone()), office));
    let office_waiters: Vec<_> = (0..ortam_control::executions::MAX_OUTPUT_WAITERS_PER_SOURCE)
        .map(|_| c.control.output_waiters.take_logged_in(office).unwrap())
        .collect();
    // Its connection is closed with the answer, for an organization key as for an operator
    // key: the followers beyond the limit ask again and again, and must not sit on the
    // connections the limit keeps free.
    let (_, issued) = send(c.http.post(c.url("/v1/api-keys")).json(&serde_json::json!({"name": "agent"}))).await;
    let agent = client_with_key(issued["key"].as_str().unwrap());
    for client in [&c.http, &agent] {
        let asked = Instant::now();
        let answer = client
            .get(format!("{from_office}?stdout_offset=4&stderr_offset=9&wait_ms=30000"))
            .send()
            .await
            .unwrap();
        assert_eq!((answer.status().as_u16(), last_wait()), (200, 0));
        assert_eq!(answer.headers().get("connection").map(|v| v.to_str().unwrap()), Some("close"));
        assert_eq!(answer.json::<serde_json::Value>().await.unwrap()["finished"], false);
        assert!(asked.elapsed() < Duration::from_secs(3), "{:?}", asked.elapsed());
    }
    // Also when the answer is a failure: the Sandbox's server does not answer the read.
    node.spools.failing.store(500, Ordering::SeqCst);
    for client in [&c.http, &agent] {
        let failed = client
            .get(format!("{from_office}?stdout_offset=4&stderr_offset=9&wait_ms=30000"))
            .send()
            .await
            .unwrap();
        assert_eq!(failed.status(), 502);
        assert_eq!(failed.headers().get("connection").map(|v| v.to_str().unwrap()), Some("close"));
    }
    node.spools.failing.store(0, Ordering::SeqCst);
    // A read that asked for no wait keeps its connection.
    let unasked = agent.get(format!("{from_office}?stdout_offset=4&stderr_offset=9")).send().await.unwrap();
    assert_eq!((unasked.status().as_u16(), unasked.headers().get("connection")), (200, None));
    drop(office_waiters);
    let from_there = tokio::spawn(send(c.http.get(format!("{from_office}?stdout_offset=4&stderr_offset=9&wait_ms=30000"))));
    wait_for("a read from that source to wait once it has room", || async { waiting() == 2 }).await;

    // The end of the Execution ends the wait too, and the permit of a read that has been
    // answered is free again.
    assert!(!long.is_finished());
    node.complete(&c, exec_id, "exited", Some(0)).await;
    let (status, ended, _) = long.await.unwrap();
    assert_eq!((status, &ended["finished"], decoded(&ended, "stdout_b64").as_str()), (200, &serde_json::json!(true), ""));
    assert_eq!(from_there.await.unwrap().1["finished"], true);
    wait_for("the slots of the answered reads to be free", || async {
        let free: Vec<_> = (0..ortam_control::executions::MAX_OUTPUT_WAITERS).map(|_| c.control.output_waiters.take_logged_in(here)).collect();
        free.iter().all(Result::is_ok)
    })
    .await;
    // Nothing is waited for once it has ended.
    let (_, ended, took) = read("stdout_offset=4&stderr_offset=9&wait_ms=30000").await;
    assert_eq!(ended["finished"], true);
    assert!(took < Duration::from_secs(3), "{took:?}");
}

#[tokio::test]
async fn cli_follows_an_execution_with_one_held_read_and_does_not_poll() {
    let (c, node, cli) = cluster_with_cli().await;
    let dev = json_uuid(&cli.ok_json(&["create", "dev"]).await["id"]);
    let reads = || node.spools.reads.load(Ordering::SeqCst);
    let waiting = || node.spools.waiting.load(Ordering::SeqCst);

    // A command that prints nothing for a while costs one read, which waits.
    let mut running = cli.tool(&["exec", "dev", "sleep", "600"]).spawn().unwrap();
    let exec_id = c.next_execution(dev, 0).await;
    wait_for("the read to wait at the node", || async { waiting() == 1 }).await;
    let before = reads();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!((reads(), waiting()), (before, 1), "the quiet command was asked about again");
    // Its output is shown as soon as it is there, and the next read waits again.
    node.spools.write(exec_id, "done waiting\n", "");
    read_until(running.stdout.as_mut().unwrap(), "done waiting\n").await;
    wait_for("the next read to wait at the node", || async { waiting() == 1 }).await;
    assert_eq!(reads(), before + 1);
    // And its end is seen at once.
    let ended_at = Instant::now();
    node.complete(&c, exec_id, "exited", Some(4)).await;
    let ended = cli.finish(running).await;
    assert_eq!((ended.code, ended.stderr.as_str()), (4, ""));
    assert!(ended_at.elapsed() < Duration::from_secs(3), "{:?}", ended_at.elapsed());

    // When the API holds no more reads (too many wait already), the tool neither fails nor
    // spins: it asks again after a pause, at most about once a second.
    let here = std::net::IpAddr::from([127, 0, 0, 1]);
    let taken: Vec<_> =
        (0..ortam_control::executions::MAX_OUTPUT_WAITERS).map(|_| c.control.output_waiters.take_logged_in(here).unwrap()).collect();
    let mut running = cli.tool(&["exec", "dev", "sleep", "600"]).spawn().unwrap();
    let exec_id = c.next_execution(dev, 1).await;
    node.spools.launched(exec_id).await;
    let before = reads();
    tokio::time::sleep(Duration::from_secs(4)).await;
    let asked = reads() - before;
    assert!((2..=10).contains(&asked), "{asked} reads in 4 seconds");
    assert_eq!(waiting(), 0);
    node.spools.write(exec_id, "still shown\n", "");
    read_until(running.stdout.as_mut().unwrap(), "still shown\n").await;
    drop(taken);
    node.complete(&c, exec_id, "exited", Some(0)).await;
    assert_eq!(cli.finish(running).await.code, 0);
}

#[tokio::test]
async fn the_output_of_a_deleted_sandbox_is_gone_at_once_whatever_its_server_still_holds() {
    let (c, node, cli) = cluster_with_cli().await;
    let (dev, exec_id) = running_execution(&c, &cli, &node).await;
    let output = c.url(&format!("/v1/executions/{exec_id}/output"));
    let held_read = || {
        let request = c.http.get(format!("{output}?wait_ms=30000"));
        tokio::spawn(async move {
            let asked = Instant::now();
            let (status, answer) = send(request).await;
            (status, answer, asked.elapsed())
        })
    };
    let waiting = || node.spools.waiting.load(Ordering::SeqCst);
    let gone = serde_json::json!({"error": "sandbox deleted; execution output removed"});
    // A node that has not cleaned up yet: it keeps the output, and goes on serving it.
    node.spools.slow_to_clean_up.store(true, Ordering::SeqCst);

    // A read that waits while another Sandbox is deleted goes on waiting.
    let other = json_uuid(&cli.ok_json(&["create", "other", "--no-start"]).await["id"]);
    let read = held_read();
    wait_for("the read to wait at the node", || async { waiting() == 1 }).await;
    assert_eq!(send(c.http.delete(c.url(&format!("/v1/sandboxes/{other}")))).await.0, 200);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!read.is_finished(), "ended by the Delete of another Sandbox");

    // The Delete of its own Sandbox ends it at once, with the answer a new read gets.
    let deleted_at = Instant::now();
    assert_eq!(send(c.http.delete(c.url(&format!("/v1/sandboxes/{dev}")))).await.0, 200);
    let (status, answer, _) = read.await.unwrap();
    assert_eq!((status, &answer), (404, &gone));
    assert!(deleted_at.elapsed() < Duration::from_secs(5), "{:?}", deleted_at.elapsed());
    node.spools.write(exec_id, "written after the delete\n", "");
    assert_eq!(send(c.http.get(&output)).await, (404, gone.clone()));

    // Also when the Sandbox became Deleted without this Control saying so, and the node then
    // answers a read that was waiting with output: what the node answered is not given out.
    let (again, exec_id) = {
        let again = json_uuid(&cli.ok_json(&["create", "again"]).await["id"]);
        let exec_id: Uuid = cli.ok(&["exec", "--detach", "again", "sleep", "600"]).await.trim().parse().unwrap();
        node.spools.launched(exec_id).await;
        (again, exec_id)
    };
    let output = c.url(&format!("/v1/executions/{exec_id}/output"));
    let request = c.http.get(format!("{output}?wait_ms=30000"));
    // The node may still hold the read Control gave up on above, until its own bound.
    let still_held = waiting();
    let read = tokio::spawn(send(request));
    wait_for("the read to wait at the node", || async { waiting() == still_held + 1 }).await;
    sqlx::query("UPDATE sandboxes SET state = 'Deleted' WHERE id = $1").bind(again).execute(&c.db).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!read.is_finished());
    node.spools.write(exec_id, "a secret printed late\n", "");
    assert_eq!(read.await.unwrap(), (404, gone));
}

#[tokio::test]
async fn output_that_no_longer_exists_is_answered_as_gone_with_the_reason() {
    let (c, node, cli) = cluster_with_cli().await;
    let (_, exec_id) = running_execution(&c, &cli, &node).await;
    let output = c.url(&format!("/v1/executions/{exec_id}/output"));
    let read = || send(c.http.get(&output));
    let ended_secs_ago = |secs: i32| {
        sqlx::query("UPDATE executions SET finished_at = now() - make_interval(secs => $2) WHERE id = $1")
            .bind(exec_id)
            .bind(f64::from(secs))
            .execute(&c.db)
    };
    let empty_and_open = |answer: &serde_json::Value| {
        (answer["stdout_total_bytes"].as_u64(), answer["finished"].as_bool()) == (Some(0), Some(false))
    };
    let gone = |(status, answer): (u16, serde_json::Value)| {
        assert_eq!((status, &answer["reason"]), (410, &serde_json::json!("not_kept")), "{answer}");
        assert!(answer["error"].as_str().unwrap().starts_with("execution_output_gone: "), "{answer}");
    };

    // A running Execution that has written nothing: nothing so far.
    let (status, answer) = read().await;
    assert!(status == 200 && empty_and_open(&answer), "{answer}");
    // One its server holds nothing of: whether that is lost or still to come is not known, so
    // the read failed. It is neither gone nor an empty output.
    node.spools.forget(exec_id);
    assert_eq!(read().await.0, 502);

    // A read its server answers with "nothing of it" while the Execution ends: that answer
    // was about a live Execution, so it failed. The next read tells what there is.
    let held = node.spools.gone_held.write().await;
    let answers = node.spools.gone_answers.load(Ordering::SeqCst);
    let racing = tokio::spawn(send(c.http.get(&output)));
    wait_for("the server to find nothing of it", || async { node.spools.gone_answers.load(Ordering::SeqCst) > answers }).await;
    // An Execution that ended long ago without writing anything: its server holds that end,
    // and the answer is an empty output that has ended.
    node.complete(&c, exec_id, "exited", Some(0)).await;
    ended_secs_ago(60).await.unwrap();
    drop(held);
    assert_eq!(racing.await.unwrap().0, 502);
    let (status, answer) = read().await;
    assert_eq!((status, answer["stdout_total_bytes"].as_u64(), &answer["finished"]), (200, Some(0), &serde_json::json!(true)));

    // The Execution has just ended and its server holds nothing of it: the output is gone at
    // once, and the answer says so instead of "nothing yet". A read that waits is answered
    // the same way.
    ended_secs_ago(0).await.unwrap();
    node.spools.forget(exec_id);
    gone(read().await);
    gone(send(c.http.get(format!("{output}?wait_ms=200"))).await);
    // After a database restore its server may still run a launch from before it, until it has
    // cleared the restore: only then is what it does not hold gone.
    let clears_epoch = |epoch: i64| {
        sqlx::query("UPDATE nodes SET barrier_cleared_epoch = $2 WHERE id = $1").bind(node.id).bind(epoch).execute(&c.db)
    };
    sqlx::query("UPDATE cluster_state SET cluster_epoch = 2").execute(&c.db).await.unwrap();
    assert_eq!(read().await.0, 502);
    clears_epoch(2).await.unwrap();
    gone(read().await);
    // Only the server's own "nothing of it" says the output is gone: a read that fails there
    // is a read that failed.
    for failure in [400, 404, 500, 503] {
        node.spools.failing.store(failure, Ordering::SeqCst);
        assert_eq!(read().await.0, 502, "{failure}");
    }
    node.spools.failing.store(0, Ordering::SeqCst);

    // Its server holds an empty spool and has not marked the end there yet: right after the
    // end that is nothing so far, a while later the output is gone.
    ended_secs_ago(0).await.unwrap();
    node.spools.write(exec_id, "", "");
    let (status, answer) = read().await;
    assert!(status == 200 && empty_and_open(&answer), "{answer}");
    // A read that began right after the end and is answered a while later is still that.
    let waiting = || node.spools.waiting.load(Ordering::SeqCst);
    let began = waiting();
    let held = tokio::spawn(send(c.http.get(format!("{output}?wait_ms=2000"))));
    wait_for("the read to wait at the server", || async { waiting() > began }).await;
    ended_secs_ago(60).await.unwrap();
    let (status, answer) = held.await.unwrap();
    assert!(status == 200 && empty_and_open(&answer), "{answer}");
    clears_epoch(1).await.unwrap();
    let (status, answer) = read().await;
    assert!(status == 200 && empty_and_open(&answer), "{answer}");
    clears_epoch(2).await.unwrap();
    gone(read().await);
    // Bytes on one stream are output, not nothing.
    node.spools.write(exec_id, "", "late\n");
    let (status, answer) = read().await;
    assert_eq!((status, decoded(&answer, "stderr_b64").as_str()), (200, "late\n"), "{answer}");
    // Also when read from their end.
    let (status, answer) = send(c.http.get(format!("{output}?stderr_offset=5"))).await;
    assert_eq!((status, &answer["stderr_total_bytes"]), (200, &serde_json::json!(5)), "{answer}");
    node.spools.forget(exec_id);
    node.spools.write(exec_id, "out\n", "");
    let (status, answer) = send(c.http.get(format!("{output}?stdout_offset=4"))).await;
    assert_eq!((status, &answer["stdout_total_bytes"]), (200, &serde_json::json!(4)), "{answer}");
    node.spools.forget(exec_id);

    // Bytes its server does hold are given out, whether or not the server knows of the end.
    node.spools.write(exec_id, "kept\n", "");
    let (status, answer) = read().await;
    assert_eq!((status, decoded(&answer, "stdout_b64").as_str(), &answer["finished"]), (200, "kept\n", &serde_json::json!(false)));
    // An ended Execution whose output its server still holds is read as before, long after.
    node.spools.end(exec_id);
    let (status, answer) = read().await;
    assert_eq!((status, decoded(&answer, "stdout_b64").as_str(), &answer["finished"]), (200, "kept\n", &serde_json::json!(true)));

    // The server is confirmed gone: so is the output it held, whatever the Execution's state.
    c.time_out(node.id).await;
    let fenced = send(c.http.post(c.url(&format!("/v1/nodes/{}/fence-confirm", node.id)))).await;
    assert_eq!(fenced.0, 200, "{}", fenced.1);
    let (status, answer) = read().await;
    assert_eq!((status, &answer["reason"]), (410, &serde_json::json!("server_lost")), "{answer}");
}

#[tokio::test]
async fn reads_that_wait_keep_their_place_when_every_wait_is_taken() {
    let (c, node, cli) = cluster_with_cli().await;
    let (_, exec_id) = running_execution(&c, &cli, &node).await;
    let waiting = || node.spools.waiting.load(Ordering::SeqCst);
    let serve_from = |source: [u8; 4]| {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/v1/executions/{exec_id}/output?stdout_offset=4&stderr_offset=9&wait_ms=30000", listener.local_addr().unwrap());
        let listener = TcpListener::from_std(listener).unwrap();
        tokio::spawn(ortam_pki::serve_seen_from(listener, None, PUBLIC_LIMITS, build_router(c.control.clone()), source.into()));
        url
    };
    // Two reads from one address wait; every other wait is taken.
    let all_but_two = ortam_control::executions::MAX_OUTPUT_WAITERS - 2;
    let per_address = ortam_control::executions::MAX_OUTPUT_WAITERS_PER_SOURCE;
    let _others: Vec<_> = (0..all_but_two)
        .map(|i| c.control.output_waiters.take_logged_in([203, 0, 113, 50 + (i / per_address) as u8].into()).unwrap())
        .collect();
    let office = serve_from([203, 0, 113, 9]);
    let held: Vec<_> = (0..2).map(|_| tokio::spawn(c.http.get(&office).send())).collect();
    for _ in 0..100 {
        if waiting() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(waiting(), 2);
    // A read from another address takes neither's place: it is answered at once.
    let asked = Instant::now();
    let answer = c.http.get(serve_from([203, 0, 113, 10])).send().await.unwrap();
    assert_eq!(answer.status().as_u16(), 200);
    assert!(asked.elapsed() < Duration::from_secs(3), "{:?}", asked.elapsed());
    assert_eq!(waiting(), 2);
    for read in held {
        read.abort();
    }
}
