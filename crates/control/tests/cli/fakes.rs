//! What the real API cannot be made to do on demand, served by stand-ins: answers that fail
//! for a while, output that is gone, redirects.

use super::*;
use axum::extract::Query;
use axum::response::IntoResponse as _;

/// An API that fails the way a restarting one does: the first `failures` answers about an
/// Execution are `503`, then the Execution has finished.
async fn flaky_api(failures: usize) -> String {
    let asked = Arc::new(AtomicUsize::new(0));
    let status = get(move || {
        let asked = asked.clone();
        async move {
            match asked.fetch_add(1, Ordering::SeqCst) {
                n if n < failures => Err(StatusCode::SERVICE_UNAVAILABLE),
                _ => Ok(Json(serde_json::json!({"finished": true, "outcome": "exited", "exit_code": 3}))),
            }
        }
    });
    let output = get(|| async { Json(serde_json::json!({"stdout_b64": "", "stderr_b64": "", "finished": true})) });
    serve_fake(Router::new().route("/v1/executions/{id}", status).route("/v1/executions/{id}/output", output)).await
}

/// Serves `app` as a stand-in for the API, for what the real one cannot be made to do.
async fn serve_fake(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    url
}

/// A `Cli` that calls the API at `url` with a key from the environment, as an agent does.
fn cli_for(url: String) -> Cli {
    let mut cli = Cli::new();
    let key_file = cli.home.path().join("key");
    std::fs::write(&key_file, "ortam_0123456789abcdef_bm90LXRoZS1yZWFsLWtleQ\n").unwrap();
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    cli.env =
        vec![("ORTAM_API_URL".to_owned(), url), ("ORTAM_API_KEY_FILE".to_owned(), key_file.display().to_string())];
    cli
}

#[tokio::test]
async fn cli_keeps_following_an_execution_through_failures_that_pass() {
    let exec_id = Uuid::new_v4().to_string();
    // Three failed looks, then the outcome: the command's own exit code, not 125.
    let cli = cli_for(flaky_api(3).await);
    let ended = cli.run(&["--verbose", "logs", "--follow", &exec_id]).await;
    assert_eq!(ended.code, 3, "{}", ended.stderr);
    assert_eq!(ended.stderr.matches("-> 503").count(), 3, "{}", ended.stderr);

    // An Execution that has finished while its output cannot be read: the exit code stands,
    // and the missing output is said, in JSON too. It is never passed off as complete.
    let finished = get(|| async { Json(serde_json::json!({"finished": true, "outcome": "exited", "exit_code": 0})) });
    let no_output = get(|| async { StatusCode::BAD_GATEWAY });
    let app = Router::new().route("/v1/executions/{id}", finished).route("/v1/executions/{id}/output", no_output);
    let cli = cli_for(serve_fake(app).await);
    let ended = cli.run(&["logs", "--follow", &exec_id]).await;
    assert_eq!((ended.code, ended.stdout.as_str()), (0, ""));
    assert!(ended.stderr.starts_with("ortam: the end of the output could not be read: bad gateway (HTTP 502)"), "{}", ended.stderr);
    let ended = cli.run(&["--json", "logs", "--follow", &exec_id]).await;
    assert_eq!(ended.code, 0, "{}", ended.stderr);
    assert!(ended.json()["output_error"].as_str().unwrap().starts_with("bad gateway (HTTP 502)"), "{}", ended.stdout);
}

/// The end of the output is where the server says it is, not where a read found nothing more.
#[tokio::test]
async fn cli_reads_the_output_of_an_ended_execution_to_its_end() {
    #[derive(serde::Deserialize)]
    struct From {
        stdout_offset: u64,
    }
    // "late\n" comes a moment after the end is known, and then whether it is the end is said
    // or not.
    let api = |marks_the_end: bool| async move {
        let reads = Arc::new(AtomicUsize::new(0));
        let output = get(move |Query(from): Query<From>| async move {
            let late = reads.fetch_add(1, Ordering::SeqCst) > 2 && from.stdout_offset == 0;
            let finished = marks_the_end && (late || from.stdout_offset > 0);
            Json(serde_json::json!({"stdout_b64": if late { "bGF0ZQo=" } else { "" }, "stderr_b64": "", "finished": finished}))
        });
        let ended = get(|| async { Json(serde_json::json!({"finished": true, "outcome": "exited", "exit_code": 0})) });
        cli_for(serve_fake(Router::new().route("/v1/executions/{id}", ended).route("/v1/executions/{id}/output", output)).await)
    };
    let exec_id = Uuid::new_v4().to_string();
    let ended = api(true).await.run(&["logs", "--follow", &exec_id]).await;
    assert_eq!((ended.code, ended.stdout.as_str(), ended.stderr.as_str()), (0, "late\n", ""));
    // Output that may go on is not passed off as complete.
    let asked = Instant::now();
    let ended = api(false).await.run(&["logs", "--follow", &exec_id]).await;
    assert_eq!((ended.code, ended.stdout.as_str()), (0, "late\n"));
    assert_eq!(ended.stderr, "ortam: the end of the output could not be read: its server does not say that the output has ended\n");
    assert!((15..25).contains(&asked.elapsed().as_secs()), "{:?}", asked.elapsed());
}

/// Output that was read to its end is all there is, also when it is gone before the API knows
/// how the Execution ended.
#[tokio::test]
async fn cli_does_not_miss_output_that_it_has_read_to_the_end() {
    let (reads, looks) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let output = get(move || async move {
        let read = reads.fetch_add(1, Ordering::SeqCst);
        match read {
            0 => Ok(Json(serde_json::json!({"stdout_b64": "bGF0ZQo=", "stderr_b64": "", "finished": true}))),
            1 => Ok(Json(serde_json::json!({"stdout_b64": "", "stderr_b64": "", "finished": true}))),
            _ => Err(StatusCode::GONE),
        }
    });
    let status = get(move || async move {
        let ended = looks.fetch_add(1, Ordering::SeqCst) > 0;
        Json(serde_json::json!({"finished": ended, "outcome": ended.then_some("exited"), "exit_code": ended.then_some(0)}))
    });
    let cli = cli_for(serve_fake(Router::new().route("/v1/executions/{id}", status).route("/v1/executions/{id}/output", output)).await);
    let ended = cli.run(&["logs", "--follow", &Uuid::new_v4().to_string()]).await;
    assert_eq!((ended.code, ended.stdout.as_str(), ended.stderr.as_str()), (0, "late\n", ""));
}

/// An API with one Execution that runs until it is cancelled. The first `failures` answers
/// to the cancel are failures of the kind a restart causes. Returns its address and how often
/// the cancel was asked for.
async fn cancellable_api(failures: usize) -> (String, Arc<AtomicUsize>) {
    let (cancels, cancelled) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
    let (asked, done) = (cancels.clone(), cancelled.clone());
    let cancel = post(move || {
        let (asked, done) = (asked.clone(), done.clone());
        async move {
            match asked.fetch_add(1, Ordering::SeqCst) {
                n if n < failures && n % 2 == 0 => Err(StatusCode::SERVICE_UNAVAILABLE),
                n if n < failures => Err(StatusCode::BAD_GATEWAY),
                _ => {
                    done.store(true, Ordering::SeqCst);
                    Ok(Json(serde_json::json!({"finished": true, "outcome": "cancelled"})))
                }
            }
        }
    });
    let status = get(move || {
        let finished = cancelled.load(Ordering::SeqCst);
        async move { Json(serde_json::json!({"finished": finished, "outcome": finished.then_some("cancelled")})) }
    });
    #[derive(serde::Deserialize)]
    struct From {
        stdout_offset: usize,
    }
    let output = get(|Query(from): Query<From>| async move {
        // "started\n" on stdout, once.
        let started = if from.stdout_offset == 0 { "c3RhcnRlZAo=" } else { "" };
        Json(serde_json::json!({"stdout_b64": started, "stderr_b64": "", "finished": false}))
    });
    let launch = post(|| async { (StatusCode::ACCEPTED, Json(serde_json::json!({"id": Uuid::from_u128(7)}))) });
    let app = Router::new()
        .route("/v1/sandboxes/{id}/executions", launch)
        .route("/v1/executions/{id}", status)
        .route("/v1/executions/{id}/output", output)
        .route("/v1/executions/{id}/cancel", cancel);
    (serve_fake(app).await, cancels)
}

#[tokio::test]
async fn cli_cancels_again_while_the_cancel_fails_for_a_reason_that_passes() {
    let sandbox = Uuid::from_u128(1).to_string();
    let (api, cancels) = cancellable_api(2).await;
    let cli = cli_for(api);
    let mut running = cli.tool(&["exec", &sandbox, "sleep", "600"]).spawn().unwrap();
    read_until(running.stdout.as_mut().unwrap(), "started\n").await;
    assert_eq!(unsafe { libc::kill(running.id().unwrap() as i32, libc::SIGINT) }, 0);
    let ended = cli.finish(running).await;
    assert_eq!(ended.code, 130, "{}", ended.stderr);
    assert_eq!(cancels.load(Ordering::SeqCst), 3, "asked until it went through");

    // The terminal going away cancels as Ctrl-C does, with nowhere left to say so. It comes
    // as several signals in a row (SIGHUP more than once, SIGTERM from a supervisor): none of
    // them calls the cancel off, which here needs a second request to go through.
    let (api, cancels) = cancellable_api(1).await;
    let cli = cli_for(api);
    let mut running = cli.tool(&["exec", &sandbox, "sleep", "600"]).spawn().unwrap();
    read_until(running.stdout.as_mut().unwrap(), "started\n").await;
    drop((running.stdout.take(), running.stderr.take()));
    for signal in [libc::SIGHUP, libc::SIGHUP, libc::SIGTERM] {
        assert_eq!(unsafe { libc::kill(running.id().unwrap() as i32, signal) }, 0);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(cli.finish(running).await.code, 130);
    assert_eq!(cancels.load(Ordering::SeqCst), 2);

    // A second Ctrl-C does stop the wait: ortam ends, and says the Execution may still run.
    let (api, _) = cancellable_api(100).await;
    let cli = cli_for(api);
    let mut running = cli.tool(&["exec", &sandbox, "sleep", "600"]).spawn().unwrap();
    read_until(running.stdout.as_mut().unwrap(), "started\n").await;
    assert_eq!(unsafe { libc::kill(running.id().unwrap() as i32, libc::SIGINT) }, 0);
    read_until(running.stderr.as_mut().unwrap(), "Ctrl-C again to stop waiting").await;
    assert_eq!(unsafe { libc::kill(running.id().unwrap() as i32, libc::SIGINT) }, 0);
    let ended = cli.finish(running).await;
    assert_eq!(ended.code, 125);
    assert!(ended.stderr.contains("stopped waiting; the Execution may still be running"), "{}", ended.stderr);

    // Output nobody reads any more, from an Execution that had ended by itself: the cancel
    // changes nothing, and ortam does not say it cancelled.
    let ended_itself = || async { Json(serde_json::json!({"finished": true, "outcome": "exited", "exit_code": 0})) };
    let app = Router::new()
        .route("/v1/sandboxes/{id}/executions", post(|| async { Json(serde_json::json!({"id": Uuid::from_u128(7)})) }))
        .route("/v1/executions/{id}", get(ended_itself))
        .route("/v1/executions/{id}/cancel", post(ended_itself))
        .route("/v1/executions/{id}/output", get(|| async { Json(serde_json::json!({"stdout_b64": "c3RhcnRlZAo=", "stderr_b64": "", "finished": false})) }));
    let cli = cli_for(serve_fake(app).await);
    let mut running = cli.tool(&["exec", &sandbox, "cat", "big.log"]).spawn().unwrap();
    read_until(running.stdout.as_mut().unwrap(), "started\n").await;
    drop(running.stdout.take());
    let ended = cli.finish(running).await;
    assert_eq!(ended.code, 125);
    assert!(ended.stderr.contains("the Execution had already finished"), "{}", ended.stderr);
    assert!(!ended.stderr.contains("was cancelled"), "{}", ended.stderr);

    // A launch the API could not confirm may be running: the error says so before "retry".
    let unconfirmed = post(|| async { StatusCode::BAD_GATEWAY });
    let cli = cli_for(serve_fake(Router::new().route("/v1/sandboxes/{id}/executions", unconfirmed)).await);
    let (code, said) = cli.refused(&["exec", &sandbox, "make", "deploy"]).await;
    assert_eq!(code, 125);
    assert!(said.starts_with("ortam: the command may have been launched and may be running"), "{said}");
    // Not when the API refused before launching anything, or was never reached.
    let no_capacity = post(|| async { StatusCode::SERVICE_UNAVAILABLE });
    let mut cli = cli_for(serve_fake(Router::new().route("/v1/sandboxes/{id}/executions", no_capacity)).await);
    let (_, said) = cli.refused(&["exec", &sandbox, "make", "deploy"]).await;
    assert!(said.starts_with("ortam: service unavailable (HTTP 503)"), "{said}");
    // Port 0 takes no connection. (A port let go of could be another test's API by now.)
    cli.env[0].1 = "http://127.0.0.1:0".to_owned();
    let (_, said) = cli.refused(&["exec", &sandbox, "make", "deploy"]).await;
    assert!(said.starts_with("ortam: could not connect to"), "{said}");
    // A launch whose first try arrived and got no answer is in doubt, whatever the later
    // tries ran into. Here the API takes the request and is gone before it answers. Its port is
    // not one the system hands out, which another test's listener could get once it is free.
    let once = TcpListener::bind(free_addr()).await.unwrap();
    cli.env[0].1 = format!("http://{}", once.local_addr().unwrap());
    tokio::spawn(async move {
        let (mut arrived, _) = once.accept().await.unwrap();
        let _ = arrived.read(&mut [0u8; 4096]).await;
    });
    let (_, said) = cli.refused(&["exec", &sandbox, "make", "deploy"]).await;
    assert!(said.starts_with("ortam: the command may have been launched and may be running"), "{said}");
    assert!(said.contains("could not connect to"), "the last try could not connect: {said}");
    // Or were answered by something in front of the API that could not reach it.
    let asked = Arc::new(AtomicUsize::new(0));
    let behind_a_proxy = post(move || {
        let first = asked.fetch_add(1, Ordering::SeqCst) == 0;
        async move {
            let lost = futures_util::stream::once(async { Err::<Bytes, _>(std::io::Error::other("lost")) });
            match first {
                true => Response::new(axum::body::Body::from_stream(lost)),
                false => StatusCode::SERVICE_UNAVAILABLE.into_response(),
            }
        }
    });
    let cli = cli_for(serve_fake(Router::new().route("/v1/sandboxes/{id}/executions", behind_a_proxy)).await);
    let (_, said) = cli.refused(&["exec", &sandbox, "make", "deploy"]).await;
    assert!(said.starts_with("ortam: the command may have been launched and may be running"), "{said}");
    assert!(said.contains("service unavailable (HTTP 503)"), "the last try was refused: {said}");

    // A wrong address at login is said to be that, not a missing id.
    let not_an_api = serve_fake(Router::new()).await;
    let wrong = cli.run_with_stdin(&["login", "--url", &not_an_api], "ortam_0123456789abcdef_bm90LXRoZS1yZWFsLWtleQ\n").await;
    assert_eq!(wrong.stderr, format!("ortam: {not_an_api} does not answer as an Ortam API; check the address\n"));
}

#[tokio::test]
async fn cli_login_saves_nothing_when_its_key_file_went_away_while_the_key_was_checked() {
    // As when another login removes the key file this one was given, between its read of the
    // file and the API's answer.
    let asked = Arc::new(tokio::sync::Notify::new());
    let (reached, answer) = (asked.clone(), Arc::new(tokio::sync::Notify::new()));
    let release = answer.clone();
    let slow = get(move || {
        let (reached, answer) = (reached.clone(), answer.clone());
        async move {
            reached.notify_one();
            answer.notified().await;
            Json(serde_json::json!({"key": {"id": "0123456789abcdef", "name": "k", "scope": "org"}}))
        }
    });
    let api = serve_fake(Router::new().route("/v1/whoami", slow)).await;
    let cli = Cli::new();
    let key_file = cli.home.path().join("given.key");
    std::fs::write(&key_file, "ortam_0123456789abcdef_bm90LXRoZS1yZWFsLWtleQ\n").unwrap();
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();

    let login = cli.tool(&["login", "--url", &api, "--key-file", key_file.to_str().unwrap()]).spawn().unwrap();
    asked.notified().await;
    std::fs::remove_file(&key_file).unwrap();
    release.notify_one();
    let ended = cli.finish(login).await;
    assert_eq!(ended.code, 1);
    assert!(ended.stderr.contains("changed while the key was being checked; nothing was saved"), "{}", ended.stderr);
    assert!(!cli.config_dir().join("config.toml").exists());
}

#[tokio::test]
async fn cli_sends_the_key_only_to_the_address_it_was_given() {
    // An API that redirects elsewhere: the key must not follow.
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = seen.clone();
    let elsewhere = serve_fake(Router::new().fallback(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        async { Json(serde_json::json!({"sandboxes": [], "api_keys": [], "ok": true})) }
    }))
    .await;
    let redirecting = serve_fake(Router::new().fallback(move |request: Request| {
        let to = format!("{elsewhere}{}", request.uri());
        async move { (StatusCode::TEMPORARY_REDIRECT, [(axum::http::header::LOCATION, to)]) }
    }))
    .await;
    let cli = cli_for(redirecting);
    for command in [&["ls"][..], &["status"], &["create", "dev"]] {
        let (code, said) = cli.refused(command).await;
        assert_eq!(code, 1, "{said}");
        assert!(said.contains("temporary redirect"), "{said}");
    }
    assert_eq!(seen.load(Ordering::SeqCst), 0, "a request followed the redirect");
}

#[tokio::test]
async fn cli_calls_an_api_on_this_machine_directly_and_needs_no_home_for_it() {
    let api = serve_fake(Router::new().fallback(|| async { Json(serde_json::json!({"sandboxes": []})) })).await;
    // A proxy from the environment would take the key off this machine, unencrypted.
    let proxied = Arc::new(AtomicUsize::new(0));
    let counter = proxied.clone();
    let proxy = serve_fake(Router::new().fallback(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        async { Json(serde_json::json!({"sandboxes": [{"id": Uuid::nil(), "name": "from-the-proxy"}]})) }
    }))
    .await;
    let api_url = api.clone();
    let mut cli = cli_for(api);
    for name in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        cli.env.push((name.to_owned(), proxy.clone()));
    }
    assert_eq!(cli.ok_json(&["ls"]).await, serde_json::json!({"sandboxes": []}));
    assert_eq!(proxied.load(Ordering::SeqCst), 0, "a request went through the proxy");

    // A config file that cannot be parsed is no obstacle when the environment has it all.
    std::fs::create_dir_all(cli.config_dir()).unwrap();
    std::fs::write(cli.config_dir().join("config.toml"), "not = [toml").unwrap();
    assert_eq!(cli.ok_json(&["ls"]).await, serde_json::json!({"sandboxes": []}));
    cli.env.retain(|(name, _)| name != "ORTAM_API_KEY_FILE");
    assert!(cli.refused(&["ls"]).await.1.contains("config.toml"));

    // The two variables are all an agent sets: no HOME, no config directory.
    let bare = Tool::new(ortam())
        .args(["ls", "--json"])
        .env_clear()
        .env("ORTAM_API_URL", &api_url)
        .env("ORTAM_API_KEY_FILE", cli.home.path().join("key"))
        .output()
        .await
        .unwrap();
    assert!(bare.status.success(), "{}", String::from_utf8_lossy(&bare.stderr));
    assert_eq!(String::from_utf8_lossy(&bare.stdout), "{\n  \"sandboxes\": []\n}\n");
}

/// While no server can take a Start, the API says when to ask again: the tool waits, says once
/// what it waits for, and sends the same request again under the same key.
#[tokio::test]
async fn cli_waits_while_no_server_can_take_a_start_and_says_why() {
    let (c, node, operator) = cluster_with_cli().await;
    let dev = json_uuid(&operator.ok_json(&["create", "dev", "--no-start"]).await["id"]);
    let key_file = operator.config_dir().join(format!("api-key-{}", key_id_of(&c.bootstrap_key)));
    let (api, seen) = lossy_api(&c, |_, _| Lose::Nothing).await;
    let mut cli = Cli::new();
    cli.env = vec![("ORTAM_API_URL".to_owned(), api), ("ORTAM_API_KEY_FILE".to_owned(), key_file.display().to_string())];

    node.stub.behavior.lock().unwrap().start_no_vm_slot = true;
    let mut starting = cli.tool(&["start", "dev"]).spawn().unwrap();
    let mut stderr = starting.stderr.take().unwrap();
    let mut said = read_until(&mut stderr, "s)\n").await;
    node.stub.behavior.lock().unwrap().start_no_vm_slot = false;
    stderr.read_to_string(&mut said).await.unwrap();
    let started = cli.finish(starting).await;
    assert_eq!((started.code, started.stdout.as_str()), (0, "dev is Running\n"), "{said}");
    assert_eq!(said.matches("ortam: waiting: ").count(), 1, "{said}");
    assert!(said.starts_with("ortam: waiting: insufficient_vm_slots: ") && said.ends_with(" (asking again in 5 s)\n"), "{said}");
    let keys = keys_of(&seen, &format!("POST /v1/sandboxes/{dev}/start"));
    assert_eq!(keys.len(), 2, "refused once, then started");
    assert_eq!(keys[0], keys[1], "under the same key");
}

/// The wait is bounded: an answer that asks for longer than the tool waits ends the command
/// at once, and says so. A read is sent once, whatever it is told.
#[tokio::test]
async fn cli_gives_up_on_a_refusal_it_would_wait_too_long_for_and_never_sends_a_read_again() {
    let asked = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
    let log = asked.clone();
    let app = Router::new().fallback(move |request: Request| {
        let log = log.clone();
        async move {
            let key = request.headers().get("idempotency-key").map(|key| key.to_str().unwrap().to_owned());
            log.lock().unwrap().push((format!("{} {}", request.method(), request.uri().path()), key));
            let refusal = Json(serde_json::json!({"error": "no server can take this right now; try again later"}));
            let wait = if request.method() == axum::http::Method::GET { "1" } else { "601" };
            (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", wait)], refusal)
        }
    });
    let cli = cli_for(serve_fake(app).await);
    let id = Uuid::new_v4();

    let (code, said) = cli.refused(&["start", &id.to_string()]).await;
    assert_eq!(code, 1);
    assert_eq!(
        said,
        "ortam: the API asks to wait 601 s, longer than ortam waits (600 s): no server can take this right now; \
         try again later (HTTP 503); retry, and run `ortam status` if it keeps failing\n"
    );
    let (code, said) = cli.refused(&["ls"]).await;
    assert_eq!(code, 1);
    assert!(!said.contains("waiting"), "{said}");
    let asked = asked.lock().unwrap().clone();
    assert_eq!(
        asked.iter().map(|(what, _)| what.as_str()).collect::<Vec<_>>(),
        [format!("POST /v1/sandboxes/{id}/start").as_str(), "GET /v1/sandboxes"],
        "each sent once"
    );
    assert!(asked[0].1.is_some() && asked[1].1.is_none(), "the change has a key, the read none: {asked:?}");
}

/// Under `--json` the wait is not said: stderr holds the error object alone.
#[tokio::test]
async fn cli_json_waits_without_saying_so() {
    let starts = Arc::new(AtomicUsize::new(0));
    let counted = starts.clone();
    let start = axum::routing::post(move || {
        let counted = counted.clone();
        async move {
            match counted.fetch_add(1, Ordering::SeqCst) {
                0 => (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "1")], Json(serde_json::json!({"error": "no room"}))),
                _ => (StatusCode::CONFLICT, [("retry-after", "")], Json(serde_json::json!({"error": "cannot Start sandbox in state 'Deleted'"}))),
            }
        }
    });
    let cli = cli_for(serve_fake(Router::new().route("/v1/sandboxes/{id}/start", start)).await);
    let failed = cli.run(&["--json", "start", &Uuid::new_v4().to_string()]).await;
    assert_eq!(failed.code, 1);
    let error: serde_json::Value = serde_json::from_str(&failed.stderr).unwrap_or_else(|e| panic!("{e}: {}", failed.stderr));
    assert_eq!(error["http_status"], 409, "{error}");
    assert_eq!(starts.load(Ordering::SeqCst), 2, "waited, then asked again");
}

/// Ctrl-C while `ortam exec` waits for a server to take the Sandbox ends the wait: the command
/// is not launched after it.
#[tokio::test]
async fn cli_exec_stops_waiting_for_room_at_ctrl_c_and_launches_nothing() {
    let launches = Arc::new(AtomicUsize::new(0));
    let counted = launches.clone();
    let refuse = axum::routing::post(move || {
        let counted = counted.clone();
        async move {
            counted.fetch_add(1, Ordering::SeqCst);
            let refusal = Json(serde_json::json!({"error": "no server can take this right now; try again later"}));
            (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "5")], refusal)
        }
    });
    let cli = cli_for(serve_fake(Router::new().route("/v1/sandboxes/{id}/executions", refuse)).await);
    let mut running = cli.tool(&["exec", &Uuid::new_v4().to_string(), "--", "make", "deploy"]).spawn().unwrap();
    let mut stderr = running.stderr.take().unwrap();
    read_until(&mut stderr, "ortam: waiting: no server can take this right now; try again later (asking again in 5 s)\n").await;
    let pressed = std::time::Instant::now();
    assert_eq!(unsafe { libc::kill(running.id().unwrap() as i32, libc::SIGINT) }, 0);
    let mut said = String::new();
    stderr.read_to_string(&mut said).await.unwrap();
    let ended = cli.finish(running).await;
    assert!(pressed.elapsed() < Duration::from_secs(4), "it waited on after Ctrl-C: {said}");
    assert_eq!(ended.code, 125, "{said}");
    assert!(said.contains("ortam: stopped waiting: no server can take this right now"), "{said}");
    assert!(!said.contains("launched"), "nothing is being launched: {said}");
    assert_eq!(launches.load(Ordering::SeqCst), 1, "not asked again");
}

/// Where a test holds a request up: the stand-in says it is there and waits to be let go.
#[derive(Default)]
pub(super) struct Pause {
    reached: tokio::sync::Notify,
    go: tokio::sync::Notify,
}

/// What a lossy stand-in does with a request.
#[derive(Clone, Copy)]
pub(super) enum Lose {
    Nothing,
    /// The API carries the request out, and its answer is lost on the way back.
    Answer,
    /// As `Answer`, and the loss is noticed only once the test lets it be.
    AnswerLate(&'static Pause),
    /// The connection breaks while the API still works on the request.
    Connection,
}

/// The requests a lossy stand-in saw: `METHOD path` and the `Idempotency-Key` sent with it.
pub(super) type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;

/// The real API behind a stand-in that loses answers. `lose` is asked with each request
/// (`METHOD path`) and how many of that kind came before it.
pub(super) async fn lossy_api(c: &TestCluster, lose: impl Fn(&str, usize) -> Lose + Clone + Send + Sync + 'static) -> (String, Seen) {
    let seen = Seen::default();
    let (api, log) = (c.base_url.clone(), seen.clone());
    let app = Router::new().fallback(move |request: Request| {
        let (api, log, lose) = (api.clone(), log.clone(), lose.clone());
        async move {
            let (parts, body) = request.into_parts();
            let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            let what = format!("{} {}", parts.method, parts.uri.path());
            let header = |name: &str| parts.headers.get(name).map(|value| value.to_str().unwrap().to_owned());
            let earlier = {
                let mut log = log.lock().unwrap();
                log.push((what.clone(), header("idempotency-key")));
                log.iter().filter(|(kind, _)| *kind == what).count() - 1
            };
            let mut forward = reqwest::Client::new()
                .request(parts.method.as_str().parse().unwrap(), format!("{api}{}", parts.uri))
                .body(body);
            for name in ["authorization", "content-type", "idempotency-key"] {
                if let Some(value) = header(name) {
                    forward = forward.header(name, value);
                }
            }
            let answer = async move {
                let answer = forward.send().await.unwrap();
                let status = StatusCode::from_u16(answer.status().as_u16()).unwrap();
                let retry_after = answer.headers().get("retry-after").map(|value| value.to_str().unwrap().to_owned());
                (status, retry_after, answer.bytes().await.unwrap())
            };
            let lost = || {
                let broken = futures_util::stream::once(async { Err::<Bytes, _>(std::io::Error::other("lost")) });
                Response::new(axum::body::Body::from_stream(broken))
            };
            match lose(&what, earlier) {
                Lose::Nothing => {
                    let (status, retry_after, body) = answer.await;
                    let mut response = (status, [("content-type", "application/json")], body).into_response();
                    if let Some(secs) = retry_after {
                        response.headers_mut().insert("retry-after", secs.parse().unwrap());
                    }
                    response
                }
                Lose::Answer => {
                    answer.await;
                    lost()
                }
                Lose::AnswerLate(pause) => {
                    answer.await;
                    pause.reached.notify_one();
                    pause.go.notified().await;
                    lost()
                }
                Lose::Connection => {
                    tokio::spawn(answer);
                    lost()
                }
            }
        }
    });
    (serve_fake(app).await, seen)
}

/// The keys sent with the requests of one kind, in order.
fn keys_of(seen: &Seen, what: &str) -> Vec<String> {
    let seen = seen.lock().unwrap();
    seen.iter().filter(|(kind, _)| kind == what).map(|(_, key)| key.clone().expect("an Idempotency-Key")).collect()
}

#[tokio::test]
async fn cli_sends_a_change_again_under_one_key_so_a_lost_answer_never_does_it_twice() {
    let (c, node, operator) = cluster_with_cli().await;
    let key_file = operator.config_dir().join(format!("api-key-{}", key_id_of(&c.bootstrap_key)));
    let through = |api: String| {
        let mut cli = Cli::new();
        cli.env = vec![("ORTAM_API_URL".to_owned(), api), ("ORTAM_API_KEY_FILE".to_owned(), key_file.display().to_string())];
        cli
    };

    // The first answer to each kind of change is lost: the API did it, the tool never heard.
    let (api, seen) = lossy_api(&c, |what, earlier| match (what.starts_with("GET "), earlier) {
        (false, 0) => Lose::Answer,
        _ => Lose::Nothing,
    })
    .await;
    let cli = through(api);

    // Create: one Sandbox, and the tool prints it.
    let created = cli.run(&["--verbose", "create", "dev", "--no-start"]).await;
    assert_eq!(created.code, 0, "{}", created.stderr);
    let dev: Uuid = sqlx::query_scalar("SELECT id FROM sandboxes").fetch_one(&c.db).await.unwrap();
    assert_eq!(created.stdout, format!("Created dev ({dev}), size medium (2 vCPUs, 4 GiB memory, 20 GiB disk): Stopped\nConnect with: ortam ssh dev\n"));
    assert!(created.stderr.contains("POST /v1/sandboxes: the request failed to http://127.0.0.1:") && created.stderr.contains("; trying again in 500 ms\n"), "{}", created.stderr);
    let keys = keys_of(&seen, "POST /v1/sandboxes");
    assert_eq!(keys.len(), 2, "sent once more");
    assert_eq!(keys[0], keys[1], "under the same key");
    assert_eq!(c.count("SELECT count(*) FROM sandboxes").await, 1);

    // Start, Execute and Snapshot: each takes effect once.
    let starts = node.stub.start_calls.load(Ordering::SeqCst);
    assert_eq!(cli.ok(&["start", "dev"]).await, "dev is Running\n");
    assert_eq!(node.stub.start_calls.load(Ordering::SeqCst), starts + 1);
    let launched = cli.ok(&["exec", "--detach", "dev", "make", "deploy"]).await;
    assert_eq!(c.executions_of(dev).await.iter().map(|id| format!("{id}\n")).collect::<Vec<_>>(), [launched]);
    assert_eq!(node.spools.requests.lock().unwrap().len(), 1, "the command was launched once");
    let snapshot = cli.ok_json(&["snapshot", "create", "dev"]).await;
    assert_eq!(c.count("SELECT count(*) FROM snapshots").await, 1);
    let only: Uuid = sqlx::query_scalar("SELECT id FROM snapshots").fetch_one(&c.db).await.unwrap();
    assert_eq!(json_uuid(&snapshot["id"]), only);

    // Every command has a key of its own, and a read has none.
    assert_eq!(cli.ok(&["protect", "dev"]).await, "dev is protected\n");
    assert_eq!(cli.ok(&["unprotect", "dev"]).await, "dev is not protected\n");
    let patches = keys_of(&seen, &format!("PATCH /v1/sandboxes/{dev}"));
    assert_eq!(patches.len(), 3, "the first was sent twice, the second once");
    assert!(patches[0] == patches[1] && patches[1] != patches[2], "{patches:?}");
    let all: Vec<(String, Option<String>)> = seen.lock().unwrap().clone();
    assert!(all.iter().all(|(what, key)| what.starts_with("GET ") == key.is_none()), "{all:?}");
    let distinct: BTreeSet<&String> = all.iter().filter_map(|(_, key)| key.as_ref()).collect();
    assert_eq!(distinct.len(), 6, "one key per change: create, start, exec, snapshot, protect, unprotect");

    // A change the API is still working on when the connection breaks: the tool asks for
    // its result until it is there, and nothing runs twice.
    assert_eq!(cli.ok(&["stop", "dev"]).await, "dev is Stopped\n");
    let (api, seen) = lossy_api(&c, |what, earlier| match (what.ends_with("/start"), earlier) {
        (true, 0) => Lose::Connection,
        _ => Lose::Nothing,
    })
    .await;
    let cli = through(api);
    node.stub.behavior.lock().unwrap().start_delay_ms = 1500;
    let starts = node.stub.start_calls.load(Ordering::SeqCst);
    let started = cli.run(&["--verbose", "start", "dev"]).await;
    assert_eq!((started.code, started.stdout.as_str()), (0, "dev is Running\n"), "{}", started.stderr);
    assert!(started.stderr.contains("a request with this Idempotency-Key is still running"), "{}", started.stderr);
    assert_eq!(node.stub.start_calls.load(Ordering::SeqCst), starts + 1, "started once");
    let keys: BTreeSet<String> = keys_of(&seen, &format!("POST /v1/sandboxes/{dev}/start")).into_iter().collect();
    assert_eq!(keys.len(), 1, "every try under the same key");
    node.stub.behavior.lock().unwrap().start_delay_ms = 0;

    // The tries are bounded: an answer that never comes is given up on, and the error says
    // that no answer came. What the API did meanwhile, it did once.
    let (api, seen) = lossy_api(&c, |what, _| if what.starts_with("DELETE ") { Lose::Answer } else { Lose::Nothing }).await;
    let cli = through(api);
    let (code, said) = cli.refused(&["rm", "dev"]).await;
    assert_eq!(code, 1);
    assert!(said.starts_with("ortam: an earlier try may have taken effect: the request failed to http://127.0.0.1:"), "{said}");
    assert!(said.contains("connection closed"), "{said}");
    let keys = keys_of(&seen, &format!("DELETE /v1/sandboxes/{dev}"));
    assert_eq!(keys.len(), 4, "the first try and three more");
    assert!(keys.iter().all(|key| *key == keys[0]));
    assert_eq!(operator.ok_json(&["ls", "--all"]).await["sandboxes"][0]["state"], "Deleted");

    // The answer a create gets when it is sent again can be an old one: it names the Sandbox
    // as it was called at the first try. Here that Sandbox is renamed before the second try,
    // and its name given to another. What the tool does next, and what it tells the user to
    // do, is about the Sandbox it created.
    let pause: &'static Pause = Box::leak(Box::default());
    let (api, _) = lossy_api(&c, move |what, earlier| match (what == "POST /v1/sandboxes", earlier) {
        (true, 0) => Lose::AnswerLate(pause),
        _ => Lose::Nothing,
    })
    .await;
    let cli = through(api);
    let creating = cli.tool(&["create", "twice"]).spawn().unwrap();
    pause.reached.notified().await;
    let first: Uuid = sqlx::query_scalar("SELECT id FROM sandboxes WHERE name = 'twice'").fetch_one(&c.db).await.unwrap();
    assert_eq!(operator.ok(&["rename", &first.to_string(), "moved"]).await, format!("{first} is now moved\n"));
    let other = json_uuid(&operator.ok_json(&["create", "twice", "--no-start"]).await["id"]);
    pause.go.notify_one();
    let created = cli.finish(creating).await;
    assert_eq!(created.code, 0, "{}", created.stderr);
    assert_eq!(created.stdout, format!("Created moved ({first}), size medium (2 vCPUs, 4 GiB memory, 20 GiB disk): Running\nConnect with: ortam ssh moved\n"));
    assert_eq!(operator.ok_json(&["show", &first.to_string()]).await["state"], "Running");
    assert_eq!(operator.ok_json(&["show", &other.to_string()]).await["state"], "Stopped", "the other Sandbox was not touched");
    assert_eq!(c.count("SELECT count(*) FROM sandboxes WHERE name IN ('twice', 'moved')").await, 2);

    // A refusal is an answer: it is not sent again.
    let (api, seen) = lossy_api(&c, |_, _| Lose::Nothing).await;
    let cli = through(api);
    let (_, said) = cli.refused(&["create", "big", "--size", "huge"]).await;
    assert!(said.contains("unknown size 'huge'"), "{said}");
    assert_eq!(keys_of(&seen, "POST /v1/sandboxes").len(), 1);
}
