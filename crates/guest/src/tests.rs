use super::*;
use std::time::Duration;

/// Counts this thread's allocations, for the code that must not allocate.
struct CountingAllocator;

thread_local! {
    static ALLOCATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

unsafe impl std::alloc::GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        let _ = ALLOCATIONS.try_with(|count| count.set(count.get() + 1));
        unsafe { std::alloc::System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        unsafe { std::alloc::System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

pub(crate) fn allocations_during<T>(run: impl FnOnce() -> T) -> (usize, T) {
    let before = ALLOCATIONS.with(|count| count.get());
    let result = run();
    (ALLOCATIONS.with(|count| count.get()) - before, result)
}

/// A guest as the tests run it: not root, so without cgroups and without a change of owner.
fn test_env(cred_root: PathBuf) -> Env {
    ortam_testkit::start_programs_with_default_signals();
    Env {
        cred_root,
        cgroup_base: None,
        cred_owner: None,
    }
}

async fn start_test_guest(cred_root: PathBuf) -> tokio::io::DuplexStream {
    start_guest_in(test_env(cred_root)).await
}

async fn start_guest_in(env: Env) -> tokio::io::DuplexStream {
    let (client, server) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        let _ = handle_connection(server, env).await;
    });
    client
}

/// Sends `req` on `stream_id` and returns the next control reply.
async fn ask(stream: &mut tokio::io::DuplexStream, stream_id: u32, req: &GuestReq) -> GuestResp {
    write_frame(stream, &Frame::control(stream_id, req).unwrap())
        .await
        .unwrap();
    loop {
        let frame = read_frame(stream).await.unwrap().unwrap();
        if frame.kind == FrameKind::Control && frame.stream_id == stream_id {
            return frame.decode_control().unwrap();
        }
    }
}

fn chmod(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// What a command of the developer finds first: the Sandbox's own copies, then the system's, and
/// what the node delivers last.
#[test]
fn delivered_tools_come_last_on_path() {
    let developer = default_path("/home/developer", false);
    let dirs: Vec<_> = developer.split(':').collect();
    assert_eq!((dirs[0], dirs[dirs.len() - 1]), ("/home/developer/.local/bin", "/run/ortam-tools/bin"));
    assert_eq!(default_path("/root", true), dirs[1..].join(":"));
    assert_eq!(default_path("/tmp", false), dirs[1..].join(":"));
    // The base image holds the same list for services and for sudo (`images/check_base.py`).
    for (file, extra) in [("usr/lib/systemd/system.conf.d/ortam.conf", ""), ("etc/sudoers.d/developer", "/snap/bin:")] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../images/rootfs").join(file);
        let content = std::fs::read_to_string(&path).unwrap();
        let list = SYSTEM_PATH.replace("/run/ortam-tools", &format!("{extra}/run/ortam-tools"));
        assert!(content.contains(&list), "{file} has another PATH than {list}");
    }
}

/// Both by a path and by a name on `PATH`.
#[tokio::test]
async fn a_script_without_an_interpreter_line_runs() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("no-interpreter");
    ortam_testkit::write_executable(&script, "echo \"$1 $2\"; exit 7\n");
    let path = format!("{}:/usr/bin:/bin", dir.path().display());
    for (stream_id, program) in [(1, script.to_str().unwrap()), (3, "no-interpreter")] {
        let mut stream = start_test_guest(dir.path().to_path_buf()).await;
        let req = GuestReq::ExecStart {
            exec_id: format!("script-{stream_id}"),
            argv: vec![program.into(), "one arg".into(), "$HOME".into()],
            cwd: Some("/tmp".into()),
            env: BTreeMap::from([("PATH".to_owned(), path.clone())]),
            as_root: false,
            timeout_ms: Some(5000),
        };
        write_frame(&mut stream, &Frame::control(stream_id, &req).unwrap()).await.unwrap();
        let (mut out, mut exit) = (Vec::new(), None);
        while exit.is_none() {
            let frame = read_frame(&mut stream).await.unwrap().unwrap();
            match frame.kind {
                FrameKind::DataOut => out.extend(frame.payload),
                FrameKind::Control => match frame.decode_control().unwrap() {
                    GuestResp::StreamExit { exit_code, .. } => exit = Some(exit_code),
                    GuestResp::Ok { .. } => {}
                    other => panic!("{program}: {other:?}"),
                },
                _ => {}
            }
        }
        assert_eq!((String::from_utf8(out).unwrap().as_str(), exit), ("one arg $HOME\n", Some(7)), "{program}");
    }
}

#[tokio::test]
async fn exec_reports_signal_kill_not_zero() {
    let dir = tempfile::tempdir().unwrap();
    let mut stream = start_test_guest(dir.path().to_path_buf()).await;
    let req = GuestReq::ExecStart {
        exec_id: "sigkill-test".into(),
        argv: vec!["/bin/sh".into(), "-c".into(), "kill -9 $$".into()],
        cwd: Some("/tmp".into()),
        env: BTreeMap::new(),
        as_root: false,
        timeout_ms: Some(5000),
    };
    write_frame(&mut stream, &Frame::control(1, &req).unwrap())
        .await
        .unwrap();

    let mut got_exit = None;
    while let Some(f) = read_frame(&mut stream).await.unwrap() {
        if f.kind == FrameKind::Control
            && let Ok(GuestResp::StreamExit {
                exit_code, signal, ..
            }) = f.decode_control::<GuestResp>()
        {
            got_exit = Some((exit_code, signal));
            break;
        }
    }
    assert_eq!(got_exit, Some((-1, Some("KILL".into()))));
}

#[tokio::test]
async fn pty_abrupt_disconnect_sends_sighup_and_exits_shell() {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("shell.pid");
    let mut stream = start_test_guest(dir.path().to_path_buf()).await;

    let req = GuestReq::SshOpenSession {
        conn_id: "conn-pty-hup".into(),
        mode: SshSessionMode::Exec {
            command: format!("echo $$ > {}; exec sleep 60", pid_file.display()),
        },
        pty: Some(PtySpec {
            term: "xterm".into(),
            cols: 80,
            rows: 24,
            pixel_w: 0,
            pixel_h: 0,
            modes: Vec::new(),
        }),
        env: BTreeMap::new(),
    };
    write_frame(&mut stream, &Frame::control(7, &req).unwrap())
        .await
        .unwrap();
    let ok = read_frame(&mut stream).await.unwrap().unwrap();
    assert!(matches!(
        ok.decode_control::<GuestResp>().unwrap(),
        GuestResp::Ok { .. }
    ));

    // Wait until the shell has written its PID.
    let mut pid = None;
    for _ in 0..40 {
        if let Ok(s) = std::fs::read_to_string(&pid_file)
            && let Ok(p) = s.trim().parse::<i32>()
        {
            pid = Some(p);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let pid = pid.expect("shell should write its PID");

    // Resize the PTY, then drop the whole connection without closing the channel.
    write_frame(
        &mut stream,
        &Frame::control(
            7,
            &GuestReq::SshPtyResize {
                cols: 120,
                rows: 40,
                pixel_w: 0,
                pixel_h: 0,
            },
        )
        .unwrap(),
    )
    .await
    .unwrap();
    drop(stream);

    // The PTY master has one owner, so it closes at once and the shell gets SIGHUP.
    let mut exited = false;
    for _ in 0..40 {
        if unsafe { libc::kill(pid, 0) } != 0 {
            exited = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        exited,
        "shell pid {pid} survived the PTY disconnect (no SIGHUP)"
    );
}

/// The node checks the agent's protocol when the agent first answers a Start's ping.
#[tokio::test]
async fn ping_names_the_agents_release_and_protocol() {
    let dir = tempfile::tempdir().unwrap();
    let mut stream = start_test_guest(dir.path().to_path_buf()).await;
    match ask(&mut stream, 1, &GuestReq::Ping).await {
        GuestResp::Pong { version, protocol } => {
            assert_eq!(version, ortam_proto::protocol::VERSION);
            assert_eq!(protocol, ortam_proto::protocol::GUEST_PROTOCOL);
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn blocked_channel_does_not_block_revoke_or_ping() {
    let dir = tempfile::tempdir().unwrap();
    let mut stream = start_test_guest(dir.path().to_path_buf()).await;

    // A process that never reads its stdin.
    let req = GuestReq::SshOpenSession {
        conn_id: "conn-blk".into(),
        mode: SshSessionMode::Exec {
            command: "sleep 60".into(),
        },
        pty: None,
        env: BTreeMap::new(),
    };
    write_frame(&mut stream, &Frame::control(10, &req).unwrap())
        .await
        .unwrap();
    let _ = read_frame(&mut stream).await.unwrap().unwrap();

    // 200 DataIn frames nobody reads.
    for _ in 0..200 {
        write_frame(
            &mut stream,
            &Frame::data(FrameKind::DataIn, 10, vec![b'A'; 4096]),
        )
        .await
        .unwrap();
    }
    // SshRevokeConn is still answered at once, not queued behind channel 10.
    write_frame(
        &mut stream,
        &Frame::control(
            99,
            &GuestReq::SshRevokeConn {
                conn_id: "conn-blk".into(),
            },
        )
        .unwrap(),
    )
    .await
    .unwrap();

    let ack = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let f = read_frame(&mut stream).await.unwrap().unwrap();
            if f.kind == FrameKind::Control && f.stream_id == 99 {
                return f.decode_control::<GuestResp>().unwrap();
            }
        }
    })
    .await
    .expect("SshRevokeConn must not stall behind flooded channel");
    assert!(matches!(
        ack,
        GuestResp::RevokeAck {
            processes_ended: true
        }
    ));
}

#[tokio::test]
async fn cred_deliver_sets_0700_dir_0600_file_and_withdraw_removes() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let mut stream = start_test_guest(dir.path().to_path_buf()).await;
    let mut files = BTreeMap::new();
    files.insert("auth.json".into(), r#"{"token":"secret"}"#.into());
    write_frame(
        &mut stream,
        &Frame::control(
            1,
            &GuestReq::CredDeliver {
                client: "codex".into(),
                files,
            },
        )
        .unwrap(),
    )
    .await
    .unwrap();
    let f = read_frame(&mut stream).await.unwrap().unwrap();
    assert!(matches!(
        f.decode_control::<GuestResp>().unwrap(),
        GuestResp::Ok { .. }
    ));

    let cdir = dir.path().join("codex");
    let cfile = cdir.join("auth.json");
    assert_eq!(
        std::fs::metadata(&cdir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&cfile).unwrap().permissions().mode() & 0o777,
        0o600
    );

    write_frame(
        &mut stream,
        &Frame::control(
            2,
            &GuestReq::CredWithdraw {
                client: "codex".into(),
            },
        )
        .unwrap(),
    )
    .await
    .unwrap();
    let _ = read_frame(&mut stream).await.unwrap().unwrap();
    assert!(!cdir.exists());
}

#[tokio::test]
async fn exec_timeout_kills_background_descendant_holding_stdout() {
    let dir = tempfile::tempdir().unwrap();
    let bg_pid_file = dir.path().join("bg.pid");
    let mut stream = start_test_guest(dir.path().to_path_buf()).await;
    let req = GuestReq::ExecStart {
        exec_id: "bg-timeout-test".into(),
        argv: vec![
            "/bin/sh".into(),
            "-c".into(),
            format!(
                "sleep 600 & echo $! > {}; echo hi; exit 0",
                bg_pid_file.display()
            ),
        ],
        cwd: Some("/tmp".into()),
        env: BTreeMap::new(),
        as_root: false,
        timeout_ms: Some(1000),
    };
    write_frame(&mut stream, &Frame::control(1, &req).unwrap())
        .await
        .unwrap();

    let exit = tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let f = read_frame(&mut stream).await.unwrap().unwrap();
            if f.kind == FrameKind::Control
                && let Ok(GuestResp::StreamExit { timed_out, .. }) = f.decode_control::<GuestResp>()
            {
                return timed_out;
            }
        }
    })
    .await
    .expect("exec hung past its timeout while a background child held stdout open");
    assert!(
        exit,
        "expected timed_out=true when descendant held stdout past deadline"
    );

    // The background sleep was killed too.
    let bg_pid: i32 = std::fs::read_to_string(&bg_pid_file)
        .expect("the command writes its background child's PID before it prints")
        .trim()
        .parse()
        .expect("a PID");
    let mut gone = false;
    for _ in 0..40 {
        if unsafe { libc::kill(bg_pid, 0) } != 0 {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !gone {
        unsafe { libc::kill(bg_pid, libc::SIGKILL) };
    }
    assert!(
        gone,
        "background descendant {bg_pid} survived the timeout kill"
    );
}

#[tokio::test]
async fn malformed_frame_still_triggers_pty_teardown() {
    // A header that announces a payload far over the limit, and one with a frame kind that
    // does not exist.
    let oversized_length = [0xFF, 0, 0, 0, 1, 0, 0, 0, 0];
    let invalid_kind = [0, 0, 0, 0, 0xFF, 0, 0, 0, 0];
    for header in [oversized_length, invalid_kind] {
        let mut bytes = &header[..];
        assert!(
            read_frame(&mut bytes).await.is_err(),
            "{header:?} is a malformed header"
        );
        shell_exits_when_the_guest_reads(header).await;
    }
}

async fn shell_exits_when_the_guest_reads(malformed_header: [u8; 9]) {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("err_shell.pid");
    let mut stream = start_test_guest(dir.path().to_path_buf()).await;

    let req = GuestReq::SshOpenSession {
        conn_id: "conn-malformed".into(),
        mode: SshSessionMode::Exec {
            command: format!("echo $$ > {}; exec sleep 60", pid_file.display()),
        },
        pty: Some(PtySpec {
            term: "xterm".into(),
            cols: 80,
            rows: 24,
            pixel_w: 0,
            pixel_h: 0,
            modes: Vec::new(),
        }),
        env: BTreeMap::new(),
    };
    write_frame(&mut stream, &Frame::control(3, &req).unwrap())
        .await
        .unwrap();
    let _ = read_frame(&mut stream).await.unwrap().unwrap();

    let mut pid = None;
    for _ in 0..40 {
        if let Ok(s) = std::fs::read_to_string(&pid_file)
            && let Ok(p) = s.trim().parse::<i32>()
        {
            pid = Some(p);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let pid = pid.expect("shell should write PID");

    // `read_frame` fails on it while the stream is still open.
    use tokio::io::AsyncWriteExt;
    stream.write_all(&malformed_header).await.unwrap();
    stream.flush().await.unwrap();

    // `stream` stays open: the shell must exit through the error path's teardown.
    let mut exited = false;
    for _ in 0..40 {
        if unsafe { libc::kill(pid, 0) } != 0 {
            exited = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        exited,
        "shell pid {pid} survived the error path of header {malformed_header:?}"
    );
    drop(stream);
}

#[tokio::test]
async fn pty_close_cancels_even_when_output_channel_is_blocked() {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("flood_pty.pid");
    // A 4 KiB duplex buffer that nothing reads from: PTY output backs up.
    let (mut stream, server) = tokio::io::duplex(4096);
    let cr = dir.path().to_path_buf();
    tokio::spawn(async move {
        let _ = handle_connection(server, test_env(cr)).await;
    });

    let req = GuestReq::SshOpenSession {
        conn_id: "conn-pty-flood".into(),
        mode: SshSessionMode::Exec {
            command: format!(
                "echo $$ > {}; exec yes AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                pid_file.display()
            ),
        },
        pty: Some(PtySpec {
            term: "xterm".into(),
            cols: 80,
            rows: 24,
            pixel_w: 0,
            pixel_h: 0,
            modes: Vec::new(),
        }),
        env: BTreeMap::new(),
    };
    write_frame(&mut stream, &Frame::control(11, &req).unwrap())
        .await
        .unwrap();

    let mut pid = None;
    for _ in 0..40 {
        if let Ok(s) = std::fs::read_to_string(&pid_file)
            && let Ok(p) = s.trim().parse::<i32>()
        {
            pid = Some(p);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let pid = pid.expect("flood PTY process should write PID");

    // Nothing reads from `stream`.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // SshCloseChannel on the open connection: the I/O task, stalled on its output, is
    // cancelled, the PTY master is dropped, and `yes` gets SIGHUP.
    write_frame(
        &mut stream,
        &Frame::control(11, &GuestReq::SshCloseChannel { kill_cgroup: false }).unwrap(),
    )
    .await
    .unwrap();

    let mut exited = false;
    for _ in 0..40 {
        if unsafe { libc::kill(pid, 0) } != 0 {
            exited = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        exited,
        "PTY process pid {pid} survived while io_task was blocked on out_tx.send()"
    );
    drop(stream);
}

#[tokio::test]
async fn backpressured_finite_exec_delivers_all_output_before_eof_and_exit() {
    let dir = tempfile::tempdir().unwrap();
    // A 4 KiB duplex and a 2-frame `out_tx`: output delivery is blocked before the client reads.
    let (mut stream, server) = tokio::io::duplex(4096);
    let cr = dir.path().to_path_buf();
    tokio::spawn(async move {
        let _ = handle_connection_with_cap(server, test_env(cr), 2).await;
    });

    // A command that writes 128 KiB and exits, with no timeout.
    let req = GuestReq::ExecStart {
        exec_id: "bp-tail-test".into(),
        argv: vec![
            "/bin/sh".into(),
            "-c".into(),
            "dd if=/dev/zero bs=1024 count=128 2>/dev/null | tr '\\0' 'Z'".into(),
        ],
        cwd: Some("/tmp".into()),
        env: BTreeMap::new(),
        as_root: false,
        timeout_ms: None,
    };
    write_frame(&mut stream, &Frame::control(15, &req).unwrap())
        .await
        .unwrap();

    // Read nothing for 2.3 s, longer than `ORPHAN_PIPE_DRAIN_GRACE_MS`.
    tokio::time::sleep(Duration::from_millis(2300)).await;

    let mut received = 0usize;
    let mut saw_eof = false;
    let mut exit_code = None;
    while let Some(f) = read_frame(&mut stream).await.unwrap() {
        if f.stream_id != 15 {
            continue;
        }
        match f.kind {
            FrameKind::DataOut => {
                assert!(!saw_eof, "received DataOut after EOF");
                received += f.payload.len();
            }
            FrameKind::Eof => saw_eof = true,
            FrameKind::Control => {
                if let Ok(GuestResp::StreamExit { exit_code: c, .. }) = f.decode_control() {
                    exit_code = Some(c);
                    break;
                }
            }
            _ => {}
        }
    }
    assert_eq!(exit_code, Some(0));
    assert!(saw_eof);
    assert_eq!(
        received,
        128 * 1024,
        "the end of the output was dropped under backpressure"
    );
}

#[tokio::test]
async fn backpressured_finite_pty_delivers_all_output_before_eof_and_exit() {
    let dir = tempfile::tempdir().unwrap();
    // A 4 KiB duplex and a 2-frame `out_tx`: PTY output stays blocked well past the idle grace.
    let (mut stream, server) = tokio::io::duplex(4096);
    let cr = dir.path().to_path_buf();
    tokio::spawn(async move {
        let _ = handle_connection_with_cap(server, test_env(cr), 2).await;
    });

    let req = GuestReq::SshOpenSession {
        conn_id: "bp-pty-test".into(),
        mode: SshSessionMode::Exec {
            command: "dd if=/dev/zero bs=1024 count=128 2>/dev/null | tr '\\0' 'Z'".into(),
        },
        pty: Some(PtySpec {
            term: "xterm-256color".into(),
            cols: 80,
            rows: 24,
            pixel_w: 0,
            pixel_h: 0,
            modes: Vec::new(),
        }),
        env: BTreeMap::new(),
    };
    write_frame(&mut stream, &Frame::control(16, &req).unwrap())
        .await
        .unwrap();

    // Read nothing for 600 ms, longer than the PTY idle grace.
    tokio::time::sleep(Duration::from_millis(600)).await;

    let mut received = 0usize;
    let mut saw_eof = false;
    let mut exit_code = None;
    while let Some(f) = read_frame(&mut stream).await.unwrap() {
        if f.stream_id != 16 {
            continue;
        }
        match f.kind {
            FrameKind::DataOut => {
                assert!(!saw_eof, "received PTY DataOut after EOF");
                received += f.payload.len();
            }
            FrameKind::Eof => saw_eof = true,
            FrameKind::Control => {
                if let Ok(GuestResp::StreamExit { exit_code: c, .. }) = f.decode_control() {
                    exit_code = Some(c);
                    break;
                }
            }
            _ => {}
        }
    }
    assert_eq!(exit_code, Some(0));
    assert!(saw_eof);
    assert_eq!(
        received,
        128 * 1024,
        "the end of the PTY output was dropped under backpressure"
    );
}

#[tokio::test]
async fn direct_tcpip_peer_half_close_preserves_client_upload_direction() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // The TCP server shuts down its write side at once, then reads the client's upload to EOF.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        sock.shutdown().await.unwrap();
        let mut got = Vec::new();
        sock.read_to_end(&mut got).await.unwrap();
        got
    });

    let dir = tempfile::tempdir().unwrap();
    let mut stream = start_test_guest(dir.path().to_path_buf()).await;
    write_frame(
        &mut stream,
        &Frame::control(
            21,
            &GuestReq::SshOpenDirectTcpip {
                conn_id: "conn-half".into(),
                host: "127.0.0.1".into(),
                port,
            },
        )
        .unwrap(),
    )
    .await
    .unwrap();
    let ok = read_frame(&mut stream).await.unwrap().unwrap();
    assert!(matches!(
        ok.decode_control::<GuestResp>().unwrap(),
        GuestResp::Ok { .. }
    ));
    // Wait for the EOF frame of the server's half-close.
    let eof_f = read_frame(&mut stream).await.unwrap().unwrap();
    assert_eq!(eof_f.kind, FrameKind::Eof);

    // The client's upload still reaches the server after that.
    write_frame(
        &mut stream,
        &Frame::data(FrameKind::DataIn, 21, b"HALF_CLOSE_UPLOAD_OK".to_vec()),
    )
    .await
    .unwrap();
    write_frame(&mut stream, &Frame::eof(21)).await.unwrap();

    let uploaded = tokio::time::timeout(Duration::from_secs(2), server_task)
        .await
        .expect("server never received client upload after half-close")
        .unwrap();
    assert_eq!(uploaded, b"HALF_CLOSE_UPLOAD_OK");
}

#[tokio::test]
async fn cred_deliver_refuses_symlink_dir_and_escape() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    // A symlink at `<cred_root>/codex` that points outside.
    std::os::unix::fs::symlink(outside.path(), dir.path().join("codex")).unwrap();

    let mut stream = start_test_guest(dir.path().to_path_buf()).await;
    let mut files = BTreeMap::new();
    files.insert("auth.json".into(), "secret".into());
    write_frame(
        &mut stream,
        &Frame::control(
            1,
            &GuestReq::CredDeliver {
                client: "codex".into(),
                files,
            },
        )
        .unwrap(),
    )
    .await
    .unwrap();
    let f = read_frame(&mut stream).await.unwrap().unwrap();
    assert!(
        matches!(
            f.decode_control::<GuestResp>().unwrap(),
            GuestResp::Error { .. }
        ),
        "CredDeliver must refuse a client directory that is a symlink"
    );
    assert!(
        !outside.path().join("auth.json").exists(),
        "CredDeliver wrote outside cred_root through the symlink"
    );
}

#[tokio::test]
async fn pty_modes_echo_off_suppresses_input_echo() {
    let dir = tempfile::tempdir().unwrap();
    let mut stream = start_test_guest(dir.path().to_path_buf()).await;
    // RFC 4254: ECHO (opcode 53) = 0, TTY_OP_END (0)
    let modes = vec![53u8, 0, 0, 0, 0, 0];
    let req = GuestReq::SshOpenSession {
        conn_id: "conn-noecho".into(),
        mode: SshSessionMode::Exec {
            command: "stty -a".into(),
        },
        pty: Some(PtySpec {
            term: "xterm".into(),
            cols: 80,
            rows: 24,
            pixel_w: 0,
            pixel_h: 0,
            modes,
        }),
        env: BTreeMap::new(),
    };
    write_frame(&mut stream, &Frame::control(5, &req).unwrap())
        .await
        .unwrap();
    let ok = read_frame(&mut stream).await.unwrap().unwrap();
    assert!(matches!(
        ok.decode_control::<GuestResp>().unwrap(),
        GuestResp::Ok { .. }
    ));

    let mut out = Vec::new();
    while let Some(f) = read_frame(&mut stream).await.unwrap() {
        if f.kind == FrameKind::DataOut {
            out.extend_from_slice(&f.payload);
        } else if f.kind == FrameKind::Control
            && matches!(
                f.decode_control::<GuestResp>(),
                Ok(GuestResp::StreamExit { .. })
            )
        {
            break;
        }
    }
    let text = String::from_utf8_lossy(&out);
    assert!(
        text.contains("-echo"),
        "expected -echo in the output of stty -a, got: {text}"
    );
}

#[tokio::test]
async fn output_credit_prevents_stalled_channel_from_blocking_sibling_channel() {
    let dir = tempfile::tempdir().unwrap();
    let mut stream = start_test_guest(dir.path().to_path_buf()).await;

    // Channel 1 writes 1 MiB; without a window adjust it stops at the initial 256 KiB credit.
    let noisy = GuestReq::SshOpenSession {
        conn_id: "conn-hol".into(),
        mode: SshSessionMode::Exec {
            command: "head -c 1048576 /dev/zero".into(),
        },
        pty: None,
        env: BTreeMap::new(),
    };
    write_frame(&mut stream, &Frame::control(1, &noisy).unwrap())
        .await
        .unwrap();
    let ok1 = read_frame(&mut stream).await.unwrap().unwrap();
    assert!(matches!(
        ok1.decode_control::<GuestResp>().unwrap(),
        GuestResp::Ok { .. }
    ));

    // Read channel 1 until its initial credit is used up, granting no more.
    let mut ch1_bytes = 0usize;
    while ch1_bytes < SSH_OUTPUT_WINDOW_INIT {
        let f = read_frame(&mut stream).await.unwrap().unwrap();
        if f.stream_id == 1 && f.kind == FrameKind::DataOut {
            ch1_bytes += f.payload.len();
        }
    }
    assert_eq!(ch1_bytes, SSH_OUTPUT_WINDOW_INIT);

    // Channel 2 runs and finishes while channel 1 is stalled.
    let fast = GuestReq::SshOpenSession {
        conn_id: "conn-hol".into(),
        mode: SshSessionMode::Exec {
            command: "echo SIBLING_OK".into(),
        },
        pty: None,
        env: BTreeMap::new(),
    };
    write_frame(&mut stream, &Frame::control(2, &fast).unwrap())
        .await
        .unwrap();

    let mut ch2_out = Vec::new();
    let mut ch2_exited = false;
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(f) = read_frame(&mut stream).await.unwrap() {
            if f.stream_id == 2 {
                match f.kind {
                    FrameKind::DataOut => ch2_out.extend_from_slice(&f.payload),
                    FrameKind::Control => {
                        if matches!(
                            f.decode_control::<GuestResp>(),
                            Ok(GuestResp::StreamExit { exit_code: 0, .. })
                        ) {
                            ch2_exited = true;
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
    })
    .await
    .expect("the stalled channel 1 blocked channel 2");
    assert!(ch2_exited);
    assert_eq!(String::from_utf8_lossy(&ch2_out), "SIBLING_OK\n");

    // With more credit, channel 1 delivers its remaining 768 KiB.
    write_frame(&mut stream, &Frame::output_window_adjust(1, 1024 * 1024))
        .await
        .unwrap();
    let mut ch1_exited = false;
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(f) = read_frame(&mut stream).await.unwrap() {
            if f.stream_id == 1 {
                match f.kind {
                    FrameKind::DataOut => ch1_bytes += f.payload.len(),
                    FrameKind::Control => {
                        if matches!(
                            f.decode_control::<GuestResp>(),
                            Ok(GuestResp::StreamExit { exit_code: 0, .. })
                        ) {
                            ch1_exited = true;
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
    })
    .await
    .expect("Channel 1 did not resume after OutputWindowAdjust");
    assert!(ch1_exited);
    assert_eq!(ch1_bytes, 1024 * 1024);
}

#[tokio::test]
async fn cred_withdraw_says_ok_only_when_the_credentials_are_gone() {
    let dir = tempfile::tempdir().unwrap();
    let mut stream = start_test_guest(dir.path().to_path_buf()).await;
    let files = BTreeMap::from([("auth.json".to_owned(), "secret".to_owned())]);
    let deliver = GuestReq::CredDeliver {
        client: "codex".into(),
        files,
    };
    let withdraw = GuestReq::CredWithdraw {
        client: "codex".into(),
    };
    assert!(matches!(
        ask(&mut stream, 1, &deliver).await,
        GuestResp::Ok { .. }
    ));
    let client_dir = dir.path().join("codex");

    // A directory nothing can be removed from: the credential stays, and the answer says so.
    chmod(&client_dir, 0o500);
    let refused = ask(&mut stream, 2, &withdraw).await;
    assert!(
        matches!(&refused, GuestResp::Error { message } if message.contains("cred_withdraw failed")),
        "{refused:?}"
    );
    assert!(client_dir.join("auth.json").exists());

    // Asking again, once it can be done, removes it; and again after that is still Ok.
    chmod(&client_dir, 0o700);
    assert!(matches!(
        ask(&mut stream, 3, &withdraw).await,
        GuestResp::Ok { .. }
    ));
    assert!(!client_dir.exists());
    assert!(matches!(
        ask(&mut stream, 4, &withdraw).await,
        GuestResp::Ok { .. }
    ));
}

#[tokio::test]
async fn cred_deliver_fails_when_the_credentials_cannot_be_given_to_their_owner() {
    assert_ne!(
        unsafe { libc::geteuid() },
        0,
        "root can give a file to anyone"
    );
    let dir = tempfile::tempdir().unwrap();
    // Not root, so handing files to uid 0 fails as a refused chown does in production.
    let env = Env {
        cred_owner: Some((0, 0)),
        ..test_env(dir.path().to_path_buf())
    };
    let mut stream = start_guest_in(env).await;
    let files = BTreeMap::from([("auth.json".to_owned(), "secret".to_owned())]);
    let refused = ask(
        &mut stream,
        1,
        &GuestReq::CredDeliver {
            client: "codex".into(),
            files,
        },
    )
    .await;
    assert!(
        matches!(&refused, GuestResp::Error { message } if message.contains("chown credential")),
        "{refused:?}"
    );
    assert!(!dir.path().join("codex/auth.json").exists());
}

#[tokio::test]
async fn exec_cancel_reports_what_the_kill_did() {
    let dir = tempfile::tempdir().unwrap();
    let cgroups = dir.path().join("cgroup");
    let env = Env {
        cgroup_base: Some(cgroups.clone()),
        ..test_env(dir.path().join("cred"))
    };
    let mut stream = start_guest_in(env).await;
    let cancel = GuestReq::ExecCancel {
        exec_id: "exe_1".into(),
    };

    // Nothing of that Execution is left: there is nothing to kill, which is not a failure.
    let gone = ask(&mut stream, 1, &cancel).await;
    assert!(
        matches!(&gone, GuestResp::Ok { detail: Some(d) } if d.contains("no such Execution")),
        "{gone:?}"
    );

    // Its cgroup is there and the kill cannot be written.
    let cg = cgroups.join("ortam-exec/exec-exe_1");
    std::fs::create_dir_all(&cg).unwrap();
    chmod(&cg, 0o500);
    let failed = ask(&mut stream, 2, &cancel).await;
    assert!(
        matches!(&failed, GuestResp::Error { message } if message.contains("cancel failed: cgroup.kill")),
        "{failed:?}"
    );

    chmod(&cg, 0o700);
    let sent = ask(&mut stream, 3, &cancel).await;
    assert!(
        matches!(&sent, GuestResp::Ok { detail: Some(d) } if d == "cgroup.kill sent"),
        "{sent:?}"
    );
    assert_eq!(
        std::fs::read_to_string(cg.join("cgroup.kill")).unwrap(),
        "1\n"
    );

    // A guest without cgroups has nothing to cancel by, and says so.
    let mut plain = start_test_guest(dir.path().join("cred2")).await;
    assert!(matches!(
        ask(&mut plain, 1, &cancel).await,
        GuestResp::Error { .. }
    ));
}

#[tokio::test]
async fn revoke_says_processes_ended_only_once_the_cgroup_is_empty() {
    let dir = tempfile::tempdir().unwrap();
    let cgroups = dir.path().join("cgroup");
    let env = Env {
        cgroup_base: Some(cgroups.clone()),
        ..test_env(dir.path().join("cred"))
    };
    let mut stream = start_guest_in(env).await;
    let revoke = |conn: &str| GuestReq::SshRevokeConn {
        conn_id: conn.into(),
    };
    let ended = |resp: GuestResp| match resp {
        GuestResp::RevokeAck { processes_ended } => processes_ended,
        other => panic!("{other:?}"),
    };

    // No cgroup of that connection: nothing runs in it.
    assert!(ended(ask(&mut stream, 1, &revoke("none")).await));

    // The kill is written, and processes stay: not confirmed, after the bounded wait.
    let stuck = cgroups.join("ortam-ssh/conn-stuck");
    std::fs::create_dir_all(&stuck).unwrap();
    std::fs::write(stuck.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
    let asked = std::time::Instant::now();
    assert!(!ended(ask(&mut stream, 2, &revoke("stuck")).await));
    assert!(asked.elapsed() >= PROCESSES_GONE_WAIT && asked.elapsed() < PROCESSES_GONE_WAIT * 2);
    assert_eq!(
        std::fs::read_to_string(stuck.join("cgroup.kill")).unwrap(),
        "1\n"
    );

    // The cgroup empties a moment after the kill: confirmed, without waiting the bound out.
    let dying = cgroups.join("ortam-ssh/conn-dying");
    std::fs::create_dir_all(&dying).unwrap();
    std::fs::write(dying.join("cgroup.events"), "populated 1\n").unwrap();
    let events = dying.join("cgroup.events");
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        std::fs::write(events, "populated 0\nfrozen 0\n").unwrap();
    });
    let asked = std::time::Instant::now();
    assert!(ended(ask(&mut stream, 3, &revoke("dying")).await));
    assert!(asked.elapsed() < PROCESSES_GONE_WAIT);

    // The kill cannot be written at all.
    let sealed = cgroups.join("ortam-ssh/conn-sealed");
    std::fs::create_dir_all(&sealed).unwrap();
    std::fs::write(sealed.join("cgroup.events"), "populated 0\n").unwrap();
    chmod(&sealed, 0o500);
    assert!(!ended(ask(&mut stream, 4, &revoke("sealed")).await));
    chmod(&sealed, 0o700);
}

#[tokio::test]
async fn revoke_without_cgroups_answers_once_the_process_group_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("session.pid");
    let mut stream = start_test_guest(dir.path().to_path_buf()).await;
    let open = GuestReq::SshOpenSession {
        conn_id: "conn-live".into(),
        mode: SshSessionMode::Exec {
            command: format!("echo $$ > {}; exec sleep 600", pid_file.display()),
        },
        pty: None,
        env: BTreeMap::new(),
    };
    assert!(matches!(
        ask(&mut stream, 5, &open).await,
        GuestResp::Ok { .. }
    ));
    let mut group = None;
    for _ in 0..100 {
        group = std::fs::read_to_string(&pid_file)
            .ok()
            .and_then(|pid| pid.trim().parse::<i32>().ok());
        if group.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The session leads its own process group.
    let group = group.expect("the session writes its PID");
    assert_eq!(unsafe { libc::kill(-group, 0) }, 0);

    let ack = ask(
        &mut stream,
        6,
        &GuestReq::SshRevokeConn {
            conn_id: "conn-live".into(),
        },
    )
    .await;
    let left = unsafe { libc::kill(-group, 0) };
    assert!(
        matches!(
            ack,
            GuestResp::RevokeAck {
                processes_ended: true
            }
        ),
        "{ack:?}"
    );
    assert_ne!(
        left, 0,
        "the process group was still there when the guest said it had ended"
    );
}
