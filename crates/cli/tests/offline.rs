//! What `ortam` does without an API to talk to. The commands that need one are tested against
//! the real Control router in `crates/control/tests/cli/`.

use std::process::{Command, Output};

fn ortam(home: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ortam"))
        .args(args)
        .env_clear()
        .env("HOME", home)
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

#[test]
fn help_lists_the_commands_a_new_user_has() {
    let home = tempfile::tempdir().unwrap();
    let help = ortam(home.path(), &["--help"]);
    assert!(help.status.success());
    let commands: Vec<&str> = text(&help.stdout)
        .lines()
        .skip_while(|line| *line != "Commands:")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .map(|line| line.split_whitespace().next().unwrap())
        .collect();
    assert_eq!(
        commands,
        [
            "login",
            "status",
            "create",
            "ls",
            "show",
            "start",
            "stop",
            "rm",
            "protect",
            "unprotect",
            "rename",
            "set",
            "exec",
            "exec-status",
            "logs",
            "snapshot",
            "ssh",
            "ssh-config",
            "help",
        ]
    );
    // Hidden from the list, and still there.
    for hidden in ["ssh-resolve", "nodes", "fence-confirm"] {
        assert!(
            ortam(home.path(), &[hidden, "--help"]).status.success(),
            "{hidden}"
        );
    }
    assert!(
        ortam(home.path(), &["list", "--help"]).status.success(),
        "the alias of ls"
    );
}

#[test]
fn without_a_login_commands_fail_and_say_how_to_log_in() {
    let home = tempfile::tempdir().unwrap();
    for (args, code) in [
        (&["ls"][..], 1),
        (&["status"], 1),
        (&["exec", "dev", "true"], 125),
        (&["ssh-resolve", "dev.ortam"], 1),
    ] {
        let failed = ortam(home.path(), args);
        assert_eq!(failed.status.code(), Some(code), "{args:?}");
        assert_eq!(text(&failed.stdout), "");
        assert_eq!(
            text(&failed.stderr),
            "ortam: not logged in: run `ortam login --url <API URL>`, or set ORTAM_API_URL and ORTAM_API_KEY_FILE\n"
        );
    }
    let failed = ortam(home.path(), &["--json", "ls"]);
    let error: serde_json::Value = serde_json::from_slice(&failed.stderr).unwrap();
    assert!(
        error["error"]
            .as_str()
            .unwrap()
            .starts_with("not logged in")
    );
    assert!(
        !home.path().join(".config").exists(),
        "nothing is written before login"
    );
}

#[test]
fn login_refuses_an_address_that_would_send_the_key_unencrypted_and_a_key_file_others_can_read() {
    use std::os::unix::fs::PermissionsExt as _;
    let home = tempfile::tempdir().unwrap();
    let key_file = home.path().join("key");
    std::fs::write(&key_file, "ortam_0123456789abcdef_c2VjcmV0c2VjcmV0\n").unwrap();
    let login = |url: &str| {
        ortam(
            home.path(),
            &[
                "login",
                "--url",
                url,
                "--key-file",
                key_file.to_str().unwrap(),
            ],
        )
    };

    // The address is checked first, before a key is read or asked for.
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let refused = login("http://ortam.example");
    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(
        text(&refused.stderr),
        "ortam: the API URL 'http://ortam.example' would send the API key unencrypted; use https://\n"
    );

    // Also before a key is read from standard input: a typo in the address does not cost
    // the user a pasted key.
    let piped = Command::new(env!("CARGO_BIN_EXE_ortam"))
        .args(["login", "--url", "http://ortam.example"])
        .env_clear()
        .env("HOME", home.path())
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let refused = piped.wait_with_output().unwrap();
    assert!(
        text(&refused.stderr).contains("would send the API key unencrypted"),
        "{}",
        text(&refused.stderr)
    );

    // A key file other users can read is refused before anything is sent.
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let refused = login("https://ortam.example");
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        text(&refused.stderr).contains("chmod 600"),
        "{}",
        text(&refused.stderr)
    );
    assert!(!home.path().join(".config").exists());
}

/// Answers every HTTP request as the API answers `GET /v1/whoami`. Returns its address.
fn whoami_api() -> String {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(n) if n > 0 => request.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            let body = r#"{"key":{"name":"laptop","scope":"member"}}"#;
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    url
}

fn login_with_key(home: &std::path::Path, url: &str, key: &str) -> Output {
    use std::io::Write as _;
    let mut child = Command::new(env!("CARGO_BIN_EXE_ortam"))
        .args(["login", "--url", url])
        .env_clear()
        .env("HOME", home)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(key.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn login_says_so_when_the_key_file_of_the_earlier_login_cannot_be_removed() {
    let home = tempfile::tempdir().unwrap();
    let url = whoami_api();
    let config = home.path().join(".config/ortam");
    let first = login_with_key(
        home.path(),
        &url,
        "ortam_0123456789abcdef_c2VjcmV0c2VjcmV0\n",
    );
    assert!(first.status.success(), "{}", text(&first.stderr));
    let old = config.join("api-key-0123456789abcdef");
    assert!(old.is_file());

    // An earlier key file that goes away is no news.
    let second = login_with_key(
        home.path(),
        &url,
        "ortam_1111111111111111_c2VjcmV0c2VjcmV0\n",
    );
    assert!(second.status.success(), "{}", text(&second.stderr));
    assert!(!old.exists() && !text(&second.stderr).contains("could not be removed"));

    // One that cannot be removed: a directory stands in for a file that resists removal.
    let stuck = config.join("api-key-1111111111111111");
    std::fs::remove_file(&stuck).unwrap();
    std::fs::create_dir(&stuck).unwrap();
    let third = login_with_key(
        home.path(),
        &url,
        "ortam_2222222222222222_c2VjcmV0c2VjcmV0\n",
    );
    assert!(
        third.status.success(),
        "the login itself worked: {}",
        text(&third.stderr)
    );
    let said = text(&third.stderr);
    assert!(
        said.contains("could not be removed") && said.contains(stuck.to_str().unwrap()),
        "stderr: {said}"
    );
    assert!(config.join("api-key-2222222222222222").is_file());
}
