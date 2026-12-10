//! How the `ortam-ssh` binary starts with respect to its host certificate.

use ortam_ssh::{generate_ed25519_key, sign_host_cert};
use russh::keys::PrivateKey;
use russh::keys::ssh_key::LineEnding;
use std::io::Read as _;
use std::net::TcpStream;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Writes the host key as the installer does (mode 0400) and returns it.
fn host_key_in(dir: &Path) -> PrivateKey {
    use std::io::Write as _;
    let key = generate_ed25519_key().unwrap();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(dir.join("host_key"))
        .unwrap();
    file.write_all(key.to_openssh(LineEnding::LF).unwrap().as_bytes())
        .unwrap();
    key
}

/// The server process, killed when the test ends, however it ends.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(dir: &Path, port: u16) -> Server {
    // The node would be this user here.
    let me = String::from_utf8(Command::new("id").arg("-un").output().unwrap().stdout).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_ortam-ssh"))
        .args(["--listen", &format!("127.0.0.1:{port}")])
        .args(["--node-user", me.trim()])
        .arg("--node-socket")
        .arg(dir.join("node.sock"))
        .arg("--admin-socket")
        .arg(dir.join("ssh.sock"))
        .arg("--host-key-path")
        .arg(dir.join("host_key"))
        .arg("--host-cert-path")
        .arg(dir.join("host_key-cert.pub"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    Server(child)
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn no_connection_is_accepted_before_the_host_certificate_is_there() {
    let dir = tempfile::tempdir().unwrap();
    let host_key = host_key_in(dir.path());
    let port = free_port();
    let mut server = start(dir.path(), port);

    // The admin socket is served at once; the SSH port stays closed.
    wait_for("the admin socket", || dir.path().join("ssh.sock").exists());
    let closed_until = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < closed_until {
        assert!(
            TcpStream::connect(("127.0.0.1", port)).is_err(),
            "SSH is served without a certificate"
        );
        assert!(
            server.0.try_wait().unwrap().is_none(),
            "the server gave up instead of waiting"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // The node writes the certificate in one step; the server then serves SSH.
    let ca = generate_ed25519_key().unwrap();
    let cert = sign_host_cert(
        &ca,
        host_key.public_key(),
        "node-1",
        &["127.0.0.1".into()],
        Duration::from_secs(600),
    )
    .unwrap()
    .to_openssh()
    .unwrap();
    let staged = dir.path().join("cert.tmp");
    std::fs::write(&staged, cert).unwrap();
    std::fs::rename(&staged, dir.path().join("host_key-cert.pub")).unwrap();
    let mut greeting = [0u8; 8];
    wait_for("the SSH port", || {
        TcpStream::connect(("127.0.0.1", port)).is_ok_and(|mut conn| {
            conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            conn.read_exact(&mut greeting).is_ok()
        })
    });
    assert_eq!(&greeting, b"SSH-2.0-");
}

#[test]
fn a_host_certificate_file_that_is_not_one_stops_the_server() {
    let dir = tempfile::tempdir().unwrap();
    host_key_in(dir.path());
    std::fs::write(dir.path().join("host_key-cert.pub"), "not a certificate\n").unwrap();
    let port = free_port();
    let mut server = start(dir.path(), port);
    let mut status = None;
    wait_for("the server to stop", || {
        status = server.0.try_wait().unwrap();
        status.is_some()
    });
    assert!(!status.unwrap().success());
    let mut said = String::new();
    server
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut said)
        .unwrap();
    assert!(said.contains("is not an SSH certificate"), "stderr: {said}");
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
}
