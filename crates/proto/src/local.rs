//! What `ortam-node` and `ortam-ssh` say to each other on one host (ADR 0014, ADR 0020).
//!
//! `ortam-ssh` faces the internet and runs as a user of its own. It holds no network
//! credential and can open no file of a Sandbox. Two Unix sockets connect it with its node:
//!
//! - The node's socket: one request per connection, one line of JSON each way
//!   ([`NodeRequest`]). `ortam-ssh` asks whether a key may connect; the node asks Control
//!   under its own certificate. With the answer "allowed" comes an open connection to that
//!   Sandbox's guest agent, as a file descriptor. `ortam-ssh` reaches a guest in no other way.
//! - `ortam-ssh`'s socket: HTTP with JSON bodies. The node hands over revocations and asks
//!   which Sandboxes have a session.
//!
//! Each side accepts only the users it names ([`Peers`]): the kernel reports who is on the
//! other end of a connection, whatever the mode of the socket file.

use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::Path;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::io::Interest;
use tokio::net::{UnixListener, UnixStream};

use crate::{SshAuthorizeReq, SshVerifySessionReq};

/// On `ortam-ssh`'s socket: `RevokeSshReq` -> `RevokeSshResp`.
pub const SSH_REVOKE: &str = "/revoke";
/// On `ortam-ssh`'s socket: `GET` -> `{"connected_sandboxes": [..]}`.
pub const SSH_ACTIVE: &str = "/active";

/// The longest line either side sends on the node's socket.
const MAX_LINE: usize = 64 * 1024;
/// How long one side waits for the other's line.
const LINE_TIMEOUT: Duration = Duration::from_secs(15);
/// How long `ortam-ssh` waits for the answer to [`NodeRequest::SshAuthorize`]. A login to a
/// Stopped Sandbox starts it, and the answer comes when the Start is done: this is as long as
/// Control waits for a Start, and time for the way there and back.
pub const SSH_AUTHORIZE_LIMIT: Duration = Duration::from_secs(crate::START_ANSWERED_WITHIN_SECS + 30);

/// How many of the node's requests to Control logins to a Sandbox running on it, and the keys
/// clients offer, may have at once (the node's login turns). `ortam-ssh` sends no more checks of
/// offered keys than this at once.
pub const SSH_LOGIN_TURNS: usize = 3;

/// The URL of `path` on `ortam-ssh`'s socket; the host part is ignored.
pub fn url(path: &str) -> String {
    format!("http://local{path}")
}

/// What `ortam-ssh` asks its node.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRequest {
    /// Answered with [`SshAuthorized`].
    SshAuthorize(SshAuthorizeReq),
    /// Answered with `SshVerifySessionResp`.
    SshVerify(SshVerifySessionReq),
    /// A key a client offers before it has logged in: the question of `SshVerify`, answered
    /// with `SshVerifySessionResp` on the login turns, so that clients that never log in
    /// cannot hold up the checks of open sessions.
    SshCheckKey(SshVerifySessionReq),
}

/// The node's answer to [`NodeRequest::SshAuthorize`]. When `allowed`, an open connection to
/// the Sandbox's guest agent comes with it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshAuthorized {
    pub allowed: bool,
    pub reason: Option<String>,
    pub restored_from_backup_at: Option<DateTime<Utc>>,
}

impl NodeRequest {
    /// How long the asker waits for the node's answer.
    fn answer_limit(&self) -> Duration {
        match self {
            Self::SshAuthorize(_) => SSH_AUTHORIZE_LIMIT,
            Self::SshVerify(_) | Self::SshCheckKey(_) => LINE_TIMEOUT,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Answer {
    Ok(serde_json::Value),
    Error(String),
}

/// The users a socket talks to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peers(Vec<u32>);

impl Peers {
    pub fn new(uids: impl IntoIterator<Item = u32>) -> Self {
        Self(uids.into_iter().collect())
    }

    /// Refuses a connection whose other end is another user.
    pub fn check(&self, stream: &UnixStream) -> io::Result<()> {
        let uid = stream.peer_cred()?.uid();
        if self.0.contains(&uid) {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("the other end of the socket is uid {uid}, expected one of {:?}", self.0),
        ))
    }
}

/// The uid and primary gid of the user `name`, from the host's user database.
pub fn user(name: &str) -> io::Result<(u32, u32)> {
    let c_name = std::ffi::CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a user name cannot contain NUL"))?;
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut text = vec![0; 16 * 1024];
    let mut found = std::ptr::null_mut();
    // SAFETY: every pointer is to a live buffer of the size passed; `entry` is read only
    // after the call says it filled it.
    let rc = unsafe { libc::getpwnam_r(c_name.as_ptr(), &mut entry, text.as_mut_ptr(), text.len(), &mut found) };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    if found.is_null() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("no user named {name} on this host")));
    }
    Ok((entry.pw_uid, entry.pw_gid))
}

/// A listening Unix socket that hands out only connections from its [`Peers`].
pub struct Listener {
    inner: UnixListener,
    peers: Peers,
}

impl Listener {
    /// The next connection from an allowed user. Others are closed without an answer.
    pub async fn accept(&self) -> io::Result<UnixStream> {
        loop {
            let (stream, _) = self.inner.accept().await?;
            match self.peers.check(&stream) {
                Ok(()) => return Ok(stream),
                Err(e) => tracing::warn!(event = "local_peer_refused", "{e}"),
            }
        }
    }
}

/// Listens on `path`, replacing a socket a previous run left behind. Without `group` the socket
/// file is mode `0600`; with one it belongs to that group and is `0660`. Only `peers` get a
/// connection either way.
///
/// The socket is bound and given its mode inside a new directory only this user can enter,
/// then renamed into place: under any umask, no other local user can reach it before then.
pub fn bind(path: &Path, group: Option<u32>, peers: Peers) -> io::Result<Listener> {
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "the socket path has no file name",
        )
    })?;
    let mut staging = name.to_os_string();
    staging.push(format!(".{}.staging", std::process::id()));
    let staging = path.with_file_name(staging);
    // What an earlier run under the same pid left behind. If something is there that this
    // user cannot remove, `create` fails and nothing is bound.
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::DirBuilder::new().mode(0o700).create(&staging)?;
    let bound = (|| {
        let staged = staging.join("s");
        let listener = std::os::unix::net::UnixListener::bind(&staged)?;
        let mode = match group {
            Some(gid) => {
                std::os::unix::fs::chown(&staged, None, Some(gid))?;
                0o660
            }
            None => 0o600,
        };
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(mode))?;
        std::fs::rename(&staged, path)?;
        listener.set_nonblocking(true)?;
        UnixListener::from_std(listener)
    })();
    let _ = std::fs::remove_dir_all(&staging);
    Ok(Listener { inner: bound?, peers })
}

/// Connects to the socket at `path` and refuses to go on unless `uid` listens there. A path
/// can be made to lead to somebody else's socket; the listener's user cannot be made up.
pub async fn connect(path: &str, uid: u32) -> io::Result<UnixStream> {
    let stream = UnixStream::connect(path).await?;
    Peers::new([uid]).check(&stream).map_err(|e| io::Error::new(e.kind(), format!("{path}: {e}")))?;
    Ok(stream)
}

fn sendmsg(socket: RawFd, bytes: &[u8], fd: Option<RawFd>) -> io::Result<usize> {
    let mut iov = libc::iovec { iov_base: bytes.as_ptr() as *mut libc::c_void, iov_len: bytes.len() };
    // Room for one descriptor, aligned as the kernel's header needs.
    let mut control = [0u64; 4];
    // SAFETY: an all-zero `msghdr` is valid; the pointers set below are to `iov` and
    // `control`, which outlive the call, and `control` is larger than `CMSG_SPACE` of one
    // descriptor (24 bytes on 64-bit hosts).
    let sent = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        if let Some(fd) = fd {
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(size_of::<RawFd>() as u32) as _;
            let header = libc::CMSG_FIRSTHDR(&msg);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as _;
            libc::CMSG_DATA(header).cast::<RawFd>().write_unaligned(fd);
        }
        libc::sendmsg(socket, &msg, 0)
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sent as usize)
}

/// Receives bytes and at most one descriptor. A sender may put several descriptors into one
/// message. There is room for sixteen, and every one the kernel hands over is owned here from
/// the first moment, so none stays open unnoticed; Linux closes those that do not fit.
fn recvmsg(socket: RawFd, buf: &mut [u8]) -> io::Result<(usize, Option<OwnedFd>)> {
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    let mut control = [0u64; 16];
    // New descriptors are close-on-exec from the start where the kernel can do that.
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;
    // SAFETY: as in `sendmsg`. The kernel sets `msg_controllen` to what it wrote; a header's
    // data is read only up to there. A descriptor the kernel reports is open and this
    // process's own, so it may be wrapped.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = size_of_val(&control) as _;
        let received = libc::recvmsg(socket, &mut msg, flags);
        if received < 0 {
            return Err(io::Error::last_os_error());
        }
        #[allow(clippy::unnecessary_cast, reason = "a `usize` with glibc, a `u32` with musl and on macOS")]
        let written_to = control.as_ptr().cast::<u8>().add(msg.msg_controllen as usize);
        let mut fds = Vec::new();
        let mut header = libc::CMSG_FIRSTHDR(&msg);
        while !header.is_null() {
            if (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(header);
                let claimed = ((*header).cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize);
                let there = (written_to as usize).saturating_sub(data as usize);
                for n in 0..claimed.min(there) / size_of::<RawFd>() {
                    let raw = data.cast::<RawFd>().add(n).read_unaligned();
                    libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
                    fds.push(OwnedFd::from_raw_fd(raw));
                }
            }
            header = libc::CMSG_NXTHDR(&msg, header);
        }
        // More than one is nothing either side sends: all are closed.
        let fd = if fds.len() == 1 { fds.pop() } else { None };
        Ok((received as usize, fd))
    }
}

/// Writes `bytes` to `stream`; `fd`, when given, travels with the first of them.
pub async fn send_with_fd(stream: &UnixStream, mut bytes: &[u8], fd: Option<BorrowedFd<'_>>) -> io::Result<()> {
    let mut fd = fd.map(|fd| fd.as_raw_fd());
    while !bytes.is_empty() {
        stream.writable().await?;
        match stream.try_io(Interest::WRITABLE, || sendmsg(stream.as_raw_fd(), bytes, fd)) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(sent) => {
                bytes = &bytes[sent..];
                fd = None;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Reads the one line a side sends on a connection, of at most [`MAX_LINE`] bytes (returned
/// without its newline), and the descriptor that came with it, if one did.
async fn recv_line(stream: &UnixStream) -> io::Result<(Vec<u8>, Option<OwnedFd>)> {
    let mut line = Vec::new();
    let mut fd = None;
    let mut chunk = [0u8; 4096];
    loop {
        stream.readable().await?;
        match stream.try_io(Interest::READABLE, || recvmsg(stream.as_raw_fd(), &mut chunk)) {
            Ok((0, _)) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok((received, came)) => {
                fd = came.or(fd);
                line.extend_from_slice(&chunk[..received]);
                if let Some(end) = line.iter().position(|byte| *byte == b'\n') {
                    line.truncate(end);
                    return Ok((line, fd));
                }
                if line.len() > MAX_LINE {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "the other end of the socket did not answer in time")
}

fn invalid(e: serde_json::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

/// Asks the node at `socket`, which must run as `node_uid`. Returns its answer and the
/// descriptor that came with it. An error the node answered with is `ErrorKind::Other`.
pub async fn ask<Resp: serde::de::DeserializeOwned>(
    socket: &Path,
    node_uid: u32,
    request: &NodeRequest,
) -> io::Result<(Resp, Option<OwnedFd>)> {
    let exchange = async {
        let stream = connect(&socket.to_string_lossy(), node_uid).await?;
        let mut line = serde_json::to_vec(request).map_err(invalid)?;
        line.push(b'\n');
        send_with_fd(&stream, &line, None).await?;
        recv_line(&stream).await
    };
    let (line, fd) = tokio::time::timeout(request.answer_limit(), exchange).await.map_err(|_| timed_out())??;
    match serde_json::from_slice(&line).map_err(invalid)? {
        Answer::Ok(value) => Ok((serde_json::from_value(value).map_err(invalid)?, fd)),
        Answer::Error(why) => Err(io::Error::other(why)),
    }
}

/// Ends when the asker has closed its end. It sends nothing between its request and the answer,
/// so whatever it sends meanwhile is taken for its going away too.
async fn gone(stream: &UnixStream) {
    let mut byte = [0u8; 1];
    loop {
        if stream.readable().await.is_err() {
            return;
        }
        match stream.try_read(&mut byte) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Ok(_) | Err(_) => return,
        }
    }
}

/// What the node answers a request with: a JSON value, and for an allowed SSH key the
/// connection to the guest. `Err` is a message for `ortam-ssh`'s log.
pub type NodeAnswer = Result<(serde_json::Value, Option<OwnedFd>), String>;

/// Reads the one request of a connection the node accepted and answers it with `handle`. When
/// the asker goes away first, `handle` is dropped: a login that waits for a Start gives its turn
/// back when its client gives up.
pub async fn answer<F>(stream: UnixStream, handle: impl FnOnce(NodeRequest) -> F) -> io::Result<()>
where
    F: Future<Output = NodeAnswer>,
{
    let (line, _) = tokio::time::timeout(LINE_TIMEOUT, recv_line(&stream)).await.map_err(|_| timed_out())??;
    let (answer, fd) = match serde_json::from_slice(&line) {
        Ok(request) => {
            let answered = tokio::select! {
                answered = handle(request) => answered,
                () = gone(&stream) => {
                    return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "the asker went away before the answer"));
                }
            };
            match answered {
                Ok((value, fd)) => (Answer::Ok(value), fd),
                Err(why) => (Answer::Error(why), None),
            }
        }
        Err(e) => (Answer::Error(format!("not a request: {e}")), None),
    };
    let mut line = serde_json::to_vec(&answer).map_err(invalid)?;
    line.push(b'\n');
    let sent = {
        use std::os::fd::AsFd as _;
        send_with_fd(&stream, &line, fd.as_ref().map(|fd| fd.as_fd()))
    };
    tokio::time::timeout(LINE_TIMEOUT, sent).await.map_err(|_| timed_out())??;
    // This side's copy of the descriptor stays open until the other side has its own: it
    // closes the connection once it has read the answer. (On macOS, where the tests run, what
    // was written to a descriptor that nobody holds while it travels is lost.)
    let _ = tokio::time::timeout(LINE_TIMEOUT, recv_line(&stream)).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SshVerifySessionResp;
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    fn me() -> u32 {
        // SAFETY: `geteuid` has no preconditions.
        unsafe { libc::geteuid() }
    }

    #[tokio::test]
    async fn binds_a_private_socket_and_replaces_a_stale_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.sock");
        for _ in 0..2 {
            let _listener = bind(&path, None, Peers::new([me()])).unwrap();
            let meta = std::fs::metadata(&path).unwrap();
            assert!(meta.file_type().is_socket());
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        }
    }

    #[tokio::test]
    async fn a_socket_for_a_group_is_that_groups_and_0660() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.sock");
        // SAFETY: `getegid` has no preconditions.
        let my_group = unsafe { libc::getegid() };
        let _listener = bind(&path, Some(my_group), Peers::new([me()])).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!((meta.permissions().mode() & 0o777, meta.gid()), (0o660, my_group));
    }

    #[tokio::test]
    async fn only_named_users_get_a_connection_on_either_side() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.sock");
        let somebody_else = me() + 1;

        // A listener for another user: this user's connection is closed unanswered, and the
        // listener goes on to the next one.
        let closed = bind(&path, None, Peers::new([somebody_else])).unwrap();
        let accepting = tokio::spawn(async move { closed.accept().await });
        let mut refused = UnixStream::connect(&path).await.unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(5), refused.read(&mut [0u8; 1])).await;
        assert_eq!(closed.expect("the refused connection was left open").unwrap(), 0);
        assert!(!accepting.is_finished());
        accepting.abort();

        // A listener for this user. A client that expects another user behind the path goes
        // no further; one that expects this user is accepted.
        // The listener stays when it has accepted the first of the two.
        let open = std::sync::Arc::new(bind(&path, None, Peers::new([somebody_else, me()])).unwrap());
        let listener = open.clone();
        let accepting = tokio::spawn(async move { listener.accept().await });
        let path = path.to_str().unwrap();
        let wrong_listener = connect(path, somebody_else).await.unwrap_err();
        assert_eq!(wrong_listener.kind(), io::ErrorKind::PermissionDenied);
        let _connected = connect(path, me()).await.unwrap();
        let _accepted = accepting.await.unwrap().unwrap();
    }

    #[test]
    fn users_are_looked_up_by_name() {
        assert_eq!(user("root").unwrap().0, 0);
        assert_eq!(user("no-such-user-on-this-host").unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    /// One byte with two descriptors in one `SCM_RIGHTS` header.
    fn send_two(socket: &std::os::unix::net::UnixStream, fds: &[RawFd; 2]) {
        let byte = [b'x'];
        let mut iov = libc::iovec { iov_base: byte.as_ptr() as *mut libc::c_void, iov_len: 1 };
        let mut control = [0u64; 4];
        // SAFETY: as in `sendmsg`, with room for two descriptors.
        let sent = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(2 * size_of::<RawFd>() as u32) as _;
            let header = libc::CMSG_FIRSTHDR(&msg);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(2 * size_of::<RawFd>() as u32) as _;
            libc::CMSG_DATA(header).cast::<[RawFd; 2]>().write_unaligned(*fds);
            libc::sendmsg(socket.as_raw_fd(), &msg, 0)
        };
        assert_eq!(sent, 1);
    }

    #[test]
    fn a_login_waits_as_long_as_a_start_may_take_and_a_check_does_not() {
        let login = NodeRequest::SshAuthorize(SshAuthorizeReq { sandbox_id: uuid::Uuid::nil(), key_fingerprint: String::new(), public_key: String::new() });
        assert!(login.answer_limit() > Duration::from_secs(crate::START_ANSWERED_WITHIN_SECS));
        assert_eq!(login.answer_limit(), SSH_AUTHORIZE_LIMIT);
        assert_eq!(verify("x").answer_limit(), Duration::from_secs(15));
    }

    fn verify(fingerprint: &str) -> NodeRequest {
        NodeRequest::SshVerify(SshVerifySessionReq { sandbox_id: uuid::Uuid::nil(), key_fingerprint: fingerprint.into() })
    }

    /// A question whose asker goes away is not answered on: its handler is dropped at once, so
    /// a login that waits for a Start gives its turn back when its client gives up.
    #[tokio::test]
    async fn the_answer_is_given_up_when_the_asker_goes_away() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.sock");
        let listener = bind(&path, None, Peers::new([me()])).unwrap();
        let (dropped_tx, dropped) = tokio::sync::oneshot::channel::<()>();
        let answering = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            answer(stream, |_| async move {
                let _dropped_with_the_handler = dropped_tx;
                std::future::pending::<NodeAnswer>().await
            })
            .await
        });
        let asking = tokio::spawn(async move { ask::<SshVerifySessionResp>(&path, me(), &verify("waits")).await });
        // The question is out, and waits; then the asker gives up.
        tokio::time::sleep(Duration::from_millis(200)).await;
        asking.abort();
        tokio::time::timeout(Duration::from_secs(5), dropped).await.expect("the handler was dropped").unwrap_err();
        let given_up = tokio::time::timeout(Duration::from_secs(5), answering).await.unwrap().unwrap();
        assert_eq!(given_up.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
    }

    #[tokio::test]
    async fn a_request_is_answered_with_a_value_a_descriptor_or_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.sock");
        let listener = bind(&path, None, Peers::new([me()])).unwrap();
        tokio::spawn(async move {
            loop {
                let stream = listener.accept().await.unwrap();
                let _ = answer(stream, |request| async move {
                    let NodeRequest::SshVerify(request) = request else {
                        return Err("unexpected".to_string());
                    };
                    match request.key_fingerprint.as_str() {
                        "with-fd" => {
                            // A connected pair: what is written to the kept end must arrive
                            // at the end that travels.
                            let (kept, travels) = std::os::unix::net::UnixStream::pair().unwrap();
                            tokio::spawn(async move {
                                kept.set_nonblocking(true).unwrap();
                                let mut kept = UnixStream::from_std(kept).unwrap();
                                kept.write_all(b"from the guest").await.unwrap();
                            });
                            Ok((serde_json::json!({ "valid": true }), Some(OwnedFd::from(travels))))
                        }
                        "plain" => Ok((serde_json::json!({ "valid": false }), None)),
                        _ => Err("Control is unreachable".to_string()),
                    }
                })
                .await;
            }
        });

        let (plain, fd): (SshVerifySessionResp, _) = ask(&path, me(), &verify("plain")).await.unwrap();
        assert!(!plain.valid && fd.is_none());

        let (with_fd, fd): (SshVerifySessionResp, _) = ask(&path, me(), &verify("with-fd")).await.unwrap();
        assert!(with_fd.valid);
        let received = std::os::unix::net::UnixStream::from(fd.expect("a descriptor came with the answer"));
        received.set_nonblocking(true).unwrap();
        let mut said = String::new();
        UnixStream::from_std(received).unwrap().read_to_string(&mut said).await.unwrap();
        assert_eq!(said, "from the guest");

        let failed = ask::<SshVerifySessionResp>(&path, me(), &verify("fails")).await.unwrap_err();
        assert_eq!((failed.kind(), failed.to_string().as_str()), (io::ErrorKind::Other, "Control is unreachable"));

        // Two descriptors with one message: neither is taken, and neither stays open. Each is
        // one end of a pair; the other end reads "closed" only once no copy is left.
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let (mut first, first_sent) = std::os::unix::net::UnixStream::pair().unwrap();
        let (mut second, second_sent) = std::os::unix::net::UnixStream::pair().unwrap();
        send_two(&ours, &[first_sent.as_raw_fd(), second_sent.as_raw_fd()]);
        drop((first_sent, second_sent));
        let (received, fd) = recvmsg(theirs.as_raw_fd(), &mut [0u8; 8]).unwrap();
        assert_eq!((received, fd.is_none()), (1, true));
        for kept in [&mut first, &mut second] {
            // A kernel may close a descriptor that did not fit a moment later (macOS does),
            // and refuses a timeout on a socket whose other end is closed already.
            let _ = kept.set_read_timeout(Some(Duration::from_secs(5)));
            assert_eq!(std::io::Read::read(kept, &mut [0u8; 1]).ok(), Some(0), "a received descriptor stayed open");
        }

        // Something that is not a request is told so; the connection is not left hanging.
        let mut raw = UnixStream::connect(&path).await.unwrap();
        raw.write_all(b"GET / HTTP/1.1\n").await.unwrap();
        let mut told = [0u8; 23];
        raw.read_exact(&mut told).await.unwrap();
        assert_eq!(&told, br#"{"error":"not a request"#);
    }
}
