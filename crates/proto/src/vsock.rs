//! Binary-framed multiplexed wire protocol over AF_VSOCK (port 500).
//!
//! Frame layout (9-byte header + payload):
//!   [ payload_len: u32 BE ][ kind: u8 ][ stream_id: u32 BE ][ payload: payload_len bytes ]
//!
//! Control messages use JSON payloads; data frames carry raw un-encoded bytes for zero-copy
//! streaming of Execution stdout/stderr, PTY I/O, SFTP, and direct-tcpip port forwards.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The largest payload one frame carries.
pub const MAX_FRAME_LEN: usize = 2 * 1024 * 1024;
const HEADER_LEN: usize = 9;
/// The longest reply line accepted in the hybrid-vsock handshake.
const MAX_HANDSHAKE_LINE: usize = 128;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    /// JSON control request/response (`GuestControl`)
    Control = 1,
    /// Raw stdin bytes from host -> guest (Execution or SSH channel)
    DataIn = 2,
    /// Raw stdout / primary channel bytes from guest -> host
    DataOut = 3,
    /// Raw stderr / SSH extended data from guest -> host
    DataErr = 4,
    /// Half-close (EOF) on stream_id (0-byte payload)
    Eof = 5,
    /// Guest -> host stdin window adjust (payload: 4-byte BE u32 bytes consumed)
    WindowAdjust = 6,
    /// Host -> guest per-channel output credit (payload: 4-byte BE u32 bytes granted).
    /// Without it one stalled SSH channel (such as `ssh -L`) would block every other channel
    /// on the connection.
    OutputWindowAdjust = 7,
}

impl FrameKind {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Control),
            2 => Ok(Self::DataIn),
            3 => Ok(Self::DataOut),
            4 => Ok(Self::DataErr),
            5 => Ok(Self::Eof),
            6 => Ok(Self::WindowAdjust),
            7 => Ok(Self::OutputWindowAdjust),
            _ => bail!("unknown vsock frame kind: {v}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Frame {
    pub kind: FrameKind,
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn control<T: Serialize>(stream_id: u32, msg: &T) -> Result<Self> {
        Ok(Self {
            kind: FrameKind::Control,
            stream_id,
            payload: serde_json::to_vec(msg)?,
        })
    }

    pub fn data(kind: FrameKind, stream_id: u32, payload: Vec<u8>) -> Self {
        Self {
            kind,
            stream_id,
            payload,
        }
    }

    pub fn eof(stream_id: u32) -> Self {
        Self {
            kind: FrameKind::Eof,
            stream_id,
            payload: Vec::new(),
        }
    }

    pub fn window_adjust(stream_id: u32, consumed: u32) -> Self {
        Self {
            kind: FrameKind::WindowAdjust,
            stream_id,
            payload: consumed.to_be_bytes().to_vec(),
        }
    }

    pub fn output_window_adjust(stream_id: u32, granted: u32) -> Self {
        Self {
            kind: FrameKind::OutputWindowAdjust,
            stream_id,
            payload: granted.to_be_bytes().to_vec(),
        }
    }

    pub fn decode_window_adjust(&self) -> Result<u32> {
        if !matches!(
            self.kind,
            FrameKind::WindowAdjust | FrameKind::OutputWindowAdjust
        ) || self.payload.len() != 4
        {
            bail!("invalid WindowAdjust frame");
        }
        Ok(u32::from_be_bytes([
            self.payload[0],
            self.payload[1],
            self.payload[2],
            self.payload[3],
        ]))
    }

    pub fn decode_control<T: for<'de> Deserialize<'de>>(&self) -> Result<T> {
        if self.kind != FrameKind::Control {
            bail!("expected Control frame, got {:?}", self.kind);
        }
        serde_json::from_slice(&self.payload).context("decode vsock control JSON")
    }
}

pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, frame: &Frame) -> Result<()> {
    if frame.payload.len() > MAX_FRAME_LEN {
        bail!(
            "frame payload exceeds MAX_FRAME_LEN ({})",
            frame.payload.len()
        );
    }
    let mut hdr = [0u8; HEADER_LEN];
    hdr[0..4].copy_from_slice(&(frame.payload.len() as u32).to_be_bytes());
    hdr[4] = frame.kind as u8;
    hdr[5..9].copy_from_slice(&frame.stream_id.to_be_bytes());
    w.write_all(&hdr).await?;
    if !frame.payload.is_empty() {
        w.write_all(&frame.payload).await?;
    }
    w.flush().await?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Frame>> {
    read_frame_within(r, MAX_FRAME_LEN).await
}

/// [`read_frame`] for a reader that takes no frame larger than `max_len`: a larger one is an
/// error before its payload is allocated.
pub async fn read_frame_within<R: AsyncRead + Unpin>(r: &mut R, max_len: usize) -> Result<Option<Frame>> {
    let mut hdr = [0u8; HEADER_LEN];
    // The first byte is read on its own: end of stream before it is a clean close
    // (`Ok(None)`), end of stream inside the header is an error.
    let n0 = r.read(&mut hdr[..1]).await?;
    if n0 == 0 {
        return Ok(None);
    }
    r.read_exact(&mut hdr[1..]).await?;
    let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    if len > max_len.min(MAX_FRAME_LEN) {
        bail!("incoming frame too large: {len}");
    }
    let kind = FrameKind::from_u8(hdr[4])?;
    let stream_id = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]);
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).await?;
    }
    Ok(Some(Frame {
        kind,
        stream_id,
        payload,
    }))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum GuestReq {
    Ping,
    Sync,
    /// Launch a streaming Execution inside `/sys/fs/cgroup/ortam-exec/exec-<exec_id>`.
    ExecStart {
        exec_id: String,
        argv: Vec<String>,
        cwd: Option<String>,
        env: BTreeMap<String, String>,
        as_root: bool,
        timeout_ms: Option<u64>,
    },
    /// Kill an Execution's cgroup (`cgroup.kill = 1`). Answered `Ok` when the kill was written
    /// or no cgroup of that Execution is left, `Error` when it could not be written.
    ExecCancel {
        exec_id: String,
    },
    /// Open an SSH shell/exec/sftp channel on `stream_id` inside `/sys/fs/cgroup/ortam-ssh/conn-<conn_id>/chan-<stream_id>`.
    SshOpenSession {
        conn_id: String,
        mode: SshSessionMode,
        pty: Option<PtySpec>,
        env: BTreeMap<String, String>,
    },
    /// Resize PTY for an open SSH channel (`stream_id`).
    SshPtyResize {
        cols: u32,
        rows: u32,
        pixel_w: u32,
        pixel_h: u32,
    },
    /// Open a local port-forward (`direct-tcpip`) inside the guest network namespace on `stream_id`.
    SshOpenDirectTcpip {
        conn_id: String,
        host: String,
        port: u16,
    },
    /// Close an SSH channel cleanly (normal detach preserves `tmux` unless `kill_cgroup` is true).
    SshCloseChannel {
        kill_cgroup: bool,
    },
    /// Hard-revoke an entire SSH connection (`cgroup.kill` on `/sys/fs/cgroup/ortam-ssh/conn-<conn_id>`).
    SshRevokeConn {
        conn_id: String,
    },
    /// Deliver credential file(s) to tmpfs (`/run/ortam/<client>/...`), never on root disk.
    CredDeliver {
        client: String,
        files: BTreeMap<String, String>,
    },
    /// Remove the tmpfs credential directory of `<client>`. Answered `Ok` only when nothing of
    /// it is left; after an `Error` the request can be sent again.
    CredWithdraw {
        client: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SshSessionMode {
    Shell,
    Exec { command: String },
    Sftp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtySpec {
    pub term: String,
    pub cols: u32,
    pub rows: u32,
    pub pixel_w: u32,
    pub pixel_h: u32,
    /// Raw RFC 4254 SSH PTY modes bytes (optional).
    #[serde(default)]
    pub modes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "ev", rename_all = "snake_case")]
pub enum GuestResp {
    /// The agent's release, and its protocol (`protocol::GUEST_PROTOCOL`).
    Pong {
        version: String,
        protocol: u32,
    },
    Synced {
        elapsed_ms: u64,
    },
    Ok {
        detail: Option<String>,
    },
    Error {
        message: String,
    },
    /// Sent when an Execution or SSH channel process exits.
    StreamExit {
        exit_code: i32,
        oom_killed: bool,
        timed_out: bool,
        signal: Option<String>,
    },
    /// The answer to `SshRevokeConn`. `processes_ended` is true only when the guest saw the
    /// connection's cgroup empty after `cgroup.kill`, within its bounded wait (one second);
    /// false means the end of the processes is not confirmed.
    RevokeAck {
        processes_ended: bool,
    },
}

/// Connects to the guest agent of the VM whose Cloud Hypervisor runs as `uid`: to its
/// hybrid-vsock Unix socket at `endpoint`, asking for the guest's `port`. A `unix://...`
/// endpoint is a guest agent's own socket, as tests serve it. Either way the connection is
/// refused unless `uid` listens there (see `local::connect`).
pub async fn connect_guest_endpoint(endpoint: &str, uid: u32, port: u32) -> Result<tokio::net::UnixStream> {
    if let Some(path) = endpoint.strip_prefix("unix://") {
        return crate::local::connect(path, uid)
            .await
            .with_context(|| format!("connect test unix socket {path}"));
    }
    let stream = crate::local::connect(endpoint, uid)
        .await
        .with_context(|| format!("connect hybrid-vsock {endpoint}"))?;
    hybrid_vsock_handshake(stream, port).await
}

/// Asks Cloud Hypervisor, on a connection to its hybrid-vsock socket, for the guest's `port`
/// (`CONNECT <port>\n` -> `OK <local_port>\n`). Reads nothing past the answer's newline.
async fn hybrid_vsock_handshake(mut stream: tokio::net::UnixStream, port: u32) -> Result<tokio::net::UnixStream> {
    let cmd = format!("CONNECT {port}\n");
    stream.write_all(cmd.as_bytes()).await?;
    stream.flush().await?;
    // One byte at a time, so that no frame bytes following the reply line are consumed.
    let mut line = Vec::with_capacity(32);
    let mut b = [0u8; 1];
    loop {
        if line.len() >= MAX_HANDSHAKE_LINE {
            bail!("hybrid-vsock handshake exceeded {MAX_HANDSHAKE_LINE} bytes without newline");
        }
        let n = stream.read(&mut b).await?;
        if n == 0 {
            bail!("hybrid-vsock closed during handshake");
        }
        line.push(b[0]);
        if b[0] == b'\n' {
            break;
        }
    }
    let resp = std::str::from_utf8(&line).context("non-UTF8 hybrid-vsock handshake")?;
    if !resp.starts_with("OK ") {
        bail!("hybrid-vsock CONNECT {port} rejected: {}", resp.trim());
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn roundtrip_frames_and_reject_oversize_or_invalid_kind() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let req = GuestReq::ExecStart {
            exec_id: "exe_1".into(),
            argv: vec!["/bin/echo".into(), "hi".into()],
            cwd: None,
            env: BTreeMap::new(),
            as_root: false,
            timeout_ms: Some(5000),
        };
        let f1 = Frame::control(42, &req).unwrap();
        let f2 = Frame::data(FrameKind::DataOut, 42, b"\x00\xffhello\n".to_vec());
        write_frame(&mut a, &f1).await.unwrap();
        write_frame(&mut a, &f2).await.unwrap();
        drop(a);

        let r1 = read_frame(&mut b).await.unwrap().unwrap();
        assert_eq!(r1.stream_id, 42);
        let decoded: GuestReq = r1.decode_control().unwrap();
        assert!(matches!(decoded, GuestReq::ExecStart { exec_id, .. } if exec_id == "exe_1"));

        let r2 = read_frame(&mut b).await.unwrap().unwrap();
        assert_eq!(r2.kind, FrameKind::DataOut);
        assert_eq!(r2.payload, b"\x00\xffhello\n");
        assert!(read_frame(&mut b).await.unwrap().is_none());

        assert!(FrameKind::from_u8(99).is_err());
    }

    #[tokio::test]
    async fn hybrid_vsock_handshake_does_not_overread_following_frame() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("vsock.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 32];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"CONNECT 500\n");
            // The handshake reply and the first frame arrive in one write.
            let pong = Frame::control(
                0,
                &GuestResp::Pong {
                    version: "test".into(),
                    protocol: 1,
                },
            )
            .unwrap();
            let mut combined = b"OK 1073741824\n".to_vec();
            let mut hdr = [0u8; HEADER_LEN];
            hdr[0..4].copy_from_slice(&(pong.payload.len() as u32).to_be_bytes());
            hdr[4] = pong.kind as u8;
            hdr[5..9].copy_from_slice(&pong.stream_id.to_be_bytes());
            combined.extend_from_slice(&hdr);
            combined.extend_from_slice(&pong.payload);
            s.write_all(&combined).await.unwrap();
        });

        let mut client = connect_guest_endpoint(sock_path.to_str().unwrap(), unsafe { libc::geteuid() }, 500)
            .await
            .unwrap();
        let frame = read_frame(&mut client).await.unwrap().unwrap();
        let resp: GuestResp = frame.decode_control().unwrap();
        assert!(matches!(resp, GuestResp::Pong { version, protocol: 1 } if version == "test"));
        srv.await.unwrap();
    }
}
