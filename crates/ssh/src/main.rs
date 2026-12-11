use anyhow::{Context, Result};
use clap::Parser;
use ortam_proto::local;
use ortam_ssh::{
    ActiveConnections, AdminListener, DynamicSshConfig, NodeSocketAuthorizer, SshServerState, admin_router,
    build_russh_config, read_host_cert, serve_listener_dynamic, serve_while_admin_serves,
    wait_for_host_cert,
};
use russh::keys::PrivateKey;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tracing::{info, warn};

/// The SSH endpoint of one node. It holds no network credential: it asks the local
/// `ortam-node` whether a key may connect, and the node tells it about revoked keys.
#[derive(Parser)]
struct Args {
    /// Where users connect, `ip:port`: the address the node enrolled as its `--ssh-addr`.
    #[arg(long, default_value = "127.0.0.1:2221")]
    listen: String,
    /// The local `ortam-node`'s Unix socket (its `--node-socket`).
    #[arg(long, default_value = "/run/ortam/node.sock")]
    node_socket: PathBuf,
    /// The Unix socket this service listens on for the local `ortam-node` (its `--ssh-socket`).
    #[arg(long, default_value = "/run/ortam-ssh/ssh.sock")]
    admin_socket: PathBuf,
    /// The user the local `ortam-node` runs as. Nobody else is listened to on the admin
    /// socket, and nobody else's answer on the node's socket is taken.
    #[arg(long, default_value = "root")]
    node_user: String,
    /// The SSH host key: a regular file owned by the service user, mode 0400.
    #[arg(long)]
    host_key_path: PathBuf,
    /// The host certificate the local `ortam-node` writes (its `--ssh-host-cert-path`). With
    /// this set, no connection is accepted until the file is there, and a file that is not a
    /// certificate for the host key is an error.
    #[arg(long)]
    host_cert_path: Option<PathBuf>,
    #[arg(long, default_value_t = 300)]
    partition_grace_secs: u64,
    #[arg(long, default_value_t = 4)]
    verify_interval_secs: u64,
}

/// How often the host certificate is looked for while there is none yet.
const HOST_CERT_POLL: Duration = Duration::from_secs(1);
/// How often a renewed host certificate is looked for.
const HOST_CERT_RELOAD: Duration = Duration::from_secs(15);

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ortam_ssh=info".into()),
        )
        .init();
    let args = Args::parse();
    // The host key is created by the installer, never generated here.
    let host_key_text = ortam_proto::secret_file::read_string(&args.host_key_path, 16 * 1024)
        .context("read the SSH host key")?;
    let host_key =
        PrivateKey::from_openssh(host_key_text.as_str()).context("parse the SSH host key")?;

    let active = Arc::new(ActiveConnections::default());
    // Near the service's memory cap, the connections that hold the most are ended, before the
    // kernel would end the service.
    let memory_guard = ortam_ssh::memory::spawn_guard(active.clone());
    if memory_guard.is_none() {
        warn!("no cgroup v2 memory accounting found: the memory guard does not run");
    }
    let (node_uid, _) = local::user(&args.node_user).with_context(|| format!("--node-user {}", args.node_user))?;
    let authorizer = Arc::new(NodeSocketAuthorizer::new(&args.node_socket, node_uid));

    // The admin socket is served before anything else, and for as long as SSH is.
    let admin_app = admin_router(active.clone());
    let admin_listener = local::bind(&args.admin_socket, None, local::Peers::new([node_uid]))
        .with_context(|| format!("listen on {}", args.admin_socket.display()))?;
    let admin = async move { axum::serve(AdminListener(admin_listener), admin_app).await };

    let ssh = async move {
        // With a certificate path, no connection is accepted before the certificate is there.
        let initial_cert = match &args.host_cert_path {
            Some(path) => Some(wait_for_host_cert(path, &host_key, HOST_CERT_POLL).await?),
            None => None,
        };
        let mut last_cert_text = initial_cert.as_ref().map(|(t, _)| t.clone());
        let dynamic_cfg = DynamicSshConfig::new(build_russh_config(
            host_key.clone(),
            initial_cert.map(|(_, c)| c),
        ));

        // A renewed host certificate is picked up without a restart; established sessions
        // go on. One that cannot be used leaves the current one in place.
        if let Some(cert_path) = args.host_cert_path.clone() {
            let reload_cfg = dynamic_cfg.clone();
            let reload_key = host_key.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(HOST_CERT_RELOAD).await;
                    match read_host_cert(&cert_path, &reload_key) {
                        Ok(Some((text, cert)))
                            if last_cert_text.as_deref() != Some(text.as_str()) =>
                        {
                            reload_cfg.swap(build_russh_config(reload_key.clone(), Some(cert)));
                            last_cert_text = Some(text);
                            info!("hot-reloaded renewed SSH host certificate");
                        }
                        Ok(_) => {}
                        Err(e) => warn!("the renewed SSH host certificate was not loaded: {e:#}"),
                    }
                }
            });
        }

        let state = Arc::new(SshServerState {
            authorizer,
            active,
            verify_interval: Duration::from_secs(args.verify_interval_secs),
            partition_grace: Duration::from_secs(args.partition_grace_secs),
            login_grace: ortam_ssh::LOGIN_GRACE,
        });

        let listener = TcpListener::bind(&args.listen).await?;
        info!(
            "ortam-ssh listening on {} (node socket {}, admin socket {})",
            args.listen,
            args.node_socket.display(),
            args.admin_socket.display()
        );
        serve_listener_dynamic(listener, dynamic_cfg, state).await
    };
    serve_while_admin_serves(ssh, admin).await
}
