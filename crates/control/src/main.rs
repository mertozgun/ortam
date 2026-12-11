//! `ortam-control`: PostgreSQL control plane binary entrypoint.

use anyhow::{Result, bail};
use clap::Parser;
use ortam_control::{
    auth, bases, check,
    durable::{self, WalArchive},
    autosave::spawn_autosave_scheduler,
    INTERNAL_DB_CONNECTIONS, INTERNAL_LIMITS, PUBLIC_DB_CONNECTIONS, PUBLIC_LIMITS, build_internal_router,
    build_router,
    capacity,
    cluster_ca::{self, CERT_LIFETIME},
    idempotency, idle, shutdown,
    instance::InstanceLock,
    nodes::spawn_heartbeat_sweeper,
    restore::{
        current_pg_timeline, ensure_timeline_unchanged, known_nodes, mark_restored,
        report_backup_ok, restore_review,
    },
    save_retry::spawn_save_retry_loop,
    snapshots_gc::spawn_gc_loop,
    state::{Args, Command, ControlState, DiskLimits, NodeCommand, NodeRpc, listen_addr, migrate, open_db},
    throttle::{self, Throttle},
};
use ortam_storage::{BlobStore, SigV4S3Store};
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info};

#[tokio::main]
async fn main() -> Result<()> {
    // Logs go to stderr: stdout carries only what a host command prints (a join token, JSON).
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ortam_control=info".into()),
        )
        .init();
    let args = Args::parse();
    if matches!(args.command, Some(Command::Openapi)) {
        println!("{}", ortam_control::openapi::openapi_document());
        return Ok(());
    }

    let database = args.database_options()?;
    let db = PgPoolOptions::new()
        .max_connections(PUBLIC_DB_CONNECTIONS)
        .connect_with(database.clone())
        .await?;
    // A check looks at the database as it is; every other command brings the schema up to date.
    if !matches!(args.command, Some(Command::Check { .. })) {
        migrate(&db).await?;
    }

    match args.command.clone() {
        Some(Command::Check { schema: true }) => {
            println!("{}", check::schema(&db).await?);
            return Ok(());
        }
        Some(Command::Check { schema: false }) => {
            let store = args.s3_config().and_then(|s3| Ok(Arc::new(SigV4S3Store::new(s3)?) as Arc<dyn BlobStore>));
            let checks = check::run(&db, args.master_keys(), store, args.backup_max_age_secs, args.bucket_limits()).await;
            println!("{}", serde_json::json!({ "checks": checks }));
            if check::any_failed(&checks) {
                std::process::exit(1);
            }
            return Ok(());
        }
        Some(Command::MarkRestored {
            confirm_old_control_stopped,
            nodes_verified,
            missing_nodes,
            min_epoch,
            review_window_hours,
        }) => {
            if !confirm_old_control_stopped {
                bail!(
                    "mark-restored stops every VM and quarantines every local disk; stop every Control that served the database before the restore, then pass --confirm-old-control-stopped"
                );
            }
            if !nodes_verified {
                let nodes = known_nodes(&db).await?;
                println!("{}", serde_json::json!({ "nodes_in_restored_database": nodes }));
                bail!(
                    "nothing changed. Compare the node list above with your real servers: a server missing from it would keep running VMs unseen. Re-run with --nodes-verified, adding --missing-node <id> for each server not listed"
                );
            }
            let timeline = current_pg_timeline(&db).await?;
            let review = restore_review(&db, review_window_hours).await?;
            let report = mark_restored(&db, timeline, &missing_nodes, min_epoch).await?;
            let mut printed = serde_json::to_value(&report)?;
            printed["review"] = serde_json::to_value(&review)?;
            println!("{}", serde_json::to_string_pretty(&printed)?);
            return Ok(());
        }
        Some(Command::ReportBackupOk { oldest_backup_start }) => {
            let oldest = chrono::DateTime::from_timestamp(oldest_backup_start, 0)
                .ok_or_else(|| anyhow::anyhow!("--oldest-backup-start {oldest_backup_start} is not a time"))?;
            let at = report_backup_ok(&db, oldest).await?;
            println!("{}", serde_json::json!({ "last_backup_ok_at": at, "oldest_backup_started_at": oldest }));
            return Ok(());
        }
        Some(Command::Bootstrap {
            key_file,
            organization_name,
        }) => {
            let master_keys = args.master_keys()?;
            let done = auth::bootstrap(&db, &master_keys, &organization_name, &key_file).await?;
            println!(
                "{}",
                serde_json::json!({
                    "organization_id": done.organization_id,
                    "key_id": done.key_id,
                    "key_file": key_file,
                })
            );
            return Ok(());
        }
        Some(Command::CreateOrganization { name }) => {
            auth::ensure_bootstrapped(&db).await?;
            let id = auth::create_organization(&mut *db.acquire().await?, &name).await?;
            println!("{}", serde_json::json!({ "organization_id": id }));
            return Ok(());
        }
        Some(Command::CreateKey {
            key_file,
            name,
            operator: _,
            organization,
        }) => {
            let key_id = auth::create_key_file(&db, organization, &name, &key_file).await?;
            println!("{}", serde_json::json!({ "key_id": key_id, "key_file": key_file }));
            return Ok(());
        }
        Some(Command::RevokeKey { key_id }) => {
            auth::revoke_key(&db, &key_id).await?;
            let durable = WalArchive::default().wait_archived(&db).await.json();
            println!("{}", serde_json::json!({ "key_id": key_id, "revoked": true, "durable_off_server": durable }));
            return Ok(());
        }
        Some(Command::NodeToken { node_id, rpc_addr, ssh_addr }) => {
            let token = cluster_ca::create_join_token(&db, &node_id, &rpc_addr, &ssh_addr).await?;
            println!("{}", token.as_str());
            return Ok(());
        }
        Some(Command::Node {
            command: NodeCommand::Revoke { node_id },
        }) => {
            cluster_ca::revoke_node(&db, &node_id).await?;
            let durable = WalArchive::default().wait_archived(&db).await.json();
            println!("{}", serde_json::json!({ "node_id": node_id, "revoked": true, "durable_off_server": durable }));
            return Ok(());
        }
        Some(Command::Base { command }) => {
            let store = || Ok(Arc::new(SigV4S3Store::new(args.s3_config()?)?) as Arc<dyn BlobStore>);
            let done = bases::run_command(&db, store, command).await?;
            println!("{}", serde_json::to_string_pretty(&done)?);
            return Ok(());
        }
        Some(Command::Kernel { command }) => {
            let store = || Ok(Arc::new(SigV4S3Store::new(args.s3_config()?)?) as Arc<dyn BlobStore>);
            let done = bases::run_kernel_command(&db, store, command).await?;
            println!("{}", serde_json::to_string_pretty(&done)?);
            return Ok(());
        }
        Some(Command::Openapi) => unreachable!("answered before the database is opened"),
        None => {}
    }

    // Serving needs every setting; the host commands above run with the database alone.
    let s3 = args.s3_config()?;
    let (public_tls, api_certificate_expires_at) = args.public_tls()?.unzip();
    let internal_addr = listen_addr(&args.internal_listen)?;
    let disk_limits = DiskLimits::new(args.default_disk_gib, args.max_disk_gib)?;
    // One Control serves a database: held until the process ends.
    let mut alone = InstanceLock::acquire(&database).await?;
    ensure_timeline_unchanged(&db, current_pg_timeline(&db).await?).await?;
    durable::ensure_can_switch_wal(&db).await?;
    cluster_ca::record_nodes_on_network(&db, !internal_addr.ip().is_loopback()).await?;

    // Master Key MUST come from a regular 0400 file owned by the service user (no CLI hex/env).
    let master_keys = args.master_keys()?;
    let s3 = SigV4S3Store::new(s3)?;
    let background_store: Arc<dyn BlobStore> = Arc::new(s3.background());
    let store: Arc<dyn BlobStore> = Arc::new(s3);

    let (host_ca_key, host_ca_pub_openssh) = open_db(&db, &master_keys).await?;

    let ca = Arc::new(cluster_ca::load_cluster_ca(&db, &master_keys).await?);
    let identity = cluster_ca::control_identity(ca.clone())?;
    let internal_tls =
        ortam_pki::server_config(identity.clone(), ca.cert_der(), ortam_pki::ClientCerts::Optional)?;

    let st = ControlState {
        db,
        store,
        background_store,
        node_rpc: NodeRpc::new(identity, &ca, Duration::from_secs(120))?,
        ca,
        node_cert_lifetime: CERT_LIFETIME,
        node_timeout_secs: args.node_timeout_secs,
        refused_contacts: Arc::default(),
        master_keys,
        host_ca_key: Arc::new(host_ca_key),
        host_ca_pub_openssh,
        throttle: Arc::new(Throttle::new(throttle::MAX_FAILURES, throttle::WINDOW)),
        wal_archive: Arc::default(),
        output_waiters: ortam_control::executions::output_waiters(),
            sandbox_deleted: Arc::default(),
            cleanup_asked: Arc::default(),
            generated_name: ortam_control::sandboxes::generated_name,
        gc_grace_secs: args.gc_grace_secs,
        backup_max_age_secs: args.backup_max_age_secs,
        bucket_limits: args.bucket_limits(),
        bucket_count: Arc::default(),
        presign_put_ttl_secs: args.presign_put_ttl_secs,
        presign_get_ttl_secs: args.presign_get_ttl_secs,
        autosave_interval: Duration::from_secs(args.autosave_interval_secs),
        autosave_max_per_node: args.autosave_max_per_node,
        save_retry_base: Duration::from_secs(args.save_retry_base_secs),
        idle_stop_default_secs: Some(args.idle_stop_default_secs).filter(|secs| *secs > 0),
        idle_busy_above: ortam_proto::BusyAbove {
            cpu_ms_per_min: args.idle_busy_cpu_ms_per_min,
            net_bytes_per_min: args.idle_busy_net_bytes_per_min,
            disk_read_bytes_per_min: args.idle_busy_disk_read_bytes_per_min,
            disk_written_bytes_per_min: args.idle_busy_disk_written_bytes_per_min,
        },
        disk_free_target_pct: args.disk_free_target_pct,
        vcpus_per_thread: args.vcpus_per_thread,
        disk_limits,
        gc_interval: Duration::from_secs(args.gc_interval_secs),
        gc: Default::default(),
        api_certificate_expires_at,
        shutting_down: Default::default(),
        starts: Arc::default(),
    };

    spawn_heartbeat_sweeper(st.clone(), args.node_timeout_secs);
    spawn_autosave_scheduler(st.clone());
    spawn_save_retry_loop(st.clone());
    idle::spawn_idle_stop_loop(st.clone());
    shutdown::spawn_shutdown_stop_loop(st.clone());
    capacity::spawn_low_water_loop(st.clone());
    spawn_gc_loop(st.clone());
    idempotency::spawn_cleanup_loop(st.db.clone());

    // Each listener has its own connection slots: filling one leaves the other serving.
    let internal_db = PgPoolOptions::new()
        .max_connections(INTERNAL_DB_CONNECTIONS)
        .connect_with(database)
        .await?;
    let internal_listener = tokio::net::TcpListener::bind(internal_addr).await?;
    let internal = tokio::spawn(ortam_pki::serve(
        internal_listener,
        Some(internal_tls),
        INTERNAL_LIMITS,
        build_internal_router(st.clone(), internal_db),
    ));

    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    info!(
        "ortam-control listening on {} ({}), nodes on {} (node_timeout={}s, gc_grace={}s, autosave_interval={}s)",
        args.listen,
        if public_tls.is_some() { "TLS" } else { "plain HTTP" },
        args.internal_listen,
        args.node_timeout_secs,
        args.gc_grace_secs,
        args.autosave_interval_secs
    );
    // Neither listener ends by itself. Without the internal one no heartbeat arrives, so
    // Control must not go on serving `/v1` alone.
    tokio::select! {
        never = ortam_pki::serve(listener, public_tls, PUBLIC_LIMITS, build_router(st)) => match never {},
        ended = internal => bail!("the internal listener stopped: {ended:?}"),
        why = alone.lost() => {
            // Without the lock another Control may start on this database: stop at once, not
            // after the requests in flight.
            error!(event = "instance_lock_lost", "the instance lock's database connection was lost ({why}); stopping");
            std::process::exit(1);
        }
    }
}
