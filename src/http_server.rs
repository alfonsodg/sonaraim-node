//! Lightweight std-only HTTP/1.1 REST server for `sonaraim-node`.

use crate::config::NodeConfig;
use crate::envelope_wal::{envelope_wal_path_from_identity_wal, replay_envelope_wal_into_relay};
use crate::health::HealthStatus;
use crate::http_auth::{
    authorize_write_request, err_json, is_protected_write_route, parse_http_request,
};
use crate::http_federation::{handle_get_peers, handle_get_sync, handle_post_peers};
use crate::http_identity::{
    handle_get_identity, handle_get_identity_by_phone, handle_post_identity,
};
use crate::http_relay::{
    handle_ack_mailbox, handle_get_mailbox, handle_get_signals, handle_post_envelope,
    handle_post_push_register, handle_post_signal,
};
use crate::merkle::{IdentityLogEntry, KeyTransparencyLog};
use crate::p2p::P2pMeshNode;
use crate::psi_service::{
    build_l2_anchor_receipt, handle_presign_json, handle_psi_json, PresignParams,
};
use crate::push_signals::PushSignalRegistry;
use crate::relay::MailboxStore;
use crate::storage::{replay_wal_into_state, wal_path_from_signing_key};
use crate::udp_gossip::ingest_gossip_json;
use crate::valkey_store::ValkeyRespClient;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

/// Shared mutable state for a running `sonaraim-node` HTTP server.
#[derive(Debug)]
pub struct NodeState {
    pub config: NodeConfig,
    pub relay: MailboxStore,
    pub kt_log: KeyTransparencyLog,
    pub did_index: HashMap<String, IdentityLogEntry>,
    pub phone_index: HashMap<String, String>,
    pub p2p_mesh: P2pMeshNode,
    pub wal_path: Option<PathBuf>,
    pub envelope_wal_path: Option<PathBuf>,
    pub valkey: Option<ValkeyRespClient>,
    pub push_signals: PushSignalRegistry,
    pub valkey_last_error: Option<String>,
}

impl NodeState {
    /// Creates a new [`NodeState`], recovering WAL entries if `NODE_SIGNING_KEY_PATH` is set.
    #[must_use]
    pub fn new(config: NodeConfig, relay: MailboxStore, kt_log: KeyTransparencyLog) -> Self {
        let wal = std::env::var("NODE_SIGNING_KEY_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|p| wal_path_from_signing_key(&p));
        let valkey = std::env::var("VALKEY_URL")
            .ok()
            .or_else(|| std::env::var("REDIS_URL").ok())
            .and_then(|u| ValkeyRespClient::from_url(&u).ok());
        Self::with_wal_and_valkey(config, relay, kt_log, wal, valkey)
    }

    /// Creates a [`NodeState`] with explicit WAL path and optional [`ValkeyRespClient`].
    #[must_use]
    pub fn with_wal_and_valkey(
        config: NodeConfig,
        relay: MailboxStore,
        mut kt_log: KeyTransparencyLog,
        wal_path: Option<PathBuf>,
        valkey: Option<ValkeyRespClient>,
    ) -> Self {
        let (did_index, phone_index) = replay_wal_into_state(wal_path.as_deref(), &mut kt_log);
        let envelope_wal_path = wal_path.as_deref().map(envelope_wal_path_from_identity_wal);
        let mut relay = relay;
        let now = now_secs();
        replay_envelope_wal_into_relay(&mut relay, envelope_wal_path.as_deref(), now);
        let p2p_mesh = P2pMeshNode::new(&config.node_id);
        Self {
            config,
            relay,
            kt_log,
            did_index,
            phone_index,
            p2p_mesh,
            wal_path,
            envelope_wal_path,
            valkey,
            push_signals: PushSignalRegistry::new(),
            valkey_last_error: None,
        }
    }
}

/// Starts a background HTTP test server bound to `127.0.0.1:0` and returns `(addr, handle)`.
pub fn start_test_server(state: NodeState) -> Result<(String, JoinHandle<()>), std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?.to_string();
    let shared = Arc::new(Mutex::new(state));
    let handle = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let _ = handle_connection(stream, &shared);
        }
    });
    Ok((addr, handle))
}

/// Runs the blocking HTTP server on `config.http_bind_address()`.
pub fn run_server(state: NodeState) -> Result<(), std::io::Error> {
    run_server_shared(Arc::new(Mutex::new(state)))
}

/// Runs the blocking HTTP server over an already-shared [`NodeState`].
///
/// Used by the daemon so the gossip thread and the HTTP listener share one
/// mesh: gossip ingested over UDP is visible to HTTP handlers and vice versa.
pub fn run_server_shared(shared: Arc<Mutex<NodeState>>) -> Result<(), std::io::Error> {
    let bind = {
        let st = shared
            .lock()
            .map_err(|_| std::io::Error::other("run_server: lock poisoned"))?;
        st.config.http_bind_address()
    };
    let listener = TcpListener::bind(bind)?;
    for stream in listener.incoming().flatten() {
        let _ = handle_connection(stream, &shared);
    }
    Ok(())
}

/// Returns current epoch seconds.
#[must_use]
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_700_000_000, |d| d.as_secs())
}

fn handle_connection(
    mut stream: TcpStream,
    shared: &Arc<Mutex<NodeState>>,
) -> Result<(), std::io::Error> {
    let mut buf = [0u8; 16_384];
    let n = stream.read(&mut buf)?;
    if n == 0 {
        return Ok(());
    }
    let raw = String::from_utf8_lossy(&buf[..n]);
    let (method, path, headers, body) = parse_http_request(&raw);
    let ctype = if path == "/metrics" {
        "text/plain; version=0.0.4"
    } else {
        "application/json"
    };
    let (status, reason, resp) = dispatch(&method, &path, &headers, &body, shared);
    let reply = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
        resp.len()
    );
    stream.write_all(reply.as_bytes())
}

fn dispatch(
    method: &str,
    path: &str,
    headers: &str,
    body: &str,
    shared: &Arc<Mutex<NodeState>>,
) -> (u16, &'static str, String) {
    let Ok(mut st) = shared.lock() else {
        return (
            500,
            "Internal Server Error",
            err_json("LOCK_ERROR", "lock poisoned"),
        );
    };
    if is_protected_write_route(method, path)
        && !authorize_write_request(
            headers,
            st.config.api_auth_token.as_deref(),
            st.config.allow_unauthenticated_dev,
        )
    {
        return (
            401,
            "Unauthorized",
            err_json("UNAUTHORIZED", "invalid Bearer token"),
        );
    }
    match (method, path) {
        ("GET", "/health") => {
            let h = HealthStatus::from_state_with_valkey_error(
                &st.config,
                &st.relay,
                &st.kt_log,
                st.valkey_last_error.as_deref(),
            )
            .to_json();
            (200, "OK", h)
        }
        ("GET", "/metrics") => {
            let m =
                HealthStatus::format_prometheus_metrics(st.kt_log.len(), st.relay.total_queued());
            (200, "OK", m)
        }
        ("POST", "/v1/identity") => handle_post_identity(&mut st, body),
        ("POST", "/v1/p2p/gossip") => ingest_gossip_json(&mut st.p2p_mesh, body),
        ("POST", "/v1/p2p/peers") => handle_post_peers(&mut st, body),
        ("GET", "/v1/p2p/peers") => handle_get_peers(&st),
        ("GET", "/v1/p2p/sync") => handle_get_sync(&st),
        ("GET", "/v1/identity/anchors/latest") => {
            let r = build_l2_anchor_receipt(st.kt_log.len(), &st.kt_log.tree_head(), now_secs());
            (200, "OK", r.to_json())
        }
        ("GET", p) if p.starts_with("/v1/identity/by-phone/") => {
            handle_get_identity_by_phone(&st, &p["/v1/identity/by-phone/".len()..])
        }
        ("GET", p) if p.starts_with("/v1/identity/") => {
            handle_get_identity(&st, &p["/v1/identity/".len()..])
        }
        ("POST", "/v1/relay/envelopes") => handle_post_envelope(&mut st, body),
        ("POST", "/v1/push/register") => handle_post_push_register(&mut st, body),
        ("POST", "/v1/relay/signals") => handle_post_signal(&mut st, body),
        ("GET", p) if p.starts_with("/v1/relay/signals/") => {
            let mbx = &p["/v1/relay/signals/".len()..];
            handle_get_signals(&mut st, mbx)
        }
        ("POST", p) if p.starts_with("/v1/relay/mailboxes/") && p.ends_with("/ack") => {
            let mbx = &p["/v1/relay/mailboxes/".len()..p.len() - "/ack".len()];
            handle_ack_mailbox(&mut st, mbx, body)
        }
        ("GET", p) if p.starts_with("/v1/relay/mailboxes/") => {
            let mbx = &p["/v1/relay/mailboxes/".len()..];
            handle_get_mailbox(&mut st, mbx)
        }
        ("POST", "/v1/media/presign") => {
            let params = PresignParams {
                endpoint_url: st.config.s3_endpoint_url.as_deref().unwrap_or(""),
                bucket: st.config.s3_bucket_media.as_deref().unwrap_or(""),
                sha256_ciphertext: "",
                content_length: 0,
                region: st.config.s3_region.as_deref().unwrap_or("us-east-1"),
                access_key_id: st.config.s3_access_key_id.as_deref(),
                secret_access_key: st.config.s3_secret_access_key.as_deref(),
                request_epoch_secs: now_secs(),
                expires_secs: 900,
            };
            handle_presign_json(body, &params)
        }
        ("POST", "/v1/contacts/psi") => {
            let secret = st.config.psi_secret_bytes();
            handle_psi_json(body, &secret, &st.phone_index)
        }
        _ => (
            404,
            "Not Found",
            err_json("ROUTE_NOT_FOUND", "unknown route or method"),
        ),
    }
}
