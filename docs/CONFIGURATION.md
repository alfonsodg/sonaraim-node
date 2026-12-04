# Configuration Guide (`sonaraim-node`)

> Environment Variable Specification and Zero-Hardcode Configuration Reference.

`sonaraim-node` enforces a strict zero-hardcode policy. No default hostnames, ports, timeouts, or credentials exist in the compiled binary. All parameters must be explicitly configured via process environment variables.

---

## 1. Core Runtime Variables

| Variable | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `NODE_ID` | `String` | Yes | Unique logical identifier for this relay node instance. | `node-primary-01` |
| `NODE_HTTP_HOST` | `String` | Yes | Bind address for the HTTP server (`/health`, `/metrics`, API). | `0.0.0.0` |
| `NODE_HTTP_PORT` | `u16` | Yes | TCP port for the HTTP server (`1..=65535`). | `8040` |
| `NODE_P2P_LISTEN_ADDR` | `String` | Yes | UDP gossip listen address: `/ip4/<host>/udp/<port>/...` multiaddr or `host:port` (port `0` allowed for ephemeral test binds). Backs the live gossip daemon (`src/gossip_daemon.rs`). TCP-only multiaddrs are rejected. Real QUIC/libp2p transport is NOT implemented; see issue #2 follow-up. | `/ip4/0.0.0.0/udp/4001/quic-v1` |
| `NODE_ENVELOPE_TTL_SECONDS` | `u64` | Yes | Maximum retention time in seconds for queued envelopes (`> 0`). | `604800` |

---

## 2. Authentication & Security Variables

| Variable | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `NODE_API_AUTH_TOKEN` | `String` | No | Secret Bearer token protecting write endpoints (`POST /v1/relay/envelopes`, `POST /v1/identity`, `POST /v1/p2p/peers`, etc.). | `secret-bearer-token-1234` |
| `NODE_SIGNING_KEY_PATH` | `String` | No | Path to the node's Ed25519 private key for signing tree heads and deriving the WAL path (`<key>.wal`). | `/var/lib/sonaraim/node-signing.key` |

---

## 3. Storage, Cache & Media Variables

| Variable | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `VALKEY_URL` | `String` | No | Valkey connection URL for ephemeral queue caching and RESP operations (legacy `REDIS_URL` still accepted). | `valkey://:secret@valkey:6379/0` |
| `S3_ENDPOINT_URL` | `String` | No | Endpoint URL for S3/MinIO presigned media uploads and object storage. | `http://minio:9000` |
| `S3_BUCKET_MEDIA` | `String` | No | S3 bucket name for client-side encrypted media attachments. | `sonaraim-media` |
| `S3_BUCKET_VAULT` | `String` | No | S3 bucket name for Passkey Zero-Knowledge vaults. | `sonaraim-vault` |
| `S3_ACCESS_KEY_ID` | `String` | No | S3 access key ID for SigV4 presigning of media uploads. | `minioadmin` |
| `S3_SECRET_ACCESS_KEY` | `String` | No | S3 secret access key for SigV4 presigning of media uploads. | `miniopassword` |
| `S3_REGION` | `String` | No | AWS region for the SigV4 signing scope (defaults to `us-east-1`). | `us-east-1` |
| `NODE_PSI_SERVER_SECRET` | `String` | No | HMAC server secret for PSI token derivation (falls back to `NODE_ID` in dev). Phone bindings persist as HMAC digests in `kt_log.wal` and rebuild `phone_index` on restart — **never rotate this secret without re-registering phone-bound DIDs**, or PSI/`by-phone` lookups for existing bindings stop matching. | `psi-secret-...` |
| `NODE_STH_SIGNING_SEED` | `String` | No | 64-hex Ed25519 seed for signing gossiped STHs. Stable per node. **WARNING: when unset, a process-local random seed is generated and the STH signer identity ROTATES ON EVERY RESTART (peers cannot pin the signer across restarts).** Set a stable per-node value in production. | `aabbcc... (64 hex chars)` |

---

## 4. Gossip & Federation Variables

| Variable | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `NODE_BOOTSTRAP_PEERS` | `String` | No | Comma-separated bootstrap peers (`/ip4/<host>/udp/<port>` or `host:port`). Parsed into `NodeConfig.bootstrap_peers` at startup; an unparseable entry fails startup with `ConfigError::InvalidValue` (fail fast, never a silent default). Empty/unset — or the legacy sentinels `none` (any case, trimmed) and `-` — means no bootstrap join. | `/ip4/10.0.0.2/udp/9001,/ip4/10.0.0.3/udp/9001` |

> **Deprecated: `NODE_P2P_PORT`.** This variable was documented in earlier revisions but is not read by any code. The UDP gossip bind address comes exclusively from `NODE_P2P_LISTEN_ADDR` (parsed as `/ip4/<host>/udp/<port>` or `host:port`). Do not set `NODE_P2P_PORT`; it has no effect.

---

## 5. L2 Anchoring Variables (Optional)

| Variable | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `NODE_L2_ANCHOR_ENABLED` | `bool` | No | Whether periodic Merkle tree root anchoring to an L2 RPC is enabled (`true`/`false`). | `false` |
| `NODE_L2_RPC_URL` | `String` | Cond. | L2 JSON-RPC endpoint (required if `NODE_L2_ANCHOR_ENABLED=true`). | `https://rpc.arbitrum.example.com` |

---

## 6. Validation Behavior

When `NodeConfig::from_env()` or `NodeConfig::from_map()` executes:

1. Any missing or empty core variable triggers `ConfigError::MissingVariable(name)`.
2. A non-numeric or zero `NODE_HTTP_PORT` triggers `ConfigError::InvalidValue`.
3. A non-numeric or zero `NODE_ENVELOPE_TTL_SECONDS` triggers `ConfigError::InvalidValue`.
4. A `NODE_P2P_LISTEN_ADDR` that does not parse as `/ip4/<host>/udp/<port>` or `host:port` triggers `ConfigError::InvalidValue` (TCP-only multiaddrs are rejected: the gossip daemon only speaks UDP).
5. A non-empty but unparseable `NODE_BOOTSTRAP_PEERS` entry triggers `ConfigError::InvalidValue` (fail fast at startup, never a silent default).
