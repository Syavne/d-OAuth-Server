# Deployment

The server ships as a minimal static image and runs as interchangeable
replicas in front of external Postgres and Redis. This guide covers the image,
the cluster contract, graceful shutdown, the mTLS network constraint, and the
supply-chain gates.

## Purpose

For an operator deploying the server: what the image contains, what the runtime
expects, and which constraints are enforced rather than advisory.

## The container image

The image is built by the four-stage `Dockerfile` in the repository root:

1. `chef`: a pinned Rust base plus `cargo-chef` and the two musl targets.
2. `planner`: captures the dependency recipe so dependency layers cache.
3. `builder`: cooks dependencies, then builds the locked, stripped, static musl
   binary. `SQLX_OFFLINE=true` builds against the committed `.sqlx/` cache, so
   the build needs no database.
4. `runtime`: a pinned-digest distroless `static-debian12:nonroot` base. It has
   no shell and no package manager. Only the stripped binary is copied in.

Properties the image guarantees:

- Static musl binary (`ldd` reports not a dynamic executable). The rustls
  `ring` provider is used, with no OpenSSL and no `aws-lc-sys` in the graph.
- Non-root `USER 65532:65532`.
- Exec-form `ENTRYPOINT ["/d-oauth-server", "serve"]`, so no shell interprets
  it.
- `EXPOSE 8080` for the TLS public listener. The plaintext health listener
  (default `0.0.0.0:8081`) is intentionally not published; it is probed inside
  the pod network only.
- `HEALTHCHECK` runs `["/d-oauth-server", "healthcheck"]`, which speaks raw
  HTTP/1.1 over loopback to the health listener. This works without a shell or
  curl.
- Reproducible: `SOURCE_DATE_EPOCH` is set, and the base images are pinned by
  digest.

Build with `docker buildx bake`, which reads `docker-bake.hcl`. The `image`
target builds both `linux/amd64` and `linux/arm64` by default. To build a single
architecture, override the platform:

```bash
# Both architectures (linux/amd64 + linux/arm64)
docker buildx bake image

# Single architecture
docker buildx bake image --set image.platform=linux/amd64
```

To emit several tags from one build, set `IMAGE_TAGS` to a comma-separated
list. A `--set image.tags=` value is parsed as a single string, so a comma list
there becomes one invalid tag rather than a tag set:

```bash
IMAGE_TAGS="ghcr.io/syavne/d-oauth-server:v1.2.3,ghcr.io/syavne/d-oauth-server:latest" \
  docker buildx bake image
```

The CI release path does not use `IMAGE_TAGS` for its tag set: each build leg
sets it to the image name and pushes that architecture by digest, and the
`merge` job applies the release tags with `docker buildx imagetools create`;
see [Supply chain](#supply-chain).

Building `linux/arm64` on an amd64 host requires QEMU binfmt emulation. Docker
Desktop bundles it; a bare Docker Engine does not. When it is missing, the arm64
leg fails fast with `exec /bin/sh: exec format error`, because BuildKit pulls
the real arm64 base image but the kernel cannot execute its arm64 binaries.
Register the handler once:

```bash
docker run --privileged --rm tonistiigi/binfmt --install arm64
```

The registration lives in `binfmt_misc` and does not survive a reboot; make it
durable with a `--restart=always` binfmt container or the distro's
`qemu-user-static` and `binfmt-support` packages. A single-architecture build,
such as `--set image.platform=linux/amd64`, needs no emulation and is the fast
local option. The full arm64 build runs every compile under emulation, so it is
noticeably slower than the amd64 build.

Then run the image:

```bash
docker run --rm -p 8080:8080 --read-only \
  --env-file ./oauth.env \
  -v /path/to/tls:/certs:ro \
  d-oauth-server:latest
```

The container needs its configuration from the environment, its TLS material
mounted read-only, and reachable Postgres and Redis. It holds no state itself,
so a read-only root filesystem is expected.

## TLS-terminating reverse proxy (HAProxy, Caddy)

The server always terminates TLS on `bind_addr`; there is no plaintext mode.
The server pins a TLS 1.2 minimum (exactly TLS 1.2 + TLS 1.3, per
draft-ietf-oauth-v2-1-18 §1.5 and §7.14), so clients and proxies must offer
1.2 or above.
When a reverse proxy already holds the public certificate and terminates client
TLS (L7), point the proxy's HTTPS upstream at the server's TLS listener. The
server keeps its own certificate for the proxy-to-app hop, but that certificate
can be private, because only the proxy sees it. Keep verification on: rather
than disabling it, trust a private CA so the proxy verifies both the backend
chain and its hostname.

This L7 model cannot carry a client certificate, so it does not support
in-process client-certificate mTLS. For that, use L4/TCP passthrough (see the
mTLS section below). Everything else, including DPoP,
PAR, and JAR, works unchanged.

### Generate a private CA and a server certificate

Create a small internal CA, then issue the server a `serverAuth` leaf whose SAN
matches the name the proxy verifies. Save this extension file next to the
certificates as `d-oauth.ext`:

```text
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:d-oauth-backend,DNS:d-oauth.internal
```

```bash
# 1. Private internal CA. Keep internal-ca.key offline or in a secret manager.
openssl genrsa -out internal-ca.key 4096
openssl req -x509 -new -key internal-ca.key -sha256 -days 3650 \
  -subj "/CN=d-oauth internal CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out internal-ca.crt

# 2. Server key and CSR. The SAN below, not the CN, is what the proxy verifies.
openssl genrsa -out d-oauth.key 2048
openssl req -new -key d-oauth.key -subj "/CN=d-oauth-backend" -out d-oauth.csr

# 3. Sign the leaf with the internal CA.
openssl x509 -req -in d-oauth.csr \
  -CA internal-ca.crt -CAkey internal-ca.key -CAcreateserial \
  -days 825 -sha256 -extfile d-oauth.ext -out d-oauth.crt

chmod 0400 d-oauth.key
```

Mount `d-oauth.crt` and `d-oauth.key` read-only into the container at `/certs`
and set:

```bash
D_OAUTH_ISSUER=https://oauth.example.com
D_OAUTH_TLS__CERT_PATH=/certs/tls.crt
D_OAUTH_TLS__KEY_PATH=/certs/tls.key
```

Give the proxy `internal-ca.crt` so it can verify the backend. Confirm the leaf
before wiring the proxy:

```bash
openssl x509 -in d-oauth.crt -noout -ext subjectAltName -dates
openssl s_client -connect d-oauth-backend:8080 \
  -CAfile internal-ca.crt -verify_hostname d-oauth-backend </dev/null
```

### HAProxy

Terminate the public certificate on the frontend; verify the internal CA and the
SAN on the backend. Never use `verify none`, and never point `ca-file` at
`@system-ca`: the file must contain only the internal CA, so no public root can
be substituted to impersonate the backend.

```haproxy
frontend public-in
  mode http
  bind :443 ssl crt /etc/haproxy/certs/public-combined.pem alpn h2,http/1.1
  http-response set-header Strict-Transport-Security "max-age=31536000; includeSubDomains"
  default_backend d_oauth

backend d_oauth
  mode http
  # `check` performs a TCP connect plus a TLS handshake; readiness is the
  # in-pod probe on the plaintext health listener (see the runbook).
  server app1 10.0.0.10:8080 ssl verify required ca-file /etc/haproxy/certs/internal-ca.crt verifyhost d-oauth-backend sni str(d-oauth-backend) check
```

`public-combined.pem` is the public leaf, its intermediates, and its private key
concatenated into one file. Validate with
`haproxy -c -f /etc/haproxy/haproxy.cfg`.

### Caddy

Caddy obtains and renews the public certificate automatically. Point the
upstream at the server over HTTPS and trust only the internal CA:

```caddy
oauth.example.com {
  reverse_proxy https://d-oauth-backend:8080 {
    transport http {
      tls
      tls_trust_pool file /etc/caddy/internal-ca.crt
      tls_server_name d-oauth-backend
    }
  }
}
```

Verification is on by default for an HTTPS upstream; `tls_trust_pool` replaces
the system roots with the internal CA, and `tls_server_name` pins the verified
name. Do not add `tls_insecure_skip_verify`; that is the only switch that
disables it. If the upstream address is an IP, keep `tls_server_name`, because
the address alone is not a verifiable name. Validate with
`caddy validate --config Caddyfile`.

### Proxy hardening

- Never disable backend verification: no `verify none` in HAProxy, no
  `tls_insecure_skip_verify` in Caddy, no `proxy_ssl_verify off` in nginx.
- Trust only the private CA. Do not append system roots, and pin the backend
  hostname (`verifyhost` / `tls_server_name`) so a different name under the same
  CA is still rejected.
- Keep the server's TLS port on the private network. Publish only the proxy; the
  app's `8080` must never be reachable from the host or the internet.
- Mount the key read-only at mode `0400`, readable by the runtime UID `65532`.
- Set `D_OAUTH_ISSUER` to the public `https://` URL; the app never sees the
  public hostname otherwise.
- Add HSTS at the proxy and keep modern TLS versions and ciphers on the public
  listener.
- Rotate by replacing the mounted material and performing a rolling restart;
  `serve` has no hot reload. Rotate before expiry and check with
  `openssl x509 -in d-oauth.crt -noout -checkend 2592000`.

### Rate-limit attribution behind the proxy

Behind an L7 proxy every client arrives from the proxy's peer address, so the
per-IP rate-limit bucket would collapse into one global chokepoint. Set
`rate_limit.trusted_proxies` to the proxy peers (exact IPs or CIDRs, e.g.
`["10.0.0.5", "10.0.1.0/24"]`, or
`D_OAUTH_RATE_LIMIT__TRUSTED_PROXIES='["10.0.0.5"]'` (equivalently
`D_OAUTH_RATE_LIMIT__TRUSTED_PROXIES='10.0.0.5,10.0.1.0/24'`)): when the TCP peer is
  allowlisted, the limiter attributes the rightmost-untrusted `X-Forwarded-For`
  entry instead of the peer. Only the rightmost 32 chain entries are
  considered; unparseable entries are skipped and a chain with no parseable
  entry falls back to the verified peer. Trusted proxies must emit bare IPs
  only — no ports, brackets, or `unknown` tokens — so each entry parses as an
  IP address. The default is empty, which ignores forwarded
headers entirely and is correct for direct L4/TCP passthrough. Keep entries
tight (proxy peers only; `/0` is rejected at load), and make the proxy strip
any inbound `X-Forwarded-For` it did not set, so a client cannot plant a
leftmost claim ahead of the trusted hops. This setting affects rate-limit
bucket selection only: it never authenticates a client, and in-process mTLS
still requires L4/TCP passthrough (see below), because forwarded
client-certificate headers are never trusted.

## The cluster contract

A correct Deployment has these properties:

- Stateless replicas, three or more. Every replica shares the same external
  Postgres and Redis, so no replica holds state another needs.
- `runAsNonRoot`, `runAsUser: 65532`, `readOnlyRootFilesystem`, a
  `seccompProfile` of `RuntimeDefault`, `capabilities.drop: ["ALL"]`, and
  `automountServiceAccountToken: false`: the server never calls the Kubernetes
  API, so the projected service-account token would be pure attack surface.
- Resource requests and limits.
- A `startupProbe` and `livenessProbe` on `/health/live`, and a
  `readinessProbe` on `/health/ready`, all an HTTP GET against the plaintext
  health port. The public listener stays TLS-only. Never point a probe at
  `GET /jwks.json`: it is the public JWT verification-key document and is
  intentionally cacheable (`public, max-age=300`) by reverse proxies and
  clients.
- `terminationGracePeriodSeconds` greater than the drain deadline. The server
  uses a one second readiness propagation grace and a bounded drain below the
  grace budget.
- A `PodDisruptionBudget` with `minAvailable: 2`, and
  `topologySpreadConstraints` so replicas spread across nodes.
- A `Service`, a `ConfigMap` for non-secret settings (including the
  passwordless DSNs), and a `Secret` for secret material. Every secret is
  file-mounted under `/run/secrets` (see below), never injected into the
  environment or baked into the image.
- A `NetworkPolicy` that default-denies pod egress except DNS, Postgres, and
  Redis, and admits ingress only on the two pod ports (see below).
- The `ghcr.io/syavne/d-oauth-server:latest` image reference carried in
  `deployment.yaml` and `migrate-job.yaml`; `kustomization.yaml` applies no
  `images:` override. `:latest` is mutable, so a rollout is only as
  fresh as the last pull; that is a deliberate convenience tradeoff, not an
  immutable pin.
- Client-CA material mounted read-only if in-process mTLS is used. The Postgres
  CA for `sslmode=verify-full` is mounted at `/certs/db-ca.crt` and pinned with
  `database.root_cert_path` (`d-oauth-tls` also carries a `db-ca.crt` key).

### Migrations run once

Migrations are applied by a separate Job, never by the replicas. `serve` does
not migrate. The Job runs the `migrate` subcommand under sqlx's advisory lock,
so concurrent starts serialize and the schema is applied exactly once. The
Deployment readiness gate waits for the Job: a replica whose binary embeds a
migration that is not yet in `_sqlx_migrations` reports not ready.

Migrations must be expand/contract so version N-1 and N replicas serve during a
rollout. See [DATABASE.md](DATABASE.md).

### Secret material as files

The Deployment puts no secret in the environment. It projects every key of the
`d-oauth-secrets` Secret into a tmpfs volume at `/run/secrets`,
`defaultMode: 0400`, with the pod's `fsGroup` set to `65532`, and points the
loader at them:

```text
D_OAUTH_TOKEN_PEPPER_FILE=/run/secrets/token-pepper
D_OAUTH_TOTP_ENCRYPTION_KEY_FILE=/run/secrets/totp-encryption-key
D_OAUTH_PII_ENCRYPTION_KEY_FILE=/run/secrets/pii-encryption-key
D_OAUTH_DATABASE__PASSWORD_FILE=/run/secrets/database-password
D_OAUTH_REDIS__PASSWORD_FILE=/run/secrets/redis-password
```

The two password variables also accept the unprefixed
`DATABASE_PASSWORD_FILE` / `REDIS_PASSWORD_FILE` alias, but the shipped
manifests and `scripts/check_manifests.py` use the prefixed `D_OAUTH_*` forms.

The passwordless DSNs are non-secret and live in the ConfigMap
(`D_OAUTH_DATABASE__URL` with `sslmode=verify-full` and `D_OAUTH_REDIS__URL`);
only the passwords come from the Secret files. Only the runtime user/group can
read the files, so no credential or key material ever appears in
`/proc/self/environ`, in child processes, in `docker inspect` / `kubectl
describe` output, or in a crash dump — a `kubectl exec` into the container
reads nothing useful from the environment. `scripts/check_manifests.py` fails
the build if a workload injects a secret through a `secretKeyRef` env, or if a
ConfigMap DSN embeds a password. The inline `D_OAUTH_TOKEN_PEPPER` /
`D_OAUTH_TOTP_ENCRYPTION_KEY` / `D_OAUTH_PII_ENCRYPTION_KEY` forms remain
supported and take precedence when the inline forms are set
(`src/config/build.rs`), so an existing environment-based deployment still
starts; the shipped manifests deliberately never set them.
The migrate Job mounts the same files. To rotate a password, update it in
Postgres/Redis and the Secret together, then roll the replicas; see
[CONFIGURATION.md](CONFIGURATION.md) and [OPERATIONS.md](OPERATIONS.md).

### Master key custody and KMS/HSM

The token pepper, the TOTP-encryption key, and the PII field-encryption key are
the server's master keys. The binary never fetches a key and carries no cloud
KMS or HSM SDK; it reads the material from `D_OAUTH_TOKEN_PEPPER_FILE` /
`D_OAUTH_TOTP_ENCRYPTION_KEY_FILE` / `D_OAUTH_PII_ENCRYPTION_KEY_FILE` (or the
inline forms), so custody is entirely the deployment's responsibility. Treat
this as a hard requirement, not a preference:

- **Never co-locate the key with the database.** The keys must not live in a
  Postgres table, in the database backup, or in any archive that also carries a
  dump. A dump plus its backup must not yield them.
- **Never bake the key into the image or the ConfigMap.** The shipped manifests
  keep only placeholder keys in `secret.yaml` and mount them `0400` on tmpfs at
  `/run/secrets`; a secret-shaped key in `configmap.yaml` or a PEM in any
  manifest is rejected by `scripts/check_manifests.py`.
- **Prefer a KMS/HSM or a secret manager.** A key held in a cloud KMS
  (AWS KMS, GCP KMS, Azure Key Vault), Vault Transit, or a PKCS#11 HSM is the
  strongest option; a secret manager (external-secrets, sealed-secrets, Vault
  agent) that projects the value to a `0400` tmpfs file is the acceptable
  minimum. Either way the value reaches the process only through the `*_FILE`
  path and never through the environment.
- **Keep the backup key separate too.** If the database backup is encrypted, its
  key is a second secret and is custodied under the same rule, apart from the
  backup it protects.

Every resolved key value — pepper, TOTP, PII, active or retained previous —
must be at least 32 bytes (256 bits); shorter values are refused at load
(`ConfigError::WeakKeyMaterial`).

Rotation keeps the chain honest: retaining the old pepper key id is what lets
live tokens verify until they expire, and retaining the old TOTP key id is only
long enough to run `d-oauth-server totp rewrap` (which re-wraps v3 DEKs and
upgrades v1/v2 blobs to v3) and confirm `pii verify` is clean; re-enrollment
with `user enroll-totp` is only a fallback for a malformed blob. The full
contract, the forbidden locations, and the reasoning are in
[SECURITY.md](SECURITY.md#master-key-custody).

### Network policy

`networkpolicy.yaml` selects pods labeled
`app.kubernetes.io/name: d-oauth-server` (the app replicas and the migrate Job)
and enables both `Ingress` and `Egress` policy types, which makes it a
default-deny for those pods on any CNI that enforces NetworkPolicy (Calico,
Cilium, and similar). A CNI that ignores NetworkPolicy gets no benefit from the
manifest; verify the cluster CNI applies it.

- Egress admits DNS to the `kube-system` namespace on port 53 (UDP and TCP) and
  Postgres (5432) and Redis (6379) scoped to the namespace that hosts them —
  cluster-service defaults, not the shared-test `5433`/`6380` —
  `d-oauth` in the reference deployment, matching the ConfigMap DSNs
  (`*.d-oauth.svc.cluster.local`). It carries no `ipBlock: 0.0.0.0/0` peer, so
  neither port is an exfiltration channel to an arbitrary internet host;
  `scripts/check_manifests.py` rejects one if it is reintroduced.
- Tightening further: AND a `podSelector` for the database/cache pod labels into
  the same `to` entry to admit only those pods rather than their whole namespace
  (a whole-namespace selector is the portable choice across CNIs; a
  `podSelector` is tighter but depends on the CNI resolving a Service backend
  for egress policy).
- A managed database outside the cluster cannot be named by a selector. Give its
  private endpoint a specific `ipBlock` CIDR (never `0.0.0.0/0`) or, on a CNI
  with FQDN policy (Cilium `toFQDNs`), the DNS name. Every `ipBlock` peer must
  exclude `169.254.0.0/16` so the cloud metadata endpoint (`169.254.169.254`)
  can never be reached.
- Ingress admits only the public TLS port (8080) and the plaintext health port
  (8081). The Service still publishes only 8080.
- If the data services run in another namespace, point the egress selector at
  it. If CoreDNS runs outside `kube-system`, adjust the DNS rule. A gateway in
  another namespace is still admitted because the ingress rule constrains
  ports, not sources.

The policy deliberately denies outbound HTTPS (443). The JAR `request_uri`
fetch (`src/jose/jar/fetch.rs`) retrieves a pre-registered request object from a
publicly routable HTTPS host, so remote request objects are unavailable under
the shipped default-deny and the fetch fails closed with
`invalid_request_object`. A deployment that relies on them must allow the
specific request-object host on 443 — but base Kubernetes `NetworkPolicy`
cannot name a hostname, so this needs a CNI with FQDN policy (Cilium) or an
egress proxy/gateway; a blanket 443 allowance is never correct, because it
restores arbitrary exfiltration. On Cilium, an additive policy such as:

```yaml
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: d-oauth-request-uri
  namespace: d-oauth
spec:
  endpointSelector:
    matchLabels:
      app.kubernetes.io/name: d-oauth-server
  egress:
    - toFQDNs:
        - matchName: request-objects.example.com
      toPorts:
        - ports:
            - port: "443"
              protocol: TCP
```

### Database access and backups

The schema stores sealed PII (`_enc` AES-256-GCM ciphertext plus keyed-HMAC
blind indexes) alongside hashed or encrypted secrets. The expand migration
added the `_enc`/`_index` columns and dropped `NOT NULL`; the contract
migration `migrations/1791590400_pii_contract.sql` runs a locked preflight and
then drops the legacy plaintext columns and their constraints/indexes. The
encrypt-only runtime reads and writes only `_enc`/`_index`. The database and
every copy of it are in scope for the full-disclosure threat model. The
server opens one DSN as one role; it does not create roles, audit rows, or
encrypted backups, so those controls live with the operator. Apply at least:

- **Separate the roles.** Run migrations as a schema-owning role that holds the
  `citext` privilege the `users` migration needs, and run replicas as a runtime
  role limited to `SELECT`/`INSERT`/`UPDATE`/`DELETE` on the seven tables — no
  DDL, no superuser. The migration Job and the Deployment can then use different
  credentials.
- **Encrypt the transport and pin the CA.** Production requires
  `sslmode=verify-full` with `database.root_cert_path` pointed at the Postgres
  CA (`/certs/db-ca.crt` in the shipped ConfigMap). Keep the listener on a
  private network or a unix socket, never the public internet.
- **Make access auditable and tamper-evident.** Enable `pgaudit`
  (`pgaudit.log = 'write,ddl,role'`), `log_connections`, `log_disconnections`,
  and `log_statement = 'ddl'`; ship the log stream to an append-only or central
  store the database role cannot rewrite; enable WAL archiving (`archive_mode`)
  as a durable record; and alert on `pg_dump`, `COPY TO`, and role or
  permission changes. A read-only dump otherwise leaves no trace.
- **Encrypt the backups and their keys.** `pg_dump`, `pg_basebackup`, and
  pgBackRest output must be encrypted at rest, stored off-site, and restore
  tested. The backup is a point-in-time copy of the `_enc` ciphertext, the
  blind indexes, and the remaining hashed/metadata fields, so treat it
  exactly like a live dump; after the PII key is rotated, an old backup is
  readable only with the retained old PII key, so custody of the key store
  still governs backup disclosure. The backup key is custodied separately and
  never
  with the database (see
  [SECURITY.md](SECURITY.md#master-key-custody)).
- **Consider Postgres-level encryption.** Disk or volume encryption (cloud
  EBS/PD or a filesystem layer) protects stolen media; `pg_tde` or an engine's
  TDE protects the data files; `pgcrypto` can encrypt selected PII columns at
  the SQL layer. The application already seals directory PII in `_enc`
  AES-256-GCM columns with keyed-HMAC blind indexes and encrypts TOTP secrets
  with AES-256-GCM
  and hashes passwords and client secrets with Argon2id, so `pgcrypto` is an
  alternative, not the current design, and it moves key custody into the SQL
  path.

The controls, the privilege split, and the `pgcrypto` trade-off are described in
[DATABASE.md](DATABASE.md#access-hardening).

### Multi-replica validation

A local compose file is the intended way to prove shared-state behavior: three
app replicas against one Postgres and one Redis, completing an
authorization-code flow whose token issued by one replica is introspectable via
another. The compose file is the local analogue of the cluster manifests.

## Optional: sandboxed runtime class

`RuntimeDefault` seccomp plus non-root, dropped capabilities, and a read-only
rootfs already block most post-RCE paths. A deployment that also wants to
contain a kernel or runtime escape can run under a sandboxed runtime class
(gVisor or Kata Containers). The manifests do not set `runtimeClassName`
because availability is cluster-specific: if the target cluster provides one,
set it on the Deployment and the migrate Job and verify that the health probes
and the Postgres/Redis connections still work under the sandboxed syscall
surface. A custom seccomp allowlist is deliberately not shipped — maintaining
one by hand across toolchain and dependency upgrades costs more than the
marginal reduction over `RuntimeDefault`. This is an operational option, not a
code change.

## Graceful shutdown

On `SIGTERM` the server:

1. Flips `/health/ready` to `503` immediately, so the endpoint is removed
   before connections close.
2. Waits a one second propagation grace so the kubelet observes it.
3. Drains in-flight requests under a bounded deadline.
4. Closes the pools and exits 0.

A `terminationGracePeriodSeconds` shorter than the drain deadline causes
in-flight requests to be cut off. Keep it above the budget.

## mTLS and the L7 constraint

In-process client-certificate verification needs the peer certificate to reach
the application. That requires L4/TCP passthrough at the load balancer
(a network load balancer gateway or a `TLSRoute`). An L7 ingress that terminates
TLS strips the client certificate, so in-process mTLS cannot work behind it;
the only correct option is L4/TCP passthrough, where the server terminates TLS
and sees the client certificate itself. Forwarded client-cert headers from an
intermediary are never trusted.

This constraint is documented here and is not claimed to be exercised end to end
in CI. CI validates the manifests for the forbidden pairing of an L7 ingress
with client-cert auth. For a worked HAProxy and Caddy example that terminates
public TLS and re-encrypts to the backend while keeping certificate verification
on, see the TLS-terminating reverse proxy section above.

## Supply chain

The image pipeline lives in `.github/workflows/supply-chain.yml` and is gated
on:

- Multi-arch build with SBOM and provenance (job `build`): each architecture is
  built on a **native** runner (`linux/amd64` on `ubuntu-24.04`, `linux/arm64`
  on `ubuntu-24.04-arm`, no QEMU) and pushed by digest with `--sbom=true
  --provenance=mode=max`; job `merge` then assembles the multi-arch manifest
  with `docker buildx imagetools create`. The per-arch attestations attach to
  each platform manifest; the merged index itself carries no attestation.
- Publishing: every push to master (and the weekly scheduled rebuild) moves the
  mutable `latest` tag; a `v*` tag (jobs `build` + `merge`, then job `release`)
  publishes `<X.Y.Z>`, `<X.Y>`, `<X>`, and `latest`, and creates a GitHub
  Release whose body is rendered by `scripts/release_notes.py` from the exact
  matching [CHANGELOG.md](CHANGELOG.md) `## [<version>]` section, excluding
  Markdown reference definitions, plus the signed image digest line. A missing,
  duplicated, or bullet-less section fails the job before `gh release create`.
  The release step maps `REGISTRY_IMAGE` to the generator's `IMAGE_REPOSITORY`.
  A pre-release such as `v1.2.3-rc1` gets only `<X.Y.Z>` and carries
  `--prerelease`. No `sha-<commit>` tags are published. These tags are
  convenience references; the deploy path applies the mutable `latest` tag
  (see [Deploy path](#deploy-path-use-the-ghcrio-image)).
- Registry cleanup (job `cleanup`, after every push plus weekly + manual): GHCR has no retention and
  keeps superseded manifests as untagged versions, so the job deletes untagged
  manifests older than one day and the legacy `sha-*` tags, keeping `latest`
  and every release tag. The one-day age floor protects another run's freshly
  pushed per-arch digests while its build/merge is still in flight, and cleanup
  jobs are serialized on one concurrency group.
- A vulnerability scan that fails on HIGH and CRITICAL (job `merge`, steps
  `Scan (trivy, gate HIGH/CRITICAL)` writing `trivy.sarif` and
  `Scan (grype, gate high/critical)`), plus step
  `Upload trivy SARIF to code scanning` publishing `trivy.sarif` to the
  repository's code-scanning (Security) tab with category `trivy`; the SBOM is
  committed as the `sbom.spdx.json` artifact by step
  `SBOM (syft, committed as artifact)`.
- Keyless signing with `cosign` v3 (job `merge`, step
  `Keyless sign (cosign, OIDC)`: `cosign sign` on the merged index digest,
  stored as an OCI 1.1 referrer/bundle; the per-arch SBOM and SLSA provenance
  attestations are attached by the `build` legs).
- `cargo deny check` in CI, which enforces the ring-only TLS policy in
  `deny.toml`.
- A per-PR fuzz build plus a scheduled bounded run of every fuzz target
  (`.github/workflows/ci.yml`); a crash uploads its artifact and fails the run.

### Deploy path: use the `ghcr.io` image

The only shippable artifact is the signed registry image, never a locally
built tarball. Every rollout verifies provenance before applying anything:

```bash
# 1. Verify the keyless cosign signature from the `merge` job's
#    `Keyless sign (cosign, OIDC)` step before pulling or applying.
#    Match the identity to the signing workflow. The tag resolves to the
#    current digest at verify time.
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp 'supply-chain' \
  'ghcr.io/syavne/d-oauth-server:latest'

# 2. Confirm the manifests resolve and pass policy.
kustomize build deploy/k8s
python3 scripts/check_manifests.py

# 3. Roll out. A single `kubectl apply -k` creates the migration Job and the
#    Deployment together; the Deployment readiness gate (`/health/ready`
#    against `_sqlx_migrations`) keeps new replicas out of traffic until the
#    Job has applied the schema, so it sequences itself.
kubectl apply --dry-run=server -k deploy/k8s
kubectl apply -k deploy/k8s
```

Signatures and attestations are written with cosign v3 as OCI 1.1 referrers and
Sigstore bundles, not the legacy `sha256-<digest>.sig` tag; verify with a
cosign v3+ client (cosign v2.6+ can read them with `--new-bundle-format`). The
`cosign verify` flags above are unchanged from v2.

The manifests apply `ghcr.io/syavne/d-oauth-server:latest`, a mutable tag. A
rollout picks up whatever digest the tag points at when the node pulls it, so
two nodes can briefly run different builds mid-rollout, and a later re-apply
can pull a newer image than the one you verified. That is the deliberate
tradeoff for a simple, low-ceremony admin flow; treat the tag as a convenience
reference, not an immutable pin. Record the rollout in
[RUNBOOK.md](RUNBOOK.md) (deploy provenance entry: the digest the tag
resolved to, the `sbom.spdx.json` / `trivy.sarif` run, and the `cosign verify`
result). A rollout with no matching record is an unverified deploy: stop and
re-verify.

### Fallback: local build (unsigned host, sign and verify locally)

When the registry is unreachable, build locally with the same bake target the
`build` job uses, sign with a local key, verify the signature, and only then
load the image. Do not `docker save | docker load` an unsigned image onto a
live host:

```bash
# 1. Build the same target CI signs.
docker buildx bake image --set image.platform=linux/amd64

# 2. Sign the local image and verify it before loading or running.
#    (Keyless OIDC is unavailable off CI, so a local key stands in;
#    keep the private key off the target host.)
cosign sign --key <local-key-ref> 'd-oauth-server:latest'
cosign verify --key <local-pub-ref> 'd-oauth-server:latest'

# 3. Load the verified image and record the deploy in RUNBOOK.md as an
#    explicitly local, non-`ghcr.io` rollout.
```

Prefer the signed `ghcr.io` path for every production rollout; the fallback
exists so an air-gapped host still gets a sign/verify step, not an anonymous
tarball.

## Security properties

- No shell and no package manager in the runtime image narrows the attack
  surface to the binary.
- Non-root with a read-only root filesystem.
- Secrets and CA material are mounted, never baked into the image or manifests.
- Every secret — token pepper, TOTP key, PII key, and the database and Redis
  passwords — is a `0400` tmpfs file, not an environment variable, and the pod
  carries no service-account token.
- `kubectl exec` / `docker exec` reach a non-root process with a read-only
  rootfs, no capabilities, and no shell, but still bypass the application's own
  auth; restrict `pods/exec` with RBAC and audit it (see
  [OPERATIONS.md](OPERATIONS.md)).
- A NetworkPolicy default-denies pod egress except DNS and the namespace
  hosting Postgres/Redis scoped to ports 5432/6379, forbids an internet-wide
  `0.0.0.0/0` peer, and admits ingress only on the two pod ports.
- Health routes are unreachable from the public listener, so the probe port is
  not a second API surface.
- Liveness never touches a dependency, so a dependency outage does not trigger
  a restart storm.

## Edge cases

- A root or privileged pod violates the policy and must be rejected.
- An L7-terminated ingress with client-cert auth cannot carry the cert; use
  L4/TCP passthrough.
- Booting three replicas without the migration Job lets readiness block them
  until the schema matches.
- A replica that has no shared state is a bug: token state is in Redis, not in
  the process.
- A CNI that does not enforce NetworkPolicy leaves pod egress unrestricted;
  verify the cluster CNI applies the policy before relying on it.
- Re-applying the manifests after a new push does not roll forward on its own:
  both workloads use `imagePullPolicy: IfNotPresent` with a mutable `:latest`,
  so an unchanged pod template triggers no rollout and the cached image is
  reused. Pin an explicit tag or digest, or force a rollout (`kubectl rollout
  restart` or a pod-template annotation change), to pull a new build. `:latest`
  is mutable, so even a fresh pull can differ from the one you verified.

## Operational runbook

- Roll out a new image by re-applying the manifests; they track
  `ghcr.io/syavne/d-oauth-server:latest` directly in `deployment.yaml` and
  `migrate-job.yaml` (`kustomization.yaml` applies no `images:` override), and
  the migration Job runs first because the Deployment readiness gate waits for
  it. Re-applying alone does not roll forward: both workloads use
  `imagePullPolicy: IfNotPresent`, so an unchanged pod template triggers no
  rollout and a cached `:latest` is reused. To roll a specific build, pin an
  explicit tag or digest in those files' `image:` (or add an `images:` override
  to `kustomization.yaml`), or force a rollout with `kubectl rollout restart`
  or a pod-template annotation change.
- Probe commands inside the pod, using the in-image `healthcheck`. The runtime
  image has no shell, `wget`, or `curl`, so a `wget` variant needs a debug or
  sidecar container that carries those tools:

```bash
d-oauth-server healthcheck --url http://127.0.0.1:8081/health/live
d-oauth-server healthcheck --url http://127.0.0.1:8081/health/ready
```

- The same `healthcheck` subcommand is the image `HEALTHCHECK`, usable without
  a shell.

- On a rolling upgrade, watch that the PDB keeps at least two replicas ready
  and that readiness recovers after the drain.

## File and directory references

- `Dockerfile` for the four stages and runtime contract.
- `docker-bake.hcl` for the multi-arch targets.
- `.dockerignore` for the build context.
- `deny.toml` for the supply-chain policy.
- [RUNBOOK.md](RUNBOOK.md) for the admin bootstrap Job.
- `.github/workflows/ci.yml` for the quality and documentation gates.
- `.github/workflows/supply-chain.yml` for the image pipeline: per-arch native
  build (linux/amd64 on `ubuntu-24.04`, linux/arm64 on `ubuntu-24.04-arm`) with
  SBOM + provenance, a `merge` job that assembles the multi-arch manifest
  (`docker buildx imagetools create`) and runs the trivy/grype HIGH/CRITICAL
  gates (uploading the trivy SARIF to code scanning) plus keyless cosign
  signing, and the weekly rebuild.
- `deploy/k8s/` for the cluster manifests: `namespace.yaml`, `configmap.yaml`
  (non-secret settings only, including the passwordless DSNs), `secret.yaml`
  (placeholder secrets — pepper, TOTP key, PII key, database and Redis
  passwords — all
  file-mounted and replaced by the secret manager), `service.yaml` (public TLS
  port only, never the health port), `deployment.yaml` (3 stateless replicas,
  probes on the plaintext health listener, topology spread,
  `automountServiceAccountToken: false`, every secret file-mounted),
  `migrate-job.yaml` (exactly-once schema migration, never per replica),
  `networkpolicy.yaml` (default-deny egress except DNS + Postgres/Redis scoped
  to their namespace, no `0.0.0.0/0` peer; ingress to the two pod ports),
  `pdb.yaml` (`minAvailable: 2`), `kustomization.yaml` (no `images:` override;
  the mutable `:latest` tag lives in `deployment.yaml` / `migrate-job.yaml`),
  and `tls-secret.example.yaml` (how to provision `/certs`, never applied). No
  Ingress is shipped: mTLS requires L4/TCP passthrough.
- `compose.yaml` for the local 3-replica proof (one Postgres + one Redis,
  one-shot `migrate`, file-mounted dev secrets under `/run/secrets`, random
  host ports so `--scale app=3` never collides).
- `scripts/check_manifests.py` for the manifest policy lint, including the
  L7-ingress-with-client-cert-auth rejection.
- `scripts/release_notes.py` for rendering a tag's GitHub Release body from
  the exact `docs/CHANGELOG.md` section, excluding reference definitions, plus
  the signed image digest (`scripts/test_release_notes.py` covers the
  fail-closed cases and runs in the PR-gated `manifest-lint` job).
