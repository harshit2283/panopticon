# Deploying Panopticon

How to run the agent on Kubernetes (recommended), as a container on a single
host, or as a plain binary — and how to verify, upgrade and remove it.
For day-to-day usage and output formats see [`USER-GUIDE.md`](USER-GUIDE.md).

> **Experimental software.** Panopticon runs privileged on every node and
> exports observed traffic metadata. Start in a non-production cluster and
> read [`CURRENT-STATE.md`](CURRENT-STATE.md) first.

## 1. Requirements

| Requirement | Detail |
|---|---|
| Kernel | Validated: upstream **5.15, 6.8 and 7.0**, and RHEL 8 (Rocky Linux 8.10, 4.18) and RHEL 9 (Rocky 9.8, 5.14), which backport the ring buffer, `bpf_probe_read_{kernel,user}` and the BPF atomic fetch instructions ([current state](CURRENT-STATE.md), "The lab gate"). Upstream floor: **5.12**, for any capture and every mode. The capture programs use BPF atomic fetch instructions (upstream 5.12 from history; RHEL 8 and 9 backport them), so on an upstream kernel older than 5.12 the agent refuses to start (measured on 5.10 and 5.4; 5.11 not measured). Upstream 5.12 and 5.13 are expected to load, not measured; 5.14 loads and captures in the multi-kernel smoke; none of them is validated (USER-GUIDE §2). |
| Architecture | x86_64. arm64 builds are not published yet. |
| Privileges | Root/privileged (the chart's default), or the reduced profile in §6: `CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN`, `CAP_SYS_PTRACE`, `CAP_SYS_RESOURCE` and `CAP_SYS_ADMIN` (not validated). |
| cgroup v2 and BTF | Capture attaches to the host's cgroup v2 root ([ADR-014](adr/ADR-014-cgroup-skb-capture-scope.md)). On a cgroup v1 host (RHEL 8) the agent mounts a private cgroup2 at `/run/panopticon/cgroup2`; `cgroup_filter` / `pod_filter` are then refused. Kernel BTF (`/sys/kernel/btf/vmlinux`) is required. |
| Host namespaces | Host network (the metrics endpoint binds the node IP) and host PID (finding TLS libraries via `/proc/<pid>/root`; `pid_filter` names host PIDs, and is refused outside the host PID namespace). |
| Mounts | The host's `/sys/fs/cgroup` (a container's own is its cgroup namespace's view, which would capture the agent pod only), `/run/panopticon` (instance lock, private cgroup2 mount), `/sys/kernel/tracing` (process events), `/sys/kernel/debug` (older kernels' tracefs location). |
| Resources | Default request 200m CPU / 256Mi, limit 1 CPU / 512Mi. Measured, preliminary (see [`BENCHMARKS.md`](BENCHMARKS.md), cgroup_skb capture backend): scoped by `pid_filter`, kernel time per request is 1.4–1.8x that of the removed TC backend, whose figures were ~1.2–2 µs per captured packet, agent CPU of roughly one core per 60K captured packets/s with JSON export on. Peak RSS was 122 MiB on 4 vCPUs and 176-252 MiB at 1K-4K connections on 64 vCPUs ([current state](CURRENT-STATE.md); measured with the removed TC backend, historical, not re-run on `cgroup_skb`). Unscoped, capture covers both ends of node-local connections, roughly doubling agent CPU on such traffic. If `panopticon_kernel_ringbuf_drops_total` or `panopticon_drops_channel_full_total` keep rising, raise the CPU limit. |

## 2. Get the image

**From a release.** No release has been tagged yet. A tagged release
publishes a signed image and chart:

```bash
IMAGE=ghcr.io/harshit2283/panopticon:0.1.0
cosign verify "$IMAGE" \
  --certificate-identity-regexp 'https://github.com/harshit2283/panopticon/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

> No release has been tagged yet. Until then, build the image yourself.

**From source.** The Dockerfile pins every toolchain (Rust 1.93.0, eBPF
nightly-2026-02-17, bpf-linker 0.10.3) and produces a ~52 MB distroless image:

```bash
docker build -t registry.example.com/panopticon:0.1.0 .
docker push registry.example.com/panopticon:0.1.0
```

## 3. Kubernetes (Helm)

The chart deploys a DaemonSet (one agent per node), a headless metrics
Service, and optionally a ServiceMonitor.

### 3.1 Install

```bash
# From a release (OCI chart):
helm install panopticon oci://ghcr.io/harshit2283/charts/panopticon \
  --version 0.1.0 -n panopticon --create-namespace

# From this repository, with your own image:
helm install panopticon ./helm/panopticon -n panopticon --create-namespace \
  --set image.repository=registry.example.com/panopticon \
  --set image.tag=0.1.0
```

### 3.2 Verify

```bash
kubectl -n panopticon rollout status ds/panopticon
kubectl -n panopticon logs -l app.kubernetes.io/name=panopticon --tail=50 | \
  grep -E 'eBPF programs loaded and attached|HTTP server started'
# Events flowing on a node:
NODE_IP=$(kubectl get node <node> -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')
curl -s "$NODE_IP:9435/metrics" | grep -E 'events_received_total|drops_'
```

Pods become Ready as soon as the eBPF programs are attached — a quiet node is
still Ready. If a pod crash-loops, loading the eBPF programs failed (usually
an upstream kernel older than 5.12 that is not RHEL 8/9, which logs
`refusing to start: capture needs cgroup_skb ...` or, older than 5.8, `has
no BPF ring buffer`; missing privileges; or a `refusing` line naming a
program or setting). If it runs but captures nothing, check
`panopticon_scope_dropped_events_total{reason}` (USER-GUIDE §5.4).

### 3.3 Values

| Value | Default | Notes |
|---|---|---|
| `image.repository` / `image.tag` / `image.digest` | `ghcr.io/harshit2283/panopticon` / appVersion / `""` | Set `digest` to pin exactly. |
| `agent.logLevel` | `info` | `RUST_LOG` filter. |
| `agent.logEvents` | `false` | Logs every event to stdout — very verbose. |
| `agent.config` | `""` | Inline TOML (see USER-GUIDE §4.2), mounted as a ConfigMap. |
| `metrics.port` | `9435` | Health, readiness and metrics port. |
| `metrics.bindAddress` | `$(POD_IP)` | With host networking this is the node IP. `0.0.0.0` listens on all interfaces. |
| `metrics.serviceMonitor.enabled` | `false` | Needs the prometheus-operator CRDs. |
| `privacy.mode` | `redacted` | What may leave the node: `full`, `redacted` or `metrics_only` (USER-GUIDE §4.3). Passed as `--privacy-mode`, so it overrides `[privacy] mode` in `agent.config`. |
| `export.hostPath` | `""` | Host directory for `events.jsonl` / `pii-audit.jsonl`; empty disables file export. |
| `export.jsonEvents` / `export.piiAuditLog` | `true` / `true` | Which files to write when `hostPath` is set. `jsonEvents` is skipped when `privacy.mode` is `metrics_only`. |
| `export.rawCapture` | `false` | Also write `raw.pncap`: every captured payload, **unredacted, decrypted TLS included** (USER-GUIDE §5.5). Needs `privacy.mode=full`; the chart refuses to render otherwise. |
| `securityContext` | `{privileged: true}` | See §6 for a reduced-capability profile. |
| `priorityClassName` | `""` | `system-node-critical` is only admitted in `kube-system`. |
| `tolerations` | `[{operator: Exists}]` | Runs on every node, including tainted ones. |
| `nodeSelector` / `affinity` | `{}` | Limit to a subset of nodes. |
| `resources` | see §1 | |
| `kubernetes.enabled` | `true` | Kubernetes identity: endpoints named `namespace/workload` (USER-GUIDE §5.6). Mounts the service account token and, with `rbac.create`, grants read-only `list/watch` on `pods` and `services` cluster-wide. `false`: no token, no ClusterRole, IP/DNS names only. |
| `rbac.create` | `true` | Create the ClusterRole/ClusterRoleBinding for `kubernetes.enabled`. Set `false` to manage RBAC yourself. |
| `serviceAccount.automountToken` | `false` | Mount the token even with `kubernetes.enabled=false`. |

**RBAC.** With the defaults the chart creates one ClusterRole bound to the
agent's service account:

```yaml
rules:
  - apiGroups: [""]
    resources: ["pods", "services"]
    verbs: ["list", "watch"]
```

Nothing else is read or written. Each agent lists all pods and services
every `relist_interval_secs` (default 300 s, pages of 500) and keeps one
watch per resource open; on large clusters raise the interval via
`agent.config` (`[kubernetes] relist_interval_secs = 900`; at least 5). If
the API is unreachable or access is denied, the agent logs a warning once and
carries on with IP/DNS names. The list is cluster-wide, not limited to the
node (`spec.nodeName`), because the other end of a flow is usually a pod on
another node and is named from this list. After an outage of twice the
re-list interval (at least 60 s) pod names are dropped and, for the whole
outage, `pod_filter` keeps capturing the pods it last selected (a reload may
not change it meanwhile); `/readyz` and `panopticon_k8s_metadata_stale` say so
(USER-GUIDE §5.6).

Example `values-prod.yaml`:

```yaml
image:
  repository: registry.example.com/panopticon
  digest: "sha256:<digest>"
agent:
  config: |
    max_events_per_sec = 200000
privacy:
  mode: redacted
export:
  hostPath: /var/lib/panopticon
metrics:
  serviceMonitor:
    enabled: true
nodeSelector:
  panopticon/enabled: "true"
```

### 3.4 Upgrade, roll back, uninstall

```bash
helm upgrade panopticon <chart> -n panopticon -f values-prod.yaml
helm rollback panopticon -n panopticon            # previous revision
helm uninstall panopticon -n panopticon
```

The DaemonSet rolls one node at a time (`maxUnavailable: 1`). On
`SIGTERM` the agent marks itself not-ready, flushes exports and detaches.

## 4. Single host with Docker

```bash
docker run -d --name panopticon --restart unless-stopped \
  --privileged --network host --pid host --cgroupns host \
  -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
  -v /run/panopticon:/run/panopticon \
  -v /sys/kernel/tracing:/sys/kernel/tracing \
  -v /var/lib/panopticon:/var/lib/panopticon \
  registry.example.com/panopticon:0.1.0 \
  --metrics-bind 127.0.0.1:9435 \
  --json-export /var/lib/panopticon/events.jsonl \
  --pii-audit-log /var/lib/panopticon/pii-audit.jsonl

curl -s 127.0.0.1:9435/readyz      # -> ready
docker stop panopticon              # SIGTERM: clean shutdown, exit 0
```

Without arguments the image binds metrics to `127.0.0.1:9435` only.

## 5. Plain binary with systemd

Copy `panopticon-agent` (from a release, or `target/release/` after building)
to `/usr/local/bin`, then:

```ini
# /etc/systemd/system/panopticon.service
[Unit]
Description=Panopticon eBPF observability agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/panopticon-agent --config /etc/panopticon/config.toml
Restart=on-failure
RestartSec=5
# Root is needed to load eBPF programs.
User=root
LimitMEMLOCK=infinity
StateDirectory=panopticon

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now panopticon
journalctl -u panopticon -f
```

## 6. Security hardening

- **Endpoints are unauthenticated.** Keep `metrics.bindAddress` on the node IP
  or loopback, and firewall port 9435 to your Prometheus.
- **Exports are sensitive.** Even redacted, events reveal who talks to whom,
  URL structure and timing. Restrict `export.hostPath` permissions and ship
  them only to systems approved for that data. If nothing per-request may
  leave the node, set `privacy.mode: metrics_only`.
- **`privacy.mode: full` writes decrypted traffic.** The event export and
  `raw.pncap` then hold passwords, tokens and personal data in clear,
  including TLS plaintext. Enable it only on nodes and for the time you need
  it; the files are owner-only (`0600`) but readable by anything with root
  or access to the host path.
- **Reduced privileges (every kernel the agent runs on has `CAP_BPF`: upstream 5.12+, RHEL 8/9; not validated).** Instead of `privileged: true`, the capabilities the Requirements table lists:

  ```yaml
  securityContext:
    privileged: false
    capabilities:
      add: [BPF, PERFMON, NET_ADMIN, SYS_PTRACE, SYS_RESOURCE, SYS_ADMIN]
    seccompProfile: {type: Unconfined}
    appArmorProfile: {type: Unconfined}
  ```

  This profile has not been validated on any distribution: no test runs
  it. Test it on one node pool first.
- Core dumps are disabled by the agent (`PR_SET_DUMPABLE=0`) so captured data
  cannot leak through them; the agent refuses to start if that call fails.

## 7. Upgrade notes

- **`map_pin_path` is refused**: the agent stops at start if it is set,
  and a SIGHUP reload that sets it is rejected.
  No eBPF map is pinned. A pinned ring would hand the next run the records
  the previous run captured but had not read yet, under the previous run's
  scope, and the next run would export them. A pinned CONFIG would be
  shared by every agent using that path, so a second agent could change a
  running agent's scope. (Earlier releases also failed to start with it
  set, with `BPF_OBJ_PIN ... File exists`.) Remove the key. If an older
  release left pins behind, remove them: `rm -rf /sys/fs/bpf/panopticon`.
  The agent no longer needs the bpffs (`/sys/fs/bpf`) mount: the chart and
  the examples here no longer mount it.
- **Newly refused settings**: `idle_connection_timeout_secs = 0`,
  `tls_scan_interval_secs = 0` with TLS scanning on, and SIGHUP reloads
  that change a setting the agent does not apply at runtime
  (USER-GUIDE §4.2). The ClusterRole no longer grants `get` (unused).

- **0.1.0 changed the kernel↔agent event format** (`DataEvent` gained
  `orig_len`, 4160 bytes) and several map types.
- **After 0.1.0 the event format changed again**: `DataEvent` gained
  `tcp_seq` and `tcp_ack` (4168 bytes), used to drop retransmitted and
  forged TCP segments.
- **The event format changed again** after that: capture-scope fields
  (4192 bytes), and a `TlsNew` event kind (OpenSSL `SSL_new`, Go's first
  handshake of a connection).
- Replay capture files (`PNCAP`) are now format version 4 (0.1.0 wrote
  version 2); older files are rejected.
- **The TC capture backend was removed**: capture is by `cgroup_skb` on the
  host's cgroup v2 root, the only backend
  ([ADR-014](adr/ADR-014-cgroup-skb-capture-scope.md)). The `--interface`
  flag, the `interfaces` key and the Helm value `agent.interfaces` are
  refused (the agent stops, the chart fails to render) rather than
  ignored, since capture now covers every socket on the node; select with
  `pid_filter`, `cgroup_filter` or `[[pod_filter]]` instead. `[capture]
  backend = "cgroup_skb"` is accepted with a warning, any other value is
  refused. Loopback packets are captured only with `capture_loopback =
  true`. The metrics `panopticon_pid_filter_dropped_events`,
  `panopticon_pid_filter_unknown_owner_connections`,
  `panopticon_sampled_out_connections`, `panopticon_sampled_out_events` and
  `panopticon_head_only_cut_events` and the export fields `client_pid` /
  `server_pid` are gone; scope drops are in
  `panopticon_scope_dropped_events_total{reason}`. The chart now mounts the
  host's `/sys/fs/cgroup` read-only.

## 8. Releasing (maintainers)

1. Bump `version` in `panopticon-agent/Cargo.toml` and both `version` and
   `appVersion` in `helm/panopticon/Chart.yaml` to the same value.
2. Push a tag `vX.Y.Z`. `.github/workflows/release.yml` checks the versions
   match, runs `ci.yml` and `oracle.yml` on the tagged commit (nothing is
   published unless both pass), pushes the image to GHCR with SBOM and provenance, signs it with
   cosign (keyless), publishes the chart to
   `oci://ghcr.io/<owner>/charts/panopticon`, and creates a GitHub pre-release
   with the binary and `SHA256SUMS`.
3. Before tagging, run the lab gate (`tests/lab/gate.sh`) on the gate
   kernels and commit each VM's result as
   `docs/gate-results/<sha>-<kernel>.md` ([current state](CURRENT-STATE.md),
   "The lab gate"): the workflow runs the oracles on one runner kernel only
   and none of the scope, sampling or overlay suites.
