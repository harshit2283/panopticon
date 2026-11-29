# ADR-009: Known Limitations and Constraints

## Metadata

| Field | Value |
|-------|-------|
| **Status** | Accepted |
| **Date** | 2026-02-19 |
| **Decision Makers** | @panopticon-team |
| **Affected Components** | All |
| **Supersedes** | None |
| **Superseded by** | None |

## Context

Panopticon needs a blunt limitations document so operators do not infer more
coverage, platform support, or safety guarantees than the current MVP actually
provides.

This ADR is a constraint disclosure document, not a production certification.

## Live Support Matrix

The canonical, up-to-date support matrix lives in `docs/CURRENT-STATE.md`.
This ADR records the long-lived constraints that shape that matrix, not the
mutable per-release status table.

## Platform Constraints

- Linux is the only runtime target for live eBPF attachment.
- IPv6 capture is not implemented: IPv6 packets are dropped in the kernel and
  counted in a map no metric exposes. TLS plaintext over IPv6 and v4-mapped
  sockets are untested.
- Multi-kernel CI is a load-and-capture smoke layer on upstream (mainline)
  kernels, not exhaustive protocol correctness across every kernel: 5.4 and
  5.10 (below the upstream floor of 5.12, no BPF atomic fetch instructions)
  must be refused, 5.14 to 6.8 must load and capture one request; its 5.14
  leg is upstream, not RHEL 9 (`docs/CURRENT-STATE.md`, "Linux kernel
  support").
  Use `docs/CURRENT-STATE.md` for the current validated kernel and platform
  coverage.

## TLS Constraints

- OpenSSL support exists for targeted `SSL_read` and `SSL_write` attach paths.
- Go TLS support covers `crypto/tls` reads and writes for gc builds of Go
  1.18+ for amd64 or arm64 with the register ABI and a symbol table, as
  established from the binary's build information; stripped binaries, the
  stack ABI and builds that cannot be established are not covered.
- Broad TLS library coverage is not implemented.

## Identity And Graph Constraints

- Service identity is DNS/IP based outside Kubernetes.
- Kubernetes pod and service identity (`namespace/workload`) is implemented
  and validated against a fake API server and on a three-node kind cluster
  (cross-node IPv4 attribution; `tests/k8s/run_kind.sh`, run in CI by
  `k8s.yml`); IPv4 only.
- Graph output should be read as network-observed identity, not cluster-aware
  service topology.

## Runtime Constraints

- Full runtime hot-reload is not implemented end to end.
- Process-exit cleanup for connection state is incomplete.
- PII audit logs are append-only but not tamper-evident.

## Validation Constraints

- Validation depth changes over time; `docs/CURRENT-STATE.md` is the source of
  truth for the current integration, TLS, and multi-kernel test surface.
- TLS behavior still requires dedicated E2E validation and should not be read as
  universal TLS coverage.

## Consequences

- The project can be useful for exploratory observability and evidence capture.
- The project should not be described as a production-ready compliance control.
- Public docs must stay aligned to this MVP boundary.

## Related Docs

- `README.md`
- `docs/CURRENT-STATE.md`
- `docs/adr/ADR-013-mvp-release-scope-and-test-contract.md`
