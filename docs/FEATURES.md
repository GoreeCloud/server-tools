# Implemented features

Development candidate: standalone status, doctor, bounded host snapshot and capability discovery. See FOUNDATION.md; protected-main integration and live integration qualification remain separate. Documentation is not implementation evidence. Record exact commit, environment, tests, results and limitations for each future feature. No production agent, controller, release, DNS or live integrations.

# Planned features

| Module | Command namespace | Responsibility |
|---|---|---|
| ServerCore | host | Enrollment, inventory, hardware/OS, lifecycle |
| Pulse | health | Continuous health, resources and anomalies |
| Fleet | fleet | Host groups, coordinated operations and rolling updates |
| ServiceFlow | service | Systemd dependencies and bounded recovery |
| NetScope | network | Interfaces, routes, DNS, sockets, TLS diagnostics |
| StorageCore | storage | Disks, mounts, capacity and forecasts |
| ContainerOps | container | Qualified GoreeCloud Containers lifecycle |
| SecureOps | security | Posture, permissions, Wardveil findings |
| RecoveryCore | recovery | Backup integrity, restore coordination and drills |
| LogStream | logs | Structured logs, correlation, redaction and retention |
| UpdateFlow | update | Package plans, maintenance windows, reboots |
| TaskEngine | task | Durable schedules, DAGs, retries and cancellation |
| ConfigGuard | config | Snapshots, validation, drift and reconciliation |
| EndpointWatch | endpoint | HTTP/DNS/TLS/API checks and Headless verification |
| DataOps | database | Database health, backups and maintenance |
| RepairEngine | repair | Approved remediation plans and verification |

Nine signature features: InfraSense evidence correlation; SelfHeal bounded preauthorized recovery; DriftSense drift detection; TimeTrace change and failure chronology; Preflight dependency/risk/recovery checks; RestorePoint supported checkpoints; ProofOps digest-bound receipts; ResourceIQ resource forecasting; CrossEngine authorized UCLI and Headless coordination. All planned.

Development candidate: Pulse health evidence with PSI, load and swap; NetScope cumulative anonymized interface counters. No monitoring daemon, active network probing or repair. See PULSE-NETSCOPE.md.

Development candidate: StorageCore root filesystem capacity and ServiceFlow aggregate service-unit inspection, with no mutation. See STORAGE-SERVICE.md.

Development candidate: LogStream priority counts and InfraSense typed sequential cross-module evidence. No root cause or complete journal coverage claim.

Development candidate: Preflight conservative readiness classifications and ProofOps unsigned SHA-256 integrity receipts. Neither authorizes action.

Development candidate: TaskEngine explicit local queue, allowlisted jobs, queued cancellation, interrupted-state recovery; no daemon or remote IPC.

Development candidate: TimeTrace bounded private history, per-record unsigned SHA-256, comparative resource deltas; no forecast or trusted provenance.

Development candidate: DriftSense resource-shape comparison and ResourceIQ conditional root capacity scenarios; not verified configuration drift or predictive accuracy.

Development candidate: ConfigGuard explicit storage policy compare-and-set, baseline drift and RestorePoint verified non-overwriting copy; no host rollback.

Development candidate: RecoveryCore policy recovery verification and RepairEngine/SelfHeal digest-bound advisory plans; execution unsupported.

Development candidate: EndpointWatch single loopback TCP connectivity and CrossEngine local contract; no external integration or authorization.

Development candidate: SecureOps selected local kernel hardening checks with unknown classification and no remediation. IPv6 loopback test added where available.

Development candidate: ContainerOps current visible cgroup v2 evidence and UpdateFlow offline dpkg state summary; no container lifecycle or package update execution.

Development candidate: DataOps selected offline SQLite header checks and Fleet unverified candidate slots with local retirement; no actual enrollment or database integrity claim.

Development candidate: native memory, scheduler and socket summaries plus replacement coverage discovery.

Development candidate: native interval CPU and block-row I/O samples and privacy-minimized mount summary.

Development candidate: native root filesystem capacity, legacy df adapter retained for existing workflows.

Development candidate: native privacy-minimized process leader inventory and thread count summary.

Private state hardening: descriptor-relative operations and native flock; formats preserved.

Development preview: gc-serverd bounded foreground local Unix IPC, same nonroot UID and four read-only actions.

Development preview: native non-loopback network interval sampling with per-row reset rejection.

TaskEngine scheduler preview: one local recurring diagnostic rule, atomic rule/job commit, explicit tick, no automatic execution.

TaskEngine: two independent schedules, oldest due selection, selective stop, capacity and non-overwriting exact local checkpoint.

QueueGuard: digest-bound terminal queue archive, sealed state and explicit one-child successor; no deletion or automatic activation.

QueueGuard: explicit forward lineage audit and digest-bound recovery of safe empty successor prefixes.

QueueGuard operational lineage enforcement: root-first retained locks, archive/marker verification and interrupted seal write freeze.

ProofOps: native bounded SHA-256 replaces the internal sha256sum adapter; existing digest formats preserved.

UpdateFlow: bounded native committed dpkg status summary; explicit legacy adapter retained.

ServiceFlow native direct service-named cgroup evidence; not systemd manager state parity.

Pulse aggregate visible process memory and comparable interval CPU tick evidence.

StorageCore anonymous ranked disk performance, completion-time and queue-depth estimates.

Pulse and ResourceIQ: native CPU, memory and I/O pressure interval observations.

Development candidate: InfraSense attention list, ServiceFlow failed-unit and timer reports, and UpdateFlow restart evidence. Read-only fixed rules; no automatic action or health claim. See ATTENTION.md.
