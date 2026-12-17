# solvehetzner

Answer.AI-style (`fastcore` + `httpx` + `pyskills`), async-first, strictly read-only, privacy-safe Hetzner Cloud inspection helper for German Kanzlei SaaS platforms (`fsn1` Falkenstein & `nbg1` Nuremberg), paired with explicitly separated mutating ops (`solvehetzner.ops`, `solvehetzner.storage`, `solvehetzner.dns`) and local Compose-Run lifecycle tooling (`solvehetzner.local_stack`).

## Quick Start (Read-Only)

```python
from solvehetzner import *

init(env='prod', product='steuer', sync=True)
health()
report = privacy_audit()
kanzlei_report(report, out='kanzlei-compliance.md')
```

Read-only calls resolve tokens from `HCLOUD_READ_TOKEN`, `SOLVEHETZNER_TOKEN`, or `HCLOUD_TOKEN` (never `HCLOUD_OPS_TOKEN`). Every read-only HTTP call passes `assert_read_only()` and recursive PII redaction (`Redactor`).

## CLI

```bash
solvehetzner list-ops
solvehetzner health --env prod
solvehetzner doctor --env prod
solvehetzner privacy --env prod --as-json
solvehetzner costs --env prod
solvehetzner zones
solvehetzner errs --product steuer
```

## Separate Mutating Ops & Local Stack

`solvehetzner.ops` and mutating helpers in `solvehetzner.dns` / `solvehetzner.storage` are never exposed by `solvehetzner.skill` and require `HCLOUD_OPS_TOKEN` (or explicit S3 credentials):

- `solvehetzner.storage.ensure_bucket(bucket, region='fsn1', versioning=True, object_lock=False)` — idempotent Hetzner Object Storage bucket creation with mandatory `ObjectLockEnabledForBucket=True` at creation time for GoBD/WORM buckets
- `solvehetzner.ops.publish_wheel(dist_dir, bucket)` — upload wheels and update the static PEP-503 index on Hetzner S3 (`fsn1.your-objectstorage.com`)
- `solvehetzner.ops.render_stack(workspace, env='dev')` — single-source-of-truth Docker Compose, Caddyfile (On-Demand TLS + static PyPI), and Grafana Alloy/Loki/Uptime-Kuma (`obs` profile) renderer from `*/ease/product.yaml`
- `solvehetzner.ops.deploy(product, digest, env='dev')` — `@sha256`-pinned `ghcr.io` deploy with migration, `/health/ready` check, rollback, and `rsc` activation
- `solvehetzner.ops.backup_worm(db_name, bucket, env='prod')` — AES-256-GCM (`EASEBKP1`) encrypted `pg_dump` uploaded to Nuremberg (`nbg1.your-objectstorage.com`) with S3 Object Lock `COMPLIANCE`
- `solvehetzner.ops.restore_drill(db_name, bucket, admin_db_url=...)` — download, decrypt, restore into an isolated scratch PostgreSQL DB, verify `replay_deletions()`, and drop scratch DB
- `solvehetzner.dns.ensure_wildcard('ease-ai.de', '*.local', '127.0.0.1')` — idempotent Hetzner Cloud DNS RRset management via `api.hetzner.cloud/v1/zones`
- `solvehetzner-local prepare|up|backup-drill|serve-wheels` — production-parity local Compose-Run stack
