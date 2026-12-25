"""Read-only, privacy-safe Hetzner Cloud, observability, DB, and infrastructure inspection for German Kanzlei SaaS platforms (`fsn1` Falkenstein & `nbg1` Nuremberg): servers, snapshots, firewalls, volumes, load balancers, Cloud DNS, S3 WORM verification, Grafana Loki, VictoriaMetrics, Bugsink, Uptime Kuma, incident triage, read-only PostgreSQL/migration/backup diagnostics, TLS/Auth/Secrets/Disk checks, monthly cost estimation, and DSGVO/§ 203 StGB audits.

Never exposes mutating operations (`solvehetzner.ops`, `HetznerClient`, `dns.ensure_*`, `storage.ensure_bucket`, `db_kill`/`db_restore`/`db_pitr`/`migrate_run`, `server_reboot`/`volume_resize`, `ephemeral_ssh_access`, and `solvehetzner.local_stack` require `HCLOUD_OPS_TOKEN` or explicit credentials and are intentionally excluded from this skill).

### Quick start

- top-level: `from solvehetzner import *`; `init(env='prod', product='steuer', sync=True)`
- client: `hz = HetznerApi(env='prod')`
- async default (`await health()`, `await privacy_audit()`); sync scripts: `sync=True`
- guards: strictly read-only (`ReadOnlyViolation` blocks all mutating HTTP verbs); PII redaction ON (IBAN, Steuer-ID, Steuernummer, Aktenzeichen, E-Mail, JWT, keys, cards, IPs)

### Groups and helpers

- `hz.compute`: `servers()`, `networks()`, `firewalls()`, `volumes()`, `load_balancers()`, `metrics(server_id)`, `snapshots()`, `firewall_audit()`
- `hz.dns`: `zones()`, `rrsets(zone)`, `drift(zone, expected)`
- `hz.storage`: `buckets(region='fsn1')`, `verify_worm(bucket)`, `usage(bucket)`
- `hz.logs`: `logs()`, `errors()`, `trace(request_id)`
- `hz.costs`: `monthly_estimate()`, `cost_breakdown()`, `cost_guard(limit_eur)`
- `hz.privacy`: `privacy_audit()`, `kanzlei_report(report)`
- `hz.platform`: `health()`, `doctor()`, `drift(workspace)`
- Observability & triage (read-only): `triage`, `live_metrics`, `query_metrics`, `query_metrics_range`, `bugsink_issues`, `bugsink_event`, `uptime_status`, `docker_logs`, `caddy_logs`, `recent_errors`, `container_status`, `inspect_service`, `inspect_diff_config`
- DB & migration inspection (read-only): `db_status`, `db_activity`, `db_locks`, `db_slow_queries`, `db_bloat`, `check_rls`, `backup_list`, `migrate_status`, `migrate_check`
- Infra checks (read-only): `tls_check`, `auth_check`, `secrets_check`, `disk_status`
"""

from . import (HetznerApi, init, client, servers, networks, firewalls, volumes, load_balancers, server_metrics, snapshots,
    firewall_audit, zones, rrsets, dns_drift_check, buckets, verify_bucket_worm, bucket_usage, logs, errors, trace,
    monthly_estimate, cost_breakdown, cost_guard, health, doctor, drift, privacy_audit, audit_project, kanzlei_report, redact)
from .observability import (triage, live_metrics, query_metrics, query_metrics_range, bugsink_issues, bugsink_event,
    uptime_status, docker_logs, caddy_logs, recent_errors, container_status, inspect_service, inspect_diff_config)
from .db import db_status, db_activity, db_locks, db_slow_queries, db_bloat, check_rls, backup_list, migrate_status, migrate_check
from .infra import tls_check, auth_check, secrets_check, disk_status

__all__ = ['HetznerApi', 'init', 'client', 'servers', 'networks', 'firewalls', 'volumes', 'load_balancers',
    'server_metrics', 'snapshots', 'firewall_audit', 'zones', 'rrsets', 'dns_drift_check', 'buckets',
    'verify_bucket_worm', 'bucket_usage', 'logs', 'errors', 'trace', 'monthly_estimate', 'cost_breakdown',
    'cost_guard', 'health', 'doctor', 'drift', 'privacy_audit', 'audit_project', 'kanzlei_report', 'redact',
    'triage', 'live_metrics', 'query_metrics', 'query_metrics_range', 'bugsink_issues', 'bugsink_event',
    'uptime_status', 'docker_logs', 'caddy_logs', 'recent_errors', 'container_status', 'inspect_service',
    'inspect_diff_config', 'db_status', 'db_activity', 'db_locks', 'db_slow_queries', 'db_bloat', 'check_rls',
    'backup_list', 'migrate_status', 'migrate_check', 'tls_check', 'auth_check', 'secrets_check', 'disk_status']

__docs__ = {'Core': ['solvehetzner.client', 'solvehetzner.models', 'solvehetzner.redact'],
    'Cloud, DNS & Storage': ['solvehetzner.cloud', 'solvehetzner.dns', 'solvehetzner.storage'],
    'Observability, DB & Infra': ['solvehetzner.observability', 'solvehetzner.db', 'solvehetzner.infra'],
    'Costs & Compliance': ['solvehetzner.costs', 'solvehetzner.privacy']}

try:
    from pyskills import allow
    allow(*(globals()[n] for n in __all__))
except ImportError: pass
