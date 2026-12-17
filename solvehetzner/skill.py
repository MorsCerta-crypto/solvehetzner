"""Read-only, privacy-safe Hetzner Cloud & Object Storage inspection for German Kanzlei SaaS platforms (`fsn1` Falkenstein & `nbg1` Nuremberg): servers, private networks, firewalls, volumes, load balancers, Cloud DNS zones/RRsets, S3 WORM verification, Grafana Loki logs, monthly cost estimation, and DSGVO/§ 203 StGB audits.

Never exposes mutating operations (`solvehetzner.ops`, `HetznerClient`, `dns.ensure_*`, `storage.ensure_bucket`, and `solvehetzner.local_stack` require `HCLOUD_OPS_TOKEN` or explicit S3 credentials and are intentionally excluded from this skill).

### Quick start

- top-level: `from solvehetzner import *`; `init(env='prod', product='steuer', sync=True)`
- client: `hz = HetznerApi(env='prod')`
- async default (`await health()`, `await privacy_audit()`); sync scripts: `sync=True`
- guards: strictly read-only (`ReadOnlyViolation` blocks all mutating HTTP verbs); PII redaction ON (IBAN, Steuer-ID, Steuernummer, Aktenzeichen, E-Mail, JWT, keys, cards, IPs)

### Groups and helpers

- `hz.compute`: `servers()`, `networks()`, `firewalls()`, `volumes()`, `load_balancers()`, `metrics(server_id)`
- `hz.dns`: `zones()`, `rrsets(zone)`, `drift(zone, expected)`
- `hz.storage`: `buckets(region='fsn1')`, `verify_worm(bucket)`, `usage(bucket)`
- `hz.logs`: `logs()`, `errors()`, `trace(request_id)`
- `hz.costs`: `monthly_estimate()`, `cost_breakdown()`, `cost_guard(limit_eur)`
- `hz.privacy`: `privacy_audit()`, `kanzlei_report(report)`
- `hz.platform`: `health()`, `doctor()`, `drift(workspace)`
"""

from . import (HetznerApi, init, client, servers, networks, firewalls, volumes, load_balancers, server_metrics,
    zones, rrsets, dns_drift_check, buckets, verify_bucket_worm, bucket_usage, logs, errors, trace,
    monthly_estimate, cost_breakdown, cost_guard, health, doctor, drift, privacy_audit, audit_project, kanzlei_report, redact)

__all__ = ['HetznerApi', 'init', 'client', 'servers', 'networks', 'firewalls', 'volumes', 'load_balancers', 'server_metrics',
    'zones', 'rrsets', 'dns_drift_check', 'buckets', 'verify_bucket_worm', 'bucket_usage', 'logs', 'errors', 'trace',
    'monthly_estimate', 'cost_breakdown', 'cost_guard', 'health', 'doctor', 'drift', 'privacy_audit', 'audit_project',
    'kanzlei_report', 'redact']

__docs__ = {'Core': ['solvehetzner.client', 'solvehetzner.models', 'solvehetzner.redact'],
    'Cloud, DNS & Storage': ['solvehetzner.cloud', 'solvehetzner.dns', 'solvehetzner.storage'],
    'Costs & Compliance': ['solvehetzner.costs', 'solvehetzner.privacy']}

try:
    from pyskills import allow
    allow(HetznerApi, init, client, servers, networks, firewalls, volumes, load_balancers, server_metrics,
        zones, rrsets, dns_drift_check, buckets, verify_bucket_worm, bucket_usage, logs, errors, trace,
        monthly_estimate, cost_breakdown, cost_guard, health, doctor, drift, privacy_audit, audit_project, kanzlei_report, redact)
except ImportError: pass
