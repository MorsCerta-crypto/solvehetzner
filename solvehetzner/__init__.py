"Answer.AI-style async-first, strictly read-only, privacy-safe Hetzner Cloud inspection helper."

import inspect
from fastcore.meta import delegates
from .client import (DE_LOCATIONS, ENDPOINTS, EndpointGroup, HetznerApi, HetznerAuth, HetznerClient,
    HetznerError, ReadOnlyViolation, assert_read_only, is_de_location, run_sync)
from .models import AuditReport, Finding, HealthReport, ResultList
from .redact import Redactor, default_redactor, redact
from . import cloud as _cloud, costs as _costs, dns as _dns, privacy as _privacy, storage as _storage
from .privacy import kanzlei_report
from .storage import S3_ENDPOINTS, bucket_usage, verify_bucket_worm

__version__ = "0.1.18"

_DEFAULT_API = None

@delegates(HetznerApi.__init__)
def init(**kwargs)->HetznerApi:
    "Initialize the default HetznerApi client used by top-level helpers."
    global _DEFAULT_API
    _DEFAULT_API = HetznerApi(**kwargs)
    return _DEFAULT_API

def client()->HetznerApi:
    "Return the active default HetznerApi client, creating one from environment defaults if needed."
    global _DEFAULT_API
    if _DEFAULT_API is None: _DEFAULT_API = HetznerApi()
    return _DEFAULT_API

def _top(fn, name:str=None):
    def _fn(*args, **kwargs):
        api = client()
        coro = fn(api, *args, **kwargs)
        return run_sync(coro) if api.sync else coro
    sig = inspect.signature(fn)
    _fn.__name__, _fn.__doc__ = name or fn.__name__, fn.__doc__
    _fn.__signature__ = sig.replace(parameters=list(sig.parameters.values())[1:])
    return _fn

servers, networks, firewalls = _top(_cloud.list_servers, 'servers'), _top(_cloud.list_networks, 'networks'), _top(_cloud.list_firewalls, 'firewalls')
volumes, load_balancers, server_metrics = _top(_cloud.list_volumes, 'volumes'), _top(_cloud.list_load_balancers, 'load_balancers'), _top(_cloud.server_metrics)
snapshots, firewall_audit = _top(_cloud.list_snapshots, 'snapshots'), _top(_cloud.firewall_audit, 'firewall_audit')
logs, errors, trace = _top(_cloud.query_logs, 'logs'), _top(_cloud.error_logs, 'errors'), _top(_cloud.trace_logs, 'trace')
zones, rrsets, dns_drift_check = _top(_dns.list_zones, 'zones'), _top(_dns.list_rrsets, 'rrsets'), _top(_dns.dns_drift_check)
buckets = _top(_storage.list_buckets, 'buckets')
monthly_estimate, cost_breakdown, cost_guard = _top(_costs.monthly_estimate), _top(_costs.cost_breakdown), _top(_costs.cost_guard)
health, doctor, drift = _top(_cloud.health), _top(_cloud.doctor), _top(_cloud.drift)
audit_project = _top(_privacy.audit_project)
privacy_audit = _top(_privacy.privacy_audit, 'privacy_audit')

__all__ = ['HetznerApi', 'HetznerClient', 'HetznerAuth', 'HetznerError', 'ReadOnlyViolation', 'EndpointGroup',
    'assert_read_only', 'is_de_location', 'DE_LOCATIONS', 'ENDPOINTS', 'S3_ENDPOINTS',
    'Redactor', 'default_redactor', 'redact', 'init', 'client',
    'servers', 'networks', 'firewalls', 'volumes', 'load_balancers', 'server_metrics', 'snapshots', 'firewall_audit',
    'zones', 'rrsets', 'dns_drift_check', 'buckets', 'verify_bucket_worm', 'bucket_usage',
    'logs', 'errors', 'trace', 'monthly_estimate', 'cost_breakdown', 'cost_guard',
    'health', 'doctor', 'drift', 'audit_project', 'privacy_audit', 'kanzlei_report',
    'ResultList', 'Finding', 'AuditReport', 'HealthReport']
