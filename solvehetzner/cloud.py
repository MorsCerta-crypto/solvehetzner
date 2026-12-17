"Read-only Hetzner Cloud inspection operations (servers, networks, firewalls, volumes, load balancers, Loki logs, health, doctor, drift) plus gated snapshot helper."

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
import httpx, yaml
from .client import HetznerClient, HetznerError
from .models import HealthReport, ResultList

__all__ = ['list_servers', 'list_networks', 'list_firewalls', 'list_volumes', 'list_load_balancers',
    'server_metrics', 'query_logs', 'error_logs', 'trace_logs', 'health', 'doctor', 'drift',
    'create_snapshot', 'GROUPS']

def _rl(rows:list, cols:list, title:str, **kw)->ResultList: return ResultList(rows, cols=cols, title=title, **kw)

async def list_servers(api)->ResultList:
    "List Hetzner Cloud servers with type, location, IPs, private networks, labels, and status."
    items = await api.get_all('/servers', 'servers', allow_404=True)
    rows = []
    for s in items:
        dc = s.get('datacenter') or {}
        loc = (dc.get('location') or {}).get('name', '') or dc.get('name', '')
        stype = s.get('server_type') or {}
        pub = ((s.get('public_net') or {}).get('ipv4') or {}).get('ip', '')
        pnet = [pn.get('ip', '') for pn in (s.get('private_net') or []) if pn.get('ip')]
        fws = [fw.get('firewall') for fw in ((s.get('public_net') or {}).get('firewalls') or [])]
        rows.append(dict(id=s.get('id', ''), name=s.get('name', ''), status=s.get('status', ''),
            server_type=stype.get('name', ''), cores=stype.get('cores', 0), memory_gb=stype.get('memory', 0),
            location=loc, datacenter=dc.get('name', ''), ipv4=pub, private_ips=pnet, private_net=bool(pnet),
            labels=dict(s.get('labels') or {}), volumes=list(s.get('volumes') or []), firewalls=fws))
    return _rl(rows, [('Name', 'name'), ('Type', 'server_type'), ('Location', 'location'), ('Private Net', 'private_net'), ('Status', 'status')], 'Hetzner Cloud Servers')

async def list_networks(api)->ResultList:
    "List Hetzner Private Networks and attached server counts."
    items = await api.get_all('/networks', 'networks', allow_404=True)
    rows = [dict(id=n.get('id', ''), name=n.get('name', ''), ip_range=n.get('ip_range', ''),
        servers=len(n.get('servers') or []), subnets=len(n.get('subnets') or []), labels=dict(n.get('labels') or {})) for n in items]
    return _rl(rows, [('ID', 'id'), ('Name', 'name'), ('IP Range', 'ip_range'), ('Servers', 'servers'), ('Subnets', 'subnets')], 'Hetzner Private Networks')

async def list_firewalls(api)->ResultList:
    "List Hetzner Cloud Firewalls, inbound/outbound rules, and public ports."
    items = await api.get_all('/firewalls', 'firewalls', allow_404=True)
    rows = []
    for fw in items:
        rules = list(fw.get('rules') or [])
        inbound = [r for r in rules if r.get('direction') == 'in']
        pub_ports = sorted({str(r.get('port', 'any')) for r in inbound
            if any(src in ('0.0.0.0/0', '::/0') for src in (r.get('source_ips') or []))})
        applied = [a['server']['id'] for a in (fw.get('applied_to') or []) if a.get('type') == 'server' and a.get('server')]
        label_sels = [(a.get('label_selector') or {}).get('selector', '') for a in (fw.get('applied_to') or []) if a.get('type') == 'label_selector']
        rows.append(dict(id=fw.get('id', ''), name=fw.get('name', ''), rules_count=len(rules),
            inbound_rules=inbound, public_ports=pub_ports, public_ports_str=', '.join(pub_ports) or 'none',
            applied_servers=applied, label_selectors=[x for x in label_sels if x], labels=dict(fw.get('labels') or {})))
    return _rl(rows, [('ID', 'id'), ('Name', 'name'), ('Rules', 'rules_count'), ('Public Ports', 'public_ports_str')], 'Hetzner Cloud Firewalls')

async def list_volumes(api)->ResultList:
    "List Hetzner Cloud Volumes with size, location, and server attachment."
    items = await api.get_all('/volumes', 'volumes', allow_404=True)
    rows = [dict(id=v.get('id', ''), name=v.get('name', ''), size_gb=int(v.get('size', 0) or 0),
        location=(v.get('location') or {}).get('name', ''), server=v.get('server'), status=v.get('status', ''),
        labels=dict(v.get('labels') or {})) for v in items]
    return _rl(rows, [('Name', 'name'), ('Size GB', 'size_gb'), ('Location', 'location'), ('Server', 'server'), ('Status', 'status')], 'Hetzner Cloud Volumes')

async def list_load_balancers(api)->ResultList:
    "List Hetzner Cloud Load Balancers (e.g. LB11) with location, type, and target count."
    items = await api.get_all('/load_balancers', 'load_balancers', allow_404=True)
    rows = [dict(id=lb.get('id', ''), name=lb.get('name', ''), lb_type=(lb.get('load_balancer_type') or {}).get('name', ''),
        location=(lb.get('location') or {}).get('name', ''), ipv4=((lb.get('public_net') or {}).get('ipv4') or {}).get('ip', ''),
        targets=len(lb.get('targets') or []), services=len(lb.get('services') or []),
        labels=dict(lb.get('labels') or {})) for lb in items]
    return _rl(rows, [('Name', 'name'), ('Type', 'lb_type'), ('Location', 'location'), ('Targets', 'targets'), ('Services', 'services')], 'Hetzner Load Balancers')

async def server_metrics(api, server_id:int, *, metric_type:str='cpu', hours:float=1)->dict:
    "Fetch Hetzner Cloud server time-series metrics (`cpu`, `disk`, or `network`)."
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=hours)
    data = await api.get(f'/servers/{server_id}/metrics',
        params=dict(type=metric_type, start=start.isoformat().replace('+00:00', 'Z'), end=end.isoformat().replace('+00:00', 'Z')),
        allow_404=True)
    return data.get('metrics') or data

async def query_logs(api, query:str=None, product:str=None, hours:float=1, limit:int=100)->ResultList:
    "Query Grafana Loki LogQL (`HETZNER_LOKI_URL`) with automatic PII redaction."
    if not api.loki_url: return ResultList([], warnings=['Set HETZNER_LOKI_URL or pass loki_url= to query Loki logs.'], title='Hetzner Logs')
    prod, end = product or api.product, datetime.now(timezone.utc)
    q = query or (f'{{product="{prod}"}}' if prod else '{job=~".+"}')
    data = await api.get(f"{api.loki_url.rstrip('/')}/loki/api/v1/query_range",
        params=dict(query=q, start=str(int((end - timedelta(hours=hours)).timestamp() * 1e9)), end=str(int(end.timestamp() * 1e9)), limit=limit))
    rows = [dict(timestamp=datetime.fromtimestamp(int(ts) / 1e9, tz=timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        product=(s.get('stream') or {}).get('product', ''), level=(s.get('stream') or {}).get('level', ''), message=line)
        for s in (data.get('data') or {}).get('result') or [] for ts, line in s.get('values') or []]
    return _rl(rows[:limit], [('Time', 'timestamp'), ('Product', 'product'), ('Level', 'level'), ('Message', 'message')], 'Hetzner Logs', redacted=api.redactor.count)

async def error_logs(api, product:str=None, hours:float=24, limit:int=100)->ResultList:
    "Fetch ERROR/5xx logs from Loki for one or all products."
    prod = product or api.product
    sel = f'{{product="{prod}"}}' if prod else '{job=~".+"}'
    return await query_logs(api, query=f'{sel} |~ "(?i)error|5[0-9]{{2}}|exception"', product=prod, hours=hours, limit=limit)

async def trace_logs(api, request_id:str, hours:float=24, limit:int=100)->ResultList:
    "Trace all redacted log lines matching an X-Request-Id across Loki."
    return await query_logs(api, query=f'{{job=~".+"}} |= "{request_id}"', hours=hours, limit=limit)

async def health(api, env:str=None)->HealthReport:
    "Build a combined Hetzner health overview across servers, volumes, LBs, DNS, logs, costs, and privacy."
    from .costs import monthly_estimate
    from .dns import list_zones
    from .privacy import audit_project
    warns = []
    async def _safe(coro, label, default):
        try: return await coro
        except (HetznerError, Exception) as e:
            warns.append(f'{label}: {str(e)[:80]}')
            return default
    srvs, vols, lbs, zones, errs, priv, cost = await asyncio.gather(_safe(list_servers(api), 'servers', ResultList()),
        _safe(list_volumes(api), 'volumes', ResultList()), _safe(list_load_balancers(api), 'load_balancers', ResultList()),
        _safe(list_zones(api), 'dns', ResultList()), _safe(error_logs(api, hours=1), 'logs', ResultList()),
        _safe(audit_project(api, env=env), 'privacy', dict(score=0, status='WARN')),
        _safe(monthly_estimate(api), 'costs', dict(total_eur=None)))
    st = 'FAIL' if priv.get('status') == 'FAIL' else ('WARN' if warns or len(errs) > 0 or priv.get('status') == 'WARN' else 'HEALTHY')
    return HealthReport(env=env or api.env or 'all', status=st, servers=len(srvs), volumes=len(vols),
        load_balancers=len(lbs), zones=len(zones), error_logs=len(errs), monthly_eur=cost.get('total_eur'),
        privacy_score=priv.get('score', 0), privacy_status=priv.get('status', 'WARN'), warnings=warns)

async def doctor(api, *, env:str=None, health_urls:list[str]=None, worm_buckets:list[str]=None,
    s3_client=None, http_client=None)->dict:
    "Run an operational doctor check across Hetzner health, `/health/ready` endpoints, and S3 WORM buckets."
    from .storage import verify_bucket_worm
    rep = await health(api, env=env)
    endpoint_checks, bucket_checks, issues = [], [], list(rep.get('warnings') or [])
    if health_urls:
        owns = http_client is None
        hc = http_client or httpx.AsyncClient(timeout=10.0, trust_env=False)
        try:
            for url in health_urls:
                try:
                    r = await hc.get(url)
                    ok = 200 <= r.status_code < 400
                    endpoint_checks.append(dict(url=url, status_code=r.status_code, ok=ok))
                    if not ok: issues.append(f'{url}: HTTP {r.status_code}')
                except Exception as exc:
                    endpoint_checks.append(dict(url=url, status_code=None, ok=False, error=str(exc)[:100]))
                    issues.append(f'{url}: {exc}')
        finally:
            if owns: await hc.aclose()
    for bkt in (worm_buckets or []):
        res = verify_bucket_worm(bkt, region='nbg1', s3_client=s3_client)
        bucket_checks.append(res)
        if not res['ok']: issues.append(f'S3 bucket {bkt} lacks Versioning or Object Lock')
    overall = 'FAIL' if rep.get('status') == 'FAIL' or any(not c['ok'] for c in endpoint_checks + bucket_checks) else ('WARN' if issues else 'PASS')
    return dict(env=rep.get('env'), status=overall, health=dict(rep), endpoints=endpoint_checks, worm_buckets=bucket_checks, issues=issues)

async def drift(api, workspace:str='.')->ResultList:
    "Compare live Hetzner resources against workspace */ease/product.yaml manifests."
    expected = sorted({(yaml.safe_load(mf.read_text()) or {}).get('id') for mf in Path(workspace).glob('*/ease/product.yaml')} - {None})
    srvs, vols, lbs = await asyncio.gather(list_servers(api), list_volumes(api), list_load_balancers(api))
    rows = [dict(kind='ExpectedProduct', name=p, status='DECLARED') for p in expected]
    rows += [dict(kind='LiveServer', name=s['name'], status=f"{s['status']} ({s['location']})") for s in srvs]
    rows += [dict(kind='LiveVolume', name=v['name'], status=f"{v['size_gb']}GB ({v['location']})") for v in vols]
    rows += [dict(kind='LiveLB', name=lb['name'], status=f"{lb['lb_type']} ({lb['location']})") for lb in lbs]
    return _rl(rows, [('Kind', 'kind'), ('Name', 'name'), ('Status', 'status')], 'Workspace vs Hetzner Drift')

def create_snapshot(server_id:int, description:str, *, ops_token:str=None, http_client=None, dry_run:bool=False)->dict:
    "Create a Hetzner server snapshot (mutating op; requires HCLOUD_OPS_TOKEN)."
    if dry_run: return dict(server_id=server_id, description=description, status='DRY_RUN', dry_run=True)
    with HetznerClient(ops_token=ops_token, http_client=http_client) as hc:
        res = hc.request('POST', f'/servers/{server_id}/actions/create_image', json=dict(description=description, type='snapshot'))
        act_id = (res.get('action') or {}).get('id')
        if act_id: hc.wait_action(act_id)
        img = res.get('image') or {}
        return dict(server_id=server_id, image_id=img.get('id'), description=description, status='PASS', dry_run=False)

_COMPUTE_OPS = dict(servers=list_servers, networks=list_networks, firewalls=list_firewalls,
    volumes=list_volumes, load_balancers=list_load_balancers, metrics=server_metrics)
GROUPS = [('compute', 'Inspect Hetzner Cloud servers, networks, firewalls, volumes, LBs, and metrics.', _COMPUTE_OPS),
    ('logs', 'Query Grafana Loki logs with automatic PII redaction.', dict(query=query_logs, errors=error_logs, trace=trace_logs)),
    ('platform', 'Combined platform health, doctor, and workspace drift checks.', dict(health=health, doctor=doctor, drift=drift))]
