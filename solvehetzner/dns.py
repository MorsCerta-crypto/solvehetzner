"Unified Hetzner Cloud DNS API (`api.hetzner.cloud/v1/zones` and `rrsets`) inspection and idempotent record management."

from .client import HetznerClient
from .models import ResultList

__all__ = ['list_zones', 'list_rrsets', 'dns_drift_check', 'ensure_rrset', 'ensure_wildcard', 'GROUP_OPS']

async def list_zones(api)->ResultList:
    "List Hetzner Cloud DNS zones."
    items = await api.get_all('/zones', 'zones', allow_404=True)
    rows = [dict(id=str(z.get('id', '')), name=z.get('name', ''), mode=z.get('mode', ''), ttl=z.get('ttl', 3600),
        records=int(z.get('record_count', 0) or 0), status=z.get('status', '')) for z in items]
    return ResultList(rows, cols=[('ID', 'id'), ('Zone', 'name'), ('Mode', 'mode'), ('TTL', 'ttl'), ('Records', 'records'), ('Status', 'status')], title='Hetzner Cloud DNS Zones')

async def list_rrsets(api, zone:str)->ResultList:
    "List RRsets for a Hetzner Cloud DNS zone (by zone name or numeric ID)."
    items = await api.get_all(f'/zones/{zone}/rrsets', 'rrsets', allow_404=True)
    rows = []
    for r in items:
        vals = sorted(str(rec.get('value', '')) for rec in (r.get('records') or []))
        rows.append(dict(name=r.get('name', ''), type=r.get('type', ''), ttl=r.get('ttl'), records=vals,
            values=', '.join(vals), protected=bool((r.get('protection') or {}).get('change', False))))
    return ResultList(rows, cols=[('Name', 'name'), ('Type', 'type'), ('TTL', 'ttl'), ('Values', 'values'), ('Protected', 'protected')], title=f'DNS RRsets ({zone})')

async def dns_drift_check(api, zone:str, expected:dict)->ResultList:
    "Compare expected `{(name, type): [values...]}` DNS RRsets against live Hetzner Cloud DNS."
    live = {(r['name'], r['type'].upper()): sorted(r['records']) for r in await list_rrsets(api, zone)}
    rows = []
    for (name, rrtype), want in sorted(expected.items()):
        t = rrtype.upper()
        want_sorted = sorted(str(v) for v in want)
        got = live.get((name, t))
        if got is None: st = 'MISSING'
        elif got == want_sorted: st = 'MATCH'
        else: st = 'DRIFT'
        rows.append(dict(name=name, type=t, status=st, expected=', '.join(want_sorted), actual=', '.join(got or [])))
    return ResultList(rows, cols=[('Name', 'name'), ('Type', 'type'), ('Status', 'status'), ('Expected', 'expected'), ('Actual', 'actual')], title=f'DNS Drift ({zone})')

def ensure_rrset(zone:str, name:str, rrtype:str, records:list[str], *, ttl:int=3600, ops_token:str=None,
    http_client=None, dry_run:bool=False)->dict:
    "Idempotently create or update an RRset via Hetzner Cloud DNS (`api.hetzner.cloud/v1/zones`)."
    t = rrtype.upper()
    rec_objs = [dict(value=str(v)) for v in records]
    if dry_run: return dict(zone=zone, name=name, type=t, ttl=ttl, records=records, action='dry_run', dry_run=True)
    with HetznerClient(ops_token=ops_token, http_client=http_client) as hc:
        existing = hc.request('GET', f'/zones/{zone}/rrsets/{name}/{t}', allow_404=True)
        if not existing or not existing.get('rrset'):
            res = hc.request('POST', f'/zones/{zone}/rrsets', json=dict(name=name, type=t, ttl=int(ttl), records=rec_objs))
            act = (res.get('action') or {}).get('id')
            if act: hc.wait_action(act)
            return dict(zone=zone, name=name, type=t, ttl=ttl, records=records, action='created', dry_run=False)
        cur_vals = sorted(str(r.get('value', '')) for r in ((existing.get('rrset') or {}).get('records') or []))
        if cur_vals == sorted(str(v) for v in records) and (existing.get('rrset') or {}).get('ttl') == int(ttl):
            return dict(zone=zone, name=name, type=t, ttl=ttl, records=records, action='unchanged', dry_run=False)
        res = hc.request('POST', f'/zones/{zone}/rrsets/{name}/{t}/actions/set_records', json=dict(records=rec_objs))
        act = (res.get('action') or {}).get('id')
        if act: hc.wait_action(act)
        if (existing.get('rrset') or {}).get('ttl') != int(ttl):
            t_res = hc.request('POST', f'/zones/{zone}/rrsets/{name}/{t}/actions/change_ttl', json=dict(ttl=int(ttl)))
            t_act = (t_res.get('action') or {}).get('id')
            if t_act: hc.wait_action(t_act)
        return dict(zone=zone, name=name, type=t, ttl=ttl, records=records, action='updated', dry_run=False)

def ensure_wildcard(zone:str, sub:str, ipv4:str, *, ttl:int=3600, ops_token:str=None, http_client=None, dry_run:bool=False)->dict:
    "Idempotently ensure a wildcard A RRset (e.g. `*.local` -> `127.0.0.1` or `*` -> LB IPv4) on a Hetzner DNS zone."
    name = sub if sub.startswith('*') else f'*.{sub.lstrip(".")}'
    return ensure_rrset(zone, name, 'A', [ipv4], ttl=ttl, ops_token=ops_token, http_client=http_client, dry_run=dry_run)

GROUP_OPS = dict(zones=list_zones, rrsets=list_rrsets, drift=dns_drift_check)
