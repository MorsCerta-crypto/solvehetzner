"Hetzner inspection CLI (plus gated ops subcommands) built with fastcore.script."

import asyncio, json
from fastcore.script import call_parse
from .client import HetznerApi
from .models import ResultList
from .privacy import kanzlei_report

__all__ = ['main', 'run_cli', 'ALIASES']

ALIASES = dict(health='platform.health', doctor='platform.doctor', drift='platform.drift', privacy='privacy.audit',
    servers='compute.servers', networks='compute.networks', firewalls='compute.firewalls', volumes='compute.volumes',
    lbs='compute.load_balancers', zones='dns.zones', buckets='storage.buckets', logs='logs.query', errs='logs.errors',
    trace='logs.trace', costs='costs.breakdown', cost_guard='costs.cost_guard')

def _to_jsonable(obj):
    if isinstance(obj, ResultList): return [_to_jsonable(x) for x in obj]
    if isinstance(obj, dict): return {k: _to_jsonable(v) for k, v in obj.items() if k != 'raw'}
    if isinstance(obj, (list, tuple)): return [_to_jsonable(x) for x in obj]
    return obj

def _format(res, as_json:bool=False)->str:
    if as_json: return json.dumps(_to_jsonable(res), indent=2, default=str)
    if hasattr(res, '_repr_markdown_'): return res._repr_markdown_()
    return json.dumps(_to_jsonable(res), indent=2, default=str) if isinstance(res, dict) else str(res)

def _run_gated_op(op:str, *, env:str=None, zone:str=None, sub:str=None, ipv4:str=None, bucket:str=None,
    region:str='fsn1', object_lock:bool=False, retention_days:int=None, dist_dir:str='.dists',
    db_name:str='ease_core', dry_run:bool=False)->str|None:
    if op == 'ensure-wildcard':
        from .dns import ensure_wildcard
        if not (zone and sub and ipv4): raise ValueError('ensure-wildcard requires --zone, --sub, and --ipv4')
        return _format(ensure_wildcard(zone, sub, ipv4, dry_run=dry_run), as_json=True)
    if op == 'bucket-init':
        from .storage import ensure_bucket
        if not bucket: raise ValueError('bucket-init requires --bucket')
        return _format(ensure_bucket(bucket, region=region, versioning=True, object_lock=object_lock, retention_days=retention_days), as_json=True)
    if op == 'publish-wheel':
        from .ops import publish_wheel
        if not bucket: raise ValueError('publish-wheel requires --bucket')
        return _format(publish_wheel(dist_dir, bucket, region=region), as_json=True)
    if op == 'backup-worm':
        from .ops import backup_worm
        if not bucket: raise ValueError('backup-worm requires --bucket')
        return _format(backup_worm(db_name, bucket, env=env or 'prod', region=region or 'nbg1', dry_run=dry_run), as_json=True)
    if op == 'restore-drill':
        from .ops import restore_drill
        if not bucket: raise ValueError('restore-drill requires --bucket')
        return _format(restore_drill(db_name, bucket, env=env or 'prod', region=region or 'nbg1', dry_run=dry_run), as_json=True)
    return None

def _help_text(client:HetznerApi)->str:
    lines = ['Available solvehetzner read-only operations (`group.op` or short alias):', '']
    for gname, grp in client._groups.items():
        lines.append(f'[{gname}] {grp.__doc__}')
        lines.extend(f'  {gname}.{oname}' for oname in sorted(grp._ops))
    lines.append('\nAliases: ' + ', '.join(sorted(ALIASES)))
    lines.append('Gated ops: ensure-wildcard, bucket-init, publish-wheel, backup-worm, restore-drill')
    return '\n'.join(lines)

async def run_cli(op:str, env:str=None, product:str=None, as_json:bool=False, no_redact:bool=False,
    api:HetznerApi=None, zone:str=None, **ops_kw)->str:
    "Execute a solvehetzner CLI operation (read-only by default; explicit ops subcommands require ops tokens/S3 creds)."
    if (gated := _run_gated_op(op, env=env, zone=zone, **ops_kw)) is not None: return gated
    client = api or HetznerApi(env=env, product=product, redact=not no_redact)
    try:
        if op in ('list-ops', 'ops', 'help'): return _help_text(client)
        if op == 'kanzlei': return kanzlei_report(await client.privacy.audit(env=env), env=env)
        if op == 'rrsets':
            if not zone: raise ValueError('rrsets requires --zone')
            return _format(await client.dns.rrsets(zone), as_json=as_json)
        target = ALIASES.get(op, op)
        if '.' not in target:
            if target in client._groups: return client._groups[target]._repr_markdown_()
            raise ValueError(f"Unknown operation '{op}'. Run `solvehetzner list-ops`.")
        gname, oname = target.split('.', 1)
        grp = client._groups.get(gname)
        if not grp or oname not in grp._ops: raise ValueError(f"Unknown operation '{target}'.")
        return _format(await grp._ops[oname](), as_json=as_json)
    finally:
        if api is None: await client.aclose()

@call_parse
def main(
    op:str='list-ops', # Operation (`health`, `doctor`, `privacy`, `kanzlei`, `servers`, `zones`, `rrsets`, `costs`, `drift`, `list-ops`, or gated ops)
    env:str=None, # Target environment (`local`, `dev`, or `prod`)
    product:str=None, # Optional product filter (`steuer`, `immowert`, `legal`, ...)
    as_json:bool=False, # Emit JSON instead of Markdown
    no_redact:bool=False, # Disable PII redaction (secure local use only)
    zone:str=None, # DNS zone name/ID (for `rrsets`, `ensure-wildcard`)
    sub:str=None, # Wildcard subdomain prefix (for `ensure-wildcard`, e.g. `*.local`)
    ipv4:str=None, # Target IPv4 address (for `ensure-wildcard`)
    bucket:str=None, # S3 bucket name (for `bucket-init`, `publish-wheel`, `backup-worm`, `restore-drill`)
    region:str='fsn1', # Hetzner Object Storage region (`fsn1` or `nbg1`)
    object_lock:bool=False, # Enable S3 Object Lock at bucket creation time (`bucket-init`)
    retention_days:int=None, # Default COMPLIANCE retention days (`bucket-init`)
    dist_dir:str='.dists', # Wheel directory (`publish-wheel`)
    db_name:str='ease_core', # Database name (`backup-worm`, `restore-drill`)
    dry_run:bool=False, # Dry-run mutating ops without executing changes
):
    "Privacy-safe Hetzner Cloud inspection and gated ops CLI."
    print(asyncio.run(run_cli(op, env=env, product=product, as_json=as_json, no_redact=no_redact, zone=zone, sub=sub,
        ipv4=ipv4, bucket=bucket, region=region, object_lock=object_lock, retention_days=retention_days,
        dist_dir=dist_dir, db_name=db_name, dry_run=dry_run)))
