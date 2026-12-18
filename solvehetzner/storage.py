"Hetzner Object Storage (S3-compatible, fsn1/nbg1) helpers: bucket creation with Object Lock, WORM verification, usage, and PEP-503 wheel publish."

import hashlib, html, os, re, time
from pathlib import Path
from .models import ResultList

__all__ = ['S3_ENDPOINTS', 'normalize_pkg', 's3_client', 'ensure_bucket', 'verify_bucket_worm',
    'bucket_usage', 'publish_wheel', 'list_buckets', 'GROUP_OPS']

S3_ENDPOINTS = dict(fsn1='https://fsn1.your-objectstorage.com', nbg1='https://nbg1.your-objectstorage.com')
_SHA256_RE = re.compile(r'^[0-9a-f]{64}$')

def normalize_pkg(name:str)->str: return re.sub(r'[-_.]+', '-', name).lower()

def s3_client(region:str='fsn1', *, endpoint_url:str=None, access_key:str=None, secret_key:str=None):
    "Build a boto3 S3 client configured for Hetzner Object Storage (`fsn1` primary or `nbg1` WORM backups)."
    import boto3
    default_ep = os.environ.get('HETZNER_WORM_S3_ENDPOINT' if region == 'nbg1' else 'HETZNER_S3_ENDPOINT') or S3_ENDPOINTS.get(region, S3_ENDPOINTS['fsn1'])
    ep = endpoint_url or default_ep
    ak = access_key or os.environ.get('HETZNER_S3_ACCESS_KEY') or os.environ.get('AWS_ACCESS_KEY_ID')
    sk = secret_key or os.environ.get('HETZNER_S3_SECRET_KEY') or os.environ.get('AWS_SECRET_ACCESS_KEY')
    return boto3.client('s3', endpoint_url=ep, region_name=region, aws_access_key_id=ak, aws_secret_access_key=sk)

def _retry_no_such_bucket(fn, *, retries:int=5, delay:float=1.0, sleep_fn=time.sleep):
    for attempt in range(retries):
        try: return fn()
        except Exception as e:
            code = getattr(e, 'response', {}).get('Error', {}).get('Code', '')
            if ('NoSuchBucket' not in str(e) and code != 'NoSuchBucket') or attempt + 1 >= retries: raise
            sleep_fn(delay)

def ensure_bucket(bucket:str, *, region:str='fsn1', versioning:bool=True, object_lock:bool=False,
    retention_days:int=None, retention_mode:str='COMPLIANCE', endpoint_url:str=None, s3_client=None, sleep_fn=time.sleep)->dict:
    "Idempotently create a Hetzner S3 bucket, enforcing `ObjectLockEnabledForBucket=True` at creation time when required."
    s3 = s3_client or globals()['s3_client'](region, endpoint_url=endpoint_url)
    existing = {b['Name'] for b in (s3.list_buckets().get('Buckets') or [])}
    created = bucket not in existing
    if created:
        kw = dict(Bucket=bucket)
        if object_lock: kw['ObjectLockEnabledForBucket'] = True
        s3.create_bucket(**kw)
    if versioning or object_lock:
        _retry_no_such_bucket(lambda: s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration=dict(Status='Enabled')), sleep_fn=sleep_fn)
    if object_lock and retention_days is not None:
        if retention_days < 1: raise ValueError('retention_days must be >= 1')
        _retry_no_such_bucket(lambda: s3.put_object_lock_configuration(Bucket=bucket, ObjectLockConfiguration=dict(
            ObjectLockEnabled='Enabled', Rule=dict(DefaultRetention=dict(Mode=retention_mode, Days=int(retention_days))))), sleep_fn=sleep_fn)
    return dict(bucket=bucket, region=region, created=created, versioning=bool(versioning or object_lock),
        object_lock=bool(object_lock), retention_mode=retention_mode if object_lock and retention_days else None,
        retention_days=retention_days if object_lock else None)

def verify_bucket_worm(bucket:str, *, region:str='nbg1', endpoint_url:str=None, s3_client=None)->dict:
    "Verify Versioning and S3 Object Lock status on a Hetzner Object Storage bucket."
    s3 = s3_client or globals()['s3_client'](region, endpoint_url=endpoint_url)
    ver = ((s3.get_bucket_versioning(Bucket=bucket) if hasattr(s3, 'get_bucket_versioning') else {}) or {}).get('Status') == 'Enabled'
    lock_enabled, mode, days = False, None, None
    if hasattr(s3, 'get_object_lock_configuration'):
        try:
            cfg = (s3.get_object_lock_configuration(Bucket=bucket) or {}).get('ObjectLockConfiguration') or {}
            lock_enabled = cfg.get('ObjectLockEnabled') == 'Enabled'
            default_ret = ((cfg.get('Rule') or {}).get('DefaultRetention') or {})
            mode, days = default_ret.get('Mode'), default_ret.get('Days')
        except Exception: lock_enabled = False
    return dict(bucket=bucket, region=region, versioning=ver, object_lock=lock_enabled,
        retention_mode=mode, retention_days=days, ok=bool(ver and lock_enabled))

def _list_objects(s3, bucket:str, prefix:str)->list[dict]:
    objs, token = [], None
    while True:
        kw = dict(Bucket=bucket, Prefix=prefix)
        if token: kw['ContinuationToken'] = token
        resp = s3.list_objects_v2(**kw) or {}
        objs.extend(resp.get('Contents') or [])
        if not resp.get('IsTruncated'): return objs
        token = resp.get('NextContinuationToken')

def bucket_usage(bucket:str, *, region:str='fsn1', prefix:str='', endpoint_url:str=None, s3_client=None)->dict:
    "Compute object count and total stored bytes/GB for a Hetzner S3 bucket."
    s3 = s3_client or globals()['s3_client'](region, endpoint_url=endpoint_url)
    objs = _list_objects(s3, bucket, prefix)
    total_bytes = sum(int(obj.get('Size', 0) or 0) for obj in objs)
    return dict(bucket=bucket, region=region, prefix=prefix, objects=len(objs), bytes=total_bytes, gb=round(total_bytes / (1024 ** 3), 4))

def _head_sha256(s3, bucket:str, key:str)->str|None:
    if not hasattr(s3, 'head_object'): return None
    sha = ((s3.head_object(Bucket=bucket, Key=key) or {}).get('Metadata') or {}).get('sha256', '')
    return sha.lower() if _SHA256_RE.match(str(sha).lower()) else None

def _existing_sha256(s3, bucket:str, key:str)->str|None:
    sha = _head_sha256(s3, bucket, key)
    if sha or not hasattr(s3, 'get_object'): return sha
    body = (s3.get_object(Bucket=bucket, Key=key) or {}).get('Body')
    return hashlib.sha256(body.read()).hexdigest() if body is not None else None

def publish_wheel(dist_dir:str|Path, bucket:str, *, region:str='fsn1', endpoint_url:str=None, prefix:str='simple', s3_client=None)->dict:
    "Upload .whl files from dist_dir to Hetzner S3 and regenerate deterministic PEP-503 simple HTML indexes."
    s3 = s3_client or globals()['s3_client'](region, endpoint_url=endpoint_url)
    pref, wheels = prefix.strip('/'), sorted(Path(dist_dir).glob('*.whl'))
    if not wheels: raise FileNotFoundError(f'No .whl files found in {dist_dir}')
    pkgs, touched = {}, set()
    for obj in _list_objects(s3, bucket, f'{pref}/'):
        parts = obj['Key'].split('/')
        if len(parts) >= 3 and parts[-1].endswith('.whl'): pkgs.setdefault(parts[-2], {}).setdefault(parts[-1], None)
    pending, skipped = [], []
    for whl in wheels:
        raw = whl.read_bytes()
        sha, pkg = hashlib.sha256(raw).hexdigest(), normalize_pkg(whl.name.split('-', 1)[0])
        key = f'{pref}/{pkg}/{whl.name}'
        if whl.name in pkgs.get(pkg, {}):
            remote = _existing_sha256(s3, bucket, key)
            if remote != sha:
                raise ValueError(f'Refusing to overwrite existing wheel {key} (remote sha256={remote or "unknown"}, local={sha})')
            pkgs[pkg][whl.name] = sha
            touched.add(pkg)
            skipped.append(dict(package=pkg, filename=whl.name, key=key, sha256=sha))
        else: pending.append((pkg, whl.name, key, raw, sha))
    uploaded = []
    for pkg, fn, key, raw, sha in pending:
        s3.put_object(Bucket=bucket, Key=key, Body=raw, ContentType='application/octet-stream', Metadata={'sha256': sha})
        pkgs.setdefault(pkg, {})[fn] = sha
        touched.add(pkg)
        uploaded.append(dict(package=pkg, filename=fn, key=key, sha256=sha))
    for pkg in sorted(touched):
        files = {fn: sha or _head_sha256(s3, bucket, f'{pref}/{pkg}/{fn}') for fn, sha in pkgs[pkg].items()}
        links = '\n'.join(f'  <a href="{html.escape(fn)}{f"#sha256={sha}" if sha else ""}">{html.escape(fn)}</a><br>' for fn, sha in sorted(files.items()))
        s3.put_object(Bucket=bucket, Key=f'{pref}/{pkg}/index.html', Body=f'<!doctype html><html><body>\n{links}\n</body></html>\n'.encode(), ContentType='text/html; charset=utf-8')
    root_links = '\n'.join(f'  <a href="{html.escape(p)}/">{html.escape(p)}</a><br>' for p in sorted(pkgs))
    s3.put_object(Bucket=bucket, Key=f'{pref}/index.html', Body=f'<!doctype html><html><body>\n{root_links}\n</body></html>\n'.encode(), ContentType='text/html; charset=utf-8')
    return dict(bucket=bucket, region=region, prefix=pref, uploaded=uploaded, skipped=skipped, packages=sorted(pkgs))

async def list_buckets(api, *, region:str='fsn1', endpoint_url:str=None, s3_client=None)->ResultList:
    "List Hetzner Object Storage buckets in the configured region."
    s3 = s3_client or globals()['s3_client'](region, endpoint_url=endpoint_url)
    rows = [dict(name=b.get('Name', ''), region=region, created=str(b.get('CreationDate', '')))
        for b in (s3.list_buckets().get('Buckets') or [])]
    return ResultList(rows, cols=[('Bucket', 'name'), ('Region', 'region'), ('Created', 'created')], title=f'Hetzner S3 Buckets ({region})')

async def _verify_worm_op(api, bucket:str, region:str='nbg1', endpoint_url:str=None, s3_client=None)->dict:
    "Verify Versioning and Object Lock status on a Hetzner S3 bucket."
    return verify_bucket_worm(bucket, region=region, endpoint_url=endpoint_url, s3_client=s3_client)

async def _usage_op(api, bucket:str, region:str='fsn1', prefix:str='', endpoint_url:str=None, s3_client=None)->dict:
    "Inspect object count and total stored size of a Hetzner S3 bucket."
    return bucket_usage(bucket, region=region, prefix=prefix, endpoint_url=endpoint_url, s3_client=s3_client)

GROUP_OPS = dict(buckets=list_buckets, verify_worm=_verify_worm_op, usage=_usage_op)
