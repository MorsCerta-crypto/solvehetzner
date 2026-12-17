"Async-first, strictly read-only Hetzner Cloud REST client with pagination, retry, and PII redaction."

import asyncio, inspect, os, re, time
from urllib.parse import urlparse
import httpx
from fastcore.aio import run_sync
from fastcore.basics import store_attr
from .models import md_table
from .redact import Redactor

__all__ = ['HetznerApi', 'HetznerClient', 'HetznerAuth', 'HetznerError', 'ReadOnlyViolation', 'EndpointGroup',
    'assert_read_only', 'DE_LOCATIONS', 'ENDPOINTS', 'is_de_location', 'run_sync']

DE_LOCATIONS = frozenset({'fsn1', 'nbg1'})
ENDPOINTS = dict(cloud='https://api.hetzner.cloud/v1', s3_primary='https://fsn1.your-objectstorage.com',
    s3_backup='https://nbg1.your-objectstorage.com')

_ALLOWED_POST_RE = re.compile(r'/(?:loki/api/v1/query(?:_range)?|api/v1/query(?:_range)?)$')
_RETRY_STATUSES = frozenset({429, 502, 503, 504})

def is_de_location(loc:str, regions:frozenset=DE_LOCATIONS)->bool:
    "Return True when a Hetzner location or datacenter string (e.g. `fsn1`, `fsn1-dc14`) is in allowed German regions."
    if not loc: return False
    norm = str(loc).lower().strip()
    return norm in regions or norm.split('-', 1)[0] in regions

class ReadOnlyViolation(PermissionError):
    "Raised when a read-only solvehetzner call attempts a mutating HTTP request."

class HetznerError(RuntimeError):
    "Structured error returned by the Hetzner Cloud REST API."
    def __init__(self, status:int, message:str, url:str='', detail=None):
        super().__init__(f'Hetzner API {status} ({url}): {message}')
        store_attr()

def assert_read_only(method:str, url:str):
    "Allow only GET/HEAD or explicitly whitelisted read-only Loki/PromQL query POSTs."
    m = method.upper()
    if m in ('GET', 'HEAD'): return
    if m == 'POST' and _ALLOWED_POST_RE.search(urlparse(url).path): return
    raise ReadOnlyViolation(f'Blocked non-read-only request: {m} {url}. solvehetzner read-only client blocks mutations.')

class HetznerAuth:
    "Resolves read-only Hetzner Bearer tokens (never reads HCLOUD_OPS_TOKEN)."
    def __init__(self, token:str=None): store_attr()

    def get_token(self)->str:
        "Return configured read-only Bearer token from argument or environment."
        tok = self.token or os.environ.get('HCLOUD_READ_TOKEN') or os.environ.get('SOLVEHETZNER_TOKEN') or os.environ.get('HCLOUD_TOKEN')
        if not tok: raise HetznerError(401, 'Missing Hetzner API token (set HCLOUD_READ_TOKEN or HCLOUD_TOKEN, or pass token=).')
        return tok

    def headers(self, extra:dict=None)->dict:
        "Build Bearer authorization headers."
        h = {'Authorization': f'Bearer {self.get_token()}', 'Accept': 'application/json'}
        if extra: h.update(extra)
        return h

def _sync_wrap(fn):
    def _wrapped(*args, **kwargs):
        res = fn(*args, **kwargs)
        return run_sync(res) if inspect.isawaitable(res) else res
    _wrapped.__name__, _wrapped.__doc__, _wrapped.__signature__ = fn.__name__, fn.__doc__, inspect.signature(fn)
    return _wrapped

class EndpointGroup:
    "Discoverable ghapi-style group of related Hetzner inspection operations."
    def __init__(self, api, name:str, doc:str=''): self._api, self._name, self.__doc__, self._ops = api, name, doc, {}

    def register(self, fn, name:str=None):
        "Bind an async operation function to this group."
        op_name = name or fn.__name__
        async def _bound(*args, **kwargs): return await fn(self._api, *args, **kwargs)
        sig = inspect.signature(fn)
        _bound.__name__, _bound.__doc__ = op_name, fn.__doc__
        _bound.__signature__ = sig.replace(parameters=list(sig.parameters.values())[1:])
        target = _sync_wrap(_bound) if self._api.sync else _bound
        self._ops[op_name] = target
        setattr(self, op_name, target)
        return target

    def _op_rows(self):
        return [dict(op=f'{self._name}.{k}{inspect.signature(fn)}', doc=(fn.__doc__ or '').strip().splitlines()[0])
            for k, fn in sorted(self._ops.items())]

    def __dir__(self): return sorted(self._ops)
    def __repr__(self): return '\n'.join([f'HetznerGroup({self._name}): {self.__doc__}'] + [f"  {r['op']}: {r['doc']}" for r in self._op_rows()])
    def _repr_markdown_(self): return md_table(self._op_rows(), [('Operation', 'op'), ('Description', 'doc')], title=f'hetzner.{self._name}')

def _full_url(url_or_path:str)->str:
    if url_or_path.startswith(('http://', 'https://')): return url_or_path
    return f"{ENDPOINTS['cloud']}/{url_or_path.lstrip('/')}"

def _err_msg(resp:httpx.Response)->tuple[str, object]:
    try: err = resp.json()
    except Exception: err = resp.text[:300]
    if isinstance(err, dict):
        inner = err.get('error')
        msg = inner.get('message', str(inner)) if isinstance(inner, dict) else err.get('message', str(err))
    else: msg = str(err)
    return str(msg)[:300], err

class HetznerApi:
    "Async-first, strictly read-only Hetzner Cloud client (`sync=True` supported)."
    def __init__(self, env:str=None, product:str=None, sync:bool=False, redact:bool=True, redact_ips:bool=True,
        token:str=None, loki_url:str=None, regions=None, timeout:float=30.0, max_retries:int=2, transport=None):
        self.env, self.product, self.sync, self.redact_enabled = env, product, sync, redact
        self.timeout, self.max_retries, self._transport = timeout, max_retries, transport
        self.loki_url = loki_url or os.environ.get('HETZNER_LOKI_URL')
        self.regions = frozenset(regions) if regions else DE_LOCATIONS
        self.auth = HetznerAuth(token=token)
        self.redactor = Redactor(enabled=redact, redact_ips=redact_ips)
        self._client, self._groups = None, {}
        self._register_groups()

    def _register_groups(self):
        from . import cloud, costs, dns, privacy, storage
        groups = cloud.GROUPS + [('dns', 'Inspect Hetzner Cloud DNS zones and RRsets.', dns.GROUP_OPS),
            ('storage', 'Inspect Hetzner Object Storage buckets (fsn1/nbg1).', storage.GROUP_OPS),
            ('costs', 'Estimate Hetzner Cloud and Object Storage monthly spend.', costs.GROUP_OPS),
            ('privacy', 'DSGVO and § 203 StGB compliance audits for Hetzner.', privacy.GROUP_OPS)]
        for gname, gdoc, ops in groups:
            grp = EndpointGroup(self, gname, gdoc)
            for op_name, fn in ops.items(): grp.register(fn, op_name)
            self._groups[gname] = grp
            setattr(self, gname, grp)

    def _http(self)->httpx.AsyncClient:
        if self._client is None or self._client.is_closed: self._client = httpx.AsyncClient(timeout=self.timeout, transport=self._transport)
        return self._client

    async def aclose(self):
        "Close the underlying async HTTP client."
        if self._client and not self._client.is_closed: await self._client.aclose()

    async def __aenter__(self): return self
    async def __aexit__(self, *args): await self.aclose()

    async def request(self, method:str, url:str, params:dict=None, json:dict=None, headers:dict=None,
        redact:bool=None, allow_404:bool=False):
        "Execute a strictly read-only Hetzner REST call with retry/backoff and automatic PII redaction."
        full = _full_url(url)
        assert_read_only(method, full)
        hdrs = self.auth.headers(headers)
        for attempt in range(self.max_retries + 1):
            resp = await self._http().request(method.upper(), full, params=params or None, json=json, headers=hdrs)
            if resp.status_code in _RETRY_STATUSES and attempt < self.max_retries:
                await asyncio.sleep(0.25 * (2 ** attempt))
                continue
            break
        if allow_404 and resp.status_code == 404: return {}
        if resp.status_code >= 400:
            msg, err = _err_msg(resp)
            raise HetznerError(resp.status_code, msg, url=full, detail=err)
        data = resp.json() if resp.content else {}
        return self.redactor.scrub(data) if (self.redact_enabled if redact is None else redact) else data

    async def get(self, url:str, params:dict=None, redact:bool=None, allow_404:bool=False):
        "Perform a strictly read-only GET request."
        return await self.request('GET', url, params=params, redact=redact, allow_404=allow_404)

    async def get_all(self, url:str, items_key:str, params:dict=None, redact:bool=None, allow_404:bool=False, per_page:int=50)->list:
        "Fetch all pages of a paginated Hetzner Cloud collection endpoint."
        out, page = [], 1
        while True:
            q = dict(params or {}, page=page, per_page=per_page)
            data = await self.get(url, params=q, redact=redact, allow_404=allow_404)
            if not data: break
            items = data if isinstance(data, list) else (data.get(items_key) or [])
            out.extend(items)
            nxt = ((data.get('meta') or {}).get('pagination') or {}).get('next_page') if isinstance(data, dict) else None
            if not nxt or nxt <= page: break
            page = int(nxt)
        return out

    def __dir__(self): return sorted(list(self._groups) + ['env', 'product', 'aclose'])
    def __repr__(self): return f"HetznerApi(env={self.env!r}, product={self.product!r}, mode={'sync' if self.sync else 'async'}, read_only=True)"
    def _repr_markdown_(self):
        return md_table([dict(group=f'hetzner.{k}', description=g.__doc__, ops=len(g._ops)) for k, g in self._groups.items()],
            [('Group', 'group'), ('Description', 'description'), ('Ops', 'ops')], title='HetznerApi Groups')

class HetznerClient:
    "Explicit mutating Hetzner Cloud REST client (`api.hetzner.cloud/v1`, requires HCLOUD_OPS_TOKEN or explicit token)."
    def __init__(self, ops_token:str=None, *, timeout:float=30.0, max_retries:int=2, http_client:httpx.Client=None):
        tok = ops_token or os.environ.get('HCLOUD_OPS_TOKEN')
        if not tok: raise PermissionError('Mutating Hetzner operations require HCLOUD_OPS_TOKEN (never HCLOUD_READ_TOKEN).')
        self.token, self.timeout, self.max_retries = tok, timeout, max_retries
        self._owns_client = http_client is None
        self._http = http_client or httpx.Client(timeout=timeout)
        self.redactor = Redactor(enabled=True, redact_ips=False)

    def close(self):
        if self._owns_client and not self._http.is_closed: self._http.close()

    def __enter__(self): return self
    def __exit__(self, *args): self.close()

    def request(self, method:str, url:str, *, params:dict=None, json:dict=None, allow_404:bool=False)->dict:
        "Execute a Hetzner Cloud REST request with retry/backoff."
        full = _full_url(url)
        hdrs = {'Authorization': f'Bearer {self.token}', 'Accept': 'application/json'}
        for attempt in range(self.max_retries + 1):
            resp = self._http.request(method.upper(), full, params=params or None, json=json, headers=hdrs)
            if resp.status_code in _RETRY_STATUSES and attempt < self.max_retries:
                time.sleep(0.25 * (2 ** attempt))
                continue
            break
        if allow_404 and resp.status_code == 404: return {}
        if resp.status_code >= 400:
            msg, err = _err_msg(resp)
            raise HetznerError(resp.status_code, msg, url=full, detail=err)
        return resp.json() if resp.content else {}

    def wait_action(self, action_id:int, *, timeout:float=120.0, interval:float=1.0)->dict:
        "Poll `/v1/actions/{action_id}` until status is `success` or raise `HetznerError` on failure/timeout."
        deadline = time.monotonic() + timeout
        while True:
            action = (self.request('GET', f'/actions/{action_id}') or {}).get('action') or {}
            st = action.get('status')
            if st == 'success': return action
            if st == 'error':
                err = action.get('error') or {}
                raise HetznerError(500, err.get('message', f'Action {action_id} failed'), url=f'/actions/{action_id}', detail=action)
            if time.monotonic() >= deadline: raise TimeoutError(f'Timed out waiting for Hetzner action {action_id} (status={st})')
            time.sleep(interval)
