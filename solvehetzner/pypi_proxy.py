"Stdlib-only read-only AWS SigV4 S3 proxy serving a private PEP-503 PyPI index behind Caddy."

import hashlib, hmac, os, re, shutil
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urlsplit
from urllib.request import Request, urlopen

__all__ = ['resolve_pypi_path', 'sign_s3_request', 'make_handler', 'serve_pypi_proxy']

_EMPTY_SHA = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
_PKG_RE = re.compile(r'^[A-Za-z0-9._-]+$')
_FILE_RE = re.compile(r'^[A-Za-z0-9._+-]+$')
_ALLOWED_EXTS = ('.whl', '.tar.gz', '.metadata', 'index.html')

def _norm_pkg(name:str)->str: return re.sub(r'[-_.]+', '-', name).lower()
def _hmac(key:bytes, msg:str)->bytes: return hmac.new(key, msg.encode('utf-8'), hashlib.sha256).digest()

def resolve_pypi_path(raw_path:str, prefix:str='simple')->tuple[str|None, str|None]:
    "Map a PEP-503 request path to `(redirect_url, s3_key)`, rejecting path traversal and non-package paths."
    path = unquote(urlsplit(raw_path).path)
    if '..' in path or '\\' in path or '\x00' in path: return None, None
    pref = prefix.strip('/')
    if path == f'/{pref}': return f'/{pref}/', None
    if path == f'/{pref}/': return None, f'{pref}/index.html'
    if not path.startswith(f'/{pref}/'): return None, None
    rest = path[len(pref) + 2:]
    if '/' not in rest:
        if not _PKG_RE.match(rest): return None, None
        return f'/{pref}/{_norm_pkg(rest)}/', None
    parts = rest.split('/')
    if len(parts) != 2 or not _PKG_RE.match(parts[0]): return None, None
    pkg, fname = _norm_pkg(parts[0]), parts[1]
    if not fname: return None, f'{pref}/{pkg}/index.html'
    if not _FILE_RE.match(fname) or not fname.endswith(_ALLOWED_EXTS): return None, None
    return None, f'{pref}/{pkg}/{fname}'

def sign_s3_request(method:str, endpoint:str, region:str, bucket:str, key:str, access_key:str, secret_key:str,
    *, now:datetime=None)->tuple[str, dict]:
    "Sign a read-only S3 GET/HEAD request with AWS Signature Version 4 (path-style)."
    dt = now or datetime.now(timezone.utc)
    amz_date, day = dt.strftime('%Y%m%dT%H%M%SZ'), dt.strftime('%Y%m%d')
    p = urlsplit(endpoint.rstrip('/'))
    uri = f"{p.path.rstrip('/')}/{quote(bucket, safe='~-._')}/{quote(key.lstrip('/'), safe='/~-._')}"
    signed = 'host;x-amz-content-sha256;x-amz-date'
    canon = f'{method}\n{uri}\n\nhost:{p.netloc}\nx-amz-content-sha256:{_EMPTY_SHA}\nx-amz-date:{amz_date}\n\n{signed}\n{_EMPTY_SHA}'
    scope = f'{day}/{region}/s3/aws4_request'
    sts = f'AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canon.encode()).hexdigest()}'
    k = _hmac(_hmac(_hmac(_hmac(('AWS4' + secret_key).encode(), day), region), 's3'), 'aws4_request')
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    hdrs = {'Host': p.netloc, 'x-amz-date': amz_date, 'x-amz-content-sha256': _EMPTY_SHA,
        'Authorization': f'AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, Signature={sig}'}
    return f'{p.scheme}://{p.netloc}{uri}', hdrs

def _send_plain(h:BaseHTTPRequestHandler, code:int, msg:bytes, head_only:bool):
    h.send_response(code)
    h.send_header('Content-Type', 'text/plain; charset=utf-8')
    h.send_header('Content-Length', str(len(msg)))
    h.end_headers()
    if not head_only: h.wfile.write(msg)

def _proxy_s3(h:BaseHTTPRequestHandler, cfg:dict, open_url, key:str, head_only:bool):
    method = 'HEAD' if head_only else 'GET'
    url, hdrs = sign_s3_request(method, cfg['endpoint'], cfg['region'], cfg['bucket'], key, cfg['access_key'], cfg['secret_key'])
    try:
        with open_url(Request(url, headers=hdrs, method=method), timeout=30) as resp:
            h.send_response(200)
            ctype = resp.headers.get('Content-Type') or ('text/html; charset=utf-8' if key.endswith('.html') else 'application/octet-stream')
            h.send_header('Content-Type', ctype)
            for k in ('Content-Length', 'ETag', 'Last-Modified'):
                if resp.headers.get(k): h.send_header(k, resp.headers[k])
            h.end_headers()
            if not head_only: shutil.copyfileobj(resp, h.wfile, 65536)
    except HTTPError as e: _send_plain(h, 404 if e.code in (403, 404) else 502, b'not found\n' if e.code in (403, 404) else b'upstream error\n', head_only)
    except (URLError, OSError): _send_plain(h, 502, b'upstream error\n', head_only)

def make_handler(cfg:dict, *, opener=None):
    "Build a read-only HTTP handler streaming signed PEP-503 objects from a private S3 bucket."
    open_url = opener or urlopen
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *args): pass
        def _handle(self, head_only:bool=False):
            if urlsplit(self.path).path == '/health': return _send_plain(self, 200, b'ok\n', head_only)
            redir, key = resolve_pypi_path(self.path, cfg['prefix'])
            if redir:
                self.send_response(301)
                self.send_header('Location', redir)
                self.send_header('Content-Length', '0')
                self.end_headers()
                return
            if not key: return _send_plain(self, 404, b'not found\n', head_only)
            _proxy_s3(self, cfg, open_url, key, head_only)
        def do_GET(self): self._handle(False)
        def do_HEAD(self): self._handle(True)
    return _Handler

def serve_pypi_proxy(host:str=None, port:int=None):
    "Run the read-only PEP-503 S3 proxy from environment configuration."
    ak = os.environ.get('HETZNER_S3_ACCESS_KEY') or os.environ.get('AWS_ACCESS_KEY_ID', '')
    sk = os.environ.get('HETZNER_S3_SECRET_KEY') or os.environ.get('AWS_SECRET_ACCESS_KEY', '')
    if not (ak and sk): raise ValueError('HETZNER_S3_ACCESS_KEY and HETZNER_S3_SECRET_KEY are required.')
    cfg = dict(bucket=os.environ.get('PYPI_S3_BUCKET', 'ease-pypi'), region=os.environ.get('PYPI_S3_REGION', 'fsn1'),
        endpoint=os.environ.get('PYPI_S3_ENDPOINT', 'https://fsn1.your-objectstorage.com'),
        prefix=os.environ.get('PYPI_S3_PREFIX', 'simple'), access_key=ak, secret_key=sk)
    bind = (host or os.environ.get('HOST', '0.0.0.0'), int(port or os.environ.get('PORT', '8080')))
    srv = ThreadingHTTPServer(bind, make_handler(cfg))
    try: srv.serve_forever()
    finally: srv.server_close()

if __name__ == '__main__': serve_pypi_proxy()
