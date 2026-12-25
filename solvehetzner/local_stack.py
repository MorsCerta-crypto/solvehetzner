"Local Compose-Run lifecycle helpers: local CA certs, PEP-503 wheelhouse server, DB/Zitadel/Core bootstrap, and backup drills."

import base64, hashlib, hmac, html, ipaddress, json, os, re, secrets, shutil, struct, subprocess, threading, time
from datetime import datetime, timedelta, timezone
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import yaml
from fastcore.script import call_parse
from .ops import (_DEV_MAILPIT_CA_PATH, _env_host, backup_worm, discover_products, normalize_pkg, render_stack, restore_drill_local)

__all__ = ['totp_code', 'ensure_local_certs', 'build_wheelhouse_index', 'serve_wheelhouse', 'render_init_db_sql',
    'ensure_local_buckets', 'prepare_local_stack', 'prepare_remote_bootstrap', 'up_local_stack', 'run_local_backup_drill', 'main']

_GREENMAIL_P12_PW = b'local-greenmail-keystore'
_DEFAULT_ROLES = ('owner', 'reviewer', 'foreign_owner', 'customer')
_ROLE_EMAILS = dict(owner='owner', reviewer='reviewer', foreign_owner='foreign', customer='customer')

def totp_code(secret_b32:str, now:float=None, step:int=30, digits:int=6)->str:
    "Compute a standard RFC-6238 SHA-1 TOTP code from a Base32 secret."
    clean = re.sub(r'\s+', '', secret_b32).upper()
    key = base64.b32decode(clean + '=' * (-len(clean) % 8))
    counter = int((time.time() if now is None else now) // step)
    digest = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = (struct.unpack('>I', digest[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return f'{code:0{digits}d}'

def _system_ca_bytes()->bytes:
    try:
        import certifi
        return Path(certifi.where()).read_bytes()
    except Exception:
        for p in ('/etc/ssl/certs/ca-certificates.crt', '/etc/ssl/cert.pem'):
            if Path(p).is_file(): return Path(p).read_bytes()
        return b''

def ensure_local_certs(certs_dir:str|Path, hosts:list[str]=(), *, domain:str='ease-ai.de', force:bool=False)->dict:
    "Idempotently create local Root CA, SAN leaf cert, combined CA bundle, and GreenMail PKCS#12 keystore."
    cdir = Path(certs_dir)
    cdir.mkdir(parents=True, exist_ok=True)
    paths = {k: cdir / fn for k, fn in dict(root_crt='root.crt', root_key='root.key', leaf_pem='leaf.pem',
        leaf_key='leaf.key', ca_bundle='ca-bundle.crt', greenmail_p12='greenmail.p12').items()}
    if not force and all(p.is_file() for p in paths.values()): return paths
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, pkcs12
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f'EASE Local Root CA ({domain})')])
    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca_aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key())
    ku = x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
        key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False)
    ca_b = x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
    ca_b = ca_b.serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=3650))
    ca_b = ca_b.add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).add_extension(ku, critical=True)
    ca_cert = ca_b.add_extension(ca_ski, critical=False).add_extension(ca_aki, critical=False).sign(ca_key, hashes.SHA256())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_ku = x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
        key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False)
    dns_names = sorted({f'*.local.{domain}', f'local.{domain}', 'localhost', 'caddy', 'mailpit', 'greenmail', 's3', 'zitadel', *hosts})
    sans = [x509.DNSName(h) for h in dns_names] + [x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f'*.local.{domain}')])
    lb = x509.CertificateBuilder().subject_name(leaf_name).issuer_name(ca_name).public_key(leaf_key.public_key())
    lb = lb.serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=825))
    lb = lb.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True).add_extension(leaf_ku, critical=True)
    lb = lb.add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False).add_extension(ca_aki, critical=False)
    lb = lb.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    leaf_cert = lb.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False).sign(ca_key, hashes.SHA256())
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    leaf_pem = leaf_cert.public_bytes(serialization.Encoding.PEM)
    ca_key_pem = ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    leaf_key_pem = leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    paths['root_crt'].write_bytes(ca_pem)
    paths['root_key'].write_bytes(ca_key_pem)
    paths['root_key'].chmod(0o600)
    paths['leaf_pem'].write_bytes(leaf_pem + ca_pem)
    paths['leaf_key'].write_bytes(leaf_key_pem)
    paths['leaf_key'].chmod(0o600)
    sys_ca = _system_ca_bytes()
    paths['ca_bundle'].write_bytes((sys_ca.rstrip(b'\n') + b'\n' if sys_ca else b'') + ca_pem)
    p12 = pkcs12.serialize_key_and_certificates(b'greenmail', leaf_key, leaf_cert, [ca_cert], BestAvailableEncryption(_GREENMAIL_P12_PW))
    paths['greenmail_p12'].write_bytes(p12)
    paths['greenmail_p12'].chmod(0o600)
    return paths

def build_wheelhouse_index(dist_dir:str|Path)->dict:
    "Generate a PEP-503 simple HTML index under <dist_dir>/simple/ pointing at local .whl and .tar.gz distributions."
    root = Path(dist_dir)
    simple = root / 'simple'
    simple.mkdir(parents=True, exist_ok=True)
    pkgs = {}
    for dist in sorted([*root.glob('*.whl'), *root.glob('*.tar.gz')]):
        sha = hashlib.sha256(dist.read_bytes()).hexdigest()
        pkg = normalize_pkg(re.split(r'-\d', dist.name, maxsplit=1)[0])
        pkgs.setdefault(pkg, []).append((dist.name, sha))
    for pkg, files in sorted(pkgs.items()):
        pdir = simple / pkg
        pdir.mkdir(parents=True, exist_ok=True)
        links = '\n'.join(f'  <a href="../../{html.escape(fn)}#sha256={sha}">{html.escape(fn)}</a><br>' for fn, sha in files)
        (pdir / 'index.html').write_text(f'<!doctype html><html><body>\n{links}\n</body></html>\n')
    root_links = '\n'.join(f'  <a href="{html.escape(p)}/">{html.escape(p)}</a><br>' for p in sorted(pkgs))
    (simple / 'index.html').write_text(f'<!doctype html><html><body>\n{root_links}\n</body></html>\n')
    return dict(dist_dir=str(root), simple_dir=str(simple), packages=sorted(pkgs))

def serve_wheelhouse(dist_dir:str|Path, host:str='127.0.0.1', port:int=18088):
    "Build PEP-503 index and serve <dist_dir> over HTTP for local Docker builds."
    info = build_wheelhouse_index(dist_dir)
    handler = partial(SimpleHTTPRequestHandler, directory=str(Path(dist_dir).resolve()))
    srv = ThreadingHTTPServer((host, port), handler)
    print(f"Serving {len(info['packages'])} local wheel packages at http://{host}:{port}/simple/", flush=True)
    try: srv.serve_forever()
    finally: srv.server_close()

def _sql_ident(name:str)->str:
    if not re.match(r'^[a-zA-Z_][a-zA-Z0-9_]*$', name): raise ValueError(f'Unsafe SQL identifier: {name}')
    return f'"{name}"'

def _sql_lit(val:str)->str: return "'" + str(val).replace("'", "''") + "'"

def _product_db_name(pid:str)->str: return 'ease_core' if pid == 'core' else f"ease_{pid.replace('-', '_')}"

def _product_roles(p:dict)->dict:
    pid, db = p['id'], p.get('database') or {}
    base = 'core' if pid == 'core' else pid.replace('-', '_')
    return {k: db.get(k) or f'{base}_{default}' for k, default in dict(migration_role='migrate', runtime_role='runtime').items()} | {
        k: db[k] for k in ('worker_role', 'privacy_role') if db.get(k)}

def render_init_db_sql(products:list[dict], creds:dict)->str:
    "Render idempotent psql bootstrap SQL creating roles, databases, schema grants, and extensions from product manifests."
    role_pws = creds['role_passwords']
    lines = ['-- Auto-generated by solvehetzner.local_stack']
    all_roles = {'zitadel', 'ease_llm_relay', 'legal_graph', 'legal_graph_reader', 'legal_graph_importer'}
    dbs = [('zitadel', 'zitadel', [], []), ('ease_llm_relay', 'ease_llm_relay', [], [])]
    seen_dbs = {'zitadel', 'ease_llm_relay'}
    for p in products:
        db_name, roles = _product_db_name(p['id']), _product_roles(p)
        all_roles.update(roles.values())
        if db_name not in seen_dbs:
            seen_dbs.add(db_name)
            exts = list((p.get('database') or {}).get('extensions') or [])
            extra_roles = [r for k, r in roles.items() if k != 'migration_role']
            dbs.append((db_name, roles['migration_role'], extra_roles, exts))
    if any(p.get('uses_legal_graph') for p in products): dbs.append(('legal_graph', 'legal_graph', [], ['pg_trgm']))
    for role in sorted(all_roles):
        pw = role_pws.get(role) or creds['postgres_password']
        lines.append(f"DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = {_sql_lit(role)}) THEN CREATE ROLE {_sql_ident(role)} LOGIN PASSWORD {_sql_lit(pw)} NOSUPERUSER NOBYPASSRLS; END IF; END $$;")
    for db_name, owner, extra_roles, exts in dbs:
        lines.append(f"SELECT 'CREATE DATABASE {_sql_ident(db_name)} OWNER {_sql_ident(owner)}' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = {_sql_lit(db_name)})\\gexec")
    for db_name, owner, extra_roles, exts in dbs:
        lines.append(f'\\connect {db_name}')
        lines.append(f'ALTER SCHEMA public OWNER TO {_sql_ident(owner)};')
        for ext in exts: lines.append(f'CREATE EXTENSION IF NOT EXISTS {_sql_ident(ext)};')
        for role in sorted(set(extra_roles)):
            lines.append(f'GRANT USAGE ON SCHEMA public TO {_sql_ident(role)};')
            lines.append(f'ALTER DEFAULT PRIVILEGES FOR ROLE {_sql_ident(owner)} IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {_sql_ident(role)};')
            lines.append(f'ALTER DEFAULT PRIVILEGES FOR ROLE {_sql_ident(owner)} IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO {_sql_ident(role)};')
        if db_name == 'ease_docs':
            for grp in ('ease_system', 'ease_runtime', 'ease_worker'):
                lines.append(f"DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{grp}') THEN CREATE ROLE {grp} NOLOGIN NOSUPERUSER NOBYPASSRLS; END IF; END $$;")
            lines.extend(['GRANT ease_runtime TO ease_worker;', f'GRANT ease_system TO {_sql_ident(owner)};',
                'GRANT ease_runtime TO docs_runtime;', 'GRANT ease_worker TO docs_worker;',
                'CREATE SCHEMA IF NOT EXISTS ease;', 'GRANT USAGE, CREATE ON SCHEMA public TO ease_system WITH GRANT OPTION;',
                'GRANT USAGE, CREATE ON SCHEMA ease TO ease_system WITH GRANT OPTION;', 'GRANT USAGE ON SCHEMA ease TO ease_runtime;'])
    return '\n'.join(lines) + '\n'

def ensure_local_buckets(bucket_names:list[str], *, endpoint_url:str, access_key:str, secret_key:str,
    worm_bucket:str=None, region:str='fsn1', s3_client=None)->list[str]:
    "Idempotently create local S3 buckets with Versioning enabled and optional Object Lock on worm_bucket."
    if s3_client is None:
        import boto3
        s3 = boto3.client('s3', endpoint_url=endpoint_url, region_name=region, aws_access_key_id=access_key, aws_secret_access_key=secret_key)
    else: s3 = s3_client
    existing = {b['Name'] for b in (s3.list_buckets().get('Buckets') or [])}
    created = []
    for name in sorted(set(bucket_names)):
        if name not in existing:
            s3.create_bucket(Bucket=name)
            created.append(name)
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration=dict(Status='Enabled'))
    if worm_bucket:
        if worm_bucket not in existing:
            s3.create_bucket(Bucket=worm_bucket, ObjectLockEnabledForBucket=True)
            created.append(worm_bucket)
        s3.put_bucket_versioning(Bucket=worm_bucket, VersioningConfiguration=dict(Status='Enabled'))
    return created

_LLM_MOCK_SCRIPT = r"""import json, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def _send(self, code, payload):
        raw = json.dumps(payload).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
    def do_GET(self):
        if self.path.startswith('/health'): return self._send(200, {'status': 'ok'})
        if self.path.endswith('/models'): return self._send(200, {'object': 'list', 'data': [{'id': 'local-mock', 'object': 'model'}]})
        self._send(404, {'error': 'not_found'})
    def do_POST(self):
        n = int(self.headers.get('Content-Length', '0'))
        body = json.loads(self.rfile.read(n) or b'{}') if self.headers.get('Content-Type', '').startswith('application/json') else {}
        if self.path.endswith('/embeddings'):
            inp = body.get('input', [''])
            items = [inp] if isinstance(inp, str) else list(inp)
            return self._send(200, {'object': 'list', 'model': body.get('model', 'local-mock'),
                'data': [{'object': 'embedding', 'index': i, 'embedding': [0.01] * 16} for i in range(len(items))],
                'usage': {'prompt_tokens': 4, 'total_tokens': 4}})
        if self.path.endswith('/audio/transcriptions'):
            return self._send(200, {'text': 'Lokale Test-Transkription.'})
        rf = (body.get('response_format') or {}).get('type', '')
        content = json.dumps({'ok': True, 'summary': 'Deterministische lokale LLM-Antwort.'}) if 'json' in rf else 'Deterministische lokale LLM-Antwort.'
        self._send(200, {'id': 'chatcmpl-local-mock', 'object': 'chat.completion', 'created': int(time.time()),
            'model': body.get('model', 'local-mock'),
            'choices': [{'index': 0, 'message': {'role': 'assistant', 'content': content}, 'finish_reason': 'stop'}],
            'usage': {'prompt_tokens': 10, 'completion_tokens': 8, 'total_tokens': 18}})

if __name__ == '__main__':
    ThreadingHTTPServer(('0.0.0.0', 8090), Handler).serve_forever()
"""

_BOOTSTRAP_ZITADEL_SCRIPT = r"""import base64, hashlib, hmac, json, os, re, struct, time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

BASE = os.environ.get('ZITADEL_INTERNAL_URL', 'http://zitadel:8080').rstrip('/')
HOST = os.environ['ZITADEL_EXTERNAL_HOST']
PAT_FILE = Path(os.environ.get('ZITADEL_PAT_FILE', '/zitadel-init/admin.pat'))
LOGIN_PAT_FILE = Path(os.environ.get('ZITADEL_LOGIN_PAT_FILE', str(PAT_FILE.with_name('login-client.pat'))))
ENV_DIR = Path('/state/env')
CFG_PATH = Path('/state/live-config.json')

def totp(secret):
    clean = re.sub(r'\s+', '', secret).upper()
    key = base64.b32decode(clean + '=' * (-len(clean) % 8))
    dig = hmac.new(key, struct.pack('>Q', int(time.time() // 30)), hashlib.sha1).digest()
    off = dig[-1] & 0x0F
    return f'{(struct.unpack(">I", dig[off:off + 4])[0] & 0x7FFFFFFF) % 1000000:06d}'

def api(pat, method, path, body=None):
    hdrs = {'Authorization': f'Bearer {pat}', 'Host': HOST, 'Accept': 'application/json'}
    data = None
    if body is not None:
        hdrs['Content-Type'] = 'application/json'
        data = json.dumps(body).encode('utf-8')
    req = Request(f'{BASE}{path}', data=data, headers=hdrs, method=method)
    try:
        with urlopen(req, timeout=15) as r: return json.loads(r.read() or b'{}')
    except HTTPError as e:
        txt = e.read().decode('utf-8', 'replace')
        raise RuntimeError(f'Zitadel {method} {path} -> {e.code}: {txt}') from e

def upsert_env(path, updates):
    lines = path.read_text().splitlines() if path.is_file() else []
    seen, out = set(), []
    for ln in lines:
        if '=' in ln and not ln.lstrip().startswith('#'):
            k = ln.split('=', 1)[0]
            if k in updates:
                out.append(f'{k}={updates[k]}')
                seen.add(k)
                continue
        out.append(ln)
    for k, v in updates.items():
        if k not in seen: out.append(f'{k}={v}')
    path.write_text('\n'.join(out) + '\n')

def wait_pat():
    for _ in range(90):
        if PAT_FILE.is_file() and PAT_FILE.read_text().strip(): return PAT_FILE.read_text().strip()
        time.sleep(1)
    raise RuntimeError(f'Timed out waiting for Zitadel PAT at {PAT_FILE}')

def ensure_login_client_pat(pat):
    if LOGIN_PAT_FILE.is_file() and LOGIN_PAT_FILE.read_text().strip(): return
    found = api(pat, 'POST', '/v2/users', {'queries': [{'userNameQuery': {'userName': 'login-client', 'method': 'TEXT_QUERY_METHOD_EQUALS'}}]}).get('result') or []
    uid = found[0]['userId'] if found else api(pat, 'POST', '/management/v1/users/machine',
        {'userName': 'login-client', 'name': 'EASE Login Client', 'accessTokenType': 'ACCESS_TOKEN_TYPE_BEARER'})['userId']
    try: api(pat, 'POST', '/admin/v1/members', {'userId': uid, 'roles': ['IAM_LOGIN_CLIENT']})
    except RuntimeError as exc:
        if '-> 409:' not in str(exc): raise
    tok = api(pat, 'POST', f'/management/v1/users/{uid}/pats', {'expirationDate': '2035-01-01T00:00:00Z'})['token']
    LOGIN_PAT_FILE.write_text(tok + '\n')

def ensure_smtp(pat):
    host, user, pw = os.environ.get('ZITADEL_SMTP_HOST', ''), os.environ.get('ZITADEL_SMTP_USER', ''), os.environ.get('ZITADEL_SMTP_PASSWORD', '')
    dom = HOST.removeprefix('auth.')
    sender = os.environ.get('ZITADEL_SMTP_SENDER') or (f'noreply@{dom}' if dom.startswith(('local.', 'dev.')) else f'noreply@mail.{dom}')
    tls = os.environ.get('ZITADEL_SMTP_TLS', 'true').lower() != 'false'
    mp_env = ENV_DIR / 'mailpit.env'
    if not host and mp_env.is_file():
        for ln in mp_env.read_text().splitlines():
            if ln.startswith('MP_SMTP_AUTH=') and ':' in ln:
                user, pw = ln.split('=', 1)[1].split(':', 1)
                host = 'mailpit:1025'
                break
    if not host: return
    cfgs = api(pat, 'POST', '/admin/v1/smtp/_search', {}).get('result') or []
    match = next((c for c in cfgs if c.get('host') == host), None)
    sid = match['id'] if match else api(pat, 'POST', '/admin/v1/smtp', {
        'senderAddress': sender, 'senderName': os.environ.get('ZITADEL_SMTP_SENDER_NAME', 'EASE-AI'),
        'tls': tls, 'host': host, 'user': user, 'password': pw, 'description': 'EASE Bootstrap SMTP'})['id']
    if not match or match.get('state') != 'SMTP_CONFIG_ACTIVE': api(pat, 'POST', f'/admin/v1/smtp/{sid}/_activate', {})

def main():
    pat = wait_pat()
    ensure_login_client_pat(pat)
    ensure_smtp(pat)
    cfg = json.loads(CFG_PATH.read_text())
    projs = api(pat, 'POST', '/management/v1/projects/_search', {'queries': [{'nameQuery': {'name': 'ease', 'method': 'TEXT_QUERY_METHOD_EQUALS'}}]}).get('result') or []
    proj_id = projs[0]['id'] if projs else api(pat, 'POST', '/management/v1/projects', {'name': 'ease', 'projectRoleAssertion': True})['id']

    apps = {a['name']: a for a in (api(pat, 'POST', f'/management/v1/projects/{proj_id}/apps/_search', {}).get('result') or [])}
    for pid, meta in sorted((cfg.get('products') or {}).items()):
        app_url = meta['app_url'].rstrip('/')
        if pid in apps:
            cid, csec = apps[pid].get('oidcConfig', {}).get('clientId', ''), None
        else:
            res = api(pat, 'POST', f'/management/v1/projects/{proj_id}/apps/oidc', {
                'name': pid, 'redirectUris': [f'{app_url}/auth/callback'], 'postLogoutRedirectUris': [f'{app_url}/'],
                'responseTypes': ['OIDC_RESPONSE_TYPE_CODE'], 'grantTypes': ['OIDC_GRANT_TYPE_AUTHORIZATION_CODE'],
                'appType': 'OIDC_APP_TYPE_WEB', 'authMethodType': 'OIDC_AUTH_METHOD_TYPE_BASIC',
                'accessTokenType': 'OIDC_TOKEN_TYPE_JWT', 'idTokenRoleAssertion': True, 'idTokenUserinfoAssertion': True})
            cid, csec = res['clientId'], res.get('clientSecret', '')
        env_p, upd = ENV_DIR / f'{pid}.env', {}
        if pid == 'core':
            upd['EASE_OIDC_CLIENT_ID'] = cid
            if csec: upd['EASE_OIDC_CLIENT_SECRET'] = csec
        elif pid == 'website':
            upd['WEBSITE_OIDC_CLIENT_ID'] = cid
            if csec: upd['WEBSITE_OIDC_CLIENT_SECRET'] = csec
        else:
            upd['OIDC_CLIENT_ID'] = cid
            if csec: upd['OIDC_CLIENT_SECRET'] = csec
        upsert_env(env_p, upd)
        meta['oidc_client_id'] = cid

    for role, info in (cfg.get('roles') or {}).items():
        email = info['email']
        found = api(pat, 'POST', '/v2/users', {'queries': [{'emailQuery': {'emailAddress': email, 'method': 'TEXT_QUERY_METHOD_EQUALS'}}]}).get('result') or []
        if found: uid = found[0]['userId']
        else:
            created = api(pat, 'POST', '/v2/users/human', {
                'username': email, 'profile': {'givenName': role.replace('_', ' ').title(), 'familyName': 'Local'},
                'email': {'email': email, 'isVerified': True},
                'password': {'password': info['password'], 'changeRequired': False}})
            uid = created['userId']
        info['user_id'] = uid
        if role in ('owner', 'foreign_owner') and not info.get('totp_secret'):
            try: reg = api(pat, 'POST', f'/v2/users/{uid}/totp', {})
            except RuntimeError as exc:
                if '-> 409:' not in str(exc): raise
                reg = {}
            sec = reg.get('secret', '')
            if sec:
                api(pat, 'POST', f'/v2/users/{uid}/totp/verify', {'code': totp(sec)})
                info['totp_secret'] = sec

    upsert_env(ENV_DIR / 'core.env', {'EASE_ZITADEL_MANAGEMENT_TOKEN': pat})
    upsert_env(ENV_DIR / 'core-worker.env', {'EASE_ZITADEL_MANAGEMENT_TOKEN': pat})
    CFG_PATH.write_text(json.dumps(cfg, indent=2) + '\n')

if __name__ == '__main__': main()
"""

_BOOTSTRAP_CORE_SCRIPT = r"""import asyncio, hashlib, json, os
from datetime import timedelta
from pathlib import Path
from urllib.request import Request, urlopen
from uuid import uuid4
import yaml
from ease_core.store import Store, utcnow
from ease_sdk.manifest import ProductManifest

CFG_PATH = Path('/state/live-config.json')
CREDS_PATH = Path('/state/credentials.json')
MANIFEST_DIR = Path('/manifests')

async def register_services(store, cfg, creds, registered):
    tokens = creds.get('service_tokens') or {}
    for mf in sorted(MANIFEST_DIR.glob('*.yaml')):
        raw = yaml.safe_load(mf.read_text()) or {}
        pid = raw.get('id')
        if not pid or pid == 'core' or pid not in registered or pid not in (cfg.get('products') or {}): continue
        cid = ((cfg.get('products') or {}).get(pid) or {}).get('oidc_client_id', '')
        if tokens.get(pid):
            await store.register_service(f'local-{pid}-web', pid, tokens[pid], cid, ['identity', 'access', 'usage', 'email'])
        for w in raw.get('workers') or []:
            wid = w.get('id')
            tok = tokens.get(f'{pid}-{wid}')
            if not (wid and tok): continue
            if 'privacy' in wid: scopes = ['privacy:execute', 'privacy:journal']
            else:
                scopes = ['jobs', 'email:external', f'health:report:{wid}']
                if 'EASE_PRIVACY_SERVICE_TOKEN' in (w.get('secret_names') or []):
                    scopes += ['privacy:execute', 'privacy:journal']
            await store.register_service(f'local-{pid}-{wid}', pid, tok, cid, scopes)
        for target_pid, extra_k, scopes in (('webagent', 'webagent-reconcile', ['usage', 'jobs']),
            ('visual-editing', 'visual-editing-email', ['email', 'email:external']),
            ('visual-editing', 'visual-editing-reconcile', ['usage', 'jobs'])):
            if pid == target_pid and tokens.get(extra_k):
                await store.register_service(f'local-{extra_k}', pid, tokens[extra_k], cid, scopes)

async def seed_billing_catalog(store, registered):
    base = os.environ.get('EASE_PADDLE_API_BASE_URL', '').rstrip('/')
    if not base: return
    from ease_core.platform_billing import BillingStore
    from ease_sdk.schemas import billing_configuration, pilot_configuration
    bstore, prices = BillingStore(store), []
    def _mk_price(key, spec, interval=None):
        pid = 'pri_' + hashlib.sha256(key.encode()).hexdigest()[:24]
        cycle = None if interval is None else dict(interval='month' if interval == 'monthly' else 'year', frequency=1)
        trial = dict(interval='day', frequency=spec['trial_days']) if spec.get('trial_days') else None
        p = dict(id=pid, status='active', unit_price=dict(amount=str(spec['amount_minor']), currency_code=spec['currency']),
            billing_cycle=cycle, tax_mode=spec.get('tax_mode', 'external'), trial_period=trial,
            unit_price_overrides=[], quantity=dict(minimum=1, maximum=1))
        prices.append(p)
        return p
    for pid in sorted(registered):
        if pid == 'core': continue
        prod = await store.product(pid)
        manifest = (prod or {}).get('manifest') or {}
        cfg = billing_configuration(manifest)
        if cfg:
            for plan in manifest.get('plans') or []:
                pl_id = plan['id']
                if pl_id not in cfg['plans']: continue
                for interval, spec in (plan.get('prices') or {}).items():
                    await bstore.publish_offer(pid, pl_id, interval, _mk_price(f'{pid}:{pl_id}:{interval}', spec, interval))
        pilot = pilot_configuration(manifest)
        if pilot: await bstore.publish_offer(pid, 'pilot', 'once', _mk_price(f'{pid}:pilot:once', pilot['price']))
    for pack_id, credits, amount_minor in (('local-pack-100', '100', 1000), ('local-pack-500', '500', 4500)):
        spec = dict(amount_minor=amount_minor, currency='EUR', tax_mode='external')
        await bstore.publish_pack(pack_id, credits, _mk_price(f'pack:{pack_id}', spec))
    if prices:
        req = Request(f'{base}/__control/prices', data=json.dumps(dict(prices=prices)).encode('utf-8'),
            headers={'Content-Type': 'application/json'}, method='POST')
        with urlopen(req, timeout=10) as r: r.read()

async def seed_core(cfg, creds):
    issuer = cfg['auth_url']
    async with Store(os.environ['EASE_DATABASE_URL']) as store:
        registered = set()
        for mf in sorted(MANIFEST_DIR.glob('*.yaml')):
            try:
                raw = yaml.safe_load(mf.read_text()) or {}
                if raw.get('id') not in ('core', 'website'):
                    raw.setdefault('lifecycle', {})['purchasable'] = True
                    raw.pop('availability', None)
                m = ProductManifest.from_dict(raw)
            except Exception as e:
                print(f'Skipping incompatible manifest {mf.name}: {e}', flush=True)
                continue
            await store.register_product(m)
            await store.set_ready(m.id, True)
            registered.add(m.id)
        await register_services(store, cfg, creds, registered)
        await seed_billing_catalog(store, registered)
        for role, info in (cfg.get('roles') or {}).items():
            sub = info.get('user_id') or f'local-{role}'
            user = await store.identity(issuer, sub, info['email'])
            orgs = await store.organisations(user['id'])
            if orgs: info['organisation_id'] = str(orgs[0]['id'])
            if role in ('owner', 'foreign_owner') and orgs:
                org_id = orgs[0]['id']
                for pid in cfg.get('products', {}):
                    if pid == 'core' or pid not in registered: continue
                    prod = await store.product(pid)
                    plans = (prod or {}).get('manifest', {}).get('plans') or []
                    plan = next((pl for pl in plans if pl.get('modules')), plans[0] if plans else None)
                    async with store.transaction() as conn:
                        if plan:
                            price_id = f"pri_local_{pid}_{plan['id']}"
                            await conn.execute('INSERT INTO core_prices(price_id,product_id,plan_id,interval,limits,modules) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(price_id) DO UPDATE SET limits=EXCLUDED.limits, modules=EXCLUDED.modules',
                                price_id, pid, plan['id'], 'monthly', plan.get('limits') or {}, plan.get('modules') or [])
                            booking = await conn.fetchrow('SELECT id FROM core_bookings WHERE organisation_id=$1 AND product_id=$2 ORDER BY created_at LIMIT 1', org_id, pid)
                            bid = booking['id'] if booking else uuid4()
                            if not booking:
                                await conn.execute('INSERT INTO core_bookings(id,organisation_id,user_id,product_id,price_id,customer_id,state) VALUES($1,$2,$3,$4,$5,$6,$7)',
                                    bid, org_id, user['id'], pid, price_id, f'ctm_local_{role}_{pid}', 'complete')
                            await conn.execute('INSERT INTO core_subscriptions(subscription_id,booking_id,organisation_id,product_id,customer_id,price_id,status,period_end,past_due_since,occurred_at,limits,modules) SELECT $1,$2,$3,$4,$5,$6,$7,$8,NULL,now(),limits,modules FROM core_prices WHERE price_id=$9 ON CONFLICT(subscription_id) DO UPDATE SET period_end=EXCLUDED.period_end, limits=EXCLUDED.limits, modules=EXCLUDED.modules',
                                f'sub_local_{role}_{pid}', bid, org_id, pid, f'ctm_local_{role}_{pid}', price_id, 'active', utcnow() + timedelta(days=30), price_id)
                        await store.claim_product(conn, org_id, user['id'], pid, 'owner', 'active')

def main():
    cfg = json.loads(CFG_PATH.read_text())
    creds = json.loads(CREDS_PATH.read_text()) if CREDS_PATH.is_file() else {}
    asyncio.run(seed_core(cfg, creds))
    cfg['bootstrapped'] = True
    CFG_PATH.write_text(json.dumps(cfg, indent=2) + '\n')

if __name__ == '__main__': main()
"""

_LOCAL_COMPLIANCE_SCRIPT = r"""from ease_sdk.legal import Company, ComplianceConfig

CONFIG = ComplianceConfig(
    company=Company(name='EASE Local Test GmbH', address='Teststrasse 1, 10115 Berlin', email='legal@local.ease-ai.de'),
    legal_content={
        '/impressum': 'EASE Local Test GmbH — Lokales Impressum',
        '/datenschutz': 'EASE Local Test GmbH — Lokale Datenschutzerklaerung',
        '/agb': 'EASE Local Test GmbH — Lokale AGB',
        '/avv': 'EASE Local Test GmbH — Lokaler AVV',
    },
    uses_ai=False,
)
"""

def _ed25519_public_hex(priv_hex:str)->str:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex)).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

def _load_or_create_creds(path:Path, products:list[dict])->dict:
    creds = json.loads(path.read_text()) if path.is_file() else {}
    def _ensure(k:str, gen): creds.setdefault(k, gen())
    _ensure('postgres_password', lambda: secrets.token_hex(16))
    _ensure('s3_access_key', lambda: 'ease-local-access')
    _ensure('s3_secret_key', lambda: secrets.token_hex(20))
    _ensure('zitadel_masterkey', lambda: secrets.token_hex(16))
    _ensure('backup_key', lambda: base64.urlsafe_b64encode(os.urandom(32)).decode('ascii'))
    _ensure('session_key', lambda: base64.urlsafe_b64encode(os.urandom(32)).decode('ascii'))
    if not re.fullmatch(r'[0-9a-f]{64}', str(creds.get('access_signing_key', ''))): creds['access_signing_key'] = secrets.token_hex(32)
    _ensure('writer_probe_key', lambda: secrets.token_hex(32))
    _ensure('app_session_secret', lambda: secrets.token_hex(32))
    _ensure('start_action_token_secret', lambda: secrets.token_hex(32))
    _ensure('mail_webhook_secret', lambda: secrets.token_hex(32))
    _ensure('steuer_master_key', lambda: base64.urlsafe_b64encode(os.urandom(32)).decode('ascii'))
    _ensure('widget_encryption_key', lambda: base64.urlsafe_b64encode(os.urandom(32)).decode('ascii'))
    _ensure('ingest_secret', lambda: secrets.token_hex(24))
    _ensure('mailpit_password', lambda: secrets.token_hex(12))
    _ensure('greenmail_password', lambda: secrets.token_hex(12))
    _ensure('paddle_api_key', lambda: f'pdl_sdbx_apikey_{secrets.token_hex(16)}')
    _ensure('paddle_webhook_secret', lambda: f'pdl_ntfset_{secrets.token_hex(16)}')
    _ensure('paddle_client_token', lambda: f'test_{secrets.token_hex(16)}')
    role_pws = creds.setdefault('role_passwords', {})
    for r in ('zitadel', 'ease_llm_relay', 'legal_graph', 'legal_graph_reader', 'legal_graph_importer'): role_pws.setdefault(r, secrets.token_hex(14))
    for p in products:
        for r in _product_roles(p).values(): role_pws.setdefault(r, secrets.token_hex(14))
    llm_tokens = creds.setdefault('llm_relay_tokens', {})
    for p in products: llm_tokens.setdefault(p['id'], secrets.token_hex(24))
    tokens = creds.setdefault('service_tokens', {})
    for p in products:
        tokens.setdefault(p['id'], secrets.token_hex(24))
        for w in p['workers']:
            if w.get('id'): tokens.setdefault(f"{p['id']}-{w['id']}", secrets.token_hex(24))
    for k in ('webagent-reconcile', 'visual-editing-email', 'visual-editing-reconcile'): tokens.setdefault(k, secrets.token_hex(24))
    user_pws = creds.setdefault('user_passwords', {})
    for role in _DEFAULT_ROLES: user_pws.setdefault(role, f'LocalEase!{secrets.token_hex(6)}')
    path.write_text(json.dumps(creds, indent=2) + '\n')
    path.chmod(0o600)
    return creds

_PRESERVE_ENV_KEYS = frozenset({'OIDC_CLIENT_ID', 'OIDC_CLIENT_SECRET', 'EASE_OIDC_CLIENT_ID',
    'EASE_OIDC_CLIENT_SECRET', 'WEBSITE_OIDC_CLIENT_ID', 'WEBSITE_OIDC_CLIENT_SECRET', 'EASE_ZITADEL_MANAGEMENT_TOKEN'})

def _read_env(path:Path)->dict:
    if not path.is_file(): return {}
    out = {}
    for ln in path.read_text().splitlines():
        if '=' not in ln or ln.lstrip().startswith('#'): continue
        k, v = ln.split('=', 1)
        out[k] = v[1:-1] if len(v) >= 2 and v[0] == "'" and v[-1] == "'" else v
    return out

def _fmt_env_val(val)->str:
    s = str(val)
    return f"'{s}'" if '$' in s and "'" not in s else s

def _write_env(path:Path, data:dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    prev = _read_env(path)
    merged = dict(data)
    for k in _PRESERVE_ENV_KEYS:
        old = prev.get(k, '')
        if old and old != 'pending-bootstrap' and merged.get(k, '') in ('', 'pending-bootstrap'): merged[k] = old
    path.write_text('\n'.join(f'{k}={_fmt_env_val(v)}' for k, v in merged.items()) + '\n')
    path.chmod(0o600)

def _pg_url(role:str, pw:str, db:str, host:str='postgres', port:int=5432)->str:
    suffix = '?sslmode=disable' if host == 'postgres' else '?sslmode=prefer'
    return f'postgresql://{role}:{pw}@{host}:{port}/{db}{suffix}'

def _product_extra_env(pid:str, creds:dict, role_pws:dict, *, db_host:str='postgres', env:str='local')->dict:
    toks, is_local = creds['service_tokens'], env == 'local'
    by_pid = {'legal': dict(EASE_EMAIL_WEBHOOK_SECRET=creds['mail_webhook_secret']),
        'excel': dict(NBAGENT_SANDBOX_BACKEND='local', EASE_LOCAL_SANDBOX_MODE='local') if is_local else {},
        'plan3d': dict(NBAGENT_SANDBOX_BACKEND='safepyrun', EASE_LOCAL_SANDBOX_MODE='local') if is_local else {},
        'zuschlag': dict(SESSION_SECRET=creds['app_session_secret'], START_ACTION_TOKEN_SECRET=creds['start_action_token_secret']),
        'steuer': dict(STEUER_MASTER_KEY=creds['steuer_master_key']),
        'kanzlei': dict(KANZLEI_SITES_IP='127.0.0.1') if is_local else {},
        'docs': dict(SECRET_KEY=creds['app_session_secret'], EASE_EMAIL_WEBHOOK_SECRET=creds['mail_webhook_secret']),
        'webagent': dict(WEBSITE_AGENT_APP_SECRET=creds['app_session_secret'],
            WEBSITE_AGENT_WIDGET_ENCRYPTION_KEY=creds['widget_encryption_key'], EASE_RECONCILE_SERVICE_TOKEN=toks['webagent-reconcile']),
        'planner': dict(PLANNING_API_KEY='local-mock-token') if is_local else {},
        'visual-editing': dict(EASE_EMAIL_TOKEN=toks['visual-editing-email']), 'immowert': dict(IMMOWERT_INGEST_SECRET=creds['ingest_secret'])}
    return by_pid.get(pid, {})

def _worker_extra_env(pid:str, roles:dict, role_pws:dict, db_name:str, w_role:str, w_url:str, creds:dict, *, db_host:str='postgres')->dict:
    priv_role = roles.get('privacy_role', w_role)
    priv_url = _pg_url(priv_role, role_pws[priv_role], db_name, host=db_host)
    if pid == 'legal': return dict(WORKER_DATABASE_URL=w_url, EASE_WRITER_DATABASE_URL=w_url)
    if pid in ('steuer', 'immowert', 'rac'): return dict(DATABASE_PRIVACY_URL=priv_url)
    if pid == 'visual-editing': return dict(EASE_RECONCILE_TOKEN=creds['service_tokens']['visual-editing-reconcile'])
    return {}

def _write_legal_graph_envs(env_dir:Path, role_pws:dict, *, env:str, db_host:str, s3_ep:str, s3_ak:str, s3_sk:str, dr_ep:str, dr_region:str,
    approvals_src:Path=None, approvals_dst:Path=None):
    mig_url = _pg_url('legal_graph', role_pws['legal_graph'], 'legal_graph', host=db_host)
    imp_url = _pg_url('legal_graph_importer', role_pws['legal_graph_importer'], 'legal_graph', host=db_host)
    _write_env(env_dir / 'legal-graph-migrate.env', dict(EASE_ENVIRONMENT=env, DATABASE_URL=mig_url, LEGAL_GRAPH_MIGRATION_URL=mig_url))
    lg_env = dict(EASE_ENVIRONMENT=env, DATABASE_URL=imp_url, LEGAL_GRAPH_IMPORT_URL=imp_url,
        LEGAL_GRAPH_RAW='/graph-raw', LEGAL_GRAPH_S3_ENDPOINT=s3_ep, LEGAL_GRAPH_S3_BUCKET=f'ease-{env}-legal-graph',
        LEGAL_GRAPH_DR_ENDPOINT=dr_ep, LEGAL_GRAPH_DR_REGION=dr_region, LEGAL_GRAPH_DR_BUCKET=f'ease-{env}-legal-graph-dr',
        AWS_ACCESS_KEY_ID=s3_ak, AWS_SECRET_ACCESS_KEY=s3_sk)
    if approvals_src and approvals_src.is_dir() and approvals_dst is not None:
        shutil.copytree(approvals_src, approvals_dst, dirs_exist_ok=True)
        lg_env.update(LEGAL_GRAPH_APPROVALS='/etc/ease/legal-graph-approvals', LEGAL_GRAPH_FG_OLDP='1',
            LEGAL_GRAPH_BMF_URL='https://www.bundesfinanzministerium.de/Web/DE/Service/Publikationen/BMF_Schreiben/bmf_schreiben.html')
    _write_env(env_dir / 'legal-graph.env', lg_env)

def _write_llm_relay_files(app_dir:Path, env_dir:Path, products:list[dict], creds:dict, *, env:str, db_host:str,
    llm_mode:str='live', limits:dict=None):
    llm_db = _pg_url('ease_llm_relay', creds['role_passwords']['ease_llm_relay'], 'ease_llm_relay', host=db_host)
    relay_env = dict(EASE_ENVIRONMENT=env, DATABASE_URL=llm_db, EASE_LLM_RELAY_CONFIG='/etc/ease/llm-relay.json')
    if llm_mode == 'mock':
        relay_env.update(MISTRAL_UPSTREAM_URL='http://llm-mock:8090/v1', VERTEX_AI_UPSTREAM_URL='http://llm-mock:8090/v1',
            MISTRAL_API_KEY='local-mock-token', VERTEX_AI_ACCESS_TOKEN='local-mock-token')
    prods_cfg = {}
    for p in products:
        pid = p['id']
        env_key = f"LLM_RELAY_TOKEN_{re.sub(r'[^A-Za-z0-9]+', '_', pid).upper()}"
        relay_env[env_key] = creds['llm_relay_tokens'][pid]
        eur = ((p.get('raw') or {}).get('budget') or {}).get('model_monthly_eur')
        prods_cfg[pid] = dict(token_env=env_key, monthly_eur=None if eur is None else float(eur))
    raw_lim = os.getenv('EASE_LLM_RELAY_LIMITS_JSON', '').strip()
    lim_cfg = limits if limits is not None else (json.loads(raw_lim) if raw_lim else {})
    (app_dir / 'llm-relay.json').write_text(json.dumps(dict(products=prods_cfg, limits=lim_cfg), indent=2) + '\n')
    _write_env(env_dir / 'llm-relay.env', relay_env)
    if env != 'local': _write_env(env_dir / 'ease-llm-relay-migrate.env', dict(EASE_ENVIRONMENT=env, DATABASE_URL=llm_db))

def _product_env_files(env_dir:Path, p:dict, creds:dict, domain:str, llm_mode:str, *, env:str='local',
    db_host:str='postgres', s3_ep:str=None, s3_access_key:str=None, s3_secret_key:str=None):
    pid, roles, role_pws, is_local = p['id'], _product_roles(p), creds['role_passwords'], env == 'local'
    db_name = _product_db_name(pid)
    auth_url, core_url = f"https://{_env_host(f'auth.{domain}', env)}", f"https://{_env_host(f'core.{domain}', env)}"
    app_url = f"https://{_env_host(p['hostname'], env)}"
    ep = s3_ep or (f"https://{_env_host(f's3.{domain}', 'local')}" if is_local else 'https://fsn1.your-objectstorage.com')
    bucket, ak, sk = f'ease-{env}-{pid}', s3_access_key or creds['s3_access_key'], s3_secret_key or creds['s3_secret_key']
    pub_keys = json.dumps({'current': _ed25519_public_hex(creds['access_signing_key'])}, separators=(',', ':'))
    common = dict(EASE_ENVIRONMENT=env, APP_BASE_URL=app_url, EASE_PUBLIC_BASE_URL=app_url, EASE_CORE_URL=core_url,
        EASE_ACCOUNT_URL=f'{core_url}/account', OIDC_ISSUER=auth_url, EASE_OIDC_ISSUER=auth_url, EASE_ACCESS_PUBLIC_KEYS=pub_keys,
        S3_ENDPOINT_URL=ep, EASE_S3_ENDPOINT=ep, S3_BUCKET=bucket, EASE_S3_BUCKET=bucket, EASE_STORAGE_BUCKET=bucket, S3_REGION='fsn1',
        AWS_DEFAULT_REGION='fsn1', AWS_ACCESS_KEY_ID=ak, AWS_SECRET_ACCESS_KEY=sk, EASE_CLAMAV_URL='tcp://clamav:3310', CLAMAV_HOST='clamav',
        CLAMAV_PORT='3310', EASE_SESSION_ENCRYPTION_KEY=creds['session_key'], PORT=str(p['port']))
    if env in ('local', 'dev'):
        mail_dom = f'local.{domain}' if is_local else f'dev.{domain}'
        common.update(EASE_SMTP_HOST='mailpit', EASE_SMTP_PORT='1025', EASE_SMTP_SECURITY='starttls', EASE_SMTP_USERNAME='ease',
            EASE_SMTP_PASSWORD=creds['mailpit_password'], EASE_EMAIL_PROVIDER='smtp', EASE_EMAIL_SENDER=f'noreply@{mail_dom}',
            EASE_EMAIL_INBOUND_DOMAIN=f'reply.{mail_dom}', EASE_DEV_TEST_RECIPIENT=f'owner@{mail_dom}')
        if not is_local: common['EASE_SMTP_CA_FILE'] = _DEV_MAILPIT_CA_PATH
    else: common.update(EASE_EMAIL_PROVIDER='lettermint', EASE_EMAIL_SENDER=f'noreply@mail.{domain}',
        EASE_EMAIL_EXTERNAL_SENDER=f'noreply@notify.{domain}', EASE_EMAIL_INBOUND_DOMAIN=f'reply.{domain}')
    llm_tok = creds['llm_relay_tokens'][pid]
    common.update(MISTRAL_BASE_URL='http://ease-llm-relay:8095/mistral/v1', MISTRAL_API_KEY=llm_tok,
        VERTEX_AI_BASE_URL='http://ease-llm-relay:8095/vertex', VERTEX_AI_ACCESS_TOKEN=llm_tok,
        LLM_BASE_URL='http://ease-llm-relay:8095/mistral/v1', LLM_API_KEY=llm_tok)
    common.update(_product_extra_env(pid, creds, role_pws, db_host=db_host, env=env))
    if p.get('uses_legal_graph'):
        lg_read = _pg_url('legal_graph_reader', role_pws['legal_graph_reader'], 'legal_graph', host=db_host)
        common.update(LEGAL_GRAPH_DATABASE_URL=lg_read, LEGAL_GRAPH_READ_URL=lg_read, WORKER_GRAPH_READ_URL=lg_read)
    rt_url = _pg_url(roles['runtime_role'], role_pws[roles['runtime_role']], db_name, host=db_host)
    mig_url = _pg_url(roles['migration_role'], role_pws[roles['migration_role']], db_name, host=db_host)
    if pid == 'core':
        core_extra = dict(EASE_BASE_URL=core_url, EASE_DATABASE_URL=rt_url,
            EASE_ACCESS_SIGNING_KEY=creds['access_signing_key'], EASE_WRITER_PROBE_KEY=creds['writer_probe_key'],
            EASE_ZITADEL_BASE_URL=auth_url, EASE_OIDC_CLIENT_ID='pending-bootstrap', EASE_OIDC_CLIENT_SECRET='pending-bootstrap')
        worker_extra = dict(EASE_DATABASE_URL=rt_url, EASE_ZITADEL_BASE_URL=auth_url,
            EASE_EMAIL_INGRESS_SECRET=creds['mail_webhook_secret'], EASE_LLM_PRIORITY='batch')
        if is_local:
            paddle_js = f"https://{_env_host(f'paddle.{domain}', 'local')}/paddle/v2/paddle.js"
            paddle_common = dict(EASE_PADDLE_ENVIRONMENT='sandbox', EASE_PADDLE_API_KEY=creds['paddle_api_key'],
                EASE_PADDLE_WEBHOOK_SECRET=creds['paddle_webhook_secret'], EASE_PADDLE_API_BASE_URL='http://paddle-mock:8091')
            core_extra.update(PYTHONPATH='/bootstrap', EASE_COMPLIANCE_CONFIG='local_compliance:CONFIG',
                EASE_PADDLE_CLIENT_TOKEN=creds['paddle_client_token'], EASE_PADDLE_JS_URL=paddle_js, **paddle_common)
            worker_extra.update(paddle_common)
        _write_env(env_dir / 'core.env', common | core_extra)
        _write_env(env_dir / 'core-migrate.env', dict(DATABASE_MIGRATION_URL=mig_url, EASE_DATABASE_URL=mig_url))
        _write_env(env_dir / 'core-worker.env', common | worker_extra)
        return
    web_env = common | dict(DATABASE_URL=rt_url, EASE_SERVICE_TOKEN=creds['service_tokens'][pid],
        OIDC_CLIENT_ID='pending-bootstrap', OIDC_CLIENT_SECRET='pending-bootstrap')
    if pid == 'website':
        web_env.update(EASE_PRODUCT_ID='website', WEBSITE_DATABASE_URL=rt_url, WEBSITE_SESSION_KEY=creds['session_key'],
            WEBSITE_SERVICE_TOKEN=creds['service_tokens'][pid], WEBSITE_OIDC_ISSUER=auth_url, WEBSITE_OIDC_CLIENT_ID='pending-bootstrap',
            WEBSITE_OIDC_CLIENT_SECRET='pending-bootstrap', WEBSITE_ACCOUNT_URL=f'{core_url}/account', WEBSITE_PUBLIC_URL=app_url,
            EASE_ASSET_S3_ENDPOINT=ep, WEBSITE_ASSET_STORE=f's3://{bucket}/assets')
        if is_local:
            legal_docs = {f'{lang}/{slug}': f'Lokale Testfassung {lang} {slug}' for lang in ('de', 'en') for slug in ('impressum', 'datenschutz', 'agb')}
            web_env.update(WEBSITE_LEGAL_REVIEWED='true', WEBSITE_LEGAL_DOCUMENTS=json.dumps(legal_docs, separators=(',', ':')))
    _write_env(env_dir / f'{pid}.env', web_env)
    mig_env = dict(DATABASE_MIGRATION_URL=mig_url, DATABASE_URL=mig_url, EASE_ENVIRONMENT=env)
    if pid in ('steuer', 'visual-editing', 'immowert', 'rac'): mig_env['DATABASE_ADMIN_URL'] = _pg_url('postgres', creds['postgres_password'], db_name, host=db_host)
    _write_env(env_dir / f'{pid}-migrate.env', mig_env)
    for w in p['workers']:
        if not w.get('id'): continue
        w_role = roles.get('privacy_role') if 'privacy' in w['id'] else roles.get('worker_role', roles['runtime_role'])
        w_url, w_tok = _pg_url(w_role, role_pws[w_role], db_name, host=db_host), creds['service_tokens'][f"{pid}-{w['id']}"]
        w_env = common | dict(DATABASE_URL=w_url, EASE_PRIVACY_DATABASE_URL=w_url, EASE_LLM_PRIORITY='batch',
            EASE_WORKER_SERVICE_TOKEN=w_tok, EASE_PRIVACY_SERVICE_TOKEN=w_tok, EASE_WORKER_TOKEN=w_tok)
        w_env.update(_worker_extra_env(pid, roles, role_pws, db_name, w_role, w_url, creds, db_host=db_host))
        w_fname = f"{pid}-{w['environment_file_suffix']}.env" if w.get('environment_file_suffix') else f"{pid}-worker-{w['id']}.env"
        _write_env(env_dir / w_fname, w_env)

def _mailpit_env(creds:dict)->dict:
    return dict(MP_DATABASE='/data/mailpit.db', MP_SMTP_AUTH=f"ease:{creds['mailpit_password']}",
        MP_SMTP_TLS_CERT='/certs/leaf.pem', MP_SMTP_TLS_KEY='/certs/leaf.key', MP_SMTP_REQUIRE_STARTTLS='true')

def _zitadel_env(auth_host:str, db_host:str, role_pws:dict, creds:dict, ssl_mode:str)->dict:
    return dict(ZITADEL_MASTERKEY=creds['zitadel_masterkey'], ZITADEL_DATABASE_POSTGRES_HOST=db_host,
        ZITADEL_DATABASE_POSTGRES_PORT='5432', ZITADEL_DATABASE_POSTGRES_DATABASE='zitadel',
        ZITADEL_DATABASE_POSTGRES_USER_USERNAME='zitadel', ZITADEL_DATABASE_POSTGRES_USER_PASSWORD=role_pws['zitadel'],
        ZITADEL_DATABASE_POSTGRES_USER_SSL_MODE=ssl_mode, ZITADEL_DATABASE_POSTGRES_ADMIN_USERNAME='postgres',
        ZITADEL_DATABASE_POSTGRES_ADMIN_PASSWORD=creds['postgres_password'], ZITADEL_DATABASE_POSTGRES_ADMIN_SSL_MODE=ssl_mode,
        ZITADEL_TLS_ENABLED='false', ZITADEL_EXTERNALDOMAIN=auth_host, ZITADEL_EXTERNALPORT='443', ZITADEL_EXTERNALSECURE='true',
        ZITADEL_FIRSTINSTANCE_ORG_MACHINE_MACHINE_USERNAME='ease-bootstrap', ZITADEL_FIRSTINSTANCE_ORG_MACHINE_MACHINE_NAME='EASE Bootstrap',
        ZITADEL_FIRSTINSTANCE_ORG_MACHINE_PAT_EXPIRATIONDATE='2035-01-01T00:00:00Z', ZITADEL_FIRSTINSTANCE_PATPATH='/zitadel-init/admin.pat',
        ZITADEL_FIRSTINSTANCE_LOGINCLIENTPATPATH='/zitadel-init/login-client.pat', ZITADEL_FIRSTINSTANCE_ORG_LOGINCLIENT_MACHINE_USERNAME='login-client',
        ZITADEL_FIRSTINSTANCE_ORG_LOGINCLIENT_MACHINE_NAME='EASE Login Client', ZITADEL_FIRSTINSTANCE_ORG_LOGINCLIENT_PAT_EXPIRATIONDATE='2035-01-01T00:00:00Z')

def prepare_local_stack(workspace:str|Path, *, state_dir:str|Path=None, product_ids:set[str]=None,
    domain:str='ease-ai.de', wheelhouse_url:str=None, llm_mode:str='mock')->dict:
    "Materialize a complete local Compose-Run workspace under .local-stack/ from render_stack(env='local')."
    ws = Path(workspace).resolve()
    sdir = Path(state_dir).resolve() if state_dir else (ws / '.local-stack')
    sdir.mkdir(parents=True, exist_ok=True)
    products = discover_products(ws, product_ids=product_ids, include_stopped=True, always_include_core=True)
    creds = _load_or_create_creds(sdir / 'credentials.json', products)
    stack = render_stack(ws, env='local', domain=domain, product_ids=product_ids, include_stopped=True, wheelhouse_url=wheelhouse_url)
    hosts = [_env_host(p['hostname'], 'local') for p in products] + [
        _env_host(f'{sub}.{domain}', 'local') for sub in ('auth', 'mail', 's3', 'paddle', 'sites')]
    certs = ensure_local_certs(sdir / 'certs', hosts, domain=domain)
    (sdir / 'compose.yaml').write_text(yaml.safe_dump(stack['compose'], sort_keys=False))
    (sdir / 'Caddyfile').write_text(stack['caddyfile'])
    (sdir / 'config.alloy').write_text(stack['alloy'])
    (sdir / 's3.json').write_text(json.dumps(dict(identities=[dict(name='ease-local',
        credentials=[dict(accessKey=creds['s3_access_key'], secretKey=creds['s3_secret_key'])], actions=['Admin', 'Read', 'Write', 'List', 'Tagging'])]), indent=2) + '\n')
    (sdir / 's3.json').chmod(0o600)
    (sdir / 'zitadel').mkdir(exist_ok=True)

    env_dir, bs_dir, mf_dir = sdir / 'env', sdir / 'bootstrap', sdir / 'manifests'
    for d in (env_dir, bs_dir, mf_dir): d.mkdir(exist_ok=True)
    auth_host = _env_host(f'auth.{domain}', 'local')
    core_url = f"https://{_env_host(f'core.{domain}', 'local')}"
    role_pws = creds['role_passwords']
    _write_env(env_dir / 'postgres.env', dict(POSTGRES_USER='postgres', POSTGRES_PASSWORD=creds['postgres_password']))
    _write_env(env_dir / 'bootstrap-db.env', dict(PGHOST='postgres', PGUSER='postgres', PGPASSWORD=creds['postgres_password']))
    _write_env(env_dir / 'zitadel.env', _zitadel_env(auth_host, 'postgres', role_pws, creds, 'disable'))
    _write_env(env_dir / 'bootstrap-zitadel.env', dict(ZITADEL_INTERNAL_URL='http://zitadel:8080',
        ZITADEL_EXTERNAL_HOST=auth_host, ZITADEL_PAT_FILE='/zitadel-init/admin.pat'))
    _write_env(env_dir / 'mailpit.env', _mailpit_env(creds))
    _write_env(env_dir / 'paddle-mock.env', dict(PADDLE_MOCK_PORT='8091', PADDLE_MOCK_API_KEY=creds['paddle_api_key'],
        PADDLE_MOCK_WEBHOOK_SECRET=creds['paddle_webhook_secret'], PADDLE_MOCK_WEBHOOK_URL='http://core:8000/webhooks/paddle',
        PADDLE_MOCK_PUBLIC_URL=f"https://{_env_host(f'paddle.{domain}', 'local')}", PADDLE_MOCK_CORE_URL=core_url))
    gm_user, gm_pw = 'legal-replies', creds['greenmail_password']
    gm_opts = f'-Dgreenmail.setup.test.all -Dgreenmail.hostname=0.0.0.0 -Dgreenmail.users={gm_user}:{gm_pw}@local.{domain} -Dgreenmail.tls.keystore.file=/home/greenmail/test.p12 -Dgreenmail.tls.keystore.password={_GREENMAIL_P12_PW.decode()}'
    _write_env(env_dir / 'greenmail.env', dict(GREENMAIL_OPTS=gm_opts))
    _write_llm_relay_files(sdir, env_dir, products, creds, env='local', db_host='postgres', llm_mode=llm_mode)
    _write_env(env_dir / 'backup.env', dict(DATABASE_URL=_pg_url('postgres', creds['postgres_password'], 'ease_core'),
        HETZNER_WORM_S3_ENDPOINT='http://s3:8333', AWS_ACCESS_KEY_ID=creds['s3_access_key'],
        AWS_SECRET_ACCESS_KEY=creds['s3_secret_key'], EASE_BACKUP_ENCRYPTION_KEY=creds['backup_key'],
        EASE_WORM_BUCKET='ease-local-worm-backups'))
    if any(p.get('uses_legal_graph') for p in products):
        _write_legal_graph_envs(env_dir, role_pws, env='local', db_host='postgres', s3_ep='http://s3:8333',
            s3_ak=creds['s3_access_key'], s3_sk=creds['s3_secret_key'], dr_ep='http://s3:8333', dr_region='fsn1',
            approvals_src=ws / 'legal-graph' / 'approvals', approvals_dst=sdir / 'legal-graph-approvals')
    if (ws / 'sandbox-fleet-manager').is_dir():
        _write_env(env_dir / 'sandbox-fleet.env', dict(SANDBOX_FLEET_API_TOKEN=secrets.token_hex(24), EASE_ENVIRONMENT='local'))
    for p in products:
        _product_env_files(env_dir, p, creds, domain, llm_mode)
        shutil.copyfile(p['manifest_path'], mf_dir / f"{p['id']}.yaml")

    (bs_dir / 'init-db.sql').write_text(render_init_db_sql(products, creds))
    (bs_dir / 'llm_mock.py').write_text(_LLM_MOCK_SCRIPT)
    (bs_dir / 'paddle_mock.py').write_text(Path(__file__).with_name('paddle_mock.py').read_text())
    (bs_dir / 'bootstrap_zitadel.py').write_text(_BOOTSTRAP_ZITADEL_SCRIPT)
    (bs_dir / 'bootstrap_core.py').write_text(_BOOTSTRAP_CORE_SCRIPT)
    (bs_dir / 'local_compliance.py').write_text(_LOCAL_COMPLIANCE_SCRIPT)

    prev_cfg = json.loads((sdir / 'live-config.json').read_text()) if (sdir / 'live-config.json').is_file() else {}
    prev_roles, prev_prods = prev_cfg.get('roles') or {}, prev_cfg.get('products') or {}
    roles_cfg = {}
    for r in _DEFAULT_ROLES:
        pr = prev_roles.get(r) or {}
        roles_cfg[r] = dict(email=f'{_ROLE_EMAILS[r]}@local.{domain}', password=creds['user_passwords'][r],
            totp_secret=pr.get('totp_secret', ''), user_id=pr.get('user_id', ''), organisation_id=pr.get('organisation_id', ''))
    prods_cfg = {}
    for p in products:
        entry = dict(app_url=f"https://{_env_host(p['hostname'], 'local')}", health_path=p['health_path'], repo=p['repo_dir'].name)
        if (prev_prods.get(p['id']) or {}).get('oidc_client_id'): entry['oidc_client_id'] = prev_prods[p['id']]['oidc_client_id']
        prods_cfg[p['id']] = entry
    live_cfg = dict(target='local', base_domain=f'local.{domain}', core_url=core_url, auth_url=f'https://{auth_host}',
        mailpit_url='http://127.0.0.1:18025', paddle_mock_url='http://127.0.0.1:18091',
        greenmail=dict(host='127.0.0.1', smtp_port=13025, imap_port=13993, user=gm_user, email=f'{gm_user}@local.{domain}', password=gm_pw, use_tls=True),
        s3_endpoint='http://127.0.0.1:18333',
        s3=dict(endpoint_url='http://127.0.0.1:18333', region='fsn1', access_key=creds['s3_access_key'],
            secret_key=creds['s3_secret_key'], worm_bucket='ease-local-worm-backups'),
        ca_file=str(certs['ca_bundle']), llm_mode=llm_mode, roles=roles_cfg, products=prods_cfg)
    if prev_cfg.get('bootstrapped'): live_cfg['bootstrapped'] = True
    (sdir / 'live-config.json').write_text(json.dumps(live_cfg, indent=2) + '\n')
    return dict(state_dir=str(sdir), compose_path=str(sdir / 'compose.yaml'), live_config_path=str(sdir / 'live-config.json'),
        products=[p['id'] for p in products])

_DB_BOOTSTRAP_SH = r"""#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
vol=$(ls -d /mnt/HC_Volume_* 2>/dev/null | head -n1 || true)
pg_dir="${vol:+${vol}/pgdata}"
pg_dir="${pg_dir:-/var/lib/postgresql/pgdata}"
sudo mkdir -p "$pg_dir" && sudo chmod 700 "$pg_dir"
PG_DATA_DIR="$pg_dir" docker compose up -d --wait postgres
docker compose exec -T postgres psql -U postgres -v ON_ERROR_STOP=1 < init-db.sql
"""

_APP_BOOTSTRAP_SH = r"""#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
env_name="${1:-dev}"
if [ ! -x /srv/ease/.venv/bin/python ]; then python3 -m venv /srv/ease/.venv; fi
if ls wheels/*.whl >/dev/null 2>&1; then
  /srv/ease/.venv/bin/pip install -q --upgrade wheels/*.whl boto3 cryptography
fi
if [ -n "${SOPS_AGE_KEY_FILE:-}" ] && command -v sops >/dev/null 2>&1; then
  for f in "secrets/${env_name}"/*.enc.env; do
    [ -e "$f" ] || continue
    sops -d --input-type dotenv --output-type dotenv "$f" > "${f%.enc.env}.env"
    chmod 600 "${f%.enc.env}.env"
  done
fi
docker compose up -d --wait caddy pypi-proxy
if [ "${2:-}" = "--with-zitadel" ]; then docker compose up -d --wait zitadel zitadel-login; fi
"""

def prepare_remote_bootstrap(workspace:str|Path, out_dir:str|Path, *, env:str='dev', domain:str='ease-ai.de',
    pypi_host:str='pypi.ease-ai.de', db_host:str='10.24.0.200', pypi_user:str='ease', pypi_hash:str='',
    s3_access_key:str='', s3_secret_key:str='', graph_s3_access_key:str='', graph_s3_secret_key:str='',
    product_ids:set[str]=None, include_stopped:bool=True)->dict:
    "Materialize an idempotent Hetzner app-1 + db-1 bootstrap bundle reusing render_stack, render_init_db_sql, and env builders."
    if env not in ('dev', 'prod'): raise ValueError(f'env must be dev or prod, got {env!r}')
    ws, root = Path(workspace).resolve(), Path(out_dir).resolve()
    app_dir, db_dir, env_dir = root / 'app', root / 'db', root / 'app' / 'secrets' / env
    for d in (app_dir, db_dir, env_dir, app_dir / 'zitadel'): d.mkdir(parents=True, exist_ok=True)
    products = discover_products(ws, product_ids=product_ids, include_stopped=include_stopped, always_include_core=True)
    creds = _load_or_create_creds(root / 'credentials.json', products)
    stack = render_stack(ws, env=env, domain=domain, pypi_host=pypi_host, product_ids=product_ids, include_stopped=include_stopped)
    (app_dir / 'compose.yaml').write_text(yaml.safe_dump(stack['compose'], sort_keys=False))
    (app_dir / 'Caddyfile').write_text(stack['caddyfile'])
    (app_dir / 'config.alloy').write_text(stack['alloy'])
    (app_dir / 'pypi_proxy.py').write_text(stack['pypi_proxy'])
    (app_dir / 'bootstrap_zitadel.py').write_text(_BOOTSTRAP_ZITADEL_SCRIPT)
    for p_sh, body in ((app_dir / 'bootstrap-app.sh', _APP_BOOTSTRAP_SH), (db_dir / 'bootstrap-db.sh', _DB_BOOTSTRAP_SH)):
        p_sh.write_text(body)
        p_sh.chmod(0o755)
    auth_host, core_url = _env_host(f'auth.{domain}', env), f"https://{_env_host(f'core.{domain}', env)}"
    role_pws, ak, sk = creds['role_passwords'], s3_access_key or os.environ.get('HETZNER_S3_ACCESS_KEY', ''), s3_secret_key or os.environ.get('HETZNER_S3_SECRET_KEY', '')
    _write_env(env_dir / 'caddy.env', dict(PYPI_USER=pypi_user, PYPI_HASH=pypi_hash))
    _write_env(env_dir / 'pypi-proxy.env', dict(PYPI_S3_BUCKET='ease-pypi', PYPI_S3_REGION='fsn1',
        PYPI_S3_ENDPOINT='https://fsn1.your-objectstorage.com', HETZNER_S3_ACCESS_KEY=ak, HETZNER_S3_SECRET_KEY=sk))
    _write_env(env_dir / 'zitadel.env', _zitadel_env(auth_host, db_host, role_pws, creds, 'prefer'))
    if env == 'dev':
        ensure_local_certs(app_dir / 'certs', ['mailpit'], domain=domain)
        _write_env(env_dir / 'mailpit.env', _mailpit_env(creds))
    _write_env(env_dir / 'paddle-mock.env', dict(PADDLE_MOCK_PORT='8091', PADDLE_MOCK_API_KEY=creds['paddle_api_key'],
        PADDLE_MOCK_WEBHOOK_SECRET=creds['paddle_webhook_secret'], PADDLE_MOCK_WEBHOOK_URL='http://core:8000/webhooks/paddle',
        PADDLE_MOCK_PUBLIC_URL=f"https://{_env_host(f'paddle.{domain}', 'local')}", PADDLE_MOCK_CORE_URL=core_url))
    _write_llm_relay_files(app_dir, env_dir, products, creds, env=env, db_host=db_host, llm_mode='live')
    if any(p.get('uses_legal_graph') for p in products):
        gak = graph_s3_access_key or os.environ.get('LEGAL_GRAPH_S3_ACCESS_KEY', '')
        gsk = graph_s3_secret_key or os.environ.get('LEGAL_GRAPH_S3_SECRET_KEY', '')
        _write_legal_graph_envs(env_dir, role_pws, env=env, db_host=db_host, s3_ep='https://fsn1.your-objectstorage.com',
            s3_ak=gak, s3_sk=gsk, dr_ep='https://nbg1.your-objectstorage.com', dr_region='nbg1',
            approvals_src=ws / 'legal-graph' / 'approvals', approvals_dst=app_dir / 'legal-graph-approvals')
    for name, sched in (stack.get('schedules') or {}).items():
        sdir = app_dir / 'systemd'
        sdir.mkdir(exist_ok=True)
        (sdir / f'{name}.service').write_text(sched['service'])
        (sdir / f'{name}.timer').write_text(sched['timer'])
    for p in products: _product_env_files(env_dir, p, creds, domain, 'live', env=env, db_host=db_host, s3_access_key=ak, s3_secret_key=sk)
    pg_hc = dict(test=['CMD-SHELL', 'pg_isready -U postgres'], interval='3s', timeout='3s', retries=40)
    db_compose = dict(services=dict(postgres=dict(image='postgres:17', restart='unless-stopped', env_file=['./postgres.env'],
        ports=[f'{db_host}:5432:5432'], volumes=['${PG_DATA_DIR:-/var/lib/postgresql/pgdata}:/var/lib/postgresql/data'], healthcheck=pg_hc)))
    (db_dir / 'compose.yaml').write_text(yaml.safe_dump(db_compose, sort_keys=False))
    _write_env(db_dir / 'postgres.env', dict(POSTGRES_USER='postgres', POSTGRES_PASSWORD=creds['postgres_password']))
    _write_env(db_dir / 'backup.env', dict(DATABASE_URL=_pg_url('postgres', creds['postgres_password'], 'ease_core', host=db_host),
        HETZNER_WORM_S3_ENDPOINT='https://nbg1.your-objectstorage.com', HETZNER_S3_ACCESS_KEY=ak, HETZNER_S3_SECRET_KEY=sk,
        EASE_BACKUP_ENCRYPTION_KEY=creds['backup_key'], EASE_WORM_BUCKET=f'ease-{env}-worm-backups'))
    (db_dir / 'init-db.sql').write_text(render_init_db_sql(products, creds))
    return dict(env=env, out_dir=str(root), app_dir=str(app_dir), db_dir=str(db_dir), products=[p['id'] for p in products])

def _docker_pg_helpers(compose_file:Path, pg_password:str):
    base = ['docker', 'compose', '-f', str(compose_file), 'exec', '-T', '-e', f'PGPASSWORD={pg_password}', 'postgres']
    def _dump(db_url:str)->bytes:
        db = db_url.rsplit('/', 1)[-1]
        return subprocess.run(base + ['pg_dump', '--format=custom', '--no-owner', '--no-acl', '-U', 'postgres', db], check=True, capture_output=True).stdout
    def _restore(scratch_db:str, raw:bytes):
        subprocess.run(base + ['psql', '-U', 'postgres', '-v', 'ON_ERROR_STOP=1', '-c', f'CREATE DATABASE "{scratch_db}"'], check=True, capture_output=True)
        subprocess.run(base + ['pg_restore', '--no-owner', '--no-acl', '-U', 'postgres', '-d', scratch_db], input=raw, check=True, capture_output=True)
    def _drop(scratch_db:str):
        subprocess.run(base + ['psql', '-U', 'postgres', '-v', 'ON_ERROR_STOP=1', '-c', f'DROP DATABASE IF EXISTS "{scratch_db}" WITH (FORCE)'], check=True, capture_output=True)
    return _dump, _restore, _drop

def run_local_backup_drill(state_dir:str|Path='.local-stack', *, db_name:str='ease_core', replay_fn=None,
    s3_client=None, dump_fn=None, restore_fn=None, drop_fn=None)->dict:
    "Execute an end-to-end encrypted WORM backup and scratch-DB restore drill against the local Compose stack."
    sdir = Path(state_dir).resolve()
    creds = json.loads((sdir / 'credentials.json').read_text())
    ep, bucket = 'http://127.0.0.1:18333', 'ease-local-worm-backups'
    if s3_client is None:
        import boto3
        s3 = boto3.client('s3', endpoint_url=ep, region_name='nbg1',
            aws_access_key_id=creds['s3_access_key'], aws_secret_access_key=creds['s3_secret_key'])
    else: s3 = s3_client
    ensure_local_buckets([], endpoint_url=ep, access_key=creds['s3_access_key'], secret_key=creds['s3_secret_key'],
        worm_bucket=bucket, region='nbg1', s3_client=s3)
    db_url = _pg_url('postgres', creds['postgres_password'], db_name, host='127.0.0.1', port=55432)
    admin_url = _pg_url('postgres', creds['postgres_password'], 'postgres', host='127.0.0.1', port=55432)
    if dump_fn is None and restore_fn is None and shutil.which('pg_dump') is None:
        dump_fn, restore_fn, drop_fn = _docker_pg_helpers(sdir / 'compose.yaml', creds['postgres_password'])
    bkp = backup_worm(db_name, bucket, db_url=db_url, env='local', key=creds['backup_key'], retention_days=1,
        endpoint_url=ep, region='nbg1', s3_client=s3, dump_fn=dump_fn)
    drill = restore_drill_local(db_name, bucket, admin_db_url=admin_url, key=creds['backup_key'], endpoint_url=ep,
        s3_key=bkp['key'], env='local', region='nbg1', s3_client=s3, replay_fn=replay_fn, restore_fn=restore_fn, drop_fn=drop_fn)
    return dict(backup=bkp, restore=drill, status=drill['status'])

def up_local_stack(workspace:str|Path='.', *, state_dir:str|Path=None, product_ids:set[str]=None, build:bool=False,
    dist_dir:str|Path='.dists', wheelhouse_port:int=18088, llm_mode:str='mock', runner=None, s3_client=None)->dict:
    "Bring up the local Compose stack in deterministic phases so Zitadel OIDC secrets populate before core/products boot."
    ws = Path(workspace).resolve()
    info = prepare_local_stack(ws, state_dir=state_dir, product_ids=product_ids, llm_mode=llm_mode,
        wheelhouse_url=f'http://host.docker.internal:{wheelhouse_port}/simple/')
    comp = Path(info['compose_path'])
    profiles = [p for p in sorted(product_ids or ()) if p != 'core']
    prof_args = [x for p in profiles for x in ('--profile', p)]
    steps = []
    def _run(cmd:list[str]):
        steps.append(' '.join(cmd))
        if runner: runner(cmd)
        else: subprocess.run(cmd, check=True)
    base = ['docker', 'compose', '-f', str(comp)]
    if build:
        dpath = (ws / dist_dir) if not Path(dist_dir).is_absolute() else Path(dist_dir)
        srv = None
        if dpath.is_dir() and (any(dpath.glob('*.whl')) or any(dpath.glob('*.tar.gz'))):
            build_wheelhouse_index(dpath)
            srv = ThreadingHTTPServer(('127.0.0.1', wheelhouse_port), partial(SimpleHTTPRequestHandler, directory=str(dpath.resolve())))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        try: _run(base + prof_args + ['build'])
        finally:
            if srv:
                srv.shutdown()
                srv.server_close()
    _run(base + ['up', '-d', '--wait', 'postgres', 's3', 'mailpit', 'greenmail', 'llm-mock', 'paddle-mock', 'caddy', 'zitadel'])
    if runner is None or s3_client is not None:
        cfg = json.loads(Path(info['live_config_path']).read_text())
        s3_cfg = cfg['s3']
        buckets = ['ease-local-core', 'ease-local-audit-logs', 'ease-local-legal-graph'] + [f'ease-local-{p}' for p in cfg['products'] if p != 'core']
        ensure_local_buckets(buckets, endpoint_url=s3_cfg['endpoint_url'], access_key=s3_cfg['access_key'],
            secret_key=s3_cfg['secret_key'], worm_bucket=s3_cfg['worm_bucket'], region=s3_cfg['region'], s3_client=s3_client)
    _run(base + ['run', '--rm', 'bootstrap-zitadel'])
    _run(base + ['run', '--rm', 'core-migrate'])
    _run(base + ['up', '-d', '--force-recreate', '--wait', 'core'])
    _run(base + ['run', '--rm', 'bootstrap-core'])
    if 'legal' in profiles:
        compose = yaml.safe_load(Path(info['compose_path']).read_text())
        if 'legal-graph-migrate' in (compose.get('services') or {}): _run(base + prof_args + ['run', '--rm', 'legal-graph-migrate'])
    _run(base + prof_args + ['up', '-d', '--force-recreate', '--wait'])
    return info | dict(profiles=profiles, steps=steps)

@call_parse
def main(
    cmd:str, # Subcommand: `prepare`, `up`, `serve-wheels`, `backup-drill`, or `render`
    workspace:str='.', # Path to ease-ws workspace root
    state_dir:str='.local-stack', # Local stack state directory
    products:str='', # Comma-separated product IDs (default: all discovered)
    env:str='local', # Target env for `render` (`local`, `dev`, `prod`)
    dist_dir:str='.dists', # Wheel directory for `serve-wheels` and `up --build`
    port:int=18088, # HTTP port for `serve-wheels` and `up --build`
    db:str='ease_core', # Database name for `backup-drill`
    llm_mode:str='mock', # LLM mode for `prepare`/`up` (`mock` or `live`)
    build:bool=False, # Build local Docker images during `up`
):
    "Local Compose-Run lifecycle helper for EASE (separate from read-only solvehetzner)."
    pids = {x.strip() for x in products.split(',') if x.strip()} or None
    if cmd == 'prepare':
        print(json.dumps(prepare_local_stack(workspace, state_dir=state_dir, product_ids=pids, llm_mode=llm_mode), indent=2))
    elif cmd == 'up':
        print(json.dumps(up_local_stack(workspace, state_dir=state_dir, product_ids=pids, build=build,
            dist_dir=dist_dir, wheelhouse_port=port, llm_mode=llm_mode), indent=2))
    elif cmd == 'serve-wheels': serve_wheelhouse(dist_dir, port=port)
    elif cmd == 'backup-drill': print(json.dumps(run_local_backup_drill(state_dir, db_name=db), indent=2))
    elif cmd == 'prepare-remote': print(json.dumps(prepare_remote_bootstrap(workspace, state_dir, env=env, product_ids=pids), indent=2))
    elif cmd == 'render':
        out = render_stack(workspace, env=env, product_ids=pids)
        print(json.dumps(dict(env=out['env'], products=out['products'], services=sorted(out['compose']['services'])), indent=2))
    else: raise ValueError(f'Unknown command: {cmd}')
