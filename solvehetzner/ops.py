"Explicitly separated mutating Hetzner operations: S3 PEP-503 wheel publish, Compose-Run stack rendering, deploy, WORM backups, and restore drills."

import base64, hashlib, io, os, re, struct, subprocess, time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit, urlunsplit
import httpx, yaml
from .storage import S3_ENDPOINTS, normalize_pkg, publish_wheel, s3_client as _make_s3_client

__all__ = ['publish_wheel', 'discover_products', 'render_alloy_config', 'render_stack', 'render_obs_stack', 'deploy',
    'restore_drill', 'restore_drill_local', 'backup_worm', 'encrypt_backup', 'decrypt_backup', 'render_sops_config', 'normalize_pkg']

_DIGEST_RE = re.compile(r'@sha256:[0-9a-f]{64}$')
_SAFE_DB_RE = re.compile(r'^[a-z][a-z0-9_]{0,62}$')
_WORM_ENDPOINT = S3_ENDPOINTS['nbg1']
_BACKUP_MAGIC, _BACKUP_CHUNK = b'EASEBKP1', 4 * 1024 * 1024
_DEFAULT_WHEELHOUSE_URL = 'http://host.docker.internal:18088/simple/'
_LOCAL_CA_PATH = '/etc/ease/ca-bundle.crt'
_DEV_MAILPIT_CA_PATH = '/etc/ease/mailpit-ca.crt'
_ALLOY_CFG = r"""discovery.docker "containers" {
  host = "unix:///var/run/docker.sock"
}

discovery.relabel "containers" {
  targets = discovery.docker.containers.targets
  rule {
    source_labels = ["__meta_docker_container_label_com_docker_compose_service"]
    target_label  = "service"
  }
  rule {
    source_labels = ["__meta_docker_container_label_ease_product"]
    target_label  = "product"
  }
  rule {
    source_labels = ["__meta_docker_container_label_ease_env"]
    target_label  = "env"
  }
}

loki.source.docker "ease" {
  host       = "unix:///var/run/docker.sock"
  targets    = discovery.relabel.containers.output
  forward_to = [loki.process.redact.receiver]
}

loki.process "redact" {
  stage.replace {
    expression = "(?i)Bearer\\s+([A-Za-z0-9._~+/=-]+)"
    replace    = "[redacted]"
  }
  stage.replace {
    expression = "(?i)(?:password|secret|token|cookie|authorization)[\"']?\\s*[:=]\\s*[\"']?([^\\s\"',;]+)"
    replace    = "[redacted]"
  }
  stage.replace {
    expression = "([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,})"
    replace    = "[redacted-email]"
  }
  forward_to = [loki.write.hetzner.receiver]
}

loki.write "hetzner" {
  endpoint {
    url = sys.env("HETZNER_LOKI_PUSH_URL")
  }
}

prometheus.exporter.unix "host" {}

prometheus.scrape "host" {
  targets    = prometheus.exporter.unix.host.targets
  forward_to = [prometheus.remote_write.hetzner.receiver]
}

prometheus.remote_write "hetzner" {
  endpoint {
    url = sys.env("HETZNER_METRICS_PUSH_URL")
  }
}
"""

_ALLOY_POSTGRES_CFG = r"""
prometheus.exporter.postgres "db" {
  data_source_names = [sys.env("POSTGRES_EXPORTER_DSN")]
}

prometheus.scrape "postgres" {
  targets    = prometheus.exporter.postgres.db.targets
  forward_to = [prometheus.remote_write.hetzner.receiver]
}
"""

def render_alloy_config(*, include_postgres:bool=False)->str:
    "Render Grafana Alloy config with container labels, PII redaction, host metrics, and optional PostgreSQL exporter."
    return _ALLOY_CFG + _ALLOY_POSTGRES_CFG if include_postgres else _ALLOY_CFG

def _image_env_var(product:str)->str: return f"EASE_IMAGE_{re.sub(r'[^A-Za-z0-9]+', '_', product).upper()}"

def _env_host(host:str, env:str)->str:
    if env == 'prod': return host
    pref = 'local' if env == 'local' else 'dev'
    if host.startswith(f'{pref}.'): return host
    if host.count('.') == 1: return f'{pref}.{host}'
    return host.replace('.', f'.{pref}.', 1)

def _http_healthcheck(port:int, path:str, host:str, *, interval:str='15s', timeout:str='5s', retries:int=3)->dict:
    cmd = f'import urllib.request; r=urllib.request.Request("http://127.0.0.1:{port}{path}", headers={{"Host": "{host}"}}); urllib.request.urlopen(r, timeout=3).close()'
    return dict(test=['CMD', 'python', '-c', cmd], interval=interval, timeout=timeout, retries=retries)

def _find_dockerfile(repo_dir:Path)->str|None:
    for rel in ('Dockerfile', 'docker/Dockerfile'):
        if (repo_dir / rel).is_file(): return rel
    return None

def _uses_clamav(data:dict)->bool:
    names = list((data.get('web') or {}).get('environment_names') or [])
    for w in data.get('workers') or []: names.extend(w.get('environment_names') or [])
    names.extend((data.get('application_runtime') or {}).get('required_env') or [])
    return any('CLAMAV' in str(n).upper() for n in names)

def _uses_legal_graph(data:dict)->bool:
    if data.get('uses_legal_graph'): return True
    names = list((data.get('web') or {}).get('secret_names') or []) + list((data.get('web') or {}).get('environment_names') or [])
    for w in data.get('workers') or []: names.extend(list(w.get('secret_names') or []) + list(w.get('environment_names') or []))
    names.extend((data.get('secrets') or {}).keys())
    return any('LEGAL_GRAPH' in str(n).upper() or str(n).upper() == 'WORKER_GRAPH_READ_URL' for n in names)

def discover_products(workspace:str|Path, *, product_ids:set[str]=None, include_stopped:bool=False, always_include_core:bool=False)->list[dict]:
    "Discover deployable products from */ease/product.yaml manifests in a workspace."
    ws, items = Path(workspace), []
    for mf in sorted(ws.glob('*/ease/product.yaml')):
        data = yaml.safe_load(mf.read_text()) or {}
        pid, web, db = data.get('id'), data.get('web') or {}, data.get('database') or {}
        if not pid: continue
        if product_ids and pid not in product_ids and not (always_include_core and pid == 'core'): continue
        if not include_stopped and data.get('lifecycle', {}).get('runtime') == 'stopped': continue
        repo_dir = mf.parent.parent
        items.append(dict(id=pid, name=data.get('name', pid), kind=data.get('kind', 'product'), repo_dir=repo_dir, manifest_path=mf,
            dockerfile=_find_dockerfile(repo_dir), hostname=data.get('hostname', f'{pid}.ease-ai.de'), port=int(web.get('port', 8080)),
            health_path=web.get('health_path', '/health/ready'), web=web, workers=list(data.get('workers') or []), database=db,
            storage=data.get('storage') or {}, uses_clamav=_uses_clamav(data), uses_legal_graph=_uses_legal_graph(data),
            stopped=data.get('lifecycle', {}).get('runtime') == 'stopped', raw=data))
    return items

def _worker_env_file(env_dir:str, pid:str, worker:dict)->str:
    suffix = worker.get('environment_file_suffix')
    return f'{env_dir}/{pid}-{suffix}.env' if suffix else f"{env_dir}/{pid}-worker-{worker['id']}.env"

def _local_build(repo_dir:Path, dockerfile:str, wheelhouse_url:str)->dict:
    return dict(context=str(repo_dir.resolve()), dockerfile=dockerfile,
        args=dict(UV_INDEX_EASE_URL=wheelhouse_url, UV_SYNC_LOCKED=''))

def _local_ca_fields()->dict:
    return dict(environment=dict(SSL_CERT_FILE=_LOCAL_CA_PATH, REQUESTS_CA_BUNDLE=_LOCAL_CA_PATH, EASE_SMTP_CA_FILE=_LOCAL_CA_PATH),
        volumes=[f'./certs/ca-bundle.crt:{_LOCAL_CA_PATH}:ro'])

def _apply_local_ca(svc:dict)->dict:
    ca = _local_ca_fields()
    svc['environment'] = {**ca['environment'], **(svc.get('environment') or {})}
    svc['volumes'] = list(svc.get('volumes') or []) + ca['volumes']
    return svc

def _apply_dev_mailpit_ca(svc:dict)->dict:
    svc['volumes'] = list(svc.get('volumes') or []) + [f'./certs/root.crt:{_DEV_MAILPIT_CA_PATH}:ro']
    return svc

def _mailpit_svc(env_dir:str)->dict:
    return dict(image='axllent/mailpit:latest', restart='unless-stopped', ports=['127.0.0.1:18025:8025'],
        env_file=[f'{env_dir}/mailpit.env'], volumes=['mailpit_data:/data', './certs:/certs:ro'], networks=['ease-internal'],
        healthcheck=dict(test=['CMD', '/mailpit', 'readyz'], interval='5s', timeout='3s', retries=30))

def _zitadel_login_svc(auth_host:str)->dict:
    env = dict(ZITADEL_API_URL='http://zitadel:8080', NEXT_PUBLIC_BASE_PATH='/ui/v2/login',
        ZITADEL_SERVICE_USER_TOKEN_FILE='/zitadel-init/login-client.pat', CUSTOM_REQUEST_HEADERS=f'Host:{auth_host}')
    return dict(image='ghcr.io/zitadel/zitadel-login:latest', restart='unless-stopped', environment=env,
        volumes=['./zitadel:/zitadel-init:ro'], networks=['ease-internal'], depends_on={'zitadel': dict(condition='service_healthy')})

def _local_backing_services(ws:Path, env_dir:str, wh_url:str, auth_host:str, core_img:str)->tuple[dict, dict]:
    svcs = {'postgres': dict(image='postgres:17', restart='unless-stopped', env_file=[f'{env_dir}/postgres.env'],
        ports=['127.0.0.1:55432:5432'], volumes=['postgres_data:/var/lib/postgresql/data'], networks=['ease-internal'],
        healthcheck=dict(test=['CMD-SHELL', 'pg_isready -U postgres'], interval='3s', timeout='3s', retries=40))}
    svcs['s3'] = dict(image='chrislusf/seaweedfs:4.48', restart='unless-stopped', command=['mini', '-dir=/data', '-s3.config=/config/s3.json'],
        ports=['127.0.0.1:18333:8333'], volumes=['s3_data:/data', './s3.json:/config/s3.json:ro'], networks=['ease-internal'],
        healthcheck=dict(test=['CMD-SHELL', 'wget -S --spider http://127.0.0.1:8333/ 2>&1 | grep -q HTTP/'], interval='5s', timeout='3s', retries=30))
    svcs['mailpit'] = _mailpit_svc(env_dir)
    svcs['greenmail'] = dict(image='greenmail/standalone:2.1.3', restart='unless-stopped',
        ports=['127.0.0.1:13025:3025', '127.0.0.1:13993:3993'], env_file=[f'{env_dir}/greenmail.env'],
        volumes=['./certs/greenmail.p12:/home/greenmail/test.p12:ro'], networks=['ease-internal'])
    svcs['llm-mock'] = dict(image='python:3.13-slim', restart='unless-stopped', command=['python', '/bootstrap/llm_mock.py'],
        volumes=['./bootstrap:/bootstrap:ro'], networks=['ease-internal'],
        healthcheck=_http_healthcheck(8090, '/health', 'llm-mock', interval='5s', retries=20))
    svcs['bootstrap-db'] = dict(image='postgres:17', restart='no', env_file=[f'{env_dir}/bootstrap-db.env'],
        command=['psql', '-v', 'ON_ERROR_STOP=1', '-f', '/bootstrap/init-db.sql'], volumes=['./bootstrap:/bootstrap:ro'],
        networks=['ease-internal'], depends_on=dict(postgres=dict(condition='service_healthy')))
    svcs['zitadel'] = _apply_local_ca(dict(image='ghcr.io/zitadel/zitadel:latest', restart='unless-stopped',
        command=['start-from-init', '--masterkeyFromEnv', '--tlsMode', 'external'], env_file=[f'{env_dir}/zitadel.env'],
        volumes=['./zitadel:/zitadel-init'], networks=['ease-internal'],
        depends_on={'bootstrap-db': dict(condition='service_completed_successfully')},
        healthcheck=dict(test=['CMD', '/app/zitadel', 'ready'], interval='5s', timeout='5s', start_period='20s', retries=40)))
    svcs['zitadel-login'] = _zitadel_login_svc(auth_host)
    svcs['bootstrap-zitadel'] = _apply_local_ca(dict(image='python:3.13-slim', restart='no',
        command=['python', '/bootstrap/bootstrap_zitadel.py'], env_file=[f'{env_dir}/bootstrap-zitadel.env'],
        volumes=['./bootstrap:/bootstrap:ro', './zitadel:/zitadel-init', './env:/state/env', './live-config.json:/state/live-config.json'],
        networks=['ease-internal'], depends_on=dict(zitadel=dict(condition='service_healthy'), s3=dict(condition='service_healthy'))))
    svcs['bootstrap-core'] = _apply_local_ca(dict(image=core_img, restart='no',
        command=['python', '/bootstrap/bootstrap_core.py'], env_file=[f'{env_dir}/core.env'], healthcheck=dict(disable=True),
        volumes=['./bootstrap:/bootstrap:ro', './env:/state/env', './manifests:/manifests:ro', './credentials.json:/state/credentials.json:ro',
            './live-config.json:/state/live-config.json'],
        networks=['ease-internal'], depends_on={'core': dict(condition='service_healthy'), 'bootstrap-zitadel': dict(condition='service_completed_successfully')}))
    svcs['backup-runner'] = _apply_local_ca(dict(image='postgres:17', restart='no', profiles=['backup', 'all'],
        command=['sh', '-c', 'echo "Use solvehetzner-local backup-drill for encrypted WORM backup + restore verification."'],
        env_file=[f'{env_dir}/backup.env'], volumes=['./bootstrap:/bootstrap:ro'], networks=['ease-internal'],
        depends_on=dict(postgres=dict(condition='service_healthy'), s3=dict(condition='service_healthy'))))
    if (ws / 'sandbox-fleet-manager').is_dir():
        sfm = dict(image='ease-local/sandbox-fleet:latest', restart='unless-stopped', profiles=['sandbox-fleet'],
            env_file=[f'{env_dir}/sandbox-fleet.env'], volumes=['/var/run/docker.sock:/var/run/docker.sock'], networks=['ease-internal'])
        df = _find_dockerfile(ws / 'sandbox-fleet-manager')
        if df: sfm['build'] = _local_build(ws / 'sandbox-fleet-manager', df, wh_url)
        svcs['sandbox-fleet'] = sfm
    vols = dict(postgres_data={}, s3_data={}, mailpit_data={})
    return svcs, vols

def _render_caddyfile(env:str, auth_host:str, pypi_host:str, product_routes:list, has_kanzlei:bool, domain:str)->str:
    is_local = env == 'local'
    tls_line = '  tls /certs/leaf.pem /certs/leaf.key\n' if is_local else ''
    blocks = []
    if has_kanzlei and not is_local: blocks.append('{\n  on_demand_tls {\n    ask http://kanzlei:8000/internal/caddy/allow\n  }\n}')
    blocks.append(f'{auth_host} {{\n{tls_line}  handle /ui/v2/login* {{\n    reverse_proxy zitadel-login:3000\n  }}\n  handle {{\n    reverse_proxy h2c://zitadel:8080\n  }}\n}}')
    if is_local:
        blocks.append(f'{_env_host(f"mail.{domain}", env)} {{\n{tls_line}  reverse_proxy mailpit:8025\n}}')
        blocks.append(f'{_env_host(f"s3.{domain}", env)} {{\n{tls_line}  reverse_proxy s3:8333\n}}')
    else:
        blocks.append(f'{pypi_host} {{\n  basic_auth {{\n    {{$PYPI_USER}} {{$PYPI_HASH}}\n  }}\n  reverse_proxy pypi-proxy:8080 {{\n    header_up -Authorization\n  }}\n}}')
    for host, pid, port in product_routes: blocks.append(f'{host} {{\n{tls_line}  reverse_proxy {pid}:{port}\n}}')
    if has_kanzlei:
        if is_local: blocks.append(f'{_env_host(f"sites.{domain}", env)} {{\n{tls_line}  reverse_proxy kanzlei:8000\n}}')
        else: blocks.append('https:// {\n  tls {\n    on_demand\n  }\n  reverse_proxy kanzlei:8000\n}')
    return '\n\n'.join(blocks) + '\n'

def _product_deps(p:dict, env:str, has_core:bool, has_lg:bool)->dict:
    pid, is_core, is_local = p['id'], p['id'] == 'core', env == 'local'
    if is_local:
        if is_core:
            deps = {'bootstrap-zitadel': dict(condition='service_completed_successfully'), 'postgres': dict(condition='service_healthy'),
                's3': dict(condition='service_healthy'), 'mailpit': dict(condition='service_healthy')}
        else:
            deps = {'bootstrap-core': dict(condition='service_completed_successfully'), 'postgres': dict(condition='service_healthy'),
                's3': dict(condition='service_healthy')}
            if has_core: deps['core'] = dict(condition='service_healthy')
    else:
        deps = {'zitadel': dict(condition='service_healthy')} if is_core else ({'core': dict(condition='service_healthy')} if has_core else {})
        if env == 'dev' and is_core: deps['mailpit'] = dict(condition='service_healthy')
    if p['uses_clamav']: deps['clamav'] = dict(condition='service_healthy')
    if p.get('uses_legal_graph') and has_lg: deps['legal-graph-migrate'] = dict(condition='service_completed_successfully')
    return deps

def _render_worker_services(p:dict, img:str, env_dir:str, env:str)->dict:
    pid, is_core, is_local, svcs = p['id'], p['id'] == 'core', env == 'local', {}
    whc = dict(test=['CMD-SHELL', 'kill -0 1'], interval='10s', timeout='3s', retries=3)
    for w in p['workers']:
        if not (w.get('id') and w.get('command')): continue
        wsvc = dict(image=img, restart='unless-stopped', command=list(w['command']), env_file=[_worker_env_file(env_dir, pid, w)],
            labels={'ease.product': pid, 'ease.env': env, 'ease.service': f"{pid}-{w['id']}"},
            networks=['ease-internal'], healthcheck=dict(whc), depends_on={pid: dict(condition='service_healthy')})
        grace = w.get('stop_grace_seconds') or w.get('stop_seconds')
        if grace: wsvc['stop_grace_period'] = f'{int(grace)}s'
        if is_local:
            if not is_core: wsvc['profiles'] = [pid, 'all']
            _apply_local_ca(wsvc)
        elif env == 'dev': _apply_dev_mailpit_ca(wsvc)
        svcs[f"{pid}-{w['id']}"] = wsvc
    if is_core and 'core-monitor' not in svcs:
        mon = dict(image=img, restart='unless-stopped', command=['ease-core-monitor'], env_file=[f'{env_dir}/core-worker.env'],
            networks=['ease-internal'], healthcheck=dict(whc), depends_on={'core': dict(condition='service_healthy')})
        svcs['core-monitor'] = _apply_local_ca(mon) if is_local else (_apply_dev_mailpit_ca(mon) if env == 'dev' else mon)
    return svcs

def _render_product_services(p:dict, *, env:str, is_local:bool, env_dir:str, registry:str, wh_url:str, has_core:bool, has_lg:bool)->tuple[dict, tuple]:
    pid, web, db, is_core = p['id'], p['web'], p['database'], p['id'] == 'core'
    host, port, hpath = _env_host(p['hostname'], env), p['port'], p['health_path']
    default_img = web.get('image') or f'{registry}/{pid}:latest'
    img = f'ease-local/{pid}:latest' if is_local else f'${{{_image_env_var(pid)}:-{default_img}}}'
    deps, svcs = _product_deps(p, env, has_core, has_lg), {}
    if is_local and db.get('migration_command'):
        mdeps = {'bootstrap-db': dict(condition='service_completed_successfully')}
        if is_core: mdeps['bootstrap-zitadel'] = dict(condition='service_completed_successfully')
        elif has_core: mdeps['bootstrap-core'] = dict(condition='service_completed_successfully')
        msvc = _apply_local_ca(dict(image=img, restart='no', command=list(db['migration_command']),
            env_file=[f'{env_dir}/{pid}-migrate.env'], networks=['ease-internal'], healthcheck=dict(disable=True), depends_on=mdeps))
        if not is_core: msvc['profiles'] = [pid, 'all']
        svcs[f'{pid}-migrate'] = msvc
        deps[f'{pid}-migrate'] = dict(condition='service_completed_successfully')
    svc = dict(image=img, restart='unless-stopped', command=list(web.get('command') or []),
        env_file=[f'{env_dir}/{pid}.env'], labels={'ease.product': pid, 'ease.env': env, 'ease.service': pid},
        networks=['ease-internal'], healthcheck=_http_healthcheck(port, hpath, host))
    if deps: svc['depends_on'] = deps
    if is_local:
        if is_core: svc['volumes'] = ['./bootstrap:/bootstrap:ro']
        else: svc['profiles'] = [pid, 'all']
        if p['dockerfile']:
            svc['build'] = _local_build(p['repo_dir'], p['dockerfile'], wh_url)
            svc['extra_hosts'] = ['host.docker.internal:host-gateway']
        _apply_local_ca(svc)
    elif env == 'dev': _apply_dev_mailpit_ca(svc)
    svcs[pid] = svc
    svcs.update(_render_worker_services(p, img, env_dir, env))
    return svcs, (host, pid, port)

def _render_infra_services(ws:Path, *, env:str, env_dir:str, registry:str, wh_url:str, auth_host:str,
    domain:str, clamav_pids:list, lg_pids:list)->tuple[dict, dict, list]:
    is_local = env == 'local'
    caddy_vols = ['./Caddyfile:/etc/caddy/Caddyfile:ro', 'caddy_data:/data', 'caddy_config:/config'] + (['./certs:/certs:ro'] if is_local else [])
    caddy_aliases = [auth_host, _env_host(f'mail.{domain}', 'local'), _env_host(f's3.{domain}', 'local')] if is_local else []
    caddy = dict(image='caddy:2-alpine', restart='unless-stopped', ports=['127.0.0.1:80:80', '127.0.0.1:443:443'] if is_local else ['80:80', '443:443'],
        volumes=caddy_vols, networks={'ease-internal': dict(aliases=caddy_aliases)} if is_local else ['ease-internal'])
    if not is_local: caddy['env_file'] = [f'{env_dir}/caddy.env']
    clamav = dict(image='clamav/clamav-debian:latest' if is_local else 'clamav/clamav:stable', restart='unless-stopped',
        volumes=['clamav_db:/var/lib/clamav'], networks=['ease-internal'],
        healthcheck=dict(test=['CMD', 'clamdscan', '--ping', '3'], interval='10s', timeout='10s', start_period='180s', retries=30))
    if is_local: clamav['profiles'] = sorted(set(clamav_pids) | {'clamav', 'all'})
    relay_img = 'ease-local/ease-mail-relay:latest' if is_local else f'${{{_image_env_var("ease-mail-relay")}:-{registry}/ease-mail-relay:latest}}'
    relay = dict(image=relay_img, restart='unless-stopped', command=['sync', '--loop', '--interval', '10' if is_local else '60'],
        env_file=[f'{env_dir}/mail-relay.env'], volumes=['./mail-relay.toml:/etc/ease/mail-relay.toml:ro'], networks=['ease-internal'],
        healthcheck=dict(test=['CMD', 'ease-mail-relay', 'healthcheck'], interval='15s', timeout='5s', retries=3))
    if is_local:
        df = _find_dockerfile(ws / 'ease-mail-relay')
        if df:
            relay['build'] = _local_build(ws / 'ease-mail-relay', df, wh_url)
            relay['extra_hosts'] = ['host.docker.internal:host-gateway']
        relay['depends_on'] = {'bootstrap-core': dict(condition='service_completed_successfully'),
            'mail-relay-migrate': dict(condition='service_completed_successfully'), 'greenmail': dict(condition='service_started')}
        _apply_local_ca(relay)
    llm_img = 'ease-local/ease-llm-relay:latest' if is_local else f'${{{_image_env_var("ease-llm-relay")}:-{registry}/ease-llm-relay:latest}}'
    llm_relay = dict(image=llm_img, restart='unless-stopped', command=['serve'],
        env_file=[f'{env_dir}/llm-relay.env'], volumes=['./llm-relay.json:/etc/ease/llm-relay.json:ro'], networks=['ease-internal'],
        healthcheck=dict(test=['CMD', 'ease-llm-relay', 'healthcheck'], interval='15s', timeout='5s', retries=3))
    if is_local:
        df = _find_dockerfile(ws / 'ease-llm-relay')
        if df:
            llm_relay['build'] = _local_build(ws / 'ease-llm-relay', df, wh_url)
            llm_relay['extra_hosts'] = ['host.docker.internal:host-gateway']
        llm_relay['depends_on'] = {'llm-relay-migrate': dict(condition='service_completed_successfully'),
            'llm-mock': dict(condition='service_started')}
        _apply_local_ca(llm_relay)
    alloy = dict(image='grafana/alloy:latest', restart='unless-stopped', profiles=['obs', 'all'],
        volumes=['./config.alloy:/etc/alloy/config.alloy:ro', '/var/run/docker.sock:/var/run/docker.sock:ro'],
        environment=dict(HETZNER_LOKI_PUSH_URL='${HETZNER_LOKI_PUSH_URL:-http://loki:3100/loki/api/v1/push}',
            HETZNER_METRICS_PUSH_URL='${HETZNER_METRICS_PUSH_URL:-http://victoriametrics:8428/api/v1/write}'),
        networks=['ease-internal'])
    loki = dict(image='grafana/loki:latest', restart='unless-stopped', profiles=['obs', 'all'],
        command=['-config.file=/etc/loki/local-config.yaml'], volumes=['loki_data:/loki'], networks=['ease-internal'])
    grafana = dict(image='grafana/grafana:latest', restart='unless-stopped', profiles=['obs', 'all'],
        ports=['127.0.0.1:3000:3000'], volumes=['grafana_data:/var/lib/grafana'], networks=['ease-internal'])
    uptime_kuma = dict(image='louislam/uptime-kuma:1', restart='unless-stopped', profiles=['obs', 'all'],
        ports=['127.0.0.1:3001:3001'], volumes=['uptime_kuma_data:/app/data'], networks=['ease-internal'])
    services = {'caddy': caddy, 'clamav': clamav, 'alloy': alloy, 'loki': loki, 'grafana': grafana,
        'uptime-kuma': uptime_kuma, 'ease-mail-relay': relay, 'ease-llm-relay': llm_relay}
    volumes = dict(caddy_data={}, caddy_config={}, clamav_db={}, loki_data={}, grafana_data={}, uptime_kuma_data={})
    if is_local:
        services['mail-relay-migrate'] = _apply_local_ca(dict(image=relay_img, restart='no', command=['migrate'],
            env_file=[f'{env_dir}/mail-relay.env'], networks=['ease-internal'], healthcheck=dict(disable=True),
            depends_on={'bootstrap-db': dict(condition='service_completed_successfully')}))
        services['llm-relay-migrate'] = _apply_local_ca(dict(image=llm_img, restart='no', command=['migrate'],
            env_file=[f'{env_dir}/llm-relay.env'], networks=['ease-internal'], healthcheck=dict(disable=True),
            depends_on={'bootstrap-db': dict(condition='service_completed_successfully')}))
        lsvcs, lvols = _local_backing_services(ws, env_dir, wh_url, auth_host, 'ease-local/core:latest')
        services.update(lsvcs)
        volumes.update(lvols)
    else:
        services['pypi-proxy'] = dict(image='python:3.13-slim', restart='unless-stopped', command=['python', '/app/pypi_proxy.py'],
            env_file=[f'{env_dir}/pypi-proxy.env'], volumes=['./pypi_proxy.py:/app/pypi_proxy.py:ro'], networks=['ease-internal'],
            healthcheck=_http_healthcheck(8080, '/health', 'pypi-proxy'))
        services['zitadel'] = dict(image='ghcr.io/zitadel/zitadel:latest', restart='unless-stopped',
            command=['start-from-init', '--masterkeyFromEnv', '--tlsMode', 'external'],
            env_file=[f'{env_dir}/zitadel.env'], volumes=['./zitadel:/zitadel-init'], networks=['ease-internal'],
            healthcheck=dict(test=['CMD', '/app/zitadel', 'ready'], interval='5s', timeout='5s', start_period='20s', retries=40))
        services['zitadel-login'] = _zitadel_login_svc(auth_host)
        if env == 'dev':
            _apply_local_ca(services['zitadel'])
            services['mailpit'] = _mailpit_svc(env_dir)
            volumes['mailpit_data'] = {}
    if lg_pids:
        lg_img = 'ease-local/legal-graph:latest' if is_local else f'${{{_image_env_var("legal-graph")}:-{registry}/legal-graph:latest}}'
        lg_mig = dict(image=lg_img, restart='no', command=['legal-graph', 'migrate'],
            env_file=[f'{env_dir}/legal-graph-migrate.env'], networks=['ease-internal'], healthcheck=dict(disable=True))
        lg = dict(image=lg_img, restart='no', command=['legal-graph', 'batch', '--limit', '20'], env_file=[f'{env_dir}/legal-graph.env'],
            volumes=['legal_graph_raw:/graph-raw'] + (['./legal-graph-approvals:/etc/ease/legal-graph-approvals:ro'] if (ws / 'legal-graph' / 'approvals').is_dir() else []),
            networks=['ease-internal'], healthcheck=dict(disable=True),
            depends_on={'legal-graph-migrate': dict(condition='service_completed_successfully')})
        volumes['legal_graph_raw'] = {}
        if is_local:
            lg_profs = sorted(set(lg_pids) | {'all'})
            lg_mig.update(build=_local_build(ws / 'legal-graph', _find_dockerfile(ws / 'legal-graph'), wh_url),
                extra_hosts=['host.docker.internal:host-gateway'], profiles=lg_profs,
                depends_on={'bootstrap-db': dict(condition='service_completed_successfully')})
            lg.update(extra_hosts=['host.docker.internal:host-gateway'], profiles=['legal-graph-batch'])
            _apply_local_ca(lg_mig)
            _apply_local_ca(lg)
        services['legal-graph-migrate'] = lg_mig
        services['legal-graph'] = lg
    return services, volumes, caddy_aliases

def _render_legal_graph_schedule(paused:bool)->dict:
    cond = '\nConditionPathExists=/srv/ease/app/.legal-graph-batch.enabled' if paused else ''
    svc = f"""[Unit]
Description=EASE Legal Graph bounded batch import
After=docker.service
Requires=docker.service{cond}

[Service]
Type=oneshot
WorkingDirectory=/srv/ease/app
ExecStart=/usr/bin/docker compose run --rm --no-deps legal-graph
"""
    tmr = f"""[Unit]
Description=Run EASE Legal Graph batch import periodically{cond}

[Timer]
OnCalendar={'hourly' if not paused else ''}
Persistent=true

[Install]
WantedBy=timers.target
"""
    return dict(paused=paused, service=svc, timer=tmr)

def render_stack(workspace:str|Path, *, env:str='dev', registry:str='ghcr.io/morscerta-crypto', domain:str='ease-ai.de',
    pypi_host:str='pypi.ease-ai.de', product_ids:set[str]=None, include_stopped:bool=None, wheelhouse_url:str=None)->dict:
    "Render Docker Compose, Caddyfile, and Grafana Alloy config from */ease/product.yaml for Hetzner or local Compose-Run."
    ws, is_local = Path(workspace), env == 'local'
    if include_stopped is None: include_stopped = is_local or bool(product_ids)
    wh_url, env_dir = wheelhouse_url or _DEFAULT_WHEELHOUSE_URL, './env' if is_local else f'./secrets/{env}'
    auth_host = _env_host(f'auth.{domain}', env)
    products = discover_products(ws, product_ids=product_ids, include_stopped=include_stopped, always_include_core=is_local)
    rendered = [p['id'] for p in products]
    has_core, has_kanzlei = 'core' in rendered, 'kanzlei' in rendered
    lg_prods = [p for p in products if p['uses_legal_graph']]
    lg_pids = [p['id'] for p in lg_prods] if _find_dockerfile(ws / 'legal-graph') is not None else []
    has_lg = bool(lg_pids)
    services, volumes, caddy_aliases = _render_infra_services(ws, env=env, env_dir=env_dir, registry=registry,
        wh_url=wh_url, auth_host=auth_host, domain=domain, clamav_pids=[p['id'] for p in products if p['uses_clamav']], lg_pids=lg_pids)
    routes = []
    for p in products:
        psvcs, route = _render_product_services(p, env=env, is_local=is_local, env_dir=env_dir, registry=registry,
            wh_url=wh_url, has_core=has_core, has_lg=has_lg)
        services.update(psvcs)
        routes.append(route)
        if is_local: caddy_aliases.append(route[0])
    if is_local and has_kanzlei: caddy_aliases.append(_env_host(f'sites.{domain}', env))
    caddyfile = _render_caddyfile(env, auth_host, pypi_host, routes, has_kanzlei, domain)
    compose = dict(services=services, networks={'ease-internal': dict(driver='bridge')}, volumes=volumes)
    schedules = {'legal-graph-batch': _render_legal_graph_schedule(all(p['stopped'] for p in lg_prods))} if has_lg else {}
    return dict(env=env, products=rendered, compose=compose, caddyfile=caddyfile, alloy=render_alloy_config(),
        pypi_proxy=Path(__file__).with_name('pypi_proxy.py').read_text(), schedules=schedules)

def _grafana_alert_rule(uid:str, title:str, *, ds_uid:str, expr:str, threshold:float, for_dur:str='5m', severity:str='critical')->dict:
    q = dict(refId='A', relativeTimeRange={'from': 300, 'to': 0}, datasourceUid=ds_uid, model=dict(expr=expr, refId='A'))
    cond = dict(refId='B', relativeTimeRange={'from': 300, 'to': 0}, datasourceUid='__expr__',
        model=dict(type='threshold', expression='A', refId='B', conditions=[dict(evaluator=dict(type='gt', params=[threshold]))]))
    return {'uid': uid, 'title': title, 'condition': 'B', 'data': [q, cond], 'for': for_dur,
        'noDataState': 'OK', 'execErrState': 'Alerting', 'labels': dict(severity=severity), 'annotations': dict(summary=title)}

def _render_grafana_provisioning()->dict:
    ds = dict(apiVersion=1, datasources=[
        dict(name='VictoriaMetrics', uid='victoriametrics', type='prometheus', access='proxy', url='http://victoriametrics:8428', isDefault=True),
        dict(name='Loki', uid='loki', type='loki', access='proxy', url='http://loki:3100')])
    cp = dict(apiVersion=1, contactPoints=[dict(orgId=1, name='ease-ntfy',
        receivers=[dict(uid='ease-ntfy', type='webhook', settings=dict(url='${ALERT_NTFY_URL}', httpMethod='POST'))])])
    pol = dict(apiVersion=1, policies=[dict(orgId=1, receiver='ease-ntfy', group_by=['alertname', 'product', 'env'],
        group_wait='30s', group_interval='5m', repeat_interval='4h')])
    rules = [_grafana_alert_rule('host-disk-high', 'Host disk usage > 80%', ds_uid='victoriametrics', threshold=80,
        expr='100 * (1 - node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"})'),
        _grafana_alert_rule('host-memory-high', 'Host memory usage > 85%', ds_uid='victoriametrics', threshold=85,
            expr='100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)'),
        _grafana_alert_rule('http-5xx-rate-high', 'HTTP 5xx rate > 1%', ds_uid='loki', threshold=1,
            expr='100 * sum(count_over_time({service!=""} | json | status >= 500 [5m])) / clamp_min(sum(count_over_time({service!=""} | json | status >= 100 [5m])), 1)'),
        _grafana_alert_rule('container-restarts', 'Container restart loop detected', ds_uid='loki', threshold=3, for_dur='2m',
            expr='sum by (service) (count_over_time({service!=""} |~ "(?i)(OOMKilled|exited with code|Application startup complete)" [10m]))'),
        _grafana_alert_rule('log-error-spike', 'Application error log spike', ds_uid='loki', threshold=20, for_dur='2m', severity='warning',
            expr='sum by (product) (count_over_time({product!=""} | json | level=~"error|critical" [5m]))')]
    grp = dict(apiVersion=1, groups=[dict(orgId=1, name='ease-baseline', folder='EASE', interval='1m', rules=rules)])
    files = {'datasources/ease.yaml': ds, 'alerting/contact_points.yaml': cp, 'alerting/policies.yaml': pol, 'alerting/rules.yaml': grp}
    return {k: yaml.safe_dump(v, sort_keys=False) for k, v in files.items()}

def render_obs_stack(workspace:str|Path, *, env:str='prod', bind_ip:str='10.24.0.250', product_ids:set[str]=None,
    include_stopped:bool=False)->dict:
    "Render the dedicated nbg1 obs-1 Compose stack (Loki, VictoriaMetrics, Bugsink, Uptime Kuma, Grafana ntfy) and Uptime checks."
    products = discover_products(workspace, product_ids=product_ids, include_stopped=include_stopped)
    def _svc(image, port, vols, **kw):
        return dict(image=image, restart='unless-stopped', ports=[port], volumes=vols, networks=['obs-internal'], **kw)
    svcs = {'loki': _svc('grafana/loki:latest', f'{bind_ip}:3100:3100', ['loki_data:/loki'], command=['-config.file=/etc/loki/local-config.yaml']),
        'victoriametrics': _svc('victoriametrics/victoria-metrics:latest', f'{bind_ip}:8428:8428', ['vm_data:/storage'],
            command=['--storageDataPath=/storage', '--retentionPeriod=30d']),
        'bugsink': _svc('bugsink/bugsink:latest', f'{bind_ip}:8000:8000', ['bugsink_data:/data'], env_file=[f'./secrets/{env}/bugsink.env']),
        'uptime-kuma': _svc('louislam/uptime-kuma:1', f'{bind_ip}:3001:3001', ['uptime_kuma_data:/app/data']),
        'grafana': _svc('grafana/grafana:latest', '127.0.0.1:3000:3000',
            ['grafana_data:/var/lib/grafana', './grafana/provisioning:/etc/grafana/provisioning:ro'],
            env_file=[f'./secrets/{env}/grafana.env'])}
    vols = dict(loki_data={}, vm_data={}, bugsink_data={}, uptime_kuma_data={}, grafana_data={})
    checks = [dict(name=f"{p['id']} ({env})", type='http', url=f"https://{_env_host(p['hostname'], env)}{p['health_path']}",
        interval=60, maxretries=2, expiryNotification=True) for p in products]
    checks.append(dict(name=f'backup-worm ({env})', type='push', interval=86400, maxretries=1))
    compose = dict(services=svcs, networks={'obs-internal': dict(driver='bridge')}, volumes=vols)
    return dict(env=env, products=[p['id'] for p in products], compose=compose, grafana=_render_grafana_provisioning(),
        uptime_checks=checks, app_alloy=render_alloy_config(include_postgres=False), db_alloy=render_alloy_config(include_postgres=True))

def _verify_and_activate(hc, product:str, digest:str, env:str, health_url:str, rsc_url:str, service_token:str, rollback):
    if health_url:
        try:
            if hc.get(health_url).status_code >= 400: raise RuntimeError('Healthcheck failed')
        except Exception:
            rollback()
            raise
    if rsc_url:
        hdrs = {'Authorization': f'Bearer {service_token}'} if service_token else {}
        payload = dict(product_id=product, revision=digest, ready=True, access='enabled', runtime='running')
        hc.post(f"{rsc_url.rstrip('/')}/v1/deployments/activate", json=payload, headers=hdrs).raise_for_status()

def _persist_env_var(path:Path, key:str, val:str):
    lines = path.read_text().splitlines() if path.is_file() else []
    out, found = [], False
    for ln in lines:
        if '=' in ln and not ln.lstrip().startswith('#') and ln.split('=', 1)[0] == key:
            out.append(f'{key}={val}')
            found = True
        else: out.append(ln)
    if not found: out.append(f'{key}={val}')
    tmp = path.with_name(f'.{path.name}.{os.getpid()}.tmp')
    tmp.write_text('\n'.join(out) + '\n')
    os.replace(tmp, path)

def _run_deploy_cmd(cmd:list[str], extra_env:dict, steps:list[str], *, dry_run:bool, runner):
    prefix = ' '.join(f'{k}={v}' for k, v in (extra_env or {}).items())
    steps.append(f'{prefix} ' + ' '.join(cmd) if prefix else ' '.join(cmd))
    if dry_run: return
    if runner: runner(cmd, extra_env)
    else: subprocess.run(cmd, check=True, env={**os.environ, **extra_env} if extra_env else None)

def deploy(product:str, digest:str, *, previous_digest:str=None, env:str='dev', migration_cmd:list[str]=None, health_url:str=None,
    rsc_url:str=None, service_token:str=None, env_file:str|Path=None, runner=None, http_client=None, dry_run:bool=False)->dict:
    "Deploy a digest-pinned image on Hetzner Cloud servers with migration, /health/ready verification, rollback, and rsc activation."
    if not _DIGEST_RE.search(digest): raise ValueError(f'Image must be @sha256-digest pinned: {digest}')
    if previous_digest and not _DIGEST_RE.search(previous_digest): raise ValueError(f'previous_digest must be @sha256-pinned: {previous_digest}')
    img_var, steps, rolled_back = _image_env_var(product), [], False
    def _run(cmd:list[str], extra_env:dict=None): _run_deploy_cmd(cmd, extra_env, steps, dry_run=dry_run, runner=runner)
    def _rollback():
        nonlocal rolled_back
        if not previous_digest: raise RuntimeError('Healthcheck failed; cannot rollback without previous_digest.')
        rolled_back = True
        _run(['docker', 'compose', 'up', '-d', '--no-deps', '--force-recreate', product], {img_var: previous_digest})
    _run(['docker', 'pull', digest])
    if migration_cmd: _run(['docker', 'run', '--rm', '--env-file', f'./secrets/{env}/{product}-migrate.env', digest] + list(migration_cmd))
    _run(['docker', 'compose', 'up', '-d', '--wait', '--no-deps', product], {img_var: digest})
    if (health_url or rsc_url) and not dry_run:
        hc = http_client or httpx.Client(timeout=10.0)
        try: _verify_and_activate(hc, product, digest, env, health_url, rsc_url, service_token, _rollback)
        finally:
            if http_client is None: hc.close()
    if not dry_run and (env_file is not None or runner is None):
        _persist_env_var(Path(env_file) if env_file is not None else Path('.env'), img_var, digest)
    return dict(product=product, env=env, digest=digest, dry_run=dry_run, rolled_back=rolled_back, steps=steps)

def _decode_key(key:str|bytes)->bytes:
    if isinstance(key, bytes): raw = key
    else:
        txt = str(key or '').strip()
        if not txt: raise ValueError('Backup encryption key is required (set EASE_BACKUP_ENCRYPTION_KEY).')
        raw = base64.urlsafe_b64decode((txt + '=' * (-len(txt) % 4)).encode('ascii'))
    if len(raw) != 32: raise ValueError('Backup encryption key must be 32 bytes (AES-256).')
    return raw

def encrypt_backup(source, target, key:str|bytes, scope:str, chunk_size:int=_BACKUP_CHUNK)->dict:
    "Encrypt a stream using the EASEBKP1 chunked AES-256-GCM format compatible with ease_sdk.object_storage.decrypt."
    if not 1 <= chunk_size <= _BACKUP_CHUNK: raise ValueError('Invalid encryption chunk size')
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    cipher, prefix, aad = AESGCM(_decode_key(key)), os.urandom(8), scope.encode('utf-8')
    p_sha, c_sha, p_len, c_len, idx = hashlib.sha256(), hashlib.sha256(), 0, 0, 0
    def _write(chunk:bytes):
        nonlocal c_len
        target.write(chunk)
        c_sha.update(chunk)
        c_len += len(chunk)
    _write(_BACKUP_MAGIC + prefix)
    while True:
        block = source.read(chunk_size)
        p_sha.update(block)
        p_len += len(block)
        ct = cipher.encrypt(prefix + struct.pack('>I', idx), block, aad)
        _write(struct.pack('>I', len(ct)) + ct)
        idx += 1
        if not block: break
    return dict(plaintext_sha256=p_sha.hexdigest(), plaintext_bytes=p_len, ciphertext_sha256=c_sha.hexdigest(), ciphertext_bytes=c_len)

def decrypt_backup(source, target, key:str|bytes, scope:str)->dict:
    "Decrypt an EASEBKP1 chunked AES-256-GCM backup stream and verify its scope AAD and terminating chunk."
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    hdr = source.read(len(_BACKUP_MAGIC) + 8)
    if len(hdr) != len(_BACKUP_MAGIC) + 8 or not hdr.startswith(_BACKUP_MAGIC): raise ValueError('Invalid EASEBKP1 backup header.')
    cipher, prefix, aad = AESGCM(_decode_key(key)), hdr[len(_BACKUP_MAGIC):], scope.encode('utf-8')
    p_sha, c_sha, p_len, c_len, idx = hashlib.sha256(), hashlib.sha256(hdr), 0, len(hdr), 0
    while True:
        raw_sz = source.read(4)
        if len(raw_sz) != 4: raise ValueError('Truncated EASEBKP1 chunk length.')
        sz = struct.unpack('>I', raw_sz)[0]
        ct = source.read(sz)
        if len(ct) != sz: raise ValueError('Truncated EASEBKP1 ciphertext chunk.')
        c_sha.update(raw_sz + ct)
        c_len += 4 + sz
        block = cipher.decrypt(prefix + struct.pack('>I', idx), ct, aad)
        p_sha.update(block)
        p_len += len(block)
        target.write(block)
        idx += 1
        if not block: break
    return dict(plaintext_sha256=p_sha.hexdigest(), plaintext_bytes=p_len, ciphertext_sha256=c_sha.hexdigest(), ciphertext_bytes=c_len)

def _pg_safe_url(db_url:str)->tuple[str, str]:
    p = urlsplit(db_url)
    host = f"{p.username}@{p.hostname or ''}" if p.username else (p.hostname or '')
    if p.port: host += f':{p.port}'
    return urlunsplit((p.scheme, host, p.path, p.query, '')), unquote(p.password or '')

def _pg_dump_bytes(db_url:str)->bytes:
    safe, pw = _pg_safe_url(db_url)
    res = subprocess.run(['pg_dump', '--format=custom', '--no-owner', '--no-acl', f'--dbname={safe}'],
        env=os.environ | dict(PGPASSWORD=pw), check=True, capture_output=True, timeout=10800)
    return res.stdout

def _pg_exec_sql(admin_db_url:str, sql:str):
    safe, pw = _pg_safe_url(admin_db_url)
    subprocess.run(['psql', '--dbname', safe, '-v', 'ON_ERROR_STOP=1', '-c', sql],
        env=os.environ | dict(PGPASSWORD=pw), check=True, capture_output=True, timeout=120)

def _pg_restore_bytes(db_url:str, dump_bytes:bytes):
    safe, pw = _pg_safe_url(db_url)
    subprocess.run(['pg_restore', '--no-owner', '--no-acl', f'--dbname={safe}'],
        input=dump_bytes, env=os.environ | dict(PGPASSWORD=pw), check=True, capture_output=True, timeout=1800)

def _replace_db_name(db_url:str, db_name:str)->str:
    p = urlsplit(db_url)
    return urlunsplit((p.scheme, p.netloc, f'/{db_name}', p.query, p.fragment))

def _ping_heartbeat(url:str, msg:str, *, http_client=None)->bool:
    hc = http_client or httpx.Client(timeout=10.0)
    try: return hc.get(url, params=dict(status='up', msg=msg)).status_code < 400
    except Exception: return False
    finally:
        if http_client is None: hc.close()

def backup_worm(db_name:str, bucket:str, *, db_url:str=None, env:str='prod', key:str|bytes=None, retention_days:int=35,
    endpoint_url:str=None, region:str='nbg1', prefix:str='pg-worm', s3_client=None, dump_fn=None,
    heartbeat_url:str=None, http_client=None, dry_run:bool=False)->dict:
    "Dump PostgreSQL, AES-256-GCM encrypt (EASEBKP1), and upload to Hetzner nbg1 / local S3 with Object Lock COMPLIANCE."
    if retention_days < 1: raise ValueError('retention_days must be >= 1')
    now = datetime.now(timezone.utc)
    retain_until = now + timedelta(days=retention_days)
    s3_key = f"{prefix.strip('/')}/{env}/{db_name}/{now.strftime('%Y%m%dT%H%M%SZ')}.dump.easebkp1"
    scope, ep = f'{bucket}/{s3_key}', endpoint_url or os.environ.get('HETZNER_WORM_S3_ENDPOINT', _WORM_ENDPOINT)
    if dry_run: return dict(bucket=bucket, key=s3_key, scope=scope, endpoint_url=ep, region=region, object_lock_mode='COMPLIANCE',
        retain_until=retain_until.strftime('%Y-%m-%dT%H:%M:%SZ'), dry_run=True)
    enc_key = _decode_key(key if key is not None else os.environ.get('EASE_BACKUP_ENCRYPTION_KEY', ''))
    url = db_url or os.environ.get('DATABASE_URL', '')
    if not dump_fn and not url: raise ValueError('db_url (or DATABASE_URL) is required unless dump_fn is provided.')
    raw = dump_fn(url) if dump_fn else _pg_dump_bytes(url)
    enc_buf = io.BytesIO()
    stats = encrypt_backup(io.BytesIO(raw), enc_buf, enc_key, scope)
    body = enc_buf.getvalue()
    md5_b64 = base64.b64encode(hashlib.md5(body).digest()).decode('ascii')
    s3 = s3_client or _make_s3_client(region, endpoint_url=ep)
    s3.put_object(Bucket=bucket, Key=s3_key, Body=body, ContentType='application/octet-stream', ContentMD5=md5_b64,
        ObjectLockMode='COMPLIANCE', ObjectLockRetainUntilDate=retain_until,
        Metadata={'sha256': stats['plaintext_sha256'], 'ciphertext-sha256': stats['ciphertext_sha256'], 'scope': scope, 'env': env, 'db': db_name})
    hb = heartbeat_url if heartbeat_url is not None else os.environ.get('EASE_BACKUP_HEARTBEAT_URL', '')
    hb_ok = _ping_heartbeat(hb, f'{db_name}:{s3_key}', http_client=http_client) if hb else None
    return dict(bucket=bucket, key=s3_key, scope=scope, endpoint_url=ep, region=region, object_lock_mode='COMPLIANCE',
        retain_until=retain_until.strftime('%Y-%m-%dT%H:%M:%SZ'), dry_run=False, heartbeat_ok=hb_ok, **stats)

def _fetch_and_decrypt_backup(s3, bucket:str, db_name:str, *, s3_key:str, prefix:str, env:str, key:str|bytes)->tuple[str, dict, dict, bytes]:
    if not s3_key:
        pref = f"{prefix.strip('/')}/{env}/{db_name}/"
        objs = sorted(o['Key'] for o in (s3.list_objects_v2(Bucket=bucket, Prefix=pref).get('Contents') or []) if o['Key'].endswith('.dump.easebkp1'))
        if not objs: raise FileNotFoundError(f'No EASEBKP1 backup found under s3://{bucket}/{pref}')
        s3_key = objs[-1]
    head = (s3.head_object(Bucket=bucket, Key=s3_key) if hasattr(s3, 'head_object') else {}) or {}
    meta = head.get('Metadata') or {}
    raw_obj = s3.get_object(Bucket=bucket, Key=s3_key)
    body = raw_obj['Body'].read() if hasattr(raw_obj['Body'], 'read') else raw_obj['Body']
    dec_buf = io.BytesIO()
    dec = decrypt_backup(io.BytesIO(body), dec_buf, key if key is not None else os.environ.get('EASE_BACKUP_ENCRYPTION_KEY', ''), meta.get('scope') or f'{bucket}/{s3_key}')
    if meta.get('sha256') and dec['plaintext_sha256'] != meta['sha256']: raise ValueError(f'Decrypted SHA-256 mismatch for {s3_key}')
    return s3_key, head, dec, dec_buf.getvalue()

def restore_drill(db_name:str, bucket:str, *, admin_db_url:str='', key:str|bytes=None, endpoint_url:str=None,
    s3_key:str=None, prefix:str='pg-worm', env:str='prod', region:str='nbg1', s3_client=None,
    replay_fn=None, restore_fn=None, drop_fn=None, dry_run:bool=False)->dict:
    "Verify an EASEBKP1 Hetzner S3 WORM backup: download, decrypt, restore into a scratch Postgres DB, replay deletions, and drop scratch DB."
    t0, ep = time.monotonic(), endpoint_url or os.environ.get('HETZNER_WORM_S3_ENDPOINT', _WORM_ENDPOINT)
    if dry_run: return dict(db_name=db_name, bucket=bucket, env=env, endpoint_url=ep, s3_key=s3_key, status='DRY_RUN', rto_seconds=0.0, replay_ok=None)
    s3 = s3_client or _make_s3_client(region, endpoint_url=ep)
    key_name, head, dec, dump_bytes = _fetch_and_decrypt_backup(s3, bucket, db_name, s3_key=s3_key, prefix=prefix, env=env, key=key)
    safe_base = re.sub(r'[^a-z0-9_]+', '_', db_name.lower()).strip('_')[:24] or 'db'
    scratch_db = f"restore_drill_{safe_base}_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
    if not _SAFE_DB_RE.match(scratch_db): raise ValueError(f'Unsafe scratch DB name: {scratch_db}')
    scratch_url, created, replay_ok = _replace_db_name(admin_db_url, scratch_db) if admin_db_url else scratch_db, False, None
    try:
        if restore_fn: restore_fn(scratch_db, dump_bytes)
        else:
            if not admin_db_url: raise ValueError('admin_db_url is required unless restore_fn is provided.')
            _pg_exec_sql(admin_db_url, f'CREATE DATABASE "{scratch_db}"')
            _pg_restore_bytes(scratch_url, dump_bytes)
        created = True
        if replay_fn: replay_ok = bool(replay_fn(scratch_url))
        return dict(db_name=db_name, scratch_db=scratch_db, bucket=bucket, s3_key=key_name, env=env,
            object_lock_mode=head.get('ObjectLockMode'), version_id=head.get('VersionId'), plaintext_sha256=dec['plaintext_sha256'],
            plaintext_bytes=dec['plaintext_bytes'], replay_ok=replay_ok, status='PASS' if replay_ok is not False else 'FAIL',
            rto_seconds=round(time.monotonic() - t0, 2), audited_at=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))
    finally:
        if created:
            if drop_fn: drop_fn(scratch_db)
            elif admin_db_url:
                try: _pg_exec_sql(admin_db_url, f'DROP DATABASE IF EXISTS "{scratch_db}" WITH (FORCE)')
                except Exception: pass

def restore_drill_local(db_name:str, bucket:str, *, admin_db_url:str='', key:str|bytes=None,
    endpoint_url:str='http://127.0.0.1:18333', s3_key:str=None, prefix:str='pg-worm', env:str='local',
    region:str='nbg1', s3_client=None, replay_fn=None, restore_fn=None, drop_fn=None, dry_run:bool=False)->dict:
    "Local Compose-stack wrapper around `restore_drill` defaulting to local S3 (`http://127.0.0.1:18333`)."
    return restore_drill(db_name, bucket, admin_db_url=admin_db_url, key=key, endpoint_url=endpoint_url, s3_key=s3_key,
        prefix=prefix, env=env, region=region, s3_client=s3_client, replay_fn=replay_fn, restore_fn=restore_fn,
        drop_fn=drop_fn, dry_run=dry_run)

def render_sops_config(dev_recipients:list[str], prod_recipients:list[str], *, path_prefix:str='secrets')->str:
    "Render a .sops.yaml config separating dev and prod Age keys for encrypted .env and tfvars files."
    if not dev_recipients or not prod_recipients: raise ValueError('Both dev_recipients and prod_recipients are required.')
    p = path_prefix.strip('/')
    rules = [dict(path_regex=rf'^{p}/dev/.*\.(env|yaml|json)$', age=','.join(dev_recipients)),
        dict(path_regex=rf'^{p}/prod/.*\.(env|yaml|json)$', age=','.join(prod_recipients))]
    return yaml.safe_dump(dict(creation_rules=rules), sort_keys=False)
