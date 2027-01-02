"Focused tests for solvehetzner read-only guards, Kanzlei PII redaction, Hetzner Cloud/DNS/S3/Costs/Privacy, ops, and local stack."

import base64, io, json, os
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
import threading
from urllib.error import HTTPError
import httpx, pytest, respx, yaml
from solvehetzner import ENDPOINTS, HetznerApi, ReadOnlyViolation, Redactor, assert_read_only, kanzlei_report
from solvehetzner.cli import run_cli
from solvehetzner.dns import ensure_wildcard
from solvehetzner.local_stack import (build_wheelhouse_index, prepare_local_stack, prepare_remote_bootstrap,
    run_local_backup_drill, totp_code, up_local_stack)
from solvehetzner.ops import (backup_worm, decrypt_backup, deploy, publish_wheel, render_alloy_config,
    render_obs_stack, render_sops_config, render_stack, restore_drill)
from solvehetzner.pypi_proxy import make_handler, resolve_pypi_path, sign_s3_request
from solvehetzner.storage import bucket_usage, ensure_bucket, verify_bucket_worm

_PRODUCT_YAML = """id: legal
hostname: legal.ease-ai.de
web:
  port: 5001
  command: [python, -m, legal_doc.app]
workers:
  - id: fast
    command: [python, -m, legal_doc.worker]
"""

def test_read_only_guard_and_kanzlei_redactor():
    assert_read_only('GET', f"{ENDPOINTS['cloud']}/servers")
    assert_read_only('POST', 'https://loki.ease-ai.de/loki/api/v1/query_range')
    for m in ('POST', 'PUT', 'PATCH', 'DELETE'):
        with pytest.raises(ReadOnlyViolation): assert_read_only(m, f"{ENDPOINTS['cloud']}/servers")

    r = Redactor()
    sample = dict(
        msg='Mandant max@kanzlei.de IBAN DE89 3704 0044 0532 0130 00 Steuer-ID: 12 345 678 901 StNr 12/345/67890 Az. 12 C 345/26 IP 192.168.1.42 local 127.0.0.1',
        authorization='Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc1234567890', token='secret-val')
    out = r.scrub(sample)
    assert 'max@kanzlei.de' not in out['msg'] and 'DE89' not in out['msg']
    assert '12 345 678 901' not in out['msg'] and '12/345/67890' not in out['msg'] and '12 C 345/26' not in out['msg']
    assert '192.168.1.42' not in out['msg'] and '127.0.0.1' in out['msg']
    assert out['authorization'].startswith('[REDACTED') and out['token'] == '[REDACTED:TOKEN]' and r.count >= 6

def _mock_hetzner_inventory(rs, *, db_public_port=None, loc='fsn1'):
    app_srv = dict(id=1, name='ease-app-1', status='running', server_type=dict(name='cx32', cores=4, memory=8),
        datacenter=dict(name=f'{loc}-dc14', location=dict(name=loc)),
        public_net=dict(ipv4=dict(ip='203.0.113.10'), firewalls=[dict(firewall=10)]),
        private_net=[dict(ip='10.24.0.10')], labels=dict(role='app', product='core'), volumes=[])
    db_srv = dict(id=2, name='ease-db-1', status='running', server_type=dict(name='cx22', cores=2, memory=4),
        datacenter=dict(name=f'{loc}-dc14', location=dict(name=loc)),
        public_net=dict(ipv4=dict(ip='203.0.113.11'), firewalls=[dict(firewall=11)]),
        private_net=[dict(ip='10.24.0.200')], labels=dict(role='db', product='core'), volumes=[20])
    srvs = [app_srv, db_srv]
    db_rules = [dict(direction='in', protocol='tcp', port=str(db_public_port), source_ips=['0.0.0.0/0'])] if db_public_port else []
    app_fw = dict(id=10, name='app-fw', rules=[dict(direction='in', protocol='tcp', port='443', source_ips=['0.0.0.0/0'])],
        applied_to=[dict(type='server', server=dict(id=1))])
    db_fw = dict(id=11, name='db-fw', rules=db_rules, applied_to=[dict(type='server', server=dict(id=2))])
    fws = [app_fw, db_fw]
    vols = [dict(id=20, name='pg-data', size=40, location=dict(name=loc), server=2, status='available', labels=dict(product='core'))]
    lbs = [dict(id=30, name='ease-lb', load_balancer_type=dict(name='lb11'), location=dict(name=loc),
        public_net=dict(ipv4=dict(ip='203.0.113.1')), targets=[dict(type='server')], services=[dict(protocol='tcp')], labels=dict(product='core'))]
    st_prices = [dict(name='cx32', prices=[dict(location='fsn1', price_monthly=dict(net='6.80'))]),
        dict(name='cx22', prices=[dict(location='fsn1', price_monthly=dict(net='3.79'))])]
    lb_prices = [dict(name='lb11', prices=[dict(location='fsn1', price_monthly=dict(net='5.39'))])]
    pricing = dict(pricing=dict(server_types=st_prices, load_balancer_types=lb_prices,
        volume=dict(price_per_gb_month=dict(net='0.044'))))
    rs.get(f"{ENDPOINTS['cloud']}/servers").mock(return_value=httpx.Response(200, json=dict(servers=srvs, meta=dict(pagination=dict(next_page=None)))))
    rs.get(f"{ENDPOINTS['cloud']}/networks").mock(return_value=httpx.Response(200, json=dict(networks=[dict(id=1, name='ease-net', ip_range='10.24.0.0/24', servers=[1, 2], subnets=[dict(ip_range='10.24.0.0/24')])])))
    rs.get(f"{ENDPOINTS['cloud']}/firewalls").mock(return_value=httpx.Response(200, json=dict(firewalls=fws)))
    rs.get(f"{ENDPOINTS['cloud']}/volumes").mock(return_value=httpx.Response(200, json=dict(volumes=vols)))
    rs.get(f"{ENDPOINTS['cloud']}/load_balancers").mock(return_value=httpx.Response(200, json=dict(load_balancers=lbs)))
    rs.get(f"{ENDPOINTS['cloud']}/zones").mock(return_value=httpx.Response(200, json=dict(zones=[dict(id=100, name='ease-ai.de', mode='primary', ttl=3600, record_count=5, status='ok')])))
    rs.get(f"{ENDPOINTS['cloud']}/zones/ease-ai.de/rrsets").mock(return_value=httpx.Response(200, json=dict(rrsets=[
        dict(name='*.local', type='A', ttl=3600, records=[dict(value='127.0.0.1')], protection=dict(change=False))])))
    rs.get(f"{ENDPOINTS['cloud']}/pricing").mock(return_value=httpx.Response(200, json=pricing))

@pytest.mark.asyncio
async def test_privacy_costs_dns_doctor_and_cli(tmp_path):
    with respx.mock(assert_all_called=False) as rs:
        _mock_hetzner_inventory(rs)
        rs.get('https://loki.ease-ai.de/loki/api/v1/query_range').mock(return_value=httpx.Response(200, json=dict(
            data=dict(result=[dict(stream=dict(product='steuer', level='error'), values=[['1700000000000000000', 'Failed for user@example.de IBAN DE89370400440532013000']])]))))
        rs.get('https://core.ease-ai.de/health/ready').mock(return_value=httpx.Response(200, json=dict(ok=True)))
        async with HetznerApi(env='prod', token='read-tok', loki_url='https://loki.ease-ai.de') as api:
            rep = await api.privacy.audit(env='prod', buckets=[
                dict(name='ease-steuer', location='fsn1', public_blocked=True, versioning=True, object_lock=True, worm_required=True),
                dict(name='ease-worm-nbg1', location='nbg1', public_blocked=True, versioning=True, object_lock=True, worm_required=True, backup_bucket=True)])
            assert rep.status == 'PASS' and rep.score == 100 and rep.failures == 0
            md_path = tmp_path / 'report.md'
            md = kanzlei_report(rep, out=md_path)
            assert 'Hetzner Online GmbH' in md and '§ 203 StGB' in md and md_path.exists()

            est = await api.costs.monthly_estimate(period='2026-12', s3_tb=1.0)
            assert est['period'] == '2026-12' and est['currency'] == 'EUR'
            assert est['total_eur'] == round(6.80 + 3.79 + 1.76 + 5.39 + 6.49, 2)
            assert len(est['items']) == 5 and all('amount' in i and 'project_id' in i for i in est['items'])
            cg = await api.costs.cost_guard(limit_eur=60.0, period='2026-12')
            assert cg['status'] == 'PASS'

            drift_dns = await api.dns.drift('ease-ai.de', {('*.local', 'A'): ['127.0.0.1'], ('core', 'A'): ['203.0.113.1']})
            assert {r['name']: r['status'] for r in drift_dns} == {'*.local': 'MATCH', 'core': 'MISSING'}

            errs = await api.logs.errors(product='steuer')
            assert len(errs) == 1 and 'user@example.de' not in errs[0]['message'] and 'DE89' not in errs[0]['message']

            doc = await api.platform.doctor(env='prod', health_urls=['https://core.ease-ai.de/health/ready'])
            assert doc['endpoints'][0]['ok'] is True
            cli_out = await run_cli('zones', api=api, as_json=True)
            assert 'ease-ai.de' in cli_out

    with respx.mock(assert_all_called=False) as rs:
        _mock_hetzner_inventory(rs, db_public_port=5432, loc='hel1')
        async with HetznerApi(env='prod', token='read-tok') as api:
            bad = await api.privacy.audit(env='prod', buckets=[dict(name='bad-bkt', location='us-east-1', public_blocked=False, versioning=False, worm_required=True, object_lock=False)])
            assert bad.status == 'FAIL' and bad.failures >= 4
            checks = {f.check for f in bad.findings}
            assert {'de_residency', 'db_firewall', 's3_private', 's3_worm'} <= checks

def test_dns_ensure_wildcard_mutating():
    with respx.mock(assert_all_called=False) as rs:
        rs.get(f"{ENDPOINTS['cloud']}/zones/ease-ai.de/rrsets/*.local/A").mock(return_value=httpx.Response(404))
        create_rt = rs.post(f"{ENDPOINTS['cloud']}/zones/ease-ai.de/rrsets").mock(return_value=httpx.Response(201, json=dict(action=dict(id=42))))
        rs.get(f"{ENDPOINTS['cloud']}/actions/42").mock(return_value=httpx.Response(200, json=dict(action=dict(id=42, status='success'))))
        res = ensure_wildcard('ease-ai.de', '*.local', '127.0.0.1', ops_token='ops-tok')
        assert res['action'] == 'created' and create_rt.called
        assert json.loads(create_rt.calls[0].request.content)['records'] == [dict(value='127.0.0.1')]

class _FakeS3:
    def __init__(self): self.objs, self.meta, self.kwargs, self.buckets, self.locks, self.versioned, self.lifecycles = {}, {}, {}, set(), {}, set(), {}
    def list_buckets(self): return dict(Buckets=[dict(Name=b) for b in sorted(self.buckets)])
    def create_bucket(self, Bucket, **kw):
        self.buckets.add(Bucket)
        if kw.get('ObjectLockEnabledForBucket'): self.locks[Bucket] = dict(ObjectLockEnabled='Enabled')
    def put_bucket_versioning(self, Bucket, VersioningConfiguration):
        if VersioningConfiguration.get('Status') == 'Enabled': self.versioned.add(Bucket)
    def get_bucket_versioning(self, Bucket): return dict(Status='Enabled' if Bucket in self.versioned else 'Suspended')
    def put_object_lock_configuration(self, Bucket, ObjectLockConfiguration): self.locks[Bucket] = ObjectLockConfiguration
    def put_bucket_lifecycle_configuration(self, Bucket, LifecycleConfiguration): self.lifecycles[Bucket] = LifecycleConfiguration
    def get_object_lock_configuration(self, Bucket):
        if Bucket not in self.locks: raise KeyError('No lock')
        return dict(ObjectLockConfiguration=self.locks[Bucket])
    def list_objects_v2(self, Bucket, Prefix='', **kw):
        return dict(Contents=[dict(Key=k, Size=len(v), ETag='md5deadbeef') for k, v in self.objs.items() if k.startswith(Prefix)], IsTruncated=False)
    def head_object(self, Bucket, Key):
        kw = self.kwargs.get(Key, {})
        return dict(Metadata=self.meta.get(Key, {}), ObjectLockMode=kw.get('ObjectLockMode'), VersionId='v-1')
    def get_object(self, Bucket, Key): return dict(Body=io.BytesIO(self.objs[Key]))
    def put_object(self, Bucket, Key, Body, Metadata=None, **kw):
        self.objs[Key], self.kwargs[Key] = Body, kw
        if Metadata: self.meta[Key] = Metadata

def test_storage_bucket_worm_usage_and_publish_wheel(tmp_path):
    s3 = _FakeS3()
    created = ensure_bucket('ease-steuer', region='fsn1', versioning=True, object_lock=True, retention_days=35, s3_client=s3)
    assert created['created'] is True and created['object_lock'] is True and created['retention_days'] == 35
    ver = verify_bucket_worm('ease-steuer', region='fsn1', s3_client=s3)
    assert ver['ok'] is True and ver['retention_mode'] == 'COMPLIANCE' and ver['retention_days'] == 35
    zero_lc = ensure_bucket('ease-steuer', region='fsn1', versioning=True, object_lock=True, retention_days=35,
        noncurrent_expiration_days=0, transient_prefixes=[], transient_expiration_days=0, s3_client=s3)
    assert zero_lc['lifecycle_rules'] == 0
    with pytest.raises(ValueError, match='object_lock'):
        ensure_bucket('ease-steuer', region='fsn1', versioning=True, object_lock=True, noncurrent_expiration_days=30, s3_client=s3)
    docs_bkt = ensure_bucket('ease-docs', region='fsn1', versioning=True, noncurrent_expiration_days=30,
        transient_prefixes=['quarantine/', 'tasks/'], transient_expiration_days=7, s3_client=s3)
    assert docs_bkt['lifecycle_rules'] == 3 and len(s3.lifecycles['ease-docs']['Rules']) == 3

    old_sha = 'b' * 64
    s3.put_object('ease-pypi', 'simple/ease-sdk/ease_sdk-0.8.0-py3-none-any.whl', b'old1', Metadata={'sha256': old_sha})
    whl_path = tmp_path / 'ease_sdk-0.9.0-py3-none-any.whl'
    whl_path.write_bytes(b'PK-fake-wheel-bytes')
    res = publish_wheel(tmp_path, 'ease-pypi', s3_client=s3)
    idx = s3.objs['simple/ease-sdk/index.html'].decode()
    assert res['packages'] == ['ease-sdk'] and f"#sha256={res['uploaded'][0]['sha256']}" in idx and res['skipped'] == []
    assert f'ease_sdk-0.8.0-py3-none-any.whl#sha256={old_sha}' in idx

    res_same = publish_wheel(tmp_path, 'ease-pypi', s3_client=s3)
    assert res_same['uploaded'] == [] and len(res_same['skipped']) == 1
    assert res_same['skipped'][0]['sha256'] == res['uploaded'][0]['sha256']

    whl_path.write_bytes(b'PK-tampered-wheel-bytes')
    (tmp_path / 'ease_sdk-0.9.1-py3-none-any.whl').write_bytes(b'PK-sibling-wheel')
    with pytest.raises(ValueError, match='Refusing to overwrite'): publish_wheel(tmp_path, 'ease-pypi', s3_client=s3)
    assert s3.objs['simple/ease-sdk/ease_sdk-0.9.0-py3-none-any.whl'] == b'PK-fake-wheel-bytes'
    assert 'simple/ease-sdk/ease_sdk-0.9.1-py3-none-any.whl' not in s3.objs

    usage = bucket_usage('ease-pypi', s3_client=s3)
    assert usage['objects'] >= 3 and usage['bytes'] > 0

def test_publish_wheel_concurrent_index_retry(tmp_path):
    import hashlib
    class _CasS3(_FakeS3):
        def __init__(self, not_impl=False, reject_if_match=False):
            super().__init__()
            self.not_impl, self.reject_if_match, self.raced = not_impl, reject_if_match, set()
        def _etag(self, key): return f'"{hashlib.md5(self.objs[key]).hexdigest()}"'
        def head_object(self, Bucket, Key):
            if Key not in self.objs: raise KeyError(Key)
            return dict(Metadata=self.meta.get(Key, {}), ETag=self._etag(Key))
        def put_object(self, Bucket, Key, Body, Metadata=None, IfMatch=None, IfNoneMatch=None, **kw):
            if (IfMatch or IfNoneMatch) and self.not_impl:
                err = RuntimeError('NotImplemented')
                err.response = {'Error': {'Code': 'NotImplemented'}, 'ResponseMetadata': {'HTTPStatusCode': 501}}
                raise err
            if IfMatch is not None and self.reject_if_match:
                err = RuntimeError('PreconditionFailed')
                err.response = {'Error': {'Code': 'PreconditionFailed'}, 'ResponseMetadata': {'HTTPStatusCode': 412}}
                raise err
            if Key == 'simple/ease-sdk/index.html' and Key not in self.raced:
                self.raced.add(Key)
                super().put_object(Bucket, 'simple/ease-sdk/ease_sdk-0.9.1-py3-none-any.whl', b'peer', Metadata={'sha256': 'c' * 64})
                super().put_object(Bucket, Key, b'peer-pkg-idx')
            elif Key == 'simple/index.html' and Key not in self.raced:
                self.raced.add(Key)
                super().put_object(Bucket, 'simple/ease-ui/ease_ui-0.1.0-py3-none-any.whl', b'peer-ui', Metadata={'sha256': 'd' * 64})
                super().put_object(Bucket, Key, b'peer-root-idx')
            cur = self.objs.get(Key)
            if (IfNoneMatch == '*' and cur is not None) or (IfMatch is not None and (cur is None or self._etag(Key) != IfMatch)):
                err = RuntimeError('PreconditionFailed')
                err.response = {'Error': {'Code': 'PreconditionFailed'}, 'ResponseMetadata': {'HTTPStatusCode': 412}}
                raise err
            super().put_object(Bucket, Key, Body, Metadata=Metadata, **kw)

    (tmp_path / 'ease_sdk-0.9.0-py3-none-any.whl').write_bytes(b'local-whl')
    s3 = _CasS3()
    res = publish_wheel(tmp_path, 'ease-pypi', s3_client=s3)
    pkg_idx = s3.objs['simple/ease-sdk/index.html'].decode()
    root_idx = s3.objs['simple/index.html'].decode()
    assert 'ease_sdk-0.9.0-py3-none-any.whl' in pkg_idx and 'ease_sdk-0.9.1-py3-none-any.whl' in pkg_idx
    assert 'ease-sdk/' in root_idx and 'ease-ui/' in root_idx and res['packages'] == ['ease-sdk', 'ease-ui']
    s3_501 = _CasS3(not_impl=True)
    assert publish_wheel(tmp_path, 'ease-pypi', s3_client=s3_501)['packages'] == ['ease-sdk']
    s3_hetzner = _CasS3(reject_if_match=True)
    s3_hetzner.objs['simple/ease-sdk/index.html'] = b'old-pkg-idx'
    s3_hetzner.objs['simple/index.html'] = b'old-root-idx'
    s3_hetzner.raced.update({'simple/ease-sdk/index.html', 'simple/index.html'})
    assert publish_wheel(tmp_path, 'ease-pypi', s3_client=s3_hetzner)['packages'] == ['ease-sdk']
    assert 'ease_sdk-0.9.0-py3-none-any.whl' in s3_hetzner.objs['simple/ease-sdk/index.html'].decode()


def test_ops_render_stack_deploy_and_worm_restore(tmp_path):
    ws = tmp_path / 'ws'
    (ws / 'legal-doc' / 'ease').mkdir(parents=True)
    (ws / 'legal-doc' / 'ease' / 'product.yaml').write_text(_PRODUCT_YAML)
    stack = render_stack(ws, env='dev')
    svcs = stack['compose']['services']
    assert svcs['legal']['image'].startswith('${EASE_IMAGE_LEGAL:-ghcr.io/morscerta-crypto/')
    assert svcs['legal']['mem_limit'] == '1g' and svcs['legal-fast']['mem_limit'] == '1536m'
    assert svcs['clamav']['mem_limit'] == '2g' and svcs['ease-llm-relay']['mem_limit'] == '512m'
    from solvehetzner.ops import _render_db_compose
    db_cmd = _render_db_compose()['services']['postgres']['command']
    assert 'max_connections=150' in db_cmd and 'shared_buffers=1GB' in db_cmd and 'max_wal_size=2GB' in db_cmd
    assert svcs['legal-fast']['env_file'] == ['./secrets/dev/legal-worker-fast.env']
    assert 'uptime-kuma' in svcs and svcs['uptime-kuma']['profiles'] == ['obs', 'all']
    assert 'grafana' in svcs and 'loki' in svcs
    assert svcs['caddy']['env_file'] == ['./secrets/dev/caddy.env']
    assert svcs['pypi-proxy']['env_file'] == ['./secrets/dev/pypi-proxy.env']
    assert '--tlsMode' in svcs['zitadel']['command'] and 'start-from-init' in svcs['zitadel']['command']
    assert './certs/ca-bundle.crt:/etc/ease/ca-bundle.crt:ro' in svcs['zitadel']['volumes']
    assert svcs['zitadel']['environment']['SSL_CERT_FILE'] == '/etc/ease/ca-bundle.crt'
    assert svcs['zitadel-login']['image'].startswith('ghcr.io/zitadel/zitadel-login@sha256:') and ':latest' not in svcs['zitadel']['image']
    assert svcs['zitadel-login']['environment']['CUSTOM_REQUEST_HEADERS'] == 'Host:auth.dev.ease-ai.de'
    assert 'mailpit' in svcs and 'mailpit_data' in stack['compose']['volumes']
    assert './certs/root.crt:/etc/ease/mailpit-ca.crt:ro' in svcs['legal']['volumes']
    assert './certs/root.crt:/etc/ease/mailpit-ca.crt:ro' in svcs['legal-fast']['volumes']
    assert 'ease-mail-relay' not in svcs
    assert svcs['ease-llm-relay']['image'].startswith('${EASE_IMAGE_EASE_LLM_RELAY:-ghcr.io/morscerta-crypto/')
    assert './llm-relay.json:/etc/ease/llm-relay.json:ro' in svcs['ease-llm-relay']['volumes']
    assert 'handle /favicon.ico {\n    respond 204\n  }' in stack['caddyfile']
    assert 'handle /ui/v2/login*' in stack['caddyfile'] and 'reverse_proxy zitadel-login:3000' in stack['caddyfile']
    assert 'reverse_proxy pypi-proxy:8080' in stack['caddyfile'] and 'header_up -Authorization' in stack['caddyfile']
    assert 'on_demand_tls' not in stack['caddyfile'] and 'sign_s3_request' in stack['pypi_proxy']
    prod_svcs = render_stack(ws, env='prod')['compose']['services']
    assert 'mailpit' not in prod_svcs and 'SSL_CERT_FILE' not in (prod_svcs['zitadel'].get('environment') or {})

    (ws / 'kanzlei-website' / 'ease').mkdir(parents=True)
    (ws / 'kanzlei-website' / 'ease' / 'product.yaml').write_text('id: kanzlei\nhostname: kanzlei.ease-ai.de\ncustom_domains:\n  mode: public_website\nweb:\n  port: 8000\n')
    stack_k = render_stack(ws, env='dev')
    assert 'ask http://core:8000/internal/caddy/allow' in stack_k['caddyfile']
    assert 'route {\n    request_header -X-Ease-Upstream\n    forward_auth http://core:8000' in stack_k['caddyfile']
    assert 'uri /internal/caddy/route' in stack_k['caddyfile'] and 'header_up Host core:8000' in stack_k['caddyfile']
    assert 'copy_headers X-Ease-Upstream' in stack_k['caddyfile'] and 'reverse_proxy {http.request.header.X-Ease-Upstream}' in stack_k['caddyfile']
    assert 'header_up -X-Ease-Upstream' in stack_k['caddyfile']
    stack_k_loc = render_stack(ws, env='local')
    assert 'sites.local.ease-ai.de' in stack_k_loc['caddyfile'] and 'reverse_proxy kanzlei:8000' in stack_k_loc['caddyfile']
    ws_p = tmp_path / 'ws-portal'
    (ws_p / 'steuerberater-platform' / 'ease').mkdir(parents=True)
    (ws_p / 'steuerberater-platform' / 'ease' / 'product.yaml').write_text('id: steuer\nhostname: steuer.ease-ai.de\ncustom_domains:\n  mode: client_portal\nweb:\n  port: 8000\n')
    assert 'ask http://core:8000/internal/caddy/allow' in render_stack(ws_p, env='dev')['caddyfile']

    prev = 'ghcr.io/morscerta-crypto/legal@sha256:' + '0' * 64
    digest = 'ghcr.io/morscerta-crypto/legal@sha256:' + 'a' * 64
    calls, deploy_env = [], tmp_path / '.env'
    deploy_env.write_text('# pinned images\nEASE_IMAGE_OTHER=keep\nEASE_IMAGE_LEGAL=' + prev + '\n')
    with pytest.raises(ValueError): deploy('legal', 'ghcr.io/morscerta-crypto/legal:latest')
    with respx.mock(assert_all_called=False) as rs:
        rs.get('https://legal.dev.ease-ai.de/health/ready').mock(return_value=httpx.Response(503))
        with pytest.raises(RuntimeError):
            deploy('legal', digest, previous_digest=prev, health_url='https://legal.dev.ease-ai.de/health/ready',
                env_file=deploy_env, runner=lambda c, e: calls.append((c, e)))
        assert calls[1][1] == {'EASE_IMAGE_LEGAL': digest} and calls[2][1] == {'EASE_IMAGE_LEGAL': prev}
        assert f'EASE_IMAGE_LEGAL={prev}' in deploy_env.read_text()
    with respx.mock(assert_all_called=False) as rs:
        rs.get('https://legal.dev.ease-ai.de/health/ready').mock(return_value=httpx.Response(200))
        act = rs.post('https://core.dev.ease-ai.de/v1/deployments/activate').mock(return_value=httpx.Response(200, json=dict(ok=True)))
        deploy('legal', digest, health_url='https://legal.dev.ease-ai.de/health/ready',
            rsc_url='https://core.dev.ease-ai.de', service_token='svc-tok', env_file=deploy_env, runner=lambda c, e: calls.append((c, e)))
        assert json.loads(act.calls[0].request.content)['revision'] == digest
        env_txt = deploy_env.read_text()
        assert f'EASE_IMAGE_LEGAL={digest}' in env_txt and 'EASE_IMAGE_OTHER=keep' in env_txt and '# pinned images' in env_txt

    key, raw_dump, s3 = os.urandom(32), b'PGDMP-mandant-geheim-payload-203-stgb' * 16, _FakeS3()
    key_b64 = base64.urlsafe_b64encode(key).decode('ascii')
    dry = backup_worm('ease_core', 'ease-worm-nbg1', env='prod', retention_days=35, dry_run=True)
    assert dry['dry_run'] is True and dry['endpoint_url'] == 'https://nbg1.your-objectstorage.com' and dry['region'] == 'nbg1'
    bkp = backup_worm('ease_core', 'ease-worm-nbg1', env='prod', key=key_b64, retention_days=35, s3_client=s3, dump_fn=lambda _: raw_dump)
    blob = s3.objs[bkp['key']]
    assert blob.startswith(b'EASEBKP1') and raw_dump not in blob
    out = io.BytesIO()
    dec = decrypt_backup(io.BytesIO(blob), out, key_b64, bkp['scope'])
    assert out.getvalue() == raw_dump and dec['plaintext_sha256'] == bkp['plaintext_sha256']
    restored, dropped = [], []
    drill = restore_drill('ease_core', 'ease-worm-nbg1', env='prod', key=key_b64, s3_client=s3,
        restore_fn=lambda db, data: restored.append((db, data)), drop_fn=dropped.append, replay_fn=lambda _: True)
    assert drill['status'] == 'PASS' and drill['object_lock_mode'] == 'COMPLIANCE' and dropped == [restored[0][0]]
    cfg = render_sops_config(['age1devkey'], ['age1prodkey'])
    assert 'secrets/dev/' in cfg and 'secrets/prod/' in cfg

_CORE_YAML = """id: core
hostname: core.ease-ai.de
lifecycle: {runtime: stopped}
web:
  port: 8000
  command: [ease-core, serve]
workers:
  - id: platform-jobs
    environment_file_suffix: worker
    command: [ease-core-worker]
database:
  extensions: [citext, pgcrypto]
  migration_command: [ease-core, migrate]
  runtime_role: core_runtime
  migration_role: core_migrator
"""

_STEUER_YAML = """id: steuer
hostname: steuer.ease-ai.de
lifecycle: {runtime: stopped}
web:
  port: 8000
  command: [python, -m, steuerberater_platform.app]
  environment_names: [EASE_CLAMAV_URL]
workers:
  - id: encrypted-documents
    command: [python, -m, steuerberater_platform.worker]
budget:
  model_monthly_eur: 25.00
database:
  extensions: [citext]
  migration_command: [python, -m, steuerberater_platform.migrate]
  runtime_role: steuer_runtime
  migration_role: steuer_migrator
  worker_role: steuer_worker
  privacy_role: steuer_privacy
"""

def test_local_stack_prepare_hetzner_defaults_and_idempotency(tmp_path):
    assert totp_code('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', now=59) == '287082'
    ws = tmp_path / 'ws'
    (ws / 'rsc' / 'ease').mkdir(parents=True)
    (ws / 'rsc' / 'Dockerfile').write_text('FROM python:3.13-slim\n')
    (ws / 'rsc' / 'ease' / 'product.yaml').write_text(_CORE_YAML)
    (ws / 'steuerberater-platform' / 'ease').mkdir(parents=True)
    (ws / 'steuerberater-platform' / 'Dockerfile').write_text('FROM python:3.13-slim\n')
    (ws / 'steuerberater-platform' / 'ease' / 'product.yaml').write_text(_STEUER_YAML)
    (ws / 'ease-llm-relay').mkdir()
    (ws / 'ease-llm-relay' / 'Dockerfile').write_text('FROM python:3.13-slim\n')

    sdir = tmp_path / 'state'
    res = prepare_local_stack(ws, state_dir=sdir)
    assert set(res['products']) == {'core', 'steuer'}
    comp = yaml.safe_load((sdir / 'compose.yaml').read_text())
    svcs = comp['services']
    for name in ('postgres', 's3', 'mailpit', 'greenmail', 'zitadel', 'llm-mock', 'stripe-mock', 'bootstrap-db', 'bootstrap-zitadel',
        'bootstrap-core', 'core', 'core-migrate', 'core-monitor',
        'ease-llm-relay', 'llm-relay-migrate', 'caddy',
        'backup-runner', 'uptime-kuma', 'grafana', 'loki', 'steuer', 'steuer-migrate', 'steuer-encrypted-documents', 'clamav'):
        assert name in svcs
    core_env = dict(ln.split('=', 1) for ln in (sdir / 'env' / 'core.env').read_text().splitlines() if '=' in ln)
    cw_env = dict(ln.split('=', 1) for ln in (sdir / 'env' / 'core-worker.env').read_text().splitlines() if '=' in ln)
    assert core_env['EASE_STRIPE_MODE'] == 'test' and core_env['EASE_STRIPE_API_BASE_URL'] == 'http://stripe-mock:8091'
    assert core_env['EASE_EMAIL_REPLY_TO'] == 'support@ease-ai.de' and cw_env['EASE_EMAIL_REPLY_TO'] == 'support@ease-ai.de'
    assert core_env['EASE_CATALOGUE_URL'] == 'https://local.ease-ai.de' and cw_env['EASE_CATALOGUE_URL'] == 'https://local.ease-ai.de'
    assert core_env['EASE_METRICS_TOKEN'] and cw_env['EASE_METRICS_TOKEN'] == core_env['EASE_METRICS_TOKEN']
    assert 'respond /metrics 404' in (sdir / 'Caddyfile').read_text()
    alloy_txt = (sdir / 'config.alloy').read_text()
    assert 'prometheus.scrape "products"' in alloy_txt and '"__address__" = "core:8000"' in alloy_txt and 'sys.env("EASE_METRICS_TOKEN")' in alloy_txt
    assert "'_service_specs.json'" in (sdir / 'bootstrap' / 'bootstrap_core.py').read_text()
    assert 'steuer' in json.loads((sdir / 'manifests' / '_service_specs.json').read_text())
    assert "'enabled', 'running'" in (sdir / 'bootstrap' / 'bootstrap_core.py').read_text()
    assert core_env['EASE_STRIPE_TAX_RATE_ID'] == 'txr_local_de_vat_19' and core_env['EASE_BILLING_OWNER_ONLY'] == '0'
    assert cw_env['EASE_STRIPE_API_BASE_URL'] == 'http://stripe-mock:8091' and cw_env['EASE_STRIPE_SECRET_KEY'].startswith('sk_test_local_')
    assert 'stripe.local.ease-ai.de' in (sdir / 'Caddyfile').read_text() and (sdir / 'bootstrap' / 'stripe_mock.py').is_file()
    assert json.loads((sdir / 'live-config.json').read_text())['stripe_mock_url'] == 'http://127.0.0.1:18091'
    assert core_env['S3_REGION'] == 'fsn1' and core_env['MISTRAL_BASE_URL'] == 'http://ease-llm-relay:8095/mistral/v1'
    assert core_env['VERTEX_AI_BASE_URL'] == 'http://ease-llm-relay:8095/vertex'
    assert 'MISTRAL_UPSTREAM_URL=http://llm-mock:8090/v1' in (sdir / 'env' / 'llm-relay.env').read_text()
    assert 'EASE_LLM_PRIORITY=batch' in (sdir / 'env' / 'core-worker.env').read_text()
    assert 'EASE_LLM_PRIORITY=batch' in (sdir / 'env' / 'steuer-worker-encrypted-documents.env').read_text()
    assert 'EASE_LLM_PRIORITY' not in core_env
    assert 'prometheus.scrape "llm_relay"' in (sdir / 'config.alloy').read_text()
    llm_cfg = json.loads((sdir / 'llm-relay.json').read_text())
    assert llm_cfg['products']['steuer']['monthly_eur'] == 25.0 and llm_cfg['products']['steuer']['token_env'] == 'LLM_RELAY_TOKEN_STEUER'
    assert 'IONOS_AI_BASE_URL' not in core_env and 'IONOS_API_TOKEN' not in core_env
    assert 'HETZNER_WORM_S3_ENDPOINT' in (sdir / 'env' / 'backup.env').read_text()
    assert 'ZITADEL_TLS_ENABLED=false' in (sdir / 'env' / 'zitadel.env').read_text()
    assert '/totp/verify' in (sdir / 'bootstrap' / 'bootstrap_zitadel.py').read_text()

    s3 = _FakeS3()
    drill_res = run_local_backup_drill(sdir, s3_client=s3, dump_fn=lambda _: b'PGDMP-test',
        restore_fn=lambda db, data: None, drop_fn=lambda db: None, replay_fn=lambda _: True)
    assert drill_res['status'] == 'PASS' and drill_res['backup']['region'] == 'nbg1'

    dists = tmp_path / 'dists'
    dists.mkdir()
    (dists / 'ease_sdk-4.9.0-py3-none-any.whl').write_bytes(b'PK-wheel')
    wh = build_wheelhouse_index(dists)
    assert wh['packages'] == ['ease-sdk']

    cmds, up_s3 = [], _FakeS3()
    up = up_local_stack(ws, state_dir=sdir, product_ids={'steuer'}, build=True, dist_dir=dists, runner=cmds.append, s3_client=up_s3)
    assert up['profiles'] == ['steuer'] and len(cmds) == 7 and 'ease-local-steuer' in up_s3.buckets
    assert up_local_stack(ws, state_dir=sdir, product_ids={'all'}, runner=[].append, s3_client=_FakeS3())['profiles'] == ['steuer']
    assert up_local_stack(ws, state_dir=sdir, product_ids=None, runner=[].append, s3_client=_FakeS3())['profiles'] == ['steuer']
    assert up_local_stack(ws, state_dir=sdir, product_ids={'core'}, runner=[].append, s3_client=_FakeS3())['profiles'] == []
    assert up_local_stack(ws, state_dir=sdir, product_ids={'steuer', 'obs'}, runner=[].append, s3_client=_FakeS3())['profiles'] == ['steuer', 'obs']

    (sdir / 'env' / 'steuer.env').write_text((sdir / 'env' / 'steuer.env').read_text().replace('pending-bootstrap', 'real-oidc-val'))
    lcfg_mut = json.loads((sdir / 'live-config.json').read_text())
    lcfg_mut['roles']['owner'].update(totp_secret='JBSWY3DPEHPK3PXP', user_id='u-1')
    (sdir / 'live-config.json').write_text(json.dumps(lcfg_mut))
    prepare_local_stack(ws, state_dir=sdir)
    s_env2 = dict(ln.split('=', 1) for ln in (sdir / 'env' / 'steuer.env').read_text().splitlines() if '=' in ln)
    lcfg2 = json.loads((sdir / 'live-config.json').read_text())
    assert s_env2['OIDC_CLIENT_ID'] == 'real-oidc-val' and lcfg2['roles']['owner']['totp_secret'] == 'JBSWY3DPEHPK3PXP'

def test_wheelhouse_local_first_and_upstream_proxy(tmp_path):
    from solvehetzner.local_stack import _wheelhouse_handler
    dists = tmp_path / 'dists'
    dists.mkdir()
    (dists / 'ease_sdk-4.9.0-py3-none-any.whl').write_bytes(b'PK-local-sdk')
    build_wheelhouse_index(dists)

    seen = []
    upstream = {'/simple/fh-pyinstrument/': (b'<a href="fh_pyinstrument-0.0.3-py3-none-any.whl">fh</a>', 'text/html; charset=utf-8'),
        '/simple/fh-pyinstrument/fh_pyinstrument-0.0.3-py3-none-any.whl': (b'PK-remote-pyi', 'application/octet-stream')}
    class _Resp(io.BytesIO):
        def __init__(self, data, ctype):
            super().__init__(data)
            self.status, self.headers = 200, {'Content-Type': ctype, 'Content-Length': str(len(data))}
        def __enter__(self): return self
        def __exit__(self, *a): pass
    def _opener(req, timeout=30):
        path = '/' + req.full_url.split('://', 1)[1].split('/', 1)[1]
        seen.append((req.get_method(), path, req.get_header('Authorization')))
        if path not in upstream: raise HTTPError(req.full_url, 404, 'Not Found', {}, None)
        return _Resp(*upstream[path])

    srv = ThreadingHTTPServer(('127.0.0.1', 0), _wheelhouse_handler(dists,
        upstream_url='https://pypi.ease-ai.de/simple/', auth_header='Basic dGVzdA==', opener=_opener))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f'http://127.0.0.1:{srv.server_address[1]}'
        assert b'ease_sdk-4.9.0-py3-none-any.whl' in httpx.get(f'{base}/simple/ease-sdk/').content
        assert httpx.get(f'{base}/ease_sdk-4.9.0-py3-none-any.whl').content == b'PK-local-sdk'
        assert seen == []
        redir = httpx.get(f'{base}/simple/FH_Pyinstrument', follow_redirects=False)
        assert redir.status_code == 301 and redir.headers['location'] == '/simple/fh-pyinstrument/'
        assert b'fh_pyinstrument-0.0.3' in httpx.get(f'{base}/simple/fh-pyinstrument/').content
        head = httpx.head(f'{base}/simple/fh-pyinstrument/fh_pyinstrument-0.0.3-py3-none-any.whl')
        assert head.status_code == 200 and head.headers['content-length'] == str(len(b'PK-remote-pyi'))
        assert httpx.get(f'{base}/simple/fh-pyinstrument/fh_pyinstrument-0.0.3-py3-none-any.whl').content == b'PK-remote-pyi'
        assert httpx.get(f'{base}/simple/missing-pkg/').status_code == 404
        assert httpx.get(f'{base}/simple/%2e%2e/secret').status_code == 404
        assert all(auth == 'Basic dGVzdA==' for _, _, auth in seen)
        assert not any('secret' in path for _, path, _ in seen)
        assert [p.name for p in dists.glob('*.whl')] == ['ease_sdk-4.9.0-py3-none-any.whl']
        (dists / 'ease_sdk-4.9.0-py3-none-any.whl').unlink()
        build_wheelhouse_index(dists)
        assert not (dists / 'simple' / 'ease-sdk').exists()
        assert httpx.get(f'{base}/simple/ease-sdk/').status_code == 404
    finally:
        srv.shutdown()
        srv.server_close()

def test_pypi_proxy_and_remote_bootstrap(tmp_path):
    assert resolve_pypi_path('/simple') == ('/simple/', None)
    assert resolve_pypi_path('/simple/') == (None, 'simple/index.html')
    assert resolve_pypi_path('/simple/Ease_SDK') == ('/simple/ease-sdk/', None)
    assert resolve_pypi_path('/simple/Ease_SDK/') == (None, 'simple/ease-sdk/index.html')
    assert resolve_pypi_path('/simple/ease_sdk/ease_sdk-1.0.0-py3-none-any.whl') == (None, 'simple/ease-sdk/ease_sdk-1.0.0-py3-none-any.whl')
    for bad in ('/', '/simple/../secret', '/simple/ease-sdk/secret.env', '/simple/a/b/c.whl'): assert resolve_pypi_path(bad) == (None, None)

    url, hdrs = sign_s3_request('GET', 'https://fsn1.your-objectstorage.com', 'fsn1', 'ease-pypi',
        'simple/ease-sdk/index.html', 'AKIA', 'SECRET', now=datetime(2026, 12, 18, 10, 0, 0, tzinfo=timezone.utc))
    assert url == 'https://fsn1.your-objectstorage.com/ease-pypi/simple/ease-sdk/index.html'
    assert hdrs['Authorization'].startswith('AWS4-HMAC-SHA256 Credential=AKIA/20261218/fsn1/s3/aws4_request,')

    objs = {'/ease-pypi/simple/ease-sdk/index.html': (b'<a href="x.whl">x</a>', 'text/html; charset=utf-8')}
    class _Resp(io.BytesIO):
        def __init__(self, data, ctype):
            super().__init__(data)
            self.headers = {'Content-Type': ctype, 'Content-Length': str(len(data))}
        def __enter__(self): return self
        def __exit__(self, *a): pass
    def _opener(req, timeout=30):
        path = '/' + req.full_url.split('://', 1)[1].split('/', 1)[1]
        if path not in objs: raise HTTPError(req.full_url, 403, 'Forbidden', {}, None)
        return _Resp(*objs[path])
    cfg = dict(bucket='ease-pypi', region='fsn1', endpoint='https://fsn1.your-objectstorage.com',
        prefix='simple', access_key='ak', secret_key='sk')
    srv = ThreadingHTTPServer(('127.0.0.1', 0), make_handler(cfg, opener=_opener))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f'http://127.0.0.1:{srv.server_address[1]}'
        assert httpx.get(f'{base}/health').text == 'ok\n'
        assert httpx.get(f'{base}/simple/Ease_SDK', follow_redirects=False).headers['location'] == '/simple/ease-sdk/'
        assert b'x.whl' in httpx.get(f'{base}/simple/ease_sdk/').content
        assert httpx.get(f'{base}/simple/missing/').status_code == 404
    finally:
        srv.shutdown()
        srv.server_close()

    ws = tmp_path / 'ws'
    (ws / 'rsc' / 'ease').mkdir(parents=True)
    (ws / 'rsc' / 'ease' / 'product.yaml').write_text(_CORE_YAML)
    (ws / 'steuerberater-platform' / 'ease').mkdir(parents=True)
    (ws / 'steuerberater-platform' / 'ease' / 'product.yaml').write_text(_STEUER_YAML)
    out = prepare_remote_bootstrap(ws, tmp_path / 'bundle', env='dev', pypi_hash='$2a$14$hash', s3_access_key='ak', s3_secret_key='sk',
        owner_subject='test-owner-subject', surface='core', sites_ip='2.31.213.161')
    app_d, db_d = tmp_path / 'bundle' / 'app', tmp_path / 'bundle' / 'db'
    assert set(out['products']) == {'core', 'steuer'}
    core_env = (app_d / 'secrets' / 'dev' / 'core.env').read_text()
    assert 'EASE_OWNER_ISSUER=https://auth.dev.ease-ai.de' in core_env and 'EASE_OWNER_SUBJECT=test-owner-subject' in core_env and 'EASE_SURFACE=core' in core_env
    assert 'EASE_CATALOGUE_URL=https://dev.ease-ai.de' in core_env
    assert 'EASE_SITES_CNAME=sites.dev.ease-ai.de' in core_env and 'EASE_SITES_IP=2.31.213.161' in core_env
    prepare_remote_bootstrap(ws, tmp_path / 'bundle', env='dev', pypi_hash='$2a$14$hash', s3_access_key='ak', s3_secret_key='sk')
    core_env2 = (app_d / 'secrets' / 'dev' / 'core.env').read_text()
    assert 'EASE_OWNER_ISSUER=https://auth.dev.ease-ai.de' in core_env2 and 'EASE_OWNER_SUBJECT=test-owner-subject' in core_env2 and 'EASE_SURFACE=core' in core_env2
    assert 'EASE_SITES_CNAME=sites.dev.ease-ai.de' in core_env2 and 'EASE_SITES_IP=2.31.213.161' in core_env2
    caddy_txt = (app_d / 'Caddyfile').read_text()
    core_blk = caddy_txt.split('core.dev.ease-ai.de {')[1].split('\n\n')[0]
    admin_blk = caddy_txt.split('admin.dev.ease-ai.de {')[1].split('\n\n')[0]
    assert 'client_auth' not in core_blk and 'respond @admin_blocked 404' in core_blk
    assert 'mode require_and_verify' in admin_blk and 'pem_file /etc/caddy/admin-ca.pem' in admin_blk and 'X-Robots-Tag' in admin_blk
    assert 'path / /admin /admin/* /login /auth/callback /logout /ease-assets/* /favicon.ico' in admin_blk and 'respond 404' in admin_blk
    assert 'EASE_ADMIN_URL=https://admin.dev.ease-ai.de' in core_env and 'EASE_ADMIN_URL=https://admin.dev.ease-ai.de' in core_env2
    prepare_remote_bootstrap(ws, tmp_path / 'bundle-no-mtls', env='dev', pypi_hash='$2a$14$hash', s3_access_key='ak', s3_secret_key='sk', admin_mtls=False)
    assert 'admin.dev.ease-ai.de' not in (tmp_path / 'bundle-no-mtls' / 'app' / 'Caddyfile').read_text()
    assert 'EASE_ADMIN_URL' not in (tmp_path / 'bundle-no-mtls' / 'app' / 'secrets' / 'dev' / 'core.env').read_text()
    assert './certs/admin-ca.pem:/etc/caddy/admin-ca.pem:ro' in yaml.safe_load((app_d / 'compose.yaml').read_text())['services']['caddy']['volumes']
    from solvehetzner.local_stack import ensure_admin_mtls
    mtls = ensure_admin_mtls(tmp_path / 'admin-mtls', env='dev', client_cn='admin@ease-ai.de', p12_password='pw')
    assert all(p.is_file() for p in mtls.values()) and (mtls['ca_key'].stat().st_mode & 0o777) == 0o600
    assert (app_d / 'pypi_proxy.py').is_file() and (app_d / 'bootstrap-app.sh').stat().st_mode & 0o111
    assert 'PYPI_S3_BUCKET=ease-pypi' in (app_d / 'secrets' / 'dev' / 'pypi-proxy.env').read_text()
    assert "PYPI_HASH='$2a$14$hash'" in (app_d / 'secrets' / 'dev' / 'caddy.env').read_text()
    st_env = (app_d / 'secrets' / 'dev' / 'steuer.env').read_text()
    assert 'EASE_PUBLIC_BASE_URL=https://steuer.dev.ease-ai.de' in st_env and '10.24.0.200:5432/ease_steuer' in st_env
    assert 'OIDC_CLIENT_ID=' in st_env and 'S3_BUCKET=ease-dev-steuer' in st_env
    assert 'EASE_EMAIL_PROVIDER=smtp' in st_env and 'EASE_SMTP_HOST=mailpit' in st_env and 'EASE_SMTP_CA_FILE=/etc/ease/mailpit-ca.crt' in st_env
    assert (app_d / 'certs' / 'root.crt').is_file() and (app_d / 'secrets' / 'dev' / 'mailpit.env').is_file()
    assert not (app_d / 'mail-relay.toml').exists()
    assert not (app_d / 'secrets' / 'dev' / 'stripe-mock.env').exists()
    assert '10.24.0.200:5432/ease_llm_relay' in (app_d / 'secrets' / 'dev' / 'ease-llm-relay-migrate.env').read_text()
    assert json.loads((app_d / 'llm-relay.json').read_text())['products']['steuer']['monthly_eur'] == 5.0
    assert 'ZITADEL_FIRSTINSTANCE_LOGINCLIENTPATPATH=/zitadel-init/login-client.pat' in (app_d / 'secrets' / 'dev' / 'zitadel.env').read_text()
    assert 'ensure_login_client_pat' in (app_d / 'bootstrap_zitadel.py').read_text()
    assert 'ensure_smtp' in (app_d / 'bootstrap_zitadel.py').read_text() and '/admin/v1/smtp' in (app_d / 'bootstrap_zitadel.py').read_text()
    assert '://admin.' in (app_d / 'bootstrap_zitadel.py').read_text() and '/oidc_config' in (app_d / 'bootstrap_zitadel.py').read_text()
    assert 'steuer_privacy:' in (app_d / 'secrets' / 'dev' / 'steuer-worker-encrypted-documents.env').read_text()
    prod_out = prepare_remote_bootstrap(ws, tmp_path / 'bundle-prod', env='prod', pypi_hash='$2a$14$hash', s3_access_key='ak', s3_secret_key='sk')
    prod_st = (tmp_path / 'bundle-prod' / 'app' / 'secrets' / 'prod' / 'steuer.env').read_text()
    prod_cw = (tmp_path / 'bundle-prod' / 'app' / 'secrets' / 'prod' / 'core-worker.env').read_text()
    assert 'EASE_EMAIL_PROVIDER=lettermint' in prod_st and 'EASE_EMAIL_SENDER=noreply@mail.ease-ai.de' in prod_st
    assert 'EASE_CATALOGUE_URL=https://ease-ai.de' in prod_st and 'EASE_CATALOGUE_URL=https://ease-ai.de' in prod_cw
    assert 'EASE_EMAIL_EXTERNAL_SENDER=noreply@notify.ease-ai.de' in prod_st and 'EASE_EMAIL_INBOUND_DOMAIN=reply.ease-ai.de' in prod_st
    assert 'EASE_EMAIL_INGRESS_SECRET=' in prod_cw
    assert not (tmp_path / 'bundle-prod' / 'app' / 'secrets' / 'prod' / 'mailpit.env').exists() and prod_out['env'] == 'prod'
    db_comp = (db_d / 'compose.yaml').read_text()
    assert 'image: ease-postgres:17' in db_comp and 'network: host' in db_comp and 'network_mode: host' in db_comp and 'ports:' not in db_comp
    assert 'archive_mode=off' in db_comp and 'pgvector' not in db_comp
    assert 'archive_mode=on' in (tmp_path / 'bundle-prod' / 'db' / 'compose.yaml').read_text()
    assert 'FROM postgres:17@sha256:' in (db_d / 'Dockerfile').read_text() and 'pgbackrest' in (db_d / 'Dockerfile').read_text()
    assert 'docker compose up -d --build --wait postgres' in (db_d / 'bootstrap-db.sh').read_text()
    assert './pgbackrest.conf:/etc/pgbackrest/pgbackrest.conf:ro' in db_comp and './pgbackrest.env' in db_comp
    assert 'repo1-s3-bucket=ease-dev-pgbackrest' in (db_d / 'pgbackrest.conf').read_text()
    assert 'PGBACKREST_REPO1_S3_KEY=ak' in (db_d / 'pgbackrest.env').read_text() and (db_d / 'systemd' / 'ease-pgbackrest-backup.timer').is_file()
    assert 'listen_addresses=10.24.0.200,127.0.0.1' in db_comp and 'CREATE ROLE "steuer_privacy"' in (db_d / 'init-db.sql').read_text()


def test_legal_graph_roles_and_startup(tmp_path):
    ws = tmp_path / 'ws'
    (ws / 'legal-doc' / 'ease').mkdir(parents=True)
    (ws / 'legal-doc' / 'ease' / 'product.yaml').write_text(_PRODUCT_YAML + 'uses_legal_graph: true\ndatabase:\n  worker_role: legal_worker\n')
    (ws / 'legal-graph').mkdir(parents=True)
    (ws / 'legal-graph' / 'Dockerfile').write_text('FROM python:3.13-slim\nCMD ["legal-graph", "batch"]\n')
    stack = render_stack(ws, env='dev')
    svcs, vols = stack['compose']['services'], stack['compose']['volumes']
    assert svcs['legal-graph-migrate']['command'] == ['legal-graph', 'migrate']
    assert svcs['legal-graph']['command'] == ['legal-graph', 'batch', '--limit', '20']
    assert svcs['legal-graph']['volumes'] == ['legal_graph_raw:/graph-raw'] and 'legal_graph_raw' in vols
    assert svcs['legal-graph']['depends_on'] == {'legal-graph-migrate': {'condition': 'service_completed_successfully'}}
    assert svcs['legal']['depends_on']['legal-graph-migrate'] == {'condition': 'service_completed_successfully'}
    sched = stack['schedules']['legal-graph-batch']
    assert not sched['paused'] and 'OnCalendar=hourly' in sched['timer']
    out = prepare_remote_bootstrap(ws, tmp_path / 'bundle', env='dev', pypi_hash='$2a$14$hash',
        s3_access_key='ak', s3_secret_key='sk', graph_s3_access_key='gak', graph_s3_secret_key='gsk')
    app_d, db_d = tmp_path / 'bundle' / 'app', tmp_path / 'bundle' / 'db'
    init_sql = (db_d / 'init-db.sql').read_text()
    for role in ('legal_graph', 'legal_graph_reader', 'legal_graph_importer'): assert f'CREATE ROLE "{role}"' in init_sql
    assert 'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO "legal_graph_reader"' not in init_sql
    assert 'postgresql://legal_graph_reader:' in (app_d / 'secrets' / 'dev' / 'legal.env').read_text()
    w_env = (app_d / 'secrets' / 'dev' / 'legal-worker-fast.env').read_text()
    assert 'WORKER_DATABASE_URL=postgresql://legal_worker:' in w_env and 'EASE_WRITER_DATABASE_URL=postgresql://legal_worker:' in w_env
    assert 'LEGAL_GRAPH_MIGRATION_URL=postgresql://legal_graph:' in (app_d / 'secrets' / 'dev' / 'legal-graph-migrate.env').read_text()
    lg_env = (app_d / 'secrets' / 'dev' / 'legal-graph.env').read_text()
    assert 'LEGAL_GRAPH_IMPORT_URL=postgresql://legal_graph_importer:' in lg_env
    assert 'LEGAL_GRAPH_RAW=/graph-raw' in lg_env and 'LEGAL_GRAPH_S3_BUCKET=ease-dev-legal-graph' in lg_env
    assert 'LEGAL_GRAPH_DR_BUCKET=ease-dev-legal-graph-dr' in lg_env
    assert 'AWS_ACCESS_KEY_ID=gak' in lg_env and 'AWS_SECRET_ACCESS_KEY=gsk' in lg_env and 'AWS_ACCESS_KEY_ID=ak' not in lg_env
    assert (app_d / 'systemd' / 'legal-graph-batch.timer').is_file() and out['env'] == 'dev'
    (ws / 'legal-doc' / 'ease' / 'product.yaml').write_text(_PRODUCT_YAML + 'uses_legal_graph: true\nlifecycle: {runtime: stopped}\n')
    paused = render_stack(ws, env='dev', include_stopped=True)['schedules']['legal-graph-batch']
    assert paused['paused'] and 'ConditionPathExists=/srv/ease/.legal-graph-batch.enabled' in paused['timer'] and 'OnCalendar=\n' in paused['timer']
    # Second consumer (`steuer` with uses_legal_graph) keeps batch active even while `legal` is stopped
    (ws / 'steuerberater-platform' / 'ease').mkdir(parents=True)
    (ws / 'steuerberater-platform' / 'ease' / 'product.yaml').write_text(
        'id: steuer\nhostname: steuer.ease-ai.de\nuses_legal_graph: true\nweb:\n  port: 8000\n  command: [steuer-cloud, serve]\n')
    both = render_stack(ws, env='dev', include_stopped=True)
    assert not both['schedules']['legal-graph-batch']['paused']
    assert both['compose']['services']['steuer']['depends_on']['legal-graph-migrate'] == {'condition': 'service_completed_successfully'}
    local_svcs = render_stack(ws, env='local')['compose']['services']
    assert local_svcs['legal-graph-migrate']['profiles'] == ['all', 'legal', 'steuer'] and local_svcs['legal-graph']['profiles'] == ['legal-graph-batch']
    out2 = prepare_remote_bootstrap(ws, tmp_path / 'bundle2', env='dev', pypi_hash='$2a$14$hash',
        s3_access_key='ak', s3_secret_key='sk', include_stopped=True)
    assert 'LEGAL_GRAPH_READ_URL=postgresql://legal_graph_reader:' in (tmp_path / 'bundle2' / 'app' / 'secrets' / 'dev' / 'steuer.env').read_text()
    assert 'steuer' in out2['products']

def test_obs_stack_alloy_and_backup_heartbeat(tmp_path):
    ws = tmp_path / 'ws'
    (ws / 'legal-doc' / 'ease').mkdir(parents=True)
    (ws / 'legal-doc' / 'ease' / 'product.yaml').write_text(_PRODUCT_YAML)
    obs = render_obs_stack(ws, env='prod')
    svcs = obs['compose']['services']
    for name in ('loki', 'victoriametrics', 'bugsink', 'uptime-kuma', 'grafana'): assert name in svcs
    assert svcs['loki']['ports'] == ['10.24.0.250:3100:3100']
    assert svcs['victoriametrics']['ports'] == ['10.24.0.250:8428:8428']
    assert '--retentionPeriod=180d' in svcs['victoriametrics']['command']
    assert svcs['bugsink']['ports'] == ['10.24.0.250:8000:8000']
    assert svcs['grafana']['ports'] == ['127.0.0.1:3000:3000'] and svcs['uptime-kuma']['ports'] == ['10.24.0.250:3001:3001']
    assert 'environment' not in svcs['grafana']
    assert '${ALERT_NTFY_URL}' in obs['grafana']['alerting/contact_points.yaml'] and 'ease-ntfy' in obs['grafana']['alerting/policies.yaml']
    assert 'datasources/ease.yaml' in obs['grafana'] and 'alerting/policies.yaml' in obs['grafana']
    assert 'dashboards/ease.yaml' in obs['grafana'] and 'dashboards/json/product-usage-health.json' in obs['grafana']
    dash = json.loads(obs['grafana']['dashboards/json/product-usage-health.json'])
    assert dash['uid'] == 'ease-product-usage' and len(dash['panels']) == 4
    from solvehetzner.observability import METRIC_PRESETS
    assert {'product_requests', 'usage_events', 'product_latency_p95'} <= set(METRIC_PRESETS)
    rules = yaml.safe_load(obs['grafana']['alerting/rules.yaml'])['groups'][0]['rules']
    assert {r['uid'] for r in rules} == {'host-disk-warn', 'host-disk-high', 'host-memory-high', 'http-5xx-rate-high', 'container-restarts',
        'log-error-spike', 'llm-budget-70', 'llm-budget-85', 'llm-rate-limit-spike'}
    assert any(c['type'] == 'http' and c['url'] == 'https://legal.ease-ai.de/health/ready' for c in obs['uptime_checks'])
    assert any(c['type'] == 'push' and 'backup-worm' in c['name'] for c in obs['uptime_checks'])
    assert 'loki.process "redact"' in obs['app_alloy'] and 'replace    = "[redacted]"' in obs['app_alloy'] and '${1}' not in obs['app_alloy']
    assert 'prometheus.exporter.unix' in obs['app_alloy'] and 'prometheus.scrape "products"' in obs['app_alloy']
    assert 'prometheus.exporter.postgres' not in obs['app_alloy'] and 'prometheus.exporter.postgres' in obs['db_alloy']
    assert render_alloy_config(include_postgres=True) == obs['db_alloy']
    prod_stack = render_stack(ws, env='prod')
    assert prod_stack['compose']['services']['legal']['labels'] == {'ease.product': 'legal', 'ease.env': 'prod', 'ease.service': 'legal'}
    assert 'respond /metrics 404' in prod_stack['caddyfile']
    assert 'EASE_METRICS_TOKEN' in prod_stack['compose']['services']['alloy']['environment']

    key_b64, s3 = base64.urlsafe_b64encode(os.urandom(32)).decode('ascii'), _FakeS3()
    with respx.mock(assert_all_called=False) as rs:
        hb = rs.get('https://kuma.local/api/push/abc').mock(return_value=httpx.Response(200))
        bkp = backup_worm('ease_core', 'ease-worm-nbg1', env='prod', key=key_b64, s3_client=s3,
            dump_fn=lambda _: b'PGDMP', heartbeat_url='https://kuma.local/api/push/abc')
        assert bkp['heartbeat_ok'] is True and hb.called
        rs.get('https://kuma.local/api/push/fail').mock(return_value=httpx.Response(503))
        bkp_fail = backup_worm('ease_core', 'ease-worm-nbg1', env='prod', key=key_b64, s3_client=s3,
            dump_fn=lambda _: b'PGDMP', heartbeat_url='https://kuma.local/api/push/fail')
        assert bkp_fail['heartbeat_ok'] is False and bkp_fail['key'] in s3.objs

def test_stripe_mock_server():
    import hashlib, hmac, re
    from solvehetzner.stripe_mock import StripeMockState, make_handler as make_stripe_handler
    delivered = []
    secret = 'whsec_testsecret'
    def _sender(url, raw, hdrs):
        delivered.append((url, raw, hdrs))
        return 200
    state = StripeMockState(webhook_url='http://core:8000/webhooks/stripe', webhook_secret=secret, webhook_sender=_sender)
    srv = ThreadingHTTPServer(('127.0.0.1', 0), make_stripe_handler(state))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f'http://127.0.0.1:{srv.server_address[1]}'
        assert httpx.get(f'{base}/health').json() == {'status': 'ok'}
        p1 = dict(id='price_01basicmonthly', active=True, unit_amount=4900, currency='eur',
            recurring=dict(interval='month', interval_count=1), tax_behavior='exclusive')
        p2 = dict(id='price_02promonthly', active=True, unit_amount=9900, currency='eur',
            recurring=dict(interval='month', interval_count=1), tax_behavior='exclusive')
        assert httpx.post(f'{base}/__control/prices', json=dict(prices=[p1, p2])).status_code == 200
        assert httpx.get(f'{base}/v1/prices/{p1["id"]}').json()['id'] == p1['id']
        cust = httpx.post(f'{base}/v1/customers', data={'email': 'billing@local.ease-ai.de', 'name': 'Firma GmbH',
            'address[country]': 'DE', 'metadata[organisation_id]': 'org-1'}).json()
        assert re.fullmatch(r'cus_[a-z0-9]{16}', cust['id']) and cust['address']['country'] == 'DE'
        assert len(httpx.get(f'{base}/v1/customers', params=dict(email='billing@local.ease-ai.de')).json()['data']) == 1
        sess = httpx.post(f'{base}/v1/checkout/sessions', data={'customer': cust['id'], 'mode': 'subscription',
            'line_items[0][price]': p1['id'], 'line_items[0][quantity]': '1', 'metadata[operation_id]': 'op-1'}).json()
        assert sess['id'].startswith('cs_test_') and sess['status'] == 'open'
        idem_hdr = {'Idempotency-Key': 'idem-cs-1'}
        s_a = httpx.post(f'{base}/v1/checkout/sessions', headers=idem_hdr, data={'customer': cust['id'], 'mode': 'payment',
            'line_items[0][price]': p1['id'], 'line_items[0][quantity]': '1'}).json()
        s_b = httpx.post(f'{base}/v1/checkout/sessions', headers=idem_hdr, data={'customer': cust['id'], 'mode': 'payment',
            'line_items[0][price]': p1['id'], 'line_items[0][quantity]': '1'}).json()
        assert s_a['id'] == s_b['id'] and len(httpx.get(f'{base}/__control/state').json()['checkout_sessions']) == 2
        page_html = httpx.get(f'{base}/checkout/{sess["id"]}').text
        assert 'id="stripe-mock-pay"' in page_html and 'id="stripe-mock-cancel"' in page_html and 'id="stripe-mock-method-sepa"' in page_html
        done = httpx.post(f'{base}/checkout/{sess["id"]}/complete', json=dict(payment_method='card')).json()
        sub_id, inv_id = done['subscription_id'], done['invoice_id']
        assert done['ok'] and sub_id.startswith('sub_') and len(delivered) == 3
        url, raw, hdrs = delivered[0]
        assert url == 'http://core:8000/webhooks/stripe'
        parts = dict(p.split('=', 1) for p in hdrs['Stripe-Signature'].split(','))
        expected = hmac.new(secret.encode(), parts['t'].encode() + b'.' + raw, hashlib.sha256).hexdigest()
        assert hmac.compare_digest(expected, parts['v1']) and json.loads(raw)['type'] == 'checkout.session.completed'
        exp_sess = httpx.get(f'{base}/v1/checkout/sessions/{sess["id"]}', params={'expand[]': ['invoice', 'subscription']}).json()
        assert isinstance(exp_sess['invoice'], dict) and isinstance(exp_sess['subscription'], dict)
        inv_line = exp_sess['invoice']['lines']['data'][0]
        assert inv_line['tax_amounts'][0]['amount'] == round(4900 * 19 / 100) and inv_line['total'] == 4900 + round(4900 * 19 / 100)
        si1 = exp_sess['subscription']['items']['data'][0]['id']
        prev = httpx.post(f'{base}/v1/invoices/create_preview', data={'subscription': sub_id,
            'subscription_details[items][0][price]': p2['id'], 'subscription_details[items][0][quantity]': '1',
            'subscription_details[proration_behavior]': 'always_invoice'}).json()
        assert prev['subtotal'] == 4900 + 9900 and prev['tax'] == round(4900 * 19 / 100) + round(9900 * 19 / 100)
        up = httpx.post(f'{base}/v1/subscriptions/{sub_id}', data={'items[0][price]': p2['id'], 'items[0][quantity]': '1',
            'proration_behavior': 'always_invoice', 'expand[0]': 'latest_invoice', 'metadata[operation_id]': 'op-2'}).json()
        assert [i['price']['id'] for i in up['items']['data']] == [p1['id'], p2['id']] and isinstance(up['latest_invoice'], dict)
        up2 = httpx.post(f'{base}/v1/subscriptions/{sub_id}', data={'items[0][id]': si1, 'items[0][deleted]': 'true',
            'proration_behavior': 'none'}).json()
        assert [i['price']['id'] for i in up2['items']['data']] == [p2['id']] and len(delivered) == 6
        assert httpx.post(f'{base}/__control/config', json=dict(upgrade_pending=True)).status_code == 200
        si2 = up2['items']['data'][0]['id']
        pend = httpx.post(f'{base}/v1/subscriptions/{sub_id}', data={'items[0][id]': si2, 'items[0][deleted]': 'true',
            'items[1][price]': p1['id'], 'items[1][quantity]': '1', 'proration_behavior': 'always_invoice',
            'expand[0]': 'latest_invoice', 'metadata[organisation_id]': 'org-1'}).json()
        pend_inv = pend['latest_invoice']
        assert [i['price']['id'] for i in pend['items']['data']] == [p2['id']] and pend_inv['status'] == 'open'
        inv_html = httpx.get(f'{base}/invoices/{pend_inv["id"]}').text
        assert 'id="stripe-mock-pay"' in inv_html and 'id="stripe-mock-cancel"' in inv_html
        paid_res = httpx.post(f'{base}/invoices/{pend_inv["id"]}/pay', json=dict(payment_method='card')).json()
        assert paid_res['ok'] and '/organisations/org-1?tab=zahlungen' in paid_res['return_url']
        after_pay = httpx.get(f'{base}/v1/subscriptions/{sub_id}').json()
        assert [i['price']['id'] for i in after_pay['items']['data']] == [p1['id']]
        assert httpx.post(f'{base}/__control/config', json=dict(upgrade_pending=False)).status_code == 200
        ps = httpx.post(f'{base}/v1/billing_portal/sessions', data={'customer': cust['id'], 'return_url': 'https://core.local.ease-ai.de/account'}).json()
        assert f"/portal/{ps['id']}" in ps['url'] and cust['id'] in httpx.get(f"{base}/portal/{ps['id']}").text
        ref = httpx.post(f'{base}/__control/refunds', json=dict(invoice=inv_id)).json()
        assert ref['id'].startswith('re_') and len(httpx.get(f'{base}/v1/refunds').json()['data']) == 1
        disp = httpx.post(f'{base}/__control/disputes', json=dict(invoice=inv_id)).json()
        assert disp['id'].startswith('dp_') and len(httpx.get(f'{base}/v1/disputes').json()['data']) == 1
        ep = httpx.post(f'{base}/v1/webhook_endpoints', data={'url': 'https://core.dev.ease-ai.de/webhooks/stripe', 'enabled_events[0]': 'invoice.paid'}).json()
        assert ep['id'].startswith('we_') and ep['secret']
        assert httpx.delete(f'{base}/v1/subscriptions/{sub_id}').json()['status'] == 'canceled'
        httpx.post(f'{base}/__control/fault', json=dict(method='GET', path_prefix='/v1/prices/', status=503, remaining=1))
        assert httpx.get(f'{base}/v1/prices/{p1["id"]}').status_code == 503
        assert httpx.get(f'{base}/v1/prices/{p1["id"]}').status_code == 200
        assert httpx.post(f'{base}/__control/reset', json=dict(keep_prices=True)).status_code == 200
        assert httpx.get(f'{base}/__control/state').json()['customers'] == []
        assert len(httpx.get(f'{base}/__control/state').json()['prices']) == 2
    finally:
        srv.shutdown()
        srv.server_close()

@pytest.mark.asyncio
async def test_remote_ephemeral_ssh_and_cli_forwarding(tmp_path):
    from solvehetzner.remote import cleanup_ephemeral_ssh_rules, ephemeral_ssh_access, find_product, ssh_run

    base_rule = dict(direction='in', protocol='tcp', port='443', source_ips=['0.0.0.0/0'], description='https')
    state = dict(rules=[base_rule], locks={}, next_id=200, clobber_once=None)

    def _fw_get(req):
        name = req.url.params.get('name')
        if name == 'ease-prod-app-fw': return httpx.Response(200, json=dict(firewalls=[dict(id=77, name=name, rules=list(state['rules']))]))
        return httpx.Response(200, json=dict(firewalls=[fw for fw in state['locks'].values() if fw['name'] == name]))
    def _fw_by_id(req): return httpx.Response(200, json=dict(firewall=dict(id=77, name='ease-prod-app-fw', rules=list(state['rules']))))
    def _fw_create(req):
        body = json.loads(req.content)
        if any(fw['name'] == body['name'] for fw in state['locks'].values()):
            return httpx.Response(409, json=dict(error=dict(code='uniqueness_error', message='exists')))
        fid = state['next_id']
        state['next_id'] += 1
        fw = dict(id=fid, name=body['name'], created='2026-12-31T15:00:00+00:00', rules=[])
        state['locks'][fid] = fw
        return httpx.Response(201, json=dict(firewall=fw))
    def _fw_del(req):
        fid = int(req.url.path.rsplit('/', 1)[-1])
        return httpx.Response(204) if state['locks'].pop(fid, None) else httpx.Response(404, json=dict(error=dict(code='not_found')))
    def _fw_set(req):
        rules = json.loads(req.content)['rules']
        if state['clobber_once']:
            rules = [r for r in rules if r.get('description') != state['clobber_once']]
            state['clobber_once'] = None
        state['rules'] = rules
        return httpx.Response(201, json=dict(actions=[dict(id=1, status='success')]))

    with respx.mock(assert_all_called=False) as rs:
        rs.get(f"{ENDPOINTS['cloud']}/firewalls").mock(side_effect=_fw_get)
        rs.get(f"{ENDPOINTS['cloud']}/firewalls/77").mock(side_effect=_fw_by_id)
        rs.post(f"{ENDPOINTS['cloud']}/firewalls").mock(side_effect=_fw_create)
        rs.delete(url__regex=rf"{ENDPOINTS['cloud']}/firewalls/\d+$").mock(side_effect=_fw_del)
        rs.post(f"{ENDPOINTS['cloud']}/firewalls/77/actions/set_rules").mock(side_effect=_fw_set)
        state['locks'][99] = dict(id=99, name='ease-prod-app-fw-lock', created='2020-01-01T00:00:00+00:00', rules=[])
        state['clobber_once'] = 'solvehetzner-ssh-test'
        with pytest.raises(RuntimeError, match='boom'):
            with ephemeral_ssh_access('prod', ip='198.51.100.42', desc='solvehetzner-ssh-test', ops_token='ops-tok') as info:
                assert info['opened'] is True and info['cidr'] == '198.51.100.42/32' and not state['locks']
                assert any(r.get('description') == 'solvehetzner-ssh-test' for r in state['rules'])
                raise RuntimeError('boom')
        assert state['rules'] == [base_rule] and not state['locks']

        state['rules'] += [dict(direction='in', protocol='tcp', port='22', source_ips=['198.51.100.5/32'], description='gha-deploy-old'),
            dict(direction='in', protocol='tcp', port='22', source_ips=['198.51.100.6/32'], description='gha-assets-old')]
        dry = cleanup_ephemeral_ssh_rules('prod', ops_token='ops-tok', dry_run=True)
        assert dry['stale_count'] == 2 and dry['cleaned'] is False and len(state['rules']) == 3
        cleaned = cleanup_ephemeral_ssh_rules('prod', ops_token='ops-tok')
        assert cleaned['stale_count'] == 2 and cleaned['cleaned'] is True and state['rules'] == [base_rule] and not state['locks']

    seen_argv = []
    out = ssh_run(['pg_isready'], env='prod', node='db-1', app_host='203.0.113.10',
        runner=lambda argv, inp, to: (seen_argv.append(argv), dict(returncode=0, stdout='accepting connections', stderr=''))[1])
    assert out['node'] == 'db-1' and '-J' in seen_argv[0] and 'easeops@203.0.113.10' in seen_argv[0]

    ws = tmp_path / 'ws'
    (ws / 'steuer' / 'ease').mkdir(parents=True)
    (ws / 'steuer' / 'ease' / 'product.yaml').write_text(_STEUER_YAML + 'migrations:\n  rollback_compatible: false\n  destructive: true\nsecrets:\n  DATABASE_URL: required\n')
    prod_meta = find_product('steuer', ws)
    assert prod_meta['db_name'] == 'ease_steuer' and prod_meta['rollback_compatible'] is False and prod_meta['destructive'] is True
    assert prod_meta['worker_services'] == ['steuer-encrypted-documents']

    with respx.mock(assert_all_called=False) as rs:
        _mock_hetzner_inventory(rs)
        loki_rt = rs.get('https://loki.ease-ai.de/loki/api/v1/query_range').mock(return_value=httpx.Response(200, json=dict(
            data=dict(result=[dict(stream=dict(product='steuer', level='error'), values=[['1700000000000000000', 'boom']])]))))
        met_rt = rs.get(f"{ENDPOINTS['cloud']}/servers/1/metrics").mock(return_value=httpx.Response(200, json=dict(metrics=dict(time_series=dict(cpu=[])))))
        async with HetznerApi(env='prod', token='read-tok', loki_url='https://loki.ease-ai.de') as api:
            err_json = json.loads(await run_cli('logs', subop='errors', product='steuer', hours=2, limit=5, as_json=True, api=api))
            assert len(err_json) == 1 and loki_rt.called and 'limit=5' in str(loki_rt.calls[0].request.url)
            met_json = json.loads(await run_cli('compute', subop='metrics', server_id=1, metric_type='cpu', hours=3, as_json=True, api=api))
            assert 'time_series' in met_json and met_rt.called and 'type=cpu' in str(met_rt.calls[0].request.url)
            with pytest.raises(ValueError, match='requires --server-id'): await run_cli('compute', subop='metrics', api=api)


@pytest.mark.asyncio
async def test_incident_guards_restore_rollback_and_cli_dispatch(tmp_path):
    from solvehetzner import skill
    from solvehetzner.db import db_restore
    from solvehetzner.infra import docker_prune, secrets_check
    from solvehetzner.observability import bugsink_issues, recent_errors
    from solvehetzner.ops import deploy, deploy_history, rollback

    for forbidden in ('deploy', 'rollback', 'db_kill', 'db_restore', 'db_pitr', 'migrate_run',
        'server_reboot', 'volume_resize', 'ephemeral_ssh_access'):
        assert forbidden not in skill.__all__ and not hasattr(skill, forbidden)

    with respx.mock(assert_all_called=False) as rs:
        rs.get('http://obs:8000/api/canonical/0/issues/').mock(return_value=httpx.Response(200, json=dict(
            results=[dict(id='iss-1', title='Crash for max@kanzlei.de IBAN DE89370400440532013000', level='error', count=3)])))
        issues = bugsink_issues(env='prod', url='http://obs:8000', token='tok')
        assert len(issues) == 1 and 'max@kanzlei.de' not in issues[0]['title'] and 'DE89' not in issues[0]['title']

        rs.get('http://obs:3100/loki/api/v1/query_range').mock(side_effect=httpx.ConnectError('obs-1 down'))
        fb = recent_errors(env='prod', product='steuer', loki_url='http://obs:3100',
            runner=lambda argv, inp, to: dict(returncode=0, stdout='2026-12-25 ERROR failed for a@b.de\n', stderr=''))
        assert fb['source'] == 'docker_fallback' and len(fb['logs']) == 1 and 'a@b.de' not in fb['logs'][0]['message']

    key_b64, s3 = base64.urlsafe_b64encode(os.urandom(32)).decode('ascii'), _FakeS3()
    bkp = backup_worm('ease_steuer', 'ease-worm-nbg1', env='prod', key=key_b64, s3_client=s3, dump_fn=lambda _: b'PGDMP-v1')
    with pytest.raises(ValueError, match='confirm=True'):
        db_restore('ease_steuer', env='prod', bucket='ease-worm-nbg1', key=key_b64, s3_client=s3)
    with pytest.raises(ValueError, match='replay_fn'):
        db_restore('ease_steuer', env='prod', bucket='ease-worm-nbg1', key=key_b64, s3_client=s3, confirm=True)

    events = []
    def _sql(sql, db='postgres'):
        events.append(('sql', db, sql.strip().splitlines()[0][:40]))
        if 'pg_database_size' in sql: return [{'size': 1024}]
        if 'ease_schema_migrations' in sql: return [{'name': '001_init.sql'}]
        if 'rowsecurity' in sql: return []
        return []
    def _ssh(argv, inp, to):
        cmd = ' '.join(argv)
        if 'df -PB1' in cmd: return dict(returncode=0, stdout='Filesystem 1B-blocks Used Available Use% Mounted\n/dev/vda 100000 1000 99000 1% /\n', stderr='')
        return dict(returncode=0, stdout='', stderr='')
    hooks = dict(maintenance_fn=lambda t, on: events.append(('maint', on)), stop_fn=lambda svcs: events.append(('stop',)),
        start_fn=lambda svcs: events.append(('start',)), health_fn=lambda t: (events.append(('health',)), True)[1],
        dump_fn=lambda db: (events.append(('pre_backup', db)), b'PGDMP-pre')[1],
        restore_fn=lambda db, data: events.append(('restore', db)), replay_fn=lambda db: (events.append(('replay', db)), True)[1])
    res = db_restore('ease_steuer', env='prod', bucket='ease-worm-nbg1', from_backup=bkp['key'], key=key_b64,
        confirm=True, s3_client=s3, sql_runner=_sql, ssh_runner=_ssh, **hooks)
    assert res['status'] == 'PASS' and res['old_db'].startswith('ease_steuer_old_')
    tags = [e[0] for e in events if e[0] != 'sql']
    assert tags == ['maint', 'stop', 'pre_backup', 'restore', 'replay', 'start', 'health', 'maint']
    assert events[0] == ('maint', True) and events[-1] == ('maint', False)

    ws = tmp_path / 'ws'
    (ws / 'steuer' / 'ease').mkdir(parents=True)
    (ws / 'steuer' / 'ease' / 'product.yaml').write_text(_STEUER_YAML + 'migrations:\n  rollback_compatible: false\n  destructive: true\nsecrets:\n  DATABASE_URL: required\n')
    d1, d2 = 'ghcr.io/morscerta-crypto/steuer@sha256:' + '1' * 64, 'ghcr.io/morscerta-crypto/steuer@sha256:' + '2' * 64
    hist, env_f, calls = tmp_path / 'deploy-history.jsonl', tmp_path / '.env', []
    with respx.mock(assert_all_called=False) as rs:
        rs.get('https://steuer.ease-ai.de/health/ready').mock(return_value=httpx.Response(200))
        with pytest.raises(RuntimeError, match='backup'):
            deploy('steuer', d1, env='prod', workspace=ws, migration_cmd=['migrate'], env_file=env_f, history_path=hist,
                runner=lambda c, e: calls.append(c))
        deploy('steuer', d1, env='prod', workspace=ws, env_file=env_f, history_path=hist, allow_no_backup=True, runner=lambda c, e: calls.append(c))
        deploy('steuer', d2, env='prod', workspace=ws, migration_cmd=['migrate'], env_file=env_f, history_path=hist,
            backup_fn=lambda db: dict(key='pg-worm/pre.enc'), runner=lambda c, e: calls.append(c))
        assert any('steuer-encrypted-documents' in c for c in calls)
        assert len(deploy_history(env='prod', product='steuer', history_path=hist)) == 2
        with pytest.raises(RuntimeError, match='pg-worm/pre.enc'):
            rollback('steuer', env='prod', workspace=ws, history_path=hist, env_file=env_f, runner=lambda c, e: calls.append(c))
        rb = rollback('steuer', env='prod', workspace=ws, history_path=hist, env_file=env_f, force_image_only=True,
            runner=lambda c, e: calls.append(c))
        assert rb['to_digest'] == d1 and rb['from_digest'] == d2

    sc = secrets_check(env='prod', product='steuer', workspace=ws,
        runner=lambda argv, inp, to: dict(returncode=0, stdout='DATABASE_URL=0\n', stderr=''))
    assert sc['status'] == 'FAIL' and 'DATABASE_URL' in sc['products'][0]['empty']
    (ws / 'rsc' / 'ease').mkdir(parents=True)
    (ws / 'rsc' / 'ease' / 'product.yaml').write_text(_CORE_YAML)
    (ws / 'secrets').mkdir(exist_ok=True)
    (ws / 'secrets' / 'core.env').write_text('EASE_OIDC_ISSUER=https://auth.dev.ease-ai.de\nEASE_OWNER_ISSUER=https://wrong\nEASE_OWNER_SUBJECT=42\n')
    sc_bad = secrets_check(env='local', product='core', workspace=ws, stack_dir=str(ws))
    assert sc_bad['status'] == 'FAIL' and not sc_bad['products'][0]['owner_issuer_match'] and any('EASE_OWNER_ISSUER!=EASE_OIDC_ISSUER' in i for i in sc_bad['issues'])
    (ws / 'secrets' / 'core.env').write_text('EASE_OIDC_ISSUER=https://auth.dev.ease-ai.de\nEASE_OWNER_ISSUER=https://auth.dev.ease-ai.de\nEASE_OWNER_SUBJECT=42\n')
    sc_ok = secrets_check(env='local', product='core', workspace=ws, stack_dir=str(ws))
    assert sc_ok['status'] == 'PASS' and sc_ok['products'][0]['owner_issuer_match']
    pr = docker_prune(env='prod', keep_last=1, history_path=str(hist), dry_run=True,
        runner=lambda argv, inp, to: dict(returncode=0, stdout=f'id1 {d1}\nid2 {d2}\n', stderr=''))
    assert pr['dry_run'] is True

    with pytest.raises(ValueError, match='db kill requires --pid'): await run_cli('db', subop='kill', env='prod')
    hist_out = json.loads(await run_cli('deploy', subop='history', env='prod', as_json=True, history_path=str(hist)))
    assert len(hist_out) == 3


def test_phase1_upgrade_hardening(tmp_path):
    import shlex, subprocess, sys
    from solvehetzner.cloud import create_snapshot
    from solvehetzner.observability import inspect_diff_config
    from solvehetzner.ops import deploy, rollback
    from solvehetzner.remote import COMPOSE_FILE, REMOTE_APP_DIR
    d1, d2 = 'ghcr.io/morscerta-crypto/steuer@sha256:' + '1' * 64, 'ghcr.io/morscerta-crypto/steuer@sha256:' + '2' * 64
    env_f = tmp_path / '.env'
    env_f.write_text('KEEP=1\nEASE_IMAGE_STEUER=old\n')
    env_f.chmod(0o600)
    def _ssh(argv, inp, to):
        cmd = argv[-1]
        if 'python3 -c' in cmd: subprocess.run([sys.executable, *shlex.split(cmd)[1:]], check=True)
        if cmd.startswith('cat '):
            rec = dict(env='prod', product='steuer', old_digest=d1, new_digest=d2, rollback_compatible=True, destructive=False, status='ok')
            return dict(returncode=0, stdout=json.dumps(rec) + '\n', stderr='')
        return dict(returncode=0, stdout='', stderr='')
    deploy('steuer', d2, previous_digest=d1, env='prod', remote=True, app_host='1.2.3.4', env_file=env_f, ssh_runner=_ssh)
    assert f'EASE_IMAGE_STEUER={d2}' in env_f.read_text() and 'KEEP=1' in env_f.read_text() and (env_f.stat().st_mode & 0o777) == 0o600
    rollback('steuer', env='prod', remote=True, app_host='1.2.3.4', env_file=env_f, ssh_runner=_ssh)
    assert f'EASE_IMAGE_STEUER={d1}' in env_f.read_text()
    kw = dict(env='prod', migration_cmd=['migrate'], worker_services=['steuer-w'], rollback_compatible=False, destructive=True, runner=lambda c, e: None)
    with pytest.raises(RuntimeError, match='backup'): deploy('steuer', d2, **kw)
    from solvehetzner.ops import default_product_db
    assert (default_product_db('steuer'), default_product_db('visual-editing'), default_product_db('ease-llm-relay')) == (
        'ease_steuer', 'ease_visual_editing', 'ease_llm_relay')
    bkp_dbs = []
    dep = deploy('visual-editing', d2, backup_fn=lambda db: (bkp_dbs.append(db), dict(key='k1'))[1], **kw)
    assert bkp_dbs == ['ease_visual_editing'] and dep['services'] == ['visual-editing', 'steuer-w'] and dep['destructive'] and not dep['rollback_compatible']
    ws, seen = tmp_path / 'ws', []
    (ws / 'steuer' / 'ease').mkdir(parents=True)
    (ws / 'steuer' / 'ease' / 'product.yaml').write_text(_STEUER_YAML)
    diff_res = inspect_diff_config(env='dev', workspace=ws, runner=lambda a, i, t: (seen.append(a[-1]), dict(returncode=1, stdout='', stderr=''))[1])
    assert COMPOSE_FILE in diff_res['files'] and 'docker-compose.yml' not in diff_res['files'] and any(f'{REMOTE_APP_DIR}/{COMPOSE_FILE}' in p for p in seen)
    api = 'https://api.hetzner.cloud/v1'
    with respx.mock(assert_all_called=False) as rs:
        for sid, role, vols, iid in ((10, 'db', [99], 501), (11, 'app', [], 502)):
            rs.get(f'{api}/servers/{sid}').mock(return_value=httpx.Response(200, json=dict(server=dict(id=sid, labels=dict(role=role), volumes=vols))))
            rs.post(f'{api}/servers/{sid}/actions/create_image').mock(return_value=httpx.Response(201, json=dict(image=dict(id=iid), action=dict(id=sid, status='success'))))
            rs.get(f'{api}/actions/{sid}').mock(return_value=httpx.Response(200, json=dict(action=dict(id=sid, status='success'))))
        with pytest.raises(RuntimeError, match='backup now'): create_snapshot(10, 'pre-upgrade', ops_token='tok')
        assert create_snapshot(10, 'root-only', ops_token='tok', allow_unbacked_volumes=True)['image_id'] == 501
        assert create_snapshot(11, 'app-snap', ops_token='tok')['image_id'] == 502


def test_phase2_upgrade_hardening(tmp_path):
    from pathlib import Path
    import shlex, subprocess, sys
    from solvehetzner.infra import caddy_reload, docker_prune
    from solvehetzner.observability import inspect_diff_config
    from solvehetzner.ops import STACK_IMAGES, check_stack_images, deploy, sync_stack
    from solvehetzner.remote import COMPOSE_FILE, resolve_host, resolve_nodes

    ws = tmp_path / 'ws'
    (ws / 'steuer' / 'ease').mkdir(parents=True)
    (ws / 'steuer' / 'ease' / 'product.yaml').write_text(_STEUER_YAML)
    (ws / 'ease-infra' / 'hetzner').mkdir(parents=True)
    (ws / 'ease-infra' / 'hetzner' / 'variables.tf').write_text('variable "postgres_version" {\n  default = "17"\n}\n')
    chk = check_stack_images(ws)
    assert chk['ok'] and chk['postgres_tf_version'] == '17' and all(':latest' not in v for v in STACK_IMAGES.values())
    (ws / 'ease-infra' / 'hetzner' / 'variables.tf').write_text('variable "postgres_version" {\n  default = "18"\n}\n')
    assert not check_stack_images(ws)['ok']

    with respx.mock(assert_all_called=False) as rs:
        srvs = [dict(name='ease-prod-db-1', labels=dict(environment='prod', role='db'), private_net=[dict(ip='10.24.0.200')]),
            dict(name='ease-prod-db-steuer', labels=dict(environment='prod', role='db'), private_net=[dict(ip='10.24.0.201')])]
        rs.get('https://api.hetzner.cloud/v1/servers').mock(return_value=httpx.Response(200, json=dict(servers=srvs)))
        assert resolve_nodes('prod', 'db', token='tok', use_cache=False) == ['db-1', 'db-steuer']
        info = resolve_host('prod', 'db-steuer', app_host='1.2.3.4', auto_ip=False)
        assert info['private_ip'] == '10.24.0.201' and info['jump'] == 'easeops@1.2.3.4'

    d1, d2 = 'ghcr.io/morscerta-crypto/steuer@sha256:' + '1' * 64, 'ghcr.io/morscerta-crypto/steuer@sha256:' + '2' * 64
    ssh_log = []
    def _deploy_ssh(argv, inp, to):
        ssh_log.append((argv[-2], argv[-1]))
        return dict(returncode=0, stdout='', stderr='')
    hc_calls = {'n': 0}
    with respx.mock(assert_all_called=False) as rs:
        def _hc(req):
            hc_calls['n'] += 1
            return httpx.Response(200 if hc_calls['n'] == 1 else 500)
        rs.get('https://steuer.ease-ai.de/health/ready').mock(side_effect=_hc)
        with pytest.raises(RuntimeError, match='Healthcheck failed'):
            deploy('steuer', d2, previous_digest=d1, env='prod', migration_cmd=['migrate'], allow_no_backup=True,
                health_url='https://steuer.ease-ai.de/health/ready', health_retries=1, health_backoff=0,
                remote=True, app_host='1.2.3.4', ssh_runner=_deploy_ssh)
    mig_runs = [c for c in ssh_log if 'migrate' in c[1]]
    rb_runs = [c for c in ssh_log if '--force-recreate' in c[1]]
    assert len(mig_runs) == 1 and len(rb_runs) == 2 and {c[0] for c in rb_runs} == {'easeops@1.2.3.4', 'easeops@10.24.0.11'}
    assert not any('python3 -c' in c[1] for c in ssh_log)

    live_dir = tmp_path / 'srv_ease'
    live_dir.mkdir()
    (live_dir / 'Caddyfile').write_text('old-caddy\n')
    (live_dir / COMPOSE_FILE).write_text('old-compose\n')
    orig_ino = (live_dir / 'Caddyfile').stat().st_ino
    with pytest.raises(RuntimeError, match='confirm=True'): sync_stack(ws, env='prod', apply=True)
    fail_val = {'on': True}
    def _sync_ssh(argv, inp, to):
        cmd = argv[-1]
        if 'python3 -c' in cmd:
            subprocess.run([sys.executable, *shlex.split(cmd)[1:]], input=inp, text=True, check=True)
            return dict(returncode=0, stdout='', stderr='')
        if cmd.startswith('cat '):
            p = Path(shlex.split(cmd)[1])
            return dict(returncode=0, stdout=p.read_text(), stderr='') if p.is_file() else dict(returncode=1, stdout='', stderr='missing')
        if 'caddy validate' in cmd and fail_val['on']: return dict(returncode=1, stdout='', stderr='bad caddyfile')
        return dict(returncode=0, stdout='', stderr='')
    dry_sync = sync_stack(ws, env='dev', stack_dir=str(live_dir), app_host='1.2.3.4', runner=_sync_ssh)
    assert dry_sync['drifted'] and not dry_sync['results']['app-1']['applied'] and (live_dir / 'Caddyfile').read_text() == 'old-caddy\n'
    with pytest.raises(RuntimeError, match='Caddyfile validation failed'):
        sync_stack(ws, env='dev', stack_dir=str(live_dir), apply=True, app_host='1.2.3.4', runner=_sync_ssh)
    assert (live_dir / 'Caddyfile').read_text() == 'old-caddy\n' and (live_dir / 'Caddyfile').stat().st_ino == orig_ino
    fail_val['on'] = False
    sync_cmds = []
    def _sync_ssh_track(argv, inp, to):
        sync_cmds.append((argv[-1], to))
        return _sync_ssh(argv, inp, to)
    ok_sync = sync_stack(ws, env='dev', stack_dir=str(live_dir), apply=True, app_host='1.2.3.4', runner=_sync_ssh_track)
    assert ok_sync['results']['app-1']['applied'] and 'auth.dev.ease-ai.de' in (live_dir / 'Caddyfile').read_text() and (live_dir / 'Caddyfile').stat().st_ino == orig_ino
    assert 'steuer.dev.ease-ai.de' in (live_dir / 'Caddyfile').read_text()
    assert any('--profile all up -d --no-deps $running' in c and t == 300 for c, t in sync_cmds)
    assert (live_dir / 'systemd' / 'ease-docker-prune.timer').is_file() and (live_dir / 'systemd' / 'ease-docker-prune.service').is_file()
    assert any('systemctl daemon-reload' in c and 'systemctl enable --now' in c for c, _ in sync_cmds)
    assert not sync_stack(ws, env='dev', stack_dir=str(live_dir), app_host='1.2.3.4', runner=_sync_ssh)['drifted']
    assert 'steuer' not in render_stack(ws, env='prod')['products']
    (ws / 'ease-ai-website' / 'ease').mkdir(parents=True)
    (ws / 'ease-ai-website' / 'ease' / 'product.yaml').write_text('id: website\nhostname: ease-ai.de\nweb:\n  port: 8000\n')
    assert 'ease-ai.de, www.ease-ai.de {' not in render_stack(ws, env='dev')['caddyfile']
    dev_cf = render_stack(ws, env='dev', bind_apex_to_dev=True)['caddyfile']
    assert 'ease-ai.de, www.ease-ai.de {' in dev_cf and 'header_up Host dev.ease-ai.de' in dev_cf
    db_sync = sync_stack(ws, env='prod', role='db', node='db-steuer', app_host='1.2.3.4', runner=lambda a, i, t: dict(returncode=1, stdout='', stderr=''))
    assert db_sync['results']['db-steuer']['drifted'] == [COMPOSE_FILE, 'Dockerfile', 'pgbackrest.conf']
    assert 'listen_addresses=10.24.0.201,127.0.0.1' in db_sync['results']['db-steuer']['files'][COMPOSE_FILE]['diff']
    assert 'network_mode: host' in db_sync['results']['db-steuer']['files'][COMPOSE_FILE]['diff']
    assert 'FROM postgres:17@sha256:' in db_sync['results']['db-steuer']['files']['Dockerfile']['diff']
    assert 'repo1-path=/pgbackrest/db-steuer' in db_sync['results']['db-steuer']['files']['pgbackrest.conf']['diff']
    db_dir = tmp_path / 'srv_db'
    db_dir.mkdir()
    (db_dir / COMPOSE_FILE).write_text('old-db-compose\n')
    def _db_guard_ssh(argv, inp, to):
        cmd = argv[-1]
        if 'PG_DATA_DIR=' in cmd: return dict(returncode=1, stdout='', stderr='Missing PG_DATA_DIR in .env')
        return _sync_ssh(argv, inp, to)
    with pytest.raises(RuntimeError, match='PG_DATA_DIR'):
        sync_stack(ws, env='dev', role='db', stack_dir=str(db_dir), apply=True, app_host='1.2.3.4', runner=_db_guard_ssh)
    assert (db_dir / COMPOSE_FILE).read_text() == 'old-db-compose\n'
    db_cmds = []
    ok_db = sync_stack(ws, env='dev', role='db', stack_dir=str(db_dir), apply=True, app_host='1.2.3.4',
        runner=lambda a, i, t: (db_cmds.append((a[-1], t)), _sync_ssh(a, i, t))[1])
    assert ok_db['results']['db-1']['applied'] and (db_dir / 'Dockerfile').is_file()
    assert any('docker compose up -d --build' in c and t == 300 for c, t in db_cmds)
    from solvehetzner.local_stack import _DB_BOOTSTRAP_SH
    assert "printf 'PG_DATA_DIR=%s\\n' \"$pg_dir\" > .env && chmod 600 .env" in _DB_BOOTSTRAP_SH
    assert COMPOSE_FILE in sync_stack(ws, env='dev', role='obs', app_host='1.2.3.4', runner=lambda a, i, t: dict(returncode=1, stdout='', stderr=''))['results']['obs-1']['drifted']

    cr = caddy_reload('prod', dry_run=True)
    dp = docker_prune('prod', dry_run=True, runner=lambda a, i, t: dict(returncode=0, stdout='', stderr=''))
    dc = inspect_diff_config(env='prod', workspace=ws, runner=lambda a, i, t: dict(returncode=1, stdout='', stderr=''))
    assert set(cr['nodes']) == {'app-1', 'app-2'} and set(dp['nodes']) == {'app-1', 'app-2'} and set(dc['nodes']) == {'app-1', 'app-2'}


@pytest.mark.asyncio
async def test_phase3_upgrade_hardening(tmp_path):
    from datetime import datetime, timezone
    from pathlib import Path
    from solvehetzner.cloud import doctor
    from solvehetzner.db import backup_now, db_status, db_upgrade_preflight
    from solvehetzner.infra import rolling_reboot, secrets_check
    from solvehetzner.observability import inspect_runtime_drift
    from solvehetzner.ops import upgrade_zitadel
    from solvehetzner.stripe_mock import StripeMockState, sign_stripe_webhook

    # 1. Zitadel upgrade orchestrator: pin guard, major-jump guard, prod confirm, override writes compose.yaml, auth failure keeps maintenance ON
    import shlex, subprocess, sys
    from solvehetzner.remote import COMPOSE_FILE
    z_v4 = 'ghcr.io/zitadel/zitadel:v4.0.0@sha256:' + '4' * 64
    z_v3 = 'ghcr.io/zitadel/zitadel:v3.1.0@sha256:' + '3' * 64
    l_v3 = 'ghcr.io/zitadel/zitadel-login:v3.1.0@sha256:' + '5' * 64
    with pytest.raises(ValueError, match='@sha256-pinned'): upgrade_zitadel(env='dev', zitadel_image='ghcr.io/zitadel/zitadel:latest')
    with pytest.raises(RuntimeError, match='confirm=True'): upgrade_zitadel(env='prod', zitadel_image=z_v3, login_image=l_v3)
    zdir = tmp_path / 'z_srv'
    zdir.mkdir()
    (zdir / COMPOSE_FILE).write_text('services:\n  zitadel:\n    image: old\n')
    maint_cmds = []
    def _z_ssh(argv, inp, to):
        cmd = argv[-1]
        if '.maintenance-' in cmd: maint_cmds.append(cmd)
        if 'docker inspect' in cmd: return dict(returncode=0, stdout='ghcr.io/zitadel/zitadel:v2.60.0|v2.60.0', stderr='')
        if 'python3 -c' in cmd: subprocess.run([sys.executable, *shlex.split(cmd)[1:]], input=inp, text=True, check=True)
        if cmd.startswith('cat '):
            p = Path(shlex.split(cmd)[1])
            return dict(returncode=0, stdout=p.read_text(), stderr='') if p.is_file() else dict(returncode=1, stdout='', stderr='missing')
        return dict(returncode=0, stdout='', stderr='')
    with pytest.raises(RuntimeError, match='major jump'): upgrade_zitadel(env='dev', zitadel_image=z_v4, login_image=l_v3, runner=_z_ssh)
    with pytest.raises(RuntimeError, match='maintenance remains ON'):
        upgrade_zitadel(tmp_path, env='dev', zitadel_image=z_v3, login_image=l_v3, stack_dir=str(zdir), backup_fn=lambda d: dict(key='k1'),
            verify_fn=lambda d, b: dict(ok=True), auth_fn=lambda e: dict(status='FAIL', issues=['down']), runner=_z_ssh)
    assert len(maint_cmds) == 1 and 'rm -f' not in maint_cmds[0]
    ok_z = upgrade_zitadel(tmp_path, env='dev', zitadel_image=z_v3, login_image=l_v3, stack_dir=str(zdir), backup_fn=lambda d: dict(key='k1'),
        verify_fn=lambda d, b: dict(ok=True), auth_fn=lambda e: dict(status='PASS', issues=[]), runner=_z_ssh)
    z_comp = (zdir / COMPOSE_FILE).read_text()
    assert ok_z['ok'] and any('rm -f' in c for c in maint_cmds) and z_v3 in z_comp and l_v3 in z_comp

    # 2. DB globals backup, collation check, and upgrade preflight
    s3, bkey = _FakeS3(), b'k' * 32
    bk = backup_now('all', bucket='ease-prod-worm-backups', env='prod', key=bkey, s3_client=s3,
        sql_runner=lambda sql, db: [dict(db='ease_core')], dump_fn=lambda _: b'PGDMP')
    assert bk['count'] == 2 and '/globals/' in bk['globals_backup']['key']
    import base64
    bkp_env = tmp_path / 'backup.env'
    bkp_env.write_text(f"DATABASE_URL=postgresql://postgres:pw@10.24.0.200:5432/ease_core\nEASE_BACKUP_ENCRYPTION_KEY='{base64.urlsafe_b64encode(bkey).decode()}'\n")
    seen_urls = []
    bk_env = backup_now('ease_visual_editing', bucket='ease-dev-worm-backups', env='dev', env_file=bkp_env, retention_days=1,
        reason='pre-deploy:visual-editing', s3_client=s3, dump_fn=lambda u: (seen_urls.append(u), b'PGDMP')[1])
    assert seen_urls == ['postgresql://postgres:pw@10.24.0.200:5432/ease_visual_editing'] and bk_env['backups'][0]['reason'] == 'pre-deploy:visual-editing'
    assert 'EASE_BACKUP_ENCRYPTION_KEY' not in os.environ
    coll_row = dict(db='ease_core', size_bytes=1024**3, connections=2, active=1, idle_in_tx=0, cache_hit_pct=99.0, coll_version='2.36', coll_actual='2.39')
    st = db_status(env='prod', sql_runner=lambda sql, db: [coll_row])
    assert len(st['collation_mismatches']) == 1 and not st['ok']
    now_ts = int(datetime.now(timezone.utc).timestamp())
    def _pre_sql(sql, db):
        if 'server_version' in sql: return [dict(ver='17.2', ver_num=170002)]
        return [dict(db='ease_core', size_bytes=10 * 1024**3, connections=1, active=0, idle_in_tx=0, cache_hit_pct=99.0, coll_version='2.39', coll_actual='2.39')]
    pgb_out = json.dumps([dict(name='main', status=dict(message='ok'),
        backup=[dict(label='F1', type='full', timestamp=dict(start=now_ts - 60, stop=now_ts))], archive=[dict(min='1', max='2')])])
    pgb_cmds = []
    def _pre_ssh(argv, inp, to):
        cmd = argv[-1]
        if 'df -BG' in cmd: return dict(returncode=0, stdout='Filesystem 1G-blocks Used Available Use% Mounted on\n/dev/sdb 50G 42G 8G 84% /mnt/HC_Volume_1\n', stderr='')
        if 'pgbackrest' in cmd:
            pgb_cmds.append(cmd)
            return dict(returncode=0, stdout=pgb_out, stderr='')
        return dict(returncode=0, stdout='', stderr='')
    pf = db_upgrade_preflight(env='prod', target_major=18, bucket='ease-prod-worm-backups', s3_client=s3, sql_runner=_pre_sql, ssh_runner=_pre_ssh)
    assert not pf['ok'] and any('Insufficient disk space' in b for b in pf['blockers']) and any('Major upgrade 17 -> 18' in w for w in pf['warnings'])
    assert pgb_cmds and 'docker exec -u postgres "$PG_C" pgbackrest' in pgb_cmds[0]
    from solvehetzner.db import db_pitr
    pitr_dry = db_pitr('2026-12-25T10:15:00Z', env='dev', dry_run=True)
    assert 'docker exec -u postgres "$PG_C" pgbackrest' in pitr_dry['command'] and '--type=time' in pitr_dry['command']

    # 3. Stripe secrets env check + faststripe webhook signature contract
    ws = tmp_path / 'ws'
    (ws / 'core' / 'ease').mkdir(parents=True)
    (ws / 'core' / 'ease' / 'product.yaml').write_text("id: core\nhostname: core.ease-ai.de\nsecrets:\n  EASE_STRIPE_SECRET_KEY: req\n  EASE_STRIPE_WEBHOOK_SECRET: req\n")
    (ws / 'secrets').mkdir()
    base_env = 'EASE_OWNER_ISSUER=https://a\nEASE_OIDC_ISSUER=https://a\nEASE_OWNER_SUBJECT=s\nEASE_STRIPE_WEBHOOK_SECRET=whsec_1\n'
    (ws / 'secrets' / 'core.env').write_text(base_env + 'EASE_STRIPE_MODE=test\nEASE_STRIPE_SECRET_KEY=sk_test_1\nEASE_STRIPE_TAX_RATE_ID=txr_1\n')
    assert secrets_check('local', product='core', workspace=ws, stack_dir=str(ws))['status'] == 'PASS'
    (ws / 'secrets' / 'core.env').write_text(base_env + 'EASE_STRIPE_MODE=live\nEASE_STRIPE_SECRET_KEY=sk_live_1\n')
    assert secrets_check('local', product='core', workspace=ws, stack_dir=str(ws))['status'] == 'FAIL'
    from solvehetzner.infra import _stripe_env_ok
    assert _stripe_env_ok('dev', 'test', 'sk_test_1', 'whsec_1', '', 'txr_1', '1')
    assert _stripe_env_ok('dev', 'test', 'rk_test_1', 'whsec_1', '', 'txr_1', '1')
    assert not _stripe_env_ok('dev', 'test', 'rk_live_1', 'whsec_1', '', 'txr_1', '1')
    assert _stripe_env_ok('dev', 'test', 'sk_test_1', 'whsec_1', '', 'txr_1', '')
    assert not _stripe_env_ok('dev', 'test', 'sk_test_1', 'whsec_1', 'http://stripe-mock:8091', 'txr_1', '1')
    assert not _stripe_env_ok('dev', 'test', 'sk_test_1', 'whsec_1', '', 'txr_1', '0')
    assert not _stripe_env_ok('dev', 'test', 'sk_test_1', 'whsec_1', '', 'txr_1', 'yes')
    assert not _stripe_env_ok('dev', 'live', 'sk_live_1', 'whsec_1', '', 'txr_1', '1')
    assert _stripe_env_ok('prod', 'live', 'sk_live_1', 'whsec_1', '', 'txr_1', '0')
    assert _stripe_env_ok('prod', 'live', 'rk_live_1', 'whsec_1', '', 'txr_1', '0')
    assert not _stripe_env_ok('prod', 'live', 'rk_test_1', 'whsec_1', '', 'txr_1', '0')
    assert not _stripe_env_ok('prod', 'live', 'sk_live_1', 'whsec_1', '', 'txr_1', 'no')
    assert not _stripe_env_ok('prod', 'live', 'sk_test_1', 'whsec_1', '', 'txr_1', '0')
    assert not _stripe_env_ok('prod', 'live', 'sk_live_1', 'whsec_1', '', 'txr_1', '1')
    try: from faststripe.core import verify_webhook
    except ImportError: verify_webhook = None
    if verify_webhook:
        delivered = []
        sstate = StripeMockState(webhook_url='http://core/webhooks/stripe', webhook_secret='whsec_contract',
            webhook_sender=lambda u, b, h: (delivered.append((b, h)), 200)[1])
        sstate.register_prices([dict(id='price_1', unit_amount=4900, currency='eur', recurring=dict(interval='month', interval_count=1))])
        sess = sstate.create_checkout_session(dict(customer='cus_1', mode='subscription', line_items=[dict(price='price_1', quantity=1)]))
        sstate.complete_checkout(sess['id'])
        raw, hdrs = delivered[0]
        assert verify_webhook(raw, hdrs['Stripe-Signature'], 'whsec_contract')
        assert verify_webhook(b'{}', sign_stripe_webhook(b'{}', 'whsec_contract'), 'whsec_contract')

    # 4. Runtime drift (digest mismatch incl. same :latest tag with different image IDs, reboot, .venv, stale SSH), doctor firewall check, and rolling_reboot
    def _drift_ssh(argv, inp, to):
        is_a2 = '10.24.0.11' in argv[-2]
        img = 'ghcr.io/x/core@sha256:bbb' if is_a2 else 'ghcr.io/x/core@sha256:aaa'
        g_id = 'sha256:222' if is_a2 else 'sha256:111'
        rb = '1' if is_a2 else '0'
        out = f'---IMG---\ncore|{img}|{img}\ngrafana|grafana/grafana:latest|{g_id}\n---REBOOT---\n{rb}\n---VENV---\n0.1.0\n'
        return dict(returncode=0, stdout=out, stderr='')
    fw_rule = dict(direction='in', protocol='tcp', port='22', source_ips=['1.2.3.4/32'], description='solvehetzner-ssh-old')
    with respx.mock(assert_all_called=False) as rs:
        rs.get(f"{ENDPOINTS['cloud']}/firewalls").mock(return_value=httpx.Response(200, json=dict(
            firewalls=[dict(id=1, name='ease-prod-app-fw', rules=[fw_rule])])))
        dr = inspect_runtime_drift(env='prod', token='tok', runner=_drift_ssh)
        assert not dr['ok'] and {'core', 'grafana'} <= set(dr['digest_mismatches']) and dr['latest_images']
        assert dr['reboot_required'] == ['app-2'] and dr['venv_mismatches'] and len(dr['stale_ssh_rules']) == 1
        _mock_hetzner_inventory(rs)
        rs.get(f"{ENDPOINTS['cloud']}/firewalls").mock(return_value=httpx.Response(200, json=dict(
            firewalls=[dict(id=1, name='ease-prod-app-fw', rules=[{**fw_rule, 'description': 'gha-assets-stale'}])])))
        async with HetznerApi(env='prod', token='read-tok') as api:
            doc = await doctor(api, env='prod')
            assert any('orphaned ephemeral SSH' in i for i in doc['issues'])
    with pytest.raises(RuntimeError, match='confirm=True'): rolling_reboot('prod')
    with respx.mock(assert_all_called=False) as rs:
        rs.get(f"{ENDPOINTS['cloud']}/servers", params=dict(name='ease-prod-app-1')).mock(return_value=httpx.Response(200, json=dict(servers=[dict(id=101)])))
        rs.get(f"{ENDPOINTS['cloud']}/servers", params=dict(name='ease-prod-app-2')).mock(return_value=httpx.Response(200, json=dict(servers=[dict(id=102)])))
        rs.post(f"{ENDPOINTS['cloud']}/servers/101/actions/reboot").mock(return_value=httpx.Response(201, json=dict(action=dict(id=11, status='success'))))
        rs.post(f"{ENDPOINTS['cloud']}/servers/102/actions/reboot").mock(return_value=httpx.Response(201, json=dict(action=dict(id=12, status='success'))))
        rs.get(f"{ENDPOINTS['cloud']}/actions/11").mock(return_value=httpx.Response(200, json=dict(action=dict(id=11, status='success'))))
        rs.get(f"{ENDPOINTS['cloud']}/actions/12").mock(return_value=httpx.Response(200, json=dict(action=dict(id=12, status='success'))))
        rr = rolling_reboot('prod', confirm=True, ops_token='ops-tok', sleep_fn=lambda _: None,
            runner=lambda a, i, t: dict(returncode=0, stdout='', stderr=''))
        assert rr['status'] == 'PASS' and list(rr['nodes']) == ['app-1', 'app-2']


@pytest.mark.asyncio
async def test_server_location_fallback_account_caddy_and_dev_mail_bootstrap(tmp_path):
    from solvehetzner.db import SDK_SYSTEM_TABLES
    assert 'ease_exchange_replay' in SDK_SYSTEM_TABLES
    s1 = dict(id=1, name='ease-dev-app-1', status='running', server_type=dict(name='cx33', cores=4, memory=8),
        location=dict(name='fsn1'), datacenter=None, public_net=dict(ipv4=dict(ip='203.0.113.10'), firewalls=[dict(firewall=10)]),
        private_net=[dict(ip='10.24.0.10')], labels=dict(role='app'), volumes=[])
    s2 = dict(id=2, name='ease-dev-db-1', status='running', server_type=dict(name='cx23', cores=2, memory=4),
        location=dict(name='nbg1'), datacenter={}, public_net=dict(ipv4=None, firewalls=[dict(firewall=11)]),
        private_net=[dict(ip='10.24.0.200')], labels=dict(role='db'), volumes=[20])
    with respx.mock(assert_all_called=False) as rs:
        _mock_hetzner_inventory(rs)
        rs.get(f"{ENDPOINTS['cloud']}/servers").mock(return_value=httpx.Response(200, json=dict(servers=[s1, s2], meta=dict(pagination=dict(next_page=None)))))
        async with HetznerApi(env='dev', token='read-tok') as api:
            srvs = await api.compute.servers()
            assert [r['location'] for r in srvs] == ['fsn1', 'nbg1']
            rep = await api.privacy.audit(env='dev', buckets=[
                dict(name='ease-worm-nbg1', location='nbg1', public_blocked=True, versioning=True, object_lock=True, worm_required=True, backup_bucket=True)])
            assert rep.status == 'PASS' and rep.score == 100

    ws = tmp_path / 'ws'
    (ws / 'rsc' / 'ease').mkdir(parents=True)
    (ws / 'rsc' / 'ease' / 'product.yaml').write_text(_CORE_YAML)
    (ws / 'ease-ai-website' / 'ease').mkdir(parents=True)
    (ws / 'ease-ai-website' / 'ease' / 'product.yaml').write_text('id: website\nhostname: ease-ai.de\nweb:\n  port: 8000\n')
    dev_cf = render_stack(ws, env='dev')['caddyfile']
    assert 'account.dev.ease-ai.de {\n  header X-Robots-Tag "noindex, nofollow, noarchive"\n  redir / https://core.dev.ease-ai.de/account 308\n  redir https://core.dev.ease-ai.de{uri} 308\n}' in dev_cf
    assert 'ntfy.dev.ease-ai.de {\n  reverse_proxy http://10.24.0.250:2586\n}' in dev_cf
    prod_cf = render_stack(ws, env='prod', include_stopped=True)['caddyfile']
    assert 'account.ease-ai.de {\n  redir / https://core.ease-ai.de/account 308\n  redir https://core.ease-ai.de{uri} 308\n}' in prod_cf
    assert 'ntfy.ease-ai.de {\n  reverse_proxy http://10.24.0.250:2586\n}' in prod_cf
    loc_stack = render_stack(ws, env='local')
    assert 'account.local.ease-ai.de' in loc_stack['caddyfile'] and 'ntfy.local.ease-ai.de' not in loc_stack['caddyfile']
    assert 'account.local.ease-ai.de' in loc_stack['compose']['services']['caddy']['networks']['ease-internal']['aliases']

    bundle = tmp_path / 'bundle'
    prepare_remote_bootstrap(ws, bundle, env='dev', pypi_hash='$2a$14$hash', s3_access_key='ak', s3_secret_key='sk')
    web_env = (bundle / 'app' / 'secrets' / 'dev' / 'website.env').read_text()
    assert 'EASE_SMTP_HOST' not in web_env and 'EASE_EMAIL_PROVIDER' not in web_env
    cw_path = bundle / 'app' / 'secrets' / 'dev' / 'core-worker.env'
    cw_path.write_text('''EASE_EMAIL_PROVIDER=lettermint
EASE_EMAIL_API_KEY=lm_test_key
EASE_EMAIL_SENDER=noreply@mail.ease-ai.de
EASE_DEV_TEST_RECIPIENT=qa@example.de
EASE_DEV_ALLOWED_RECIPIENTS=pilot@example.de
''')
    prepare_remote_bootstrap(ws, bundle, env='dev', pypi_hash='$2a$14$hash', s3_access_key='ak', s3_secret_key='sk')
    cw_after = cw_path.read_text()
    assert 'EASE_EMAIL_PROVIDER=lettermint' in cw_after and 'EASE_EMAIL_API_KEY=lm_test_key' in cw_after
    assert 'EASE_EMAIL_SENDER=noreply@mail.ease-ai.de' in cw_after and 'EASE_DEV_TEST_RECIPIENT=qa@example.de' in cw_after
    assert 'EASE_DEV_ALLOWED_RECIPIENTS=pilot@example.de' in cw_after and 'EASE_SMTP_HOST' not in cw_after


def test_obs_ntfy_service_and_bootstrap_obs(tmp_path, monkeypatch):
    from contextlib import contextmanager
    import solvehetzner.infra as infra_mod
    from solvehetzner.infra import bootstrap_obs
    from solvehetzner.ops import check_stack_images
    from solvehetzner.remote import OBS_PORTS
    assert OBS_PORTS['ntfy'] == 2586 and check_stack_images()['ok']
    ws = tmp_path / 'ws'
    (ws / 'rsc' / 'ease').mkdir(parents=True)
    (ws / 'rsc' / 'ease' / 'product.yaml').write_text(_CORE_YAML)
    obs = render_obs_stack(ws, env='prod', include_stopped=True)
    ntfy_svc = obs['compose']['services']['ntfy']
    assert '@sha256:' in ntfy_svc['image'] and ntfy_svc['environment']['NTFY_AUTH_DEFAULT_ACCESS'] == 'deny-all'
    assert ntfy_svc['environment']['NTFY_BASE_URL'] == 'https://ntfy.ease-ai.de'
    assert ntfy_svc['environment']['NTFY_UPSTREAM_BASE_URL'] == 'https://ntfy.sh'
    assert 'ntfy_data' in obs['compose']['volumes']
    dry = bootstrap_obs('dev', dry_run=True)
    assert dry['status'] == 'DRY_RUN' and dry['project'] == 'ease-dev' and 'ntfy token add' in dry['commands']['ntfy_token']

    def _fake_ssh(argv, inp, to):
        cmd = argv[-1]
        if 'bugsink-manage' in cmd: return dict(returncode=0, stdout='bs_tok_123\n', stderr='')
        return dict(returncode=0, stdout='token tk_abc123XYZ created\n', stderr='')

    @contextmanager
    def _fake_tunnel(port, **kw): yield dict(local_host='127.0.0.1', local_port=18000, url='http://127.0.0.1:18000')
    monkeypatch.setattr(infra_mod, 'ssh_tunnel', _fake_tunnel)

    with respx.mock(assert_all_called=False) as rs:
        rs.get('http://127.0.0.1:18000/api/canonical/0/teams/').mock(return_value=httpx.Response(200, json=dict(results=[])))
        rs.post('http://127.0.0.1:18000/api/canonical/0/teams/').mock(return_value=httpx.Response(201, json=dict(id='t1', name='EASE')))
        rs.get('http://127.0.0.1:18000/api/canonical/0/projects/').mock(return_value=httpx.Response(200, json=dict(results=[])))
        rs.post('http://127.0.0.1:18000/api/canonical/0/projects/').mock(return_value=httpx.Response(201, json=dict(id=1, name='ease-dev')))
        rs.get('http://127.0.0.1:18000/api/canonical/0/projects/1/').mock(
            return_value=httpx.Response(200, json=dict(id=1, name='ease-dev', dsn='http://key@127.0.0.1:18000/1')))
        res = bootstrap_obs('dev', runner=_fake_ssh)
        res_pw = bootstrap_obs('dev', runner=_fake_ssh, reset_ntfy_password=True)
    assert res['status'] == 'PASS' and res['sentry_dsn'] == 'http://key@10.24.0.250:8000/1' and 'ntfy_password' not in res
    assert res_pw['ntfy_password'] and 'ntfy user change-pass ease' in bootstrap_obs('dev', dry_run=True, reset_ntfy_password=True)['commands']['ntfy_token']
    assert res['bugsink_token'] == 'bs_tok_123'
    exp_auth = base64.urlsafe_b64encode(b'Bearer tk_abc123XYZ').decode('ascii').rstrip('=')
    assert res['alert_ntfy_url'] == f'http://10.24.0.250:2586/ease-dev-alerts?auth={exp_auth}'
    assert res['ease_ntfy_url'] == f'http://10.24.0.250:2586/ease-dev-feedback?auth={exp_auth}'
    assert res['sales_ntfy_url'] == f'http://10.24.0.250:2586/ease-dev-sales?auth={exp_auth}'


def test_prepare_remote_bootstrap_building_cloud_signing_key(tmp_path):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    ws = tmp_path / 'ws'
    building_yaml = '''id: building-cloud
hostname: building.ease-ai.de
web:
  runtime: container
  port: 8000
  command: [building-cloud, serve, --hosted]
database:
  engine: postgresql
  runtime_role: building_runtime
  migration_role: building_migrate
'''
    for rel, txt in (('rsc/ease/product.yaml', _CORE_YAML), ('building-cloud/ease/product.yaml', building_yaml)):
        p = ws / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt)
    prepare_remote_bootstrap(ws, tmp_path / 'bundle', env='dev', pypi_hash='$2a$14$hash', s3_access_key='ak', s3_secret_key='sk')
    env_p = tmp_path / 'bundle' / 'app' / 'secrets' / 'dev' / 'building-cloud.env'
    kv = dict(ln.split('=', 1) for ln in env_p.read_text().splitlines() if '=' in ln)
    pem1 = kv['BUILDING_CLOUD_BUNDLE_SIGNING_KEY_PEM']
    assert '-----BEGIN PRIVATE KEY-----\\n' in pem1 and '\n' not in pem1
    assert load_pem_private_key(pem1.replace('\\n', '\n').encode('utf-8'), password=None) is not None
    prepare_remote_bootstrap(ws, tmp_path / 'bundle', env='dev', pypi_hash='$2a$14$hash', s3_access_key='ak', s3_secret_key='sk')
    kv2 = dict(ln.split('=', 1) for ln in env_p.read_text().splitlines() if '=' in ln)
    assert kv2['BUILDING_CLOUD_BUNDLE_SIGNING_KEY_PEM'] == pem1


@pytest.mark.asyncio
async def test_dev_prod_env_profiles_access_gate_and_low_footprint(tmp_path):
    from solvehetzner.db import backup_now
    from solvehetzner.ops import ENV_PROFILES, _render_db_compose, _render_pgbackrest_conf, invite_dev_user
    # 1. S3 current_expiration_days in ensure_bucket
    s3 = _FakeS3()
    bkt = ensure_bucket('ease-dev-docs', region='fsn1', versioning=True, current_expiration_days=3, noncurrent_expiration_days=1, s3_client=s3)
    assert bkt['lifecycle_rules'] == 2
    ids = {r['ID']: r for r in s3.lifecycles['ease-dev-docs']['Rules']}
    assert ids['expire-current-objects']['Expiration'] == {'Days': 3}
    assert ids['expire-noncurrent-versions']['NoncurrentVersionExpiration'] == {'NoncurrentDays': 1}
    with pytest.raises(ValueError, match='object_lock'):
        ensure_bucket('ease-prod-steuer', object_lock=True, current_expiration_days=3, s3_client=s3)

    # 2. backup_worm & backup_now env-aware ObjectLockMode + retention
    key_b64 = base64.urlsafe_b64encode(os.urandom(32)).decode('ascii')
    dev_dry = backup_worm('ease_core', 'ease-dev-worm-backups', env='dev', dry_run=True)
    prod_dry = backup_worm('ease_core', 'ease-prod-worm-backups', env='prod', dry_run=True)
    assert dev_dry['object_lock_mode'] == 'GOVERNANCE' and prod_dry['object_lock_mode'] == 'COMPLIANCE'
    s3_w = _FakeS3()
    dev_bkp = backup_worm('ease_core', 'ease-dev-worm-backups', env='dev', key=key_b64, s3_client=s3_w, dump_fn=lambda _: b'PGDMP')
    assert dev_bkp['object_lock_mode'] == 'GOVERNANCE'
    assert s3_w.kwargs[dev_bkp['key']]['ObjectLockMode'] == 'GOVERNANCE'
    now_res = backup_now('ease_core', env='dev', bucket='ease-dev-worm-backups', key=key_b64, s3_client=s3_w, dump_fn=lambda _: b'PGDMP', dry_run=True)
    assert now_res['backups'][0]['object_lock_mode'] == 'GOVERNANCE'

    # 3. DB compose, pgBackRest conf, systemd timers, and Observability retention
    assert 'archive_mode=off' in _render_db_compose(env='dev')['services']['postgres']['command']
    assert 'archive_mode=on' in _render_db_compose(env='prod')['services']['postgres']['command']
    assert 'repo1-retention-full=2' in _render_pgbackrest_conf('dev') and 'repo1-retention-full=4' in _render_pgbackrest_conf('prod')

    ws = tmp_path / 'ws'
    (ws / 'rsc' / 'ease').mkdir(parents=True)
    (ws / 'rsc' / 'ease' / 'product.yaml').write_text(_CORE_YAML)
    (ws / 'steuerberater-platform' / 'ease').mkdir(parents=True)
    (ws / 'steuerberater-platform' / 'ease' / 'product.yaml').write_text(_STEUER_YAML + '\nbudget:\n  model_monthly_eur: 250.0\n')
    (ws / 'ease-ai-website' / 'ease').mkdir(parents=True)
    (ws / 'ease-ai-website' / 'ease' / 'product.yaml').write_text('id: website\nhostname: ease-ai.de\nweb:\n  port: 8000\n')

    obs_dev = render_obs_stack(ws, env='dev', include_stopped=True)
    assert '--retentionPeriod=7d' in obs_dev['compose']['services']['victoriametrics']['command']
    assert 'retention_period: 168h' in obs_dev['loki_config']
    assert './loki-config.yaml:/etc/loki/local-config.yaml:ro' in obs_dev['compose']['services']['loki']['volumes']
    worm_chk = next(c for c in obs_dev['uptime_checks'] if 'backup-worm' in c['name'])
    assert worm_chk['interval'] == 604800

    # 4. Caddy dev-gate, X-Robots-Tag, and apex protection
    dev_cf = render_stack(ws, env='dev')['caddyfile']
    assert 'header X-Robots-Tag "noindex, nofollow, noarchive"' in dev_cf
    assert 'uri /internal/caddy/dev-gate' in dev_cf and 'forward_auth @dev_gate http://core:8000' in dev_cf
    assert '/v1/*' in dev_cf and '/v1/* /admin' not in dev_cf and 'respond @admin_blocked 404' in dev_cf
    from solvehetzner.ops import _dev_gate_block
    assert '/api/v2/ready' in _dev_gate_block(False, '/api/v2/ready') and '/health/ready' not in _dev_gate_block(False, '/health/ready')
    assert 'ease-ai.de, www.ease-ai.de {' not in dev_cf
    assert 'ease-ai.de, www.ease-ai.de {' in render_stack(ws, env='dev', bind_apex_to_dev=True)['caddyfile']

    # 5. Remote bootstrap dev profile: LLM caps, env caps, Zitadel policy, WORM timer
    bundle = tmp_path / 'dev-bundle'
    prepare_remote_bootstrap(ws, bundle, env='dev', pypi_hash='$2a$14$hash', s3_access_key='ak', s3_secret_key='sk')
    relay = json.loads((bundle / 'app' / 'llm-relay.json').read_text())
    assert relay['products']['steuer']['monthly_eur'] == 5.0 and relay['products']['steuer']['daily_eur'] == 2.0
    assert relay['products']['website']['monthly_eur'] == 2.0
    assert relay['limits']['default'] == ENV_PROFILES['dev']['llm_limits']['default']
    st_env = (bundle / 'app' / 'secrets' / 'dev' / 'steuer.env').read_text()
    assert 'EASE_ACCESS_MODE=invite_only' in st_env and 'MAX_DOCUMENT_UPLOAD_BYTES=5242880' in st_env
    assert 'EASE_MAX_RETENTION_DAYS=3' in st_env and 'EASE_LLM_DAILY_EUR_CAP=2.0' in st_env
    assert 'ensure_login_policy(pat, allow_register=False)' in (bundle / 'app' / 'bootstrap_zitadel.py').read_text()
    assert 'ConditionPathExists=/srv/ease/postgres/.pitr-enabled' in (bundle / 'db' / 'systemd' / 'ease-pgbackrest-backup.timer').read_text()
    assert 'OnCalendar=Sun *-*-* 04:15:00 UTC' in (bundle / 'db' / 'systemd' / 'ease-worm-backup.timer').read_text()

    # 6. invite_dev_user + CLI dispatch
    with pytest.raises(ValueError, match='non-production'): invite_dev_user('tester@example.de', env='prod', dry_run=True)
    with respx.mock(assert_all_called=True) as rs:
        route = rs.post('https://core.dev.ease-ai.de/v1/deployments/dev-invite').mock(
            return_value=httpx.Response(200, json=dict(email='tester@example.de', products=['steuer'], expires_at='2027-01-13T00:00:00Z')))
        inv = invite_dev_user('Tester@Example.de', products='steuer', days=14, env='dev',
            rsc_url='https://core.dev.ease-ai.de', service_token='tok-dev')
        assert inv['email'] == 'tester@example.de' and inv['products'] == ['steuer']
        assert route.calls[0].request.headers['authorization'] == 'Bearer tok-dev'
    cli_out = json.loads(await run_cli('ops', subop='invite-dev-user', email='qa@example.de', products='steuer,docs', days=7, env='dev', dry_run=True, as_json=True))
    assert cli_out['dry_run'] is True and cli_out['products'] == ['steuer', 'docs'] and cli_out['days'] == 7


def test_deploy_dumps_redacted_container_logs_on_up_failure(monkeypatch, capsys):
    import subprocess
    digest = 'ghcr.io/morscerta-crypto/steuer@sha256:' + 'a' * 64
    seen = []
    def _fake_subproc(cmd, **kw):
        seen.append(cmd)
        if cmd[:3] == ['docker', 'compose', 'up']: raise subprocess.CalledProcessError(1, cmd)
        if cmd[:3] == ['docker', 'compose', 'logs']:
            return subprocess.CompletedProcess(cmd, 0, stdout='Denied: invalid_service for user@example.de Bearer secret-tok-1234567890', stderr='')
        return subprocess.CompletedProcess(cmd, 0, stdout='', stderr='')
    monkeypatch.setattr(subprocess, 'run', _fake_subproc)
    with pytest.raises(subprocess.CalledProcessError): deploy('steuer', digest, env='dev', worker_services=['steuer-encrypted-documents'])
    err = capsys.readouterr().err
    assert ['docker', 'compose', 'logs', '--no-color', '--tail=50', 'steuer', 'steuer-encrypted-documents'] in seen
    assert 'Denied: invalid_service' in err and 'user@example.de' not in err and 'secret-tok-1234567890' not in err

    ssh_calls = []
    def _fake_ssh(argv, inp, to):
        cmd = argv[-1]
        ssh_calls.append(cmd)
        if 'docker compose up' in cmd: return dict(returncode=1, stdout='', stderr='unhealthy')
        if 'docker compose logs' in cmd: raise RuntimeError('log fetch failed')
        return dict(returncode=0, stdout='', stderr='')
    with pytest.raises(RuntimeError, match='unhealthy'):
        deploy('steuer', digest, env='dev', worker_services=['steuer-encrypted-documents'], remote=True, app_host='1.2.3.4', ssh_runner=_fake_ssh)
    assert any('docker compose logs --no-color --tail=50 steuer steuer-encrypted-documents' in c for c in ssh_calls)


@pytest.mark.asyncio
async def test_sync_core_specs_and_remote_idempotency(tmp_path):
    import hashlib, subprocess, sys
    from solvehetzner.ops import _REMOTE_SYNC_CORE_HOST_PY, product_service_specs, sync_core
    from solvehetzner.cli import run_cli

    st_y = """version: 3
id: steuer
name: EASE Steuer
hostname: steuer.ease-ai.de
lifecycle: {access: maintenance, runtime: stopped, purchasable: false}
availability: {required: [web, encrypted-documents], ttl_seconds: 90}
web: {command: [steuer-cloud, serve], port: 8000, health_path: /health/ready}
workers:
  - id: encrypted-documents
    command: [steuer-cloud, worker]
    secret_names: [EASE_WORKER_SERVICE_TOKEN, EASE_PRIVACY_SERVICE_TOKEN]
"""
    docs_y = """version: 3
id: docs
name: EASE Docs
hostname: docs.ease-ai.de
api: {base_path: /api/v2}
web: {command: [python, -m, cli], port: 8080, health_path: /ready, environment_file_suffix: web}
workers:
  - id: processing
    command: [python, -m, worker]
    environment_file_suffix: worker
"""
    ws = tmp_path / 'ws'
    for name, body in (('steuer', st_y), ('docs', docs_y)):
        p = ws / name / 'ease' / 'product.yaml'
        p.parent.mkdir(parents=True)
        p.write_text(body)

    assert 'contact:submit' in product_service_specs({'id': 'website'})[0]['scopes']
    ds = {s['service_suffix']: s for s in product_service_specs(yaml.safe_load(docs_y))}
    assert {'api:access', 'api:usage'} <= set(ds['docs-web']['scopes']) and {'api:usage', 'api:jobs'} <= set(ds['docs-processing']['scopes'])
    assert ds['docs-web']['env_files'] == ['docs-web.env', 'docs.env'] and ds['docs-processing']['env_files'] == ['docs-worker.env']
    with pytest.raises(RuntimeError, match='confirm=True'): sync_core(ws, env='prod', product='steuer', apply=True)
    with pytest.raises(ValueError, match='Unknown product'): sync_core(ws, env='dev', product='missing')

    stack_dir, web_tok, wrk_tok, priv_tok = tmp_path / 'srv', 'w' * 48, 'k' * 48, 'p' * 48
    sec = stack_dir / 'secrets' / 'dev'
    sec.mkdir(parents=True)
    (sec / 'steuer.env').write_text(f'EASE_SERVICE_TOKEN={web_tok}\nOIDC_CLIENT_ID=oidc-st\n')
    (sec / 'steuer-worker-encrypted-documents.env').write_text(f'EASE_WORKER_SERVICE_TOKEN={wrk_tok}\nEASE_PRIVACY_SERVICE_TOKEN={wrk_tok}\n')

    state_file = tmp_path / 'core_state.json'
    st_prod = dict(ready=True, deployed_candidate_id='ghcr.io/x/steuer@sha256:abc', manifest=dict(id='steuer', availability=dict(required=['web'])))
    st_svc = dict(id='dev-steuer-encrypted-documents', product_id='steuer', token_hash=hashlib.sha256(wrk_tok.encode()).hexdigest(),
        oidc_client_id='404498614174351364', scopes=['jobs', 'email:external', 'health:report:encrypted-documents', 'service:call'], active=True)
    state_file.write_text(json.dumps(dict(products=dict(steuer=st_prod), services=dict(steuer=[st_svc]))))

    fake_pkg = tmp_path / 'fake_core'
    for pkg in ('ease_core', 'ease_sdk'):
        (fake_pkg / pkg).mkdir(parents=True)
        (fake_pkg / pkg / '__init__.py').write_text('')
    (fake_pkg / 'ease_core' / 'registry.py').write_text('')
    (fake_pkg / 'ease_sdk' / 'manifest.py').write_text(
        'class ProductManifest:\n    def __init__(self, d): self.id, self.values = d["id"], d\n    @classmethod\n    def from_dict(cls, d): return cls(d)\n')
    (fake_pkg / 'ease_core' / 'store.py').write_text(f'''import hashlib, json, pathlib
STATE = pathlib.Path({str(state_file)!r})
class Denied(Exception): pass
def digest(t): return hashlib.sha256(t.encode()).hexdigest()
class _Tx:
    def __init__(self, st): self.st = st
    async def __aenter__(self): return self
    async def __aexit__(self, *a): pass
    async def fetch(self, sql, pid): return self.st['services'].get(pid, [])
class Store:
    def __init__(self, url): self.st = json.loads(STATE.read_text())
    async def __aenter__(self): return self
    async def __aexit__(self, *a): STATE.write_text(json.dumps(self.st))
    def transaction(self): return _Tx(self.st)
    async def product(self, pid):
        if pid not in self.st['products']: raise Denied('unknown_product')
        return self.st['products'][pid]
    async def register_product(self, m):
        prev = self.st['products'].get(m.id) or {{}}
        self.st['products'][m.id] = dict(ready=False, deployed_candidate_id=prev.get('deployed_candidate_id', ''), manifest=m.values)
    async def set_ready(self, pid, r): self.st['products'][pid]['ready'] = bool(r)
    async def register_service(self, sid, pid, tok, cid, scopes):
        lst = [r for r in self.st['services'].get(pid, []) if r['id'] != sid]
        lst.append(dict(id=sid, product_id=pid, token_hash=digest(tok), oidc_client_id=cid, scopes=list(scopes), active=True))
        self.st['services'][pid] = lst
''')
    env_sub = dict(os.environ, PYTHONPATH=str(fake_pkg), EASE_DATABASE_URL='postgres://fake')
    def _runner(argv, input_text, timeout):
        wrapped = _REMOTE_SYNC_CORE_HOST_PY.replace("['docker', 'compose', '-f', compose_f, 'exec', '-T', 'core', '/app/.venv/bin/python', '-c', cfg['inner_py']]",
            f"[{sys.executable!r}, '-c', cfg['inner_py']]")
        p = subprocess.run([sys.executable, '-c', wrapped], input=input_text, text=True, capture_output=True, env=env_sub, check=False)
        return dict(returncode=p.returncode, stdout=p.stdout, stderr=p.stderr)

    dry = sync_core(ws, env='dev', product='steuer', stack_dir=str(stack_dir), app_host='1.2.3.4', runner=_runner)
    st_dry = dry['products']['steuer']
    wrk = next(s for s in st_dry['services'] if s['id'] == 'dev-steuer-encrypted-documents')
    assert dry['drifted'] and not dry['apply'] and st_dry['manifest_drifted'] and st_dry['ready']
    assert wrk['added_scopes'] == ['privacy:execute', 'privacy:journal'] and 'service:call' in wrk['scopes'] and wrk['oidc_client_id'] == '404498614174351364'
    assert wrk_tok not in json.dumps(dry) and web_tok not in json.dumps(dry)

    applied = sync_core(ws, env='dev', product='steuer', stack_dir=str(stack_dir), apply=True, app_host='1.2.3.4', runner=_runner)
    st_after = json.loads(state_file.read_text())['products']['steuer']
    assert applied['ok'] and st_after['ready'] and st_after['deployed_candidate_id'] == 'ghcr.io/x/steuer@sha256:abc'
    assert sync_core(ws, env='dev', product='steuer', stack_dir=str(stack_dir), app_host='1.2.3.4', runner=_runner)['drifted'] is False

    (sec / 'steuer-worker-encrypted-documents.env').write_text(f'EASE_WORKER_SERVICE_TOKEN={wrk_tok}\nEASE_PRIVACY_SERVICE_TOKEN={priv_tok}\n')
    split = sync_core(ws, env='dev', product='steuer', stack_dir=str(stack_dir), apply=True, app_host='1.2.3.4', runner=_runner)
    assert any(s['id'] == 'dev-steuer-encrypted-documents-privacy' and s['applied'] for s in split['products']['steuer']['services'])
    cli_res = json.loads(await run_cli('ops', subop='sync-core', workspace=str(ws), env='dev', product='steuer', stack_dir=str(stack_dir), app_host='1.2.3.4', runner=_runner, as_json=True))
    assert cli_res['drifted'] is False and cli_res['ok'] is True


def test_deploy_disk_guard_prune_and_systemd_schedule(tmp_path, monkeypatch):
    import shutil, subprocess
    from collections import namedtuple
    from solvehetzner.ops import deploy, render_stack
    from solvehetzner.local_stack import prepare_remote_bootstrap
    digest = 'ghcr.io/morscerta-crypto/steuer@sha256:' + 'b' * 64
    DU = namedtuple('usage', 'total used free')
    gib = 1024 ** 3

    seen, free_seq = [], [2 * gib, 8 * gib]
    monkeypatch.setattr(shutil, 'disk_usage', lambda p: DU(75 * gib, 0, free_seq.pop(0) if free_seq else 8 * gib))
    def _sub(cmd, **kw):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout='', stderr='')
    monkeypatch.setattr(subprocess, 'run', _sub)
    deploy('steuer', digest, env='dev', env_file=tmp_path / '.env')
    assert ['docker', 'image', 'prune', '-a', '-f', '--filter', 'until=24h'] in seen
    assert seen[-1] == ['docker', 'image', 'prune', '-a', '-f', '--filter', 'until=168h']
    assert seen.index(['docker', 'image', 'prune', '-a', '-f', '--filter', 'until=24h']) < seen.index(['docker', 'pull', digest])

    seen.clear()
    bkp_called = []
    monkeypatch.setattr(shutil, 'disk_usage', lambda p: DU(75 * gib, 0, 1 * gib))
    with pytest.raises(RuntimeError, match='Insufficient disk space'):
        deploy('steuer', digest, env='dev', migration_cmd=['migrate'], backup_fn=lambda db: bkp_called.append(db), env_file=tmp_path / '.env')
    assert ['docker', 'image', 'prune', '-a', '-f', '--filter', 'until=24h'] in seen and ['docker', 'image', 'prune', '-a', '-f'] in seen
    assert not bkp_called and not any(c[:2] == ['docker', 'pull'] for c in seen)

    ssh_cmds = []
    def _low_ssh(argv, inp, to):
        cmd = argv[-1]
        ssh_cmds.append(cmd)
        if cmd == 'df -Pk /': return dict(returncode=0, stdout='Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 78643200 77000000 1048576 99% /\n', stderr='')
        return dict(returncode=0, stdout='', stderr='')
    with pytest.raises(RuntimeError, match='Insufficient disk space'):
        deploy('steuer', digest, env='dev', remote=True, app_host='1.2.3.4', ssh_runner=_low_ssh)
    assert any('docker image prune -a -f --filter until=24h' in c for c in ssh_cmds) and not any('docker pull' in c for c in ssh_cmds)

    ws = tmp_path / 'ws'
    (ws / 'steuer' / 'ease').mkdir(parents=True)
    (ws / 'steuer' / 'ease' / 'product.yaml').write_text(_STEUER_YAML)
    assert 'until=168h' in render_stack(ws, env='dev')['schedules']['ease-docker-prune']['service']
    out = prepare_remote_bootstrap(ws, tmp_path / 'bundle', env='dev', pypi_hash='$2a$14$hash', s3_access_key='ak', s3_secret_key='sk')
    app_d = tmp_path / 'bundle' / 'app'
    boot_sh = (app_d / 'bootstrap-app.sh').read_text()
    assert (app_d / 'systemd' / 'ease-docker-prune.timer').is_file() and 'grep -q' in boot_sh and 'systemctl enable --now' in boot_sh


def test_remote_host_resolution_ops_fallback_and_fail_fast(monkeypatch):
    from solvehetzner import remote as rem
    from solvehetzner.client import HetznerAuth, HetznerError

    for k in ('HCLOUD_READ_TOKEN', 'SOLVEHETZNER_TOKEN', 'HCLOUD_TOKEN', 'HCLOUD_OPS_TOKEN', 'EASE_DEV_APP_HOST', 'EASE_DEPLOY_HOST'):
        monkeypatch.delenv(k, raising=False)
    for c in (rem._APP_HOST_CACHE, rem._NODES_CACHE, rem._DYNAMIC_NODE_IPS): c.clear()
    srv = dict(name='ease-dev-app-1', labels=dict(environment='dev', role='app'), public_net=dict(ipv4=dict(ip='203.0.113.55')), private_net=[dict(ip='10.24.0.10')])
    _servers = lambda req: httpx.Response(200, json=dict(servers=[srv] if req.headers.get('Authorization') == 'Bearer ops-dev-tok' else []))

    monkeypatch.setenv('HCLOUD_TOKEN', 'read-other-proj')
    monkeypatch.setenv('HCLOUD_OPS_TOKEN', 'ops-dev-tok')
    with respx.mock(assert_all_called=False) as rs:
        rs.get(f"{ENDPOINTS['cloud']}/servers").mock(side_effect=_servers)
        assert rem.resolve_app_host('dev', use_cache=False) == '203.0.113.55'
        assert rem.resolve_nodes('dev', 'app', use_cache=False) == ['app-1']
        monkeypatch.delenv('HCLOUD_TOKEN', raising=False)
        rem._APP_HOST_CACHE.clear()
        with pytest.raises(HetznerError): HetznerAuth().get_token()
        assert rem.resolve_host('dev', 'app-1')['target'] == 'easeops@203.0.113.55'

    monkeypatch.delenv('HCLOUD_OPS_TOKEN', raising=False)
    rem._APP_HOST_CACHE.clear()
    fw_called = []
    monkeypatch.setattr(rem, 'ephemeral_ssh_access', lambda *a, **k: fw_called.append(a))
    monkeypatch.setattr(rem.socket, 'getaddrinfo', lambda *a, **k: (_ for _ in ()).throw(OSError('no dns')))
    monkeypatch.setattr(rem.subprocess, 'run', lambda argv, **kw: type('CP', (), dict(returncode=0, stdout='hostname ease-dev-app-1\n', stderr=''))())
    with pytest.raises(RuntimeError, match='Cannot resolve SSH bastion.*no Hetzner API token'): rem.ssh_run('true', env='dev', open_ssh=True)
    assert not fw_called

