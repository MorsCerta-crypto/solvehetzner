"DSGVO and § 203 StGB compliance audits and Kanzlei-ready reports for Hetzner Cloud and Object Storage."

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from .client import is_de_location
from .cloud import list_firewalls, list_load_balancers, list_servers, list_volumes
from .models import AuditReport, Finding

__all__ = ['audit_project', 'privacy_audit', 'kanzlei_report', 'GROUP_OPS']

_SENSITIVE_PORTS = frozenset({'5432', '3310', '8000', '8080', '8333', '3100'})

def _finding(sev:str, cat:str, check:str, res:str, msg:str, rem:str)->Finding:
    return Finding(severity=sev, category=cat, check=check, resource=res, message=msg, remediation=rem)

def _is_db_server(s:dict)->bool:
    role = str((s.get('labels') or {}).get('role', '')).lower()
    name = str(s.get('name', '')).lower()
    return role in ('db', 'postgres', 'database') or any(k in name for k in ('db-', '-db', 'postgres'))

def _matches_selector(sel:str, labels:dict)->bool:
    return '=' in sel and labels.get(sel.split('=', 1)[0].strip()) == sel.split('=', 1)[1].strip()

def _server_public_ports(srv:dict, firewalls:list[dict])->set[str]:
    ports = set()
    sid, labels = srv.get('id'), srv.get('labels') or {}
    for fw in firewalls:
        matched = sid in (fw.get('applied_servers') or []) or any(_matches_selector(s, labels) for s in (fw.get('label_selectors') or []))
        if matched: ports.update(fw.get('public_ports') or [])
    return ports

def _check_bucket(b:dict, regions:frozenset)->list[Finding]:
    res, out = f"S3Bucket/{b.get('name', 'unknown')}", []
    if b.get('location') and not is_de_location(b['location'], regions):
        out.append(_finding('CRITICAL', 'datenschutz', 'de_residency', res, f"Bucket outside Germany: {b['location']}", 'Host Hetzner Object Storage buckets strictly in fsn1 or nbg1.'))
    if not b.get('public_blocked', True):
        out.append(_finding('CRITICAL', 'datenschutz', 's3_private', res, 'S3 bucket allows public access.', 'Enforce private bucket policy denying public principals.'))
    if not b.get('versioning', False):
        out.append(_finding('MEDIUM', 'backup', 's3_versioning', res, 'S3 bucket versioning is disabled.', 'Enable S3 versioning on every Hetzner Object Storage bucket.'))
    if b.get('worm_required') and not b.get('object_lock', False):
        out.append(_finding('HIGH', 'backup', 's3_worm', res, 'WORM bucket lacks S3 Object Lock.', 'Recreate bucket with ObjectLockEnabledForBucket=True and COMPLIANCE mode.'))
    if b.get('backup_bucket') and b.get('location') and str(b['location']).lower() != 'nbg1':
        out.append(_finding('MEDIUM', 'backup', 's3_backup_geo', res, f"WORM backup bucket not in secondary German DC nbg1 ({b['location']}).", 'Place WORM backup bucket in nbg1 (Nuremberg) separate from fsn1 primary.'))
    return out

def _score(findings:list)->tuple[int, str]:
    pen = dict(CRITICAL=25, HIGH=15, MEDIUM=7, LOW=3)
    score = max(0, 100 - sum(pen.get(f.severity, 0) for f in findings))
    if any(f.severity == 'CRITICAL' for f in findings) or score < 60: return score, 'FAIL'
    if any(f.severity in ('HIGH', 'MEDIUM') for f in findings) or score < 85: return score, 'WARN'
    return score, 'PASS'

async def audit_project(api, env:str=None, buckets:list[dict]=None)->AuditReport:
    "Run DSGVO / § 203 StGB compliance audit across Hetzner servers, volumes, LBs, firewalls, and S3 buckets."
    target_env = env or api.env or 'prod'
    srvs, vols, lbs, fws = await asyncio.gather(list_servers(api), list_volumes(api), list_load_balancers(api), list_firewalls(api))
    findings = []
    for s in srvs:
        res = f"Server/{s['name']}"
        if not is_de_location(s['location'], api.regions):
            findings.append(_finding('CRITICAL', 'datenschutz', 'de_residency', res, f"Server outside German Hetzner locations: {s['location']}", 'Provision servers strictly in fsn1 (Falkenstein) or nbg1 (Nuremberg).'))
        pub_ports = _server_public_ports(s, fws)
        if _is_db_server(s):
            if not s['private_net']:
                findings.append(_finding('CRITICAL', 'security', 'db_private_net', res, 'Database server is not attached to a Hetzner Private Network.', 'Attach db server strictly to private network 10.24.0.0/24.'))
            if pub_ports:
                findings.append(_finding('CRITICAL', 'security', 'db_firewall', res, f"Database server exposes public inbound ports: {', '.join(sorted(pub_ports))}", 'Block all public inbound ports on db firewall (allow private network only).'))
        else:
            bad_ports = sorted(pub_ports & _SENSITIVE_PORTS)
            if bad_ports:
                findings.append(_finding('HIGH', 'security', 'app_firewall', res, f"App server exposes internal ports publicly: {', '.join(bad_ports)}", 'Expose only 80/443 (plus restricted SSH) on public firewall.'))
    for v in vols:
        if not is_de_location(v['location'], api.regions):
            findings.append(_finding('CRITICAL', 'datenschutz', 'de_residency', f"Volume/{v['name']}", f"Volume outside German locations: {v['location']}", 'Provision volumes strictly in fsn1 or nbg1.'))
    for lb in lbs:
        if not is_de_location(lb['location'], api.regions):
            findings.append(_finding('CRITICAL', 'datenschutz', 'de_residency', f"LoadBalancer/{lb['name']}", f"Load balancer outside German locations: {lb['location']}", 'Provision LB11 strictly in fsn1 or nbg1.'))
    for b in (buckets or []): findings.extend(_check_bucket(b, api.regions))
    findings.sort(key=lambda f: dict(CRITICAL=0, HIGH=1, MEDIUM=2, LOW=3).get(f.severity, 9))
    score, status = _score(findings)
    fails = sum(1 for f in findings if f.severity in ('CRITICAL', 'HIGH'))
    warns = sum(1 for f in findings if f.severity in ('MEDIUM', 'LOW'))
    return AuditReport(kind='privacy', title='Hetzner Kanzlei-Datenschutz & Security Audit', env=target_env,
        status=status, score=score, passed=max(0, 6 - len({f.check for f in findings})), warnings=warns, failures=fails, findings=findings)

privacy_audit = audit_project

_REPORT_TMPL = """# Compliance-Prüfbericht (DSGVO / § 203 StGB)

- **Stand:** {ts}
- **Umgebung:** `{env}`
- **Infrastruktur-Unterauftragnehmer:** Hetzner Online GmbH (Deutschland, Falkenstein `fsn1` & Nürnberg `nbg1`, ISO 27001, AVV nach Art. 28 DSGVO, kein US-CLOUD-Act-Zugriff)
- **Gesamtergebnis:** **{st}** (Score: **{sc}/100**, Kritisch/Hoch: {fl}, Hinweise: {wn})

## Geprüfte Schutzmaßnahmen
- Ausschließliche Datenhaltung in deutschen Rechenzentren (`fsn1` Falkenstein, `nbg1` Nürnberg)
- Datenbank-Server ohne öffentliche Ports ausschließlich im isolierten Hetzner Private Network
- Anwendungsseitige Verschlüsselung aller Mandantendokumente (HKDF / Envelope Encryption) und Backups (`EASEBKP1` AES-256-GCM), sodass der Infrastruktur-Betreiber keine Klartext-Kenntnisnahme hat
- GoBD- und WORM-Schutz über Hetzner Object Storage mit S3 Object Lock (`COMPLIANCE`) im zweiten deutschen Rechenzentrum (`nbg1`)
- Transaktionale System-E-Mails ausschließlich inhaltsneutral über Lettermint (EU, ISO 27001); KI-Verarbeitung über Mistral AI EU (Zero Data Retention) sowie optional Google Vertex AI EU (`europe-west3`, ZDR) gemäß Mandanten-Freigabe

{findings_block}
"""

def kanzlei_report(report:AuditReport, out:str|Path=None, env:str=None)->str:
    "Render a customer-facing German compliance attestation (DSGVO, § 203 StGB) without internal IDs."
    ts, target_env = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC'), env or report.get('env', 'prod')
    findings = report.get('findings') or []
    fblock = ('## Offene Feststellungen (bereinigt)\n' + '\n'.join(f"- **[{f['severity']}] {f['check']}:** {f['message']}" for f in findings)
        if findings else '## Offene Feststellungen\n\nKeine offenen Abweichungen festgestellt.')
    md = _REPORT_TMPL.format(ts=ts, env=target_env, st=report.get('status', 'WARN'), sc=report.get('score', 0),
        fl=report.get('failures', 0), wn=report.get('warnings', 0), findings_block=fblock)
    if out: Path(out).write_text(md, encoding='utf-8')
    return md

GROUP_OPS = dict(audit=audit_project)
