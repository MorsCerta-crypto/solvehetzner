"Fastcore AttrDict and L domain models with Markdown rendering for notebooks and CLI."

from fastcore.basics import AttrDict
from fastcore.foundation import L

__all__ = ['ResultList', 'Finding', 'AuditReport', 'HealthReport', 'md_table', 'md_badge', 'trunc']

def trunc(val, n:int=80)->str:
    "Single-line truncated string safe for Markdown cells."
    s = '' if val is None else str(val).replace('\n', ' ').replace('|', '\\|').strip()
    return s if len(s) <= n else s[:n - 3] + '...'

def md_badge(status:str)->str: return str(status).upper()

def md_table(rows:list, cols:list, max_rows:int=40, title:str=None, footer:str=None)->str:
    "Render rows of dicts/objects as a GitHub-flavored Markdown table."
    parts = [f'### {title}\n'] if title else []
    if not rows:
        parts.append('_No items found._')
        return '\n'.join(parts + ([f'\n_{footer}_'] if footer else []))
    lines = ['| ' + ' | '.join(c for c, _ in cols) + ' |', '| ' + ' | '.join('---' for _ in cols) + ' |']
    for r in rows[:max_rows]:
        vals = [trunc(fn(r) if callable(fn) else (r.get(fn, '') if isinstance(r, dict) else getattr(r, fn, ''))) for _, fn in cols]
        lines.append('| ' + ' | '.join(vals) + ' |')
    parts.append('\n'.join(lines))
    if len(rows) > max_rows: parts.append(f'\n_Showing {max_rows} of {len(rows)} items._')
    if footer: parts.append(f'\n_{footer}_')
    return '\n'.join(parts)

class ResultList(L):
    "Fastcore L collection with Markdown table rendering and warning/redaction metadata."
    def __init__(self, items=None, cols=None, title=None, warnings=None, redacted:int=0):
        super().__init__(items or [])
        self._cols, self._title, self._warnings, self.redacted = cols, title, list(warnings or []), redacted

    def _new(self, items, *args, **kwargs):
        return ResultList(items, cols=self._cols, title=self._title, warnings=self._warnings, redacted=self.redacted)

    def _repr_markdown_(self):
        foot = ' | '.join(([f'PII redaction active ({self.redacted} replacements)'] if self.redacted else []) +
            ([f'Warnings: {"; ".join(self._warnings[:3])}'] if self._warnings else [])) or None
        if self._cols: return md_table(list(self), self._cols, title=self._title, footer=foot)
        if not len(self): return f'### {self._title}\n\n_No items found._' if self._title else '_No items found._'
        cols = [(k, k) for k in list(self[0].keys())[:7]] if isinstance(self[0], dict) else []
        return md_table(list(self), cols, title=self._title, footer=foot) if cols else repr(self)

    def to_dicts(self)->list: return [dict(x) if isinstance(x, dict) else x for x in self]

class _Model(AttrDict):
    _summary_fields = ()
    def __repr__(self):
        if not self._summary_fields: return super().__repr__()
        vals = ', '.join(f'{k}={self.get(k)!r}' for k in self._summary_fields if self.get(k) is not None)
        return f'{self.__class__.__name__}({vals})'
    def _repr_markdown_(self):
        rows = [dict(field=k, value=v) for k, v in self.items() if not str(k).startswith('_') and k != 'raw']
        return md_table(rows, [('Field', 'field'), ('Value', 'value')], title=self.__class__.__name__)

class Finding(_Model):
    "Single Datenschutz, Security, or Operational audit finding."
    _summary_fields = ('severity', 'category', 'check', 'resource', 'message')

class AuditReport(_Model):
    "Structured Datenschutz / § 203 StGB compliance report."
    _summary_fields = ('kind', 'env', 'status', 'score', 'passed', 'warnings', 'failures')
    def _repr_markdown_(self):
        hdr = f"### {self.get('title', 'Audit Report')} ({md_badge(self.get('status', 'INFO'))}, Score: **{self.get('score', 0)}/100**)\n"
        stats = f"**Env:** `{self.get('env') or 'all'}` | **Pass:** {self.get('passed', 0)} | **Warn:** {self.get('warnings', 0)} | **Fail:** {self.get('failures', 0)}\n\n"
        cols = [('Severity', lambda f: md_badge(f.get('severity', 'INFO'))), ('Check', 'check'), ('Resource', lambda f: trunc(f.get('resource', ''), 38)),
            ('Detail', lambda f: trunc(f.get('message', ''), 70)), ('Remediation', lambda f: trunc(f.get('remediation', ''), 50))]
        return hdr + stats + md_table(self.get('findings', []), cols, max_rows=50)

class HealthReport(_Model):
    "Combined Hetzner platform health overview."
    _summary_fields = ('env', 'status', 'servers', 'volumes', 'load_balancers', 'zones', 'error_logs', 'monthly_eur', 'privacy_score')
    def _repr_markdown_(self):
        kpis = [dict(area='Environment', value=self.get('env') or 'all', status=md_badge(self.get('status', 'INFO'))),
            dict(area='Cloud Servers', value=str(self.get('servers', 0)), status='OK' if self.get('servers', 0) > 0 else 'WARN'),
            dict(area='Volumes / LBs', value=f"{self.get('volumes', 0)} / {self.get('load_balancers', 0)}", status='OK'),
            dict(area='DNS Zones', value=str(self.get('zones', 0)), status='OK' if self.get('zones', 0) > 0 else 'WARN'),
            dict(area='Est. Monthly Cost', value=f"{self.get('monthly_eur', '-')} EUR", status='OK'),
            dict(area='Recent Errors', value=str(self.get('error_logs', 0)), status='ERROR' if self.get('error_logs', 0) > 0 else 'OK'),
            dict(area='Privacy Score', value=f"{self.get('privacy_score', '-')}/100", status=md_badge(self.get('privacy_status', 'INFO')))]
        warns = self.get('warnings') or []
        return f"## Hetzner Platform Health ({md_badge(self.get('status', 'INFO'))})\n\n" + md_table(kpis, [('Area', 'area'), ('Value', 'value'), ('Status', 'status')]) + (f"\n\n_Warnings: {'; '.join(warns[:4])}_" if warns else '')
