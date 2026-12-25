"Deterministic local Paddle Billing mock server for local Compose-Run and fastcdp payment tests."

from datetime import datetime, timedelta, timezone
import hashlib, hmac, json, os, secrets, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen

__all__ = ['sign_paddle_webhook', 'PaddleMockState', 'make_handler', 'serve']

def _now_iso(offset_days:int=0)->str: return (datetime.now(timezone.utc) + timedelta(days=offset_days)).strftime('%Y-%m-%dT%H:%M:%SZ')

def _new_id(prefix:str, nbytes:int=13)->str: return f'{prefix}_{secrets.token_hex(nbytes)}'

def sign_paddle_webhook(body:bytes, secret:str, ts:int=None)->str:
    "Compute a Paddle-Signature header compatible with ease_core.billing.verify_signature."
    stamp = str(int(time.time()) if ts is None else int(ts))
    digest = hmac.new(secret.encode('utf-8'), stamp.encode('ascii') + b':' + body, hashlib.sha256).hexdigest()
    return f'ts={stamp};h1={digest}'

_PADDLE_JS_TEMPLATE = r"""(function () {
  var publicUrl = __PUBLIC_URL__;
  var coreUrl = __CORE_URL__;
  var cfg = { token: '', eventCallback: null };
  function closeOverlay() {
    var existing = document.getElementById('paddle-mock-overlay');
    if (existing) existing.remove();
  }
  function setStatus(text) {
    var el = document.getElementById('paddle-mock-status');
    if (!el) {
      el = document.createElement('div');
      el.id = 'paddle-mock-status';
      document.body.appendChild(el);
    }
    el.textContent = text;
  }
  window.Paddle = {
    Environment: { set: function () {} },
    Initialize: function (opts) {
      cfg.token = (opts && opts.token) || '';
      cfg.eventCallback = (opts && typeof opts.eventCallback === 'function') ? opts.eventCallback : null;
    },
    Checkout: {
      open: function (opts) {
        var txnId = (opts && opts.transactionId) || '';
        closeOverlay();
        var dlg = document.createElement('dialog');
        dlg.id = 'paddle-mock-overlay';
        dlg.setAttribute('data-transaction-id', txnId);
        var title = document.createElement('h2');
        title.textContent = 'Paddle Local Checkout';
        var info = document.createElement('p');
        info.id = 'paddle-mock-txn';
        info.textContent = txnId;
        var payBtn = document.createElement('button');
        payBtn.id = 'paddle-mock-pay';
        payBtn.type = 'button';
        payBtn.textContent = 'Zahlung abschließen';
        var cancelBtn = document.createElement('button');
        cancelBtn.id = 'paddle-mock-cancel';
        cancelBtn.type = 'button';
        cancelBtn.textContent = 'Abbrechen';
        payBtn.addEventListener('click', function () {
          payBtn.disabled = true;
          fetch(publicUrl + '/checkout/' + encodeURIComponent(txnId) + '/complete', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: '{}'
          }).then(function (r) { return r.json(); }).then(function (res) {
            closeOverlay();
            setStatus('completed');
            if (cfg.eventCallback) {
              cfg.eventCallback({ name: 'checkout.completed', data: { transaction_id: txnId } });
            } else if (res && res.return_url) {
              window.location.assign(res.return_url);
            } else {
              window.location.assign(coreUrl + '/account');
            }
          }).catch(function () {
            payBtn.disabled = false;
            setStatus('error');
          });
        });
        cancelBtn.addEventListener('click', function () {
          closeOverlay();
          setStatus('closed');
          if (cfg.eventCallback) cfg.eventCallback({ name: 'checkout.closed', data: { transaction_id: txnId } });
        });
        dlg.appendChild(title);
        dlg.appendChild(info);
        dlg.appendChild(payBtn);
        dlg.appendChild(cancelBtn);
        document.body.appendChild(dlg);
        if (typeof dlg.showModal === 'function') dlg.showModal();
        else dlg.setAttribute('open', 'open');
      }
    }
  };
})();
"""

class PaddleMockState:
    "Thread-safe in-memory Paddle Billing state with deterministic totals, fault injection, and signed webhooks."
    def __init__(self, *, webhook_url:str='', webhook_secret:str='', public_url:str='https://paddle.local.ease-ai.de',
        core_url:str='https://core.local.ease-ai.de', webhook_sender=None):
        self.lock = threading.Lock()
        self.webhook_url, self.webhook_secret = webhook_url, webhook_secret
        self.public_url, self.core_url = public_url.rstrip('/'), core_url.rstrip('/')
        self.webhook_sender = webhook_sender
        self.prices, self.customers, self.transactions, self.subscriptions = {}, {}, {}, {}
        self.adjustments, self.portal_sessions, self.faults, self.webhook_log = {}, {}, [], []
        self.upgrade_pending = False

    def reset(self, *, keep_prices:bool=True):
        with self.lock:
            if not keep_prices: self.prices.clear()
            for d in (self.customers, self.transactions, self.subscriptions, self.adjustments, self.portal_sessions): d.clear()
            self.faults.clear()
            self.webhook_log.clear()
            self.upgrade_pending = False

    def register_prices(self, items:list[dict]):
        with self.lock:
            for p in items: self.prices[p['id']] = dict(p)

    def _price_amount(self, price_id:str)->tuple[int, str, dict|None]:
        p = self.prices.get(price_id)
        if not p: return 4900, 'EUR', dict(interval='month', frequency=1)
        unit = p.get('unit_price') or {}
        return int(unit.get('amount', '0')), unit.get('currency_code', 'EUR'), p.get('billing_cycle')

    def _build_details(self, items:list[dict], currency:str)->dict:
        lines, sub_tot, tax_tot = [], 0, 0
        for idx, it in enumerate(items):
            pid = it.get('price_id') or (it.get('price') or {}).get('id')
            qty = int(it.get('quantity', 1))
            amt, cur, _ = self._price_amount(pid)
            currency = currency or cur
            sub = amt * qty
            tax = (sub * 19) // 100
            tot = sub + tax
            sub_tot += sub
            tax_tot += tax
            lines.append(dict(id=f'txnitm_{idx + 1}', price_id=pid, quantity=qty,
                totals=dict(subtotal=str(sub), tax=str(tax), total=str(tot), discount='0')))
        total = sub_tot + tax_tot
        fee = max(0, total // 20)
        totals = dict(subtotal=str(sub_tot), tax=str(tax_tot), total=str(total), fee=str(fee), currency_code=currency)
        return dict(totals=totals, line_items=lines)

    def _period_days(self, items:list[dict])->int:
        for it in items:
            pid = it.get('price_id') or (it.get('price') or {}).get('id')
            _, _, cycle = self._price_amount(pid)
            if cycle and cycle.get('interval') == 'year': return 365
            if cycle: return 30
        return 0

    def pop_fault(self, method:str, path:str)->dict|None:
        with self.lock:
            for i, f in enumerate(self.faults):
                if (not f.get('method') or f['method'].upper() == method.upper()) and path.startswith(f.get('path_prefix', '/')):
                    f['remaining'] = int(f.get('remaining', 1)) - 1
                    if f['remaining'] <= 0: self.faults.pop(i)
                    return dict(f)
        return None

    def send_webhook(self, event_type:str, data:dict, *, event_id:str=None, occurred_at:str=None)->dict:
        evt = dict(event_id=event_id or _new_id('evt', 12), event_type=event_type,
            occurred_at=occurred_at or _now_iso(), data=data)
        raw = json.dumps(evt, separators=(',', ':')).encode('utf-8')
        sig = sign_paddle_webhook(raw, self.webhook_secret) if self.webhook_secret else ''
        url = self.webhook_url
        status, err = 0, ''
        if self.webhook_sender is not None:
            status = int(self.webhook_sender(url, raw, {'Content-Type': 'application/json', 'Paddle-Signature': sig}))
        elif url:
            hdrs = {'Content-Type': 'application/json', 'Paddle-Signature': sig}
            if host := urlsplit(self.core_url).netloc: hdrs['Host'] = host
            req = Request(url, data=raw, headers=hdrs, method='POST')
            try:
                with urlopen(req, timeout=10) as r: status = r.status
            except HTTPError as e: status, err = e.code, e.read().decode('utf-8', 'replace')
            except Exception as e: status, err = 0, str(e)
        rec = dict(event_id=evt['event_id'], event_type=event_type, status=status, error=err)
        with self.lock: self.webhook_log.append(rec)
        return rec

    def create_customer(self, payload:dict)->dict:
        now = _now_iso()
        cust = dict(id=_new_id('ctm'), email=payload['email'], name=payload.get('name', ''),
            custom_data=payload.get('custom_data') or {}, status='active', created_at=now, updated_at=now)
        with self.lock: self.customers[cust['id']] = cust
        return cust

    def preview_transaction(self, payload:dict)->dict:
        cur = payload.get('currency_code', 'EUR')
        details = self._build_details(payload.get('items') or [], cur)
        return dict(currency_code=cur, details=details, next_billed_at=_now_iso(self._period_days(payload.get('items') or []) or 30))

    def create_transaction(self, payload:dict)->dict:
        now = _now_iso()
        cur = payload.get('currency_code', 'EUR')
        items = payload.get('items') or []
        details = self._build_details(items, cur)
        txn = dict(id=_new_id('txn'), status='ready', customer_id=payload.get('customer_id'),
            subscription_id=payload.get('subscription_id'), origin=payload.get('origin', 'api'),
            currency_code=cur, custom_data=payload.get('custom_data') or {}, items=items,
            details=details, checkout=payload.get('checkout') or dict(url=f'{self.core_url}/pay'),
            billing_period=None, billed_at=None, created_at=now, updated_at=now)
        with self.lock: self.transactions[txn['id']] = txn
        return txn

    def complete_transaction(self, txn_id:str, *, emit_webhook:bool=True)->tuple[dict|None, dict|None]:
        with self.lock:
            txn = self.transactions.get(txn_id)
            if not txn: return None, None
            now = _now_iso()
            txn['status'], txn['billed_at'], txn['updated_at'] = 'completed', now, now
            days = self._period_days(txn.get('items') or [])
            sub = None
            if days > 0 and not txn.get('subscription_id'):
                period = dict(starts_at=now, ends_at=_now_iso(days))
                sub_items = [dict(price=dict(id=it['price_id']), price_id=it['price_id'], quantity=int(it.get('quantity', 1)))
                    for it in txn['items']]
                sub = dict(id=_new_id('sub'), status='active', customer_id=txn['customer_id'], currency_code=txn['currency_code'],
                    custom_data=dict(txn.get('custom_data') or {}), items=sub_items, started_at=now, current_billing_period=period,
                    next_billed_at=period['ends_at'], recurring_transaction_details=dict(totals=txn['details']['totals']),
                    scheduled_change=None, created_at=now, updated_at=now)
                self.subscriptions[sub['id']] = sub
                txn['subscription_id'] = sub['id']
                txn['billing_period'] = period
            elif txn.get('subscription_id') and txn['subscription_id'] in self.subscriptions:
                sub = self.subscriptions[txn['subscription_id']]
                txn['billing_period'] = txn.get('billing_period') or sub.get('current_billing_period')
            txn_snap, sub_snap = dict(txn), dict(sub) if sub else None
        if emit_webhook: self.send_webhook('transaction.completed', txn_snap)
        return txn_snap, sub_snap

    def preview_subscription(self, sub_id:str, payload:dict)->dict|None:
        with self.lock:
            sub = self.subscriptions.get(sub_id)
            if not sub: return None
            cur = sub.get('currency_code', 'EUR')
            details = self._build_details(payload.get('items') or [], cur)
            imm = dict(totals=dict(subtotal='0', tax='0', total='0', fee='0', currency_code=cur), line_items=[])
            if payload.get('proration_billing_mode') == 'prorated_immediately': imm = details
            return dict(id=sub_id, currency_code=cur, immediate_transaction=dict(details=imm),
                recurring_transaction_details=dict(totals=details['totals']),
                next_billed_at=(sub.get('current_billing_period') or {}).get('ends_at'))

    def update_subscription(self, sub_id:str, payload:dict)->dict|None:
        emit_txn = None
        with self.lock:
            sub = self.subscriptions.get(sub_id)
            if not sub: return None
            now = _now_iso()
            items = payload.get('items') or []
            sub_items = [dict(price=dict(id=it['price_id']), price_id=it['price_id'], quantity=int(it.get('quantity', 1))) for it in items]
            details = self._build_details(items, sub.get('currency_code', 'EUR'))
            sub['items'] = sub_items
            if 'custom_data' in payload: sub['custom_data'] = dict(payload['custom_data'] or {})
            sub['recurring_transaction_details'] = dict(totals=details['totals'])
            sub['updated_at'] = now
            if payload.get('proration_billing_mode') == 'prorated_immediately':
                status = 'ready' if self.upgrade_pending else 'completed'
                txn = dict(id=_new_id('txn'), status=status, customer_id=sub['customer_id'], subscription_id=sub_id, origin='subscription_update',
                    currency_code=sub['currency_code'], custom_data=dict(sub['custom_data']), items=items, details=details,
                    billing_period=sub['current_billing_period'], checkout=dict(url=f'{self.core_url}/pay'),
                    billed_at=now if status == 'completed' else None, created_at=now, updated_at=now)
                self.transactions[txn['id']] = txn
                if status == 'completed': emit_txn = dict(txn)
            snap = dict(sub)
        if emit_txn: self.send_webhook('transaction.completed', emit_txn)
        return snap

    def create_adjustment(self, payload:dict)->dict:
        with self.lock:
            txn = self.transactions.get(payload['transaction_id'])
            if not txn: raise KeyError(payload['transaction_id'])
            now = _now_iso()
            lines = txn['details']['line_items']
            totals = payload.get('totals') or txn['details']['totals']
            items = payload.get('items') or [dict(id=f'adjitm_{i + 1}', item_id=ln['id'], totals=ln['totals']) for i, ln in enumerate(lines)]
            adj = dict(id=payload.get('id') or _new_id('adj'), transaction_id=txn['id'], customer_id=txn['customer_id'],
                action=payload.get('action', 'refund'), status=payload.get('status', 'approved'),
                currency_code=txn['currency_code'], totals=totals, items=items, created_at=now, updated_at=now)
            self.adjustments[adj['id']] = adj
            snap = dict(adj)
        if payload.get('emit_webhook', True): self.send_webhook('adjustment.updated', snap)
        return snap

    def create_portal_session(self, customer_id:str, subscription_ids:list[str])->dict:
        sid = _new_id('cpls', 8)
        sess = dict(id=sid, customer_id=customer_id, subscription_ids=list(subscription_ids or []),
            urls=dict(general=dict(overview=f'{self.public_url}/portal/{sid}')))
        with self.lock: self.portal_sessions[sid] = sess
        return sess

def _list_envelope(items:list[dict])->dict:
    return dict(data=items, meta=dict(pagination=dict(per_page=200, next=None, has_more=False, estimated_total=len(items))))

def make_handler(state:PaddleMockState):
    "Build a BaseHTTPRequestHandler bound to a PaddleMockState instance."
    js_bytes = _PADDLE_JS_TEMPLATE.replace('__PUBLIC_URL__', json.dumps(state.public_url)).replace('__CORE_URL__', json.dumps(state.core_url)).encode('utf-8')

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args): pass

        def _cors(self):
            self.send_header('Access-Control-Allow-Origin', '*')
            self.send_header('Access-Control-Allow-Methods', 'GET, POST, PATCH, OPTIONS')
            self.send_header('Access-Control-Allow-Headers', 'Content-Type, Authorization, Paddle-Version')

        def _send_raw(self, code:int, body:bytes, ctype:str):
            self.send_response(code)
            self._cors()
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send(self, code:int, payload:dict): self._send_raw(code, json.dumps(payload).encode('utf-8'), 'application/json')

        def _body(self)->dict:
            n = int(self.headers.get('Content-Length', '0'))
            return json.loads(self.rfile.read(n) or b'{}') if n > 0 else {}

        def _check_fault(self, method:str, path:str)->bool:
            if path.startswith('/__control/'): return False
            fault = state.pop_fault(method, path)
            if not fault: return False
            if fault.get('delay_ms'): time.sleep(float(fault['delay_ms']) / 1000.0)
            self._send(int(fault.get('status', 500)), dict(error=dict(code=fault.get('code', 'injected_fault'))))
            return True

        def do_OPTIONS(self): self._send_raw(204, b'', 'text/plain')

        def do_GET(self):
            u = urlsplit(self.path)
            path, qs = u.path, parse_qs(u.query)
            if self._check_fault('GET', path): return
            if path == '/health': return self._send(200, dict(status='ok'))
            if path == '/paddle/v2/paddle.js': return self._send_raw(200, js_bytes, 'application/javascript; charset=utf-8')
            if path.startswith('/portal/'):
                sid = path.removeprefix('/portal/')
                sess = state.portal_sessions.get(sid)
                if not sess: return self._send(404, dict(error='not_found'))
                html = f"<!doctype html><html><body><h1>Paddle Customer Portal</h1><p id='portal-customer'>{sess['customer_id']}</p></body></html>"
                return self._send_raw(200, html.encode('utf-8'), 'text/html; charset=utf-8')
            if path == '/__control/state':
                with state.lock:
                    return self._send(200, dict(prices=list(state.prices.values()), customers=list(state.customers.values()),
                        transactions=list(state.transactions.values()), subscriptions=list(state.subscriptions.values()),
                        adjustments=list(state.adjustments.values()), webhook_log=list(state.webhook_log)))
            if path.startswith('/prices/'):
                p = state.prices.get(path.removeprefix('/prices/'))
                return self._send(200, dict(data=p)) if p else self._send(404, dict(error='not_found'))
            if path == '/customers':
                rows = list(state.customers.values())
                if 'email' in qs: rows = [r for r in rows if r['email'].lower() == qs['email'][0].lower()]
                if 'id' in qs: rows = [r for r in rows if r['id'] in qs['id'][0].split(',')]
                return self._send(200, _list_envelope(rows))
            if path == '/transactions':
                rows = list(state.transactions.values())
                if 'customer_id' in qs: rows = [r for r in rows if r.get('customer_id') == qs['customer_id'][0]]
                if 'subscription_id' in qs: rows = [r for r in rows if r.get('subscription_id') == qs['subscription_id'][0]]
                if 'id' in qs: rows = [r for r in rows if r['id'] in qs['id'][0].split(',')]
                return self._send(200, _list_envelope(rows))
            if path.startswith('/transactions/'):
                t = state.transactions.get(path.removeprefix('/transactions/'))
                return self._send(200, dict(data=t)) if t else self._send(404, dict(error='not_found'))
            if path == '/subscriptions':
                rows = list(state.subscriptions.values())
                if 'customer_id' in qs: rows = [r for r in rows if r.get('customer_id') == qs['customer_id'][0]]
                if 'id' in qs: rows = [r for r in rows if r['id'] in qs['id'][0].split(',')]
                return self._send(200, _list_envelope(rows))
            if path.startswith('/subscriptions/'):
                s = state.subscriptions.get(path.removeprefix('/subscriptions/'))
                return self._send(200, dict(data=s)) if s else self._send(404, dict(error='not_found'))
            if path == '/adjustments':
                rows = list(state.adjustments.values())
                if 'id' in qs: rows = [r for r in rows if r['id'] in qs['id'][0].split(',')]
                if 'customer_id' in qs: rows = [r for r in rows if r.get('customer_id') == qs['customer_id'][0]]
                if 'transaction_id' in qs: rows = [r for r in rows if r.get('transaction_id') == qs['transaction_id'][0]]
                return self._send(200, _list_envelope(rows))
            self._send(404, dict(error='not_found'))

        def do_POST(self):
            path, body = urlsplit(self.path).path, self._body()
            if self._check_fault('POST', path): return
            if path == '/__control/reset':
                state.reset(keep_prices=body.get('keep_prices', True))
                return self._send(200, dict(ok=True))
            if path == '/__control/prices':
                items = body.get('prices') if isinstance(body.get('prices'), list) else [body]
                state.register_prices(items)
                return self._send(200, dict(ok=True, count=len(items)))
            if path == '/__control/config':
                with state.lock:
                    if 'upgrade_pending' in body: state.upgrade_pending = bool(body['upgrade_pending'])
                    if 'webhook_url' in body: state.webhook_url = str(body['webhook_url'])
                    if 'webhook_secret' in body: state.webhook_secret = str(body['webhook_secret'])
                return self._send(200, dict(ok=True))
            if path == '/__control/fault':
                with state.lock: state.faults.append(dict(body))
                return self._send(200, dict(ok=True))
            if path == '/__control/webhook':
                rec = state.send_webhook(body['event_type'], body.get('data') or {},
                    event_id=body.get('event_id'), occurred_at=body.get('occurred_at'))
                return self._send(200, rec)
            if path == '/__control/adjustments':
                try: adj = state.create_adjustment(body)
                except KeyError: return self._send(404, dict(error='transaction_not_found'))
                return self._send(200, dict(data=adj))
            if path.startswith('/__control/transactions/') and path.endswith('/complete'):
                tid = path.removeprefix('/__control/transactions/').removesuffix('/complete')
                txn, sub = state.complete_transaction(tid, emit_webhook=body.get('emit_webhook', True))
                if not txn: return self._send(404, dict(error='not_found'))
                return self._send(200, dict(ok=True, transaction=txn, subscription=sub))
            if path.startswith('/__control/subscriptions/'):
                sid = path.removeprefix('/__control/subscriptions/')
                with state.lock:
                    sub = state.subscriptions.get(sid)
                    if not sub: return self._send(404, dict(error='not_found'))
                    for k in ('status', 'items', 'current_billing_period', 'custom_data', 'next_billed_at', 'customer_id'):
                        if k in body: sub[k] = body[k]
                    sub['updated_at'] = body.get('updated_at') or _now_iso()
                    snap = dict(sub)
                if body.get('emit_webhook', True): state.send_webhook(body.get('event_type', 'subscription.updated'), snap)
                return self._send(200, dict(data=snap))
            if path.startswith('/checkout/') and path.endswith('/complete'):
                tid = path.removeprefix('/checkout/').removesuffix('/complete')
                txn, sub = state.complete_transaction(tid, emit_webhook=True)
                if not txn: return self._send(404, dict(error='not_found'))
                ret = (txn.get('checkout') or {}).get('url') or f'{state.core_url}/account'
                return self._send(200, dict(ok=True, transaction_id=txn['id'], subscription_id=sub['id'] if sub else None, return_url=ret))
            if path == '/customers': return self._send(201, dict(data=state.create_customer(body)))
            if path == '/transactions/preview': return self._send(200, dict(data=state.preview_transaction(body)))
            if path == '/transactions': return self._send(201, dict(data=state.create_transaction(body)))
            if path.startswith('/subscriptions/') and path.endswith('/cancel'):
                sid = path.removeprefix('/subscriptions/').removesuffix('/cancel')
                with state.lock:
                    sub = state.subscriptions.get(sid)
                    if not sub: return self._send(404, dict(error='not_found'))
                    sub['status'], sub['updated_at'] = 'canceled', _now_iso()
                    snap = dict(sub)
                state.send_webhook('subscription.canceled', snap)
                return self._send(200, dict(data=snap))
            if path.startswith('/customers/') and path.endswith('/portal-sessions'):
                cid = path.removeprefix('/customers/').removesuffix('/portal-sessions')
                return self._send(201, dict(data=state.create_portal_session(cid, body.get('subscription_ids') or [])))
            self._send(404, dict(error='not_found'))

        def do_PATCH(self):
            path, body = urlsplit(self.path).path, self._body()
            if self._check_fault('PATCH', path): return
            if path.startswith('/subscriptions/') and path.endswith('/preview'):
                sid = path.removeprefix('/subscriptions/').removesuffix('/preview')
                res = state.preview_subscription(sid, body)
                return self._send(200, dict(data=res)) if res else self._send(404, dict(error='not_found'))
            if path.startswith('/subscriptions/'):
                sid = path.removeprefix('/subscriptions/')
                res = state.update_subscription(sid, body)
                return self._send(200, dict(data=res)) if res else self._send(404, dict(error='not_found'))
            self._send(404, dict(error='not_found'))

    return Handler

def serve(host:str='0.0.0.0', port:int=None):
    "Run the local Paddle mock HTTP server using PADDLE_MOCK_* environment variables."
    p = int(os.environ.get('PADDLE_MOCK_PORT', '8091')) if port is None else int(port)
    state = PaddleMockState(webhook_url=os.environ.get('PADDLE_MOCK_WEBHOOK_URL', 'http://core:8000/webhooks/paddle'),
        webhook_secret=os.environ.get('PADDLE_MOCK_WEBHOOK_SECRET', ''),
        public_url=os.environ.get('PADDLE_MOCK_PUBLIC_URL', 'https://paddle.local.ease-ai.de'),
        core_url=os.environ.get('PADDLE_MOCK_CORE_URL', 'https://core.local.ease-ai.de'))
    ThreadingHTTPServer((host, p), make_handler(state)).serve_forever()

if __name__ == '__main__': serve()
