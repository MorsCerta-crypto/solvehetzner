"Monthly Hetzner Cloud and Object Storage cost estimation from `/v1/pricing` and active inventory (feeds `rsc/ease_core/costs.py`)."

import asyncio
from datetime import datetime, timezone
from decimal import Decimal
from .cloud import list_load_balancers, list_servers, list_volumes
from .models import ResultList

__all__ = ['S3_BASE_EUR_PER_TB', 'monthly_estimate', 'cost_breakdown', 'cost_guard', 'GROUP_OPS']

S3_BASE_EUR_PER_TB = Decimal('6.49')

def _loc_price(prices:list, loc:str, field:str='price_monthly')->Decimal:
    if not prices: return Decimal('0')
    target = (loc or '').lower().split('-', 1)[0]
    match = next((p for p in prices if str(p.get('location', '')).lower() == target), prices[0])
    val = (match.get(field) or {}).get('net') or (match.get(field) or {}).get('gross') or '0'
    return Decimal(str(val))

def _resolve_scope(labels:dict, fallback:str, project_map:dict=None)->str:
    raw = str((labels or {}).get('product') or (labels or {}).get('project') or fallback)
    if project_map:
        if raw in project_map: return str(project_map[raw])
        if fallback in project_map: return str(project_map[fallback])
    return raw

async def monthly_estimate(api, *, period:str=None, s3_tb:float=1.0, project_map:dict=None)->dict:
    "Estimate current monthly net EUR spend from Hetzner `/v1/pricing` and live inventory (compatible with `rsc/ease_core/costs.py`)."
    now = datetime.now(timezone.utc)
    per = period or now.strftime('%Y-%m')
    pricing_resp, srvs, vols, lbs = await asyncio.gather(
        api.get('/pricing', allow_404=True), list_servers(api), list_volumes(api), list_load_balancers(api))
    pricing = (pricing_resp or {}).get('pricing') or {}
    srv_prices = {st['name']: st.get('prices') or [] for st in (pricing.get('server_types') or []) if st.get('name')}
    lb_prices = {lt['name']: lt.get('prices') or [] for lt in (pricing.get('load_balancer_types') or []) if lt.get('name')}
    vol_per_gb = Decimal(str(((pricing.get('volume') or {}).get('price_per_gb_month') or {}).get('net', '0.044')))
    items, total = [], Decimal('0')
    for s in srvs:
        amt = _loc_price(srv_prices.get(s['server_type'], []), s['location'])
        total += amt
        items.append(dict(period=per, project_id=_resolve_scope(s['labels'], s['name'], project_map),
            service='hetzner_server', resource=f"{s['name']} ({s['server_type']})", currency='EUR', amount=f'{amt:.2f}'))
    for v in vols:
        amt = (vol_per_gb * Decimal(str(v['size_gb']))).quantize(Decimal('0.01'))
        total += amt
        items.append(dict(period=per, project_id=_resolve_scope(v['labels'], v['name'], project_map),
            service='hetzner_volume', resource=f"{v['name']} ({v['size_gb']}GB)", currency='EUR', amount=f'{amt:.2f}'))
    for lb in lbs:
        amt = _loc_price(lb_prices.get(lb['lb_type'], []), lb['location'])
        total += amt
        items.append(dict(period=per, project_id=_resolve_scope(lb['labels'], lb['name'], project_map),
            service='hetzner_lb', resource=f"{lb['name']} ({lb['lb_type']})", currency='EUR', amount=f'{amt:.2f}'))
    if s3_tb and s3_tb > 0:
        s3_amt = (S3_BASE_EUR_PER_TB * Decimal(str(s3_tb))).quantize(Decimal('0.01'))
        total += s3_amt
        items.append(dict(period=per, project_id=_resolve_scope({}, 's3', project_map),
            service='hetzner_s3', resource=f'object-storage ({s3_tb} TB)', currency='EUR', amount=f'{s3_amt:.2f}'))
    return dict(observed_at=now.strftime('%Y-%m-%dT%H:%M:%SZ'), period=per, currency='EUR',
        total_eur=round(float(total), 2), items=items)

async def cost_breakdown(api, *, period:str=None, s3_tb:float=1.0, project_map:dict=None)->ResultList:
    "Return monthly Hetzner cost items as a formatted `ResultList`."
    est = await monthly_estimate(api, period=period, s3_tb=s3_tb, project_map=project_map)
    return ResultList(est['items'], [('Product/Scope', 'project_id'), ('Service', 'service'), ('Resource', 'resource'),
        ('EUR', 'amount')], title=f"Hetzner Monthly Cost Estimate ({est['period']}, Total: {est['total_eur']:.2f} EUR)")

async def cost_guard(api, limit_eur:float=150.0, period:str=None, s3_tb:float=1.0)->dict:
    "Evaluate estimated monthly Hetzner spend against an EUR guardrail."
    est = await monthly_estimate(api, period=period, s3_tb=s3_tb)
    total = est['total_eur']
    st = 'FAIL' if total > limit_eur else ('WARN' if total > limit_eur * 0.85 else 'PASS')
    return dict(period=est['period'], total_eur=total, limit_eur=limit_eur, status=st)

GROUP_OPS = dict(monthly_estimate=monthly_estimate, breakdown=cost_breakdown, cost_guard=cost_guard)
