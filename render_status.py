#!/usr/bin/env python3
"""Render the protected Avant crawler control-plane dashboard."""
from __future__ import annotations

import html
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo


def esc(value) -> str:
    return html.escape(str(value))


def rows(items: list[dict], columns: list[tuple[str, str]]) -> str:
    if not items:
        return "<tr><td colspan='%d' class='empty'>No results in this window.</td></tr>" % len(columns)
    rendered = []
    for item in items:
        cells = []
        for key, _ in columns:
            if key == 'remove':
                cells.append(f"<td><button class='remove' title='Delete block' aria-label='Delete block' onclick=\"deleteIp('{esc(item.get('ip', ''))}')\">Del</button></td>")
                continue
            if key == 'whitelist':
                cells.append(f"<td><button class='whitelist' title='Whitelist IP' aria-label='Whitelist IP' onclick=\"whitelistIp('{esc(item.get('ip', ''))}')\">Allow</button></td>")
                continue
            if key == 'ip':
                ip = esc(item.get('ip', '—'))
                tooltip = esc(item.get('ip_tooltip', 'Crawlerlist check unavailable'))
                data_ip = "" if ip == '—' else f" data-ip='{ip}'"
                cells.append(f"<td class='cell-ip'>{ip} <span class='ip-info' data-tooltip='{tooltip}'{data_ip}>ⓘ</span></td>")
                continue
            value = esc(item.get(key, '—'))
            cells.append(f"<td class='cell-{esc(key)}' title='{value}'>{value}</td>")
        subject = esc(item.get('domain') or item.get('url') or item.get('owner') or '')
        rendered.append(f"<tr data-subject='{subject}'>{''.join(cells)}</tr>")
    return ''.join(rendered)


def panel(title: str, subtitle: str, items: list[dict], columns: list[tuple[str, str]]) -> str:
    panel_type = re.sub(r'[^a-z0-9]+', '-', title.lower()).strip('-')
    return f"<section class='panel data-panel' data-panel-type='{esc(panel_type)}'><div class='panel-head'><div><h2>{esc(title)}</h2><p>{esc(subtitle)}</p></div><span class='count'>{len(items)}</span></div><div class='table-wrap'><table><thead><tr>{''.join('<th>'+esc(label)+'</th>' for _, label in columns)}</tr></thead><tbody>{rows(items, columns)}</tbody></table></div><button class='show-more' type='button' hidden>Show all</button></section>"


def scraper_panel(data) -> str:
    """Scraper detector + Turnstile block at the top of the page. Empty string
    when the summary has no scraper data (detector not installed, e.g. Iris)."""
    if not data:
        return ""
    if data.get("error"):
        return (f"<section class='panel'><div class='panel-head'><div><h2>Scraper challenge</h2>"
                f"<p>Figures unavailable: {esc(data['error'])}</p></div></div></section>")
    det = data.get("detector") or {}
    ch = data.get("challenge") or {}
    today = ch.get("today") or {}
    age = det.get("age_seconds")
    age_text = "never" if age is None else (f"{age} s ago" if age < 120 else f"{age // 60} min ago")
    stale = age is None or age > 600
    rule = (f"≥{det['min_req']} requests and ≥{det['min_distinct']} article pages per {det.get('window_minutes', 60)} min"
            if det.get("min_req") else f"{det.get('window_minutes', 60)}-minute window")
    mode = ch.get("mode", "not configured")
    excluded = ", ".join(ch.get("excluded_hosts") or []) or "none"
    sub = f"Turnstile mode: <strong>{esc(mode)}</strong> (app .env) · not challenged on: {esc(excluded)} · detector rule: {esc(rule)} · last run {esc(age_text)}"
    if stale:
        sub += " · <strong style='color:#b42318'>detector output is stale</strong>"

    def metric(label, value, note=""):
        extra = f"<div style='font-size:11px;color:var(--muted);margin-top:4px'>{esc(note)}</div>" if note else ""
        return f"<div class='metric'><span>{esc(label)}</span><strong>{esc(value)}</strong>{extra}</div>"

    metrics = metric("Flagged IPs now", det.get("candidate_count", 0), f"{det.get('candidate_requests', 0)} requests in the window")
    if today:
        metrics += metric("Challenges shown today", today.get("shown", 0), f"{today.get('shown_ips', 0)} IPs · last at {today.get('last_shown') or '—'}")
        metrics += metric("Passed today", today.get("passed", 0), f"{today.get('passed_ips', 0)} IPs · {today.get('failed', 0)} failed")
        metrics += metric("Flagged, not challenged today", today.get("not_challenged", 0),
                          f"{today.get('not_challenged_ips', 0)} IPs · excluded hosts or report mode")
    elif ch:
        metrics += metric("Challenges today", "—", "challenge log not found")

    host_rows = "".join(
        f"<tr><td>{esc(r['host'])}</td><td>{r['shown']}</td><td>{r['passed']}</td><td>{r['failed']}</td><td>{r['not_challenged']}</td></tr>"
        for r in today.get("by_host", []))
    ip_rows = "".join(
        f"<tr><td class='cell-ip'>{esc(r['ip'])}</td><td>{esc(r['requests'])}</td><td>{esc(r['distinct'])}</td><td>…{esc(r['ua'])}</td></tr>"
        for r in det.get("top", []))
    table_style = "style='min-width:0;table-layout:auto'"
    tables = ""
    if host_rows:
        tables += (f"<div class='table-wrap' style='flex:1 1 420px'><table {table_style}><thead><tr><th>Site · today</th><th>Shown</th>"
                   f"<th>Passed</th><th>Failed</th><th>Not challenged</th></tr></thead><tbody>{host_rows}</tbody></table></div>")
    if ip_rows:
        tables += (f"<div class='table-wrap' style='flex:1 1 420px'><table {table_style}><thead><tr><th>Flagged IP now</th><th>Requests</th>"
                   f"<th>Article pages</th><th>User agent</th></tr></thead><tbody>{ip_rows}</tbody></table></div>")
    tables_html = f"<div style='display:flex;gap:18px;flex-wrap:wrap;padding:0 18px 16px'>{tables}</div>" if tables else ""
    return (f"<section class='panel'><div class='panel-head'><div><h2>Scraper detection &amp; Turnstile challenge</h2>"
            f"<p>{sub}</p></div><span class='count'>{esc(det.get('candidate_count', 0))} flagged</span></div>"
            f"<div class='grid' style='grid-template-columns:repeat(auto-fit,minmax(200px,1fr));padding:16px 18px 0;margin-bottom:16px'>{metrics}</div>"
            f"{tables_html}</section>")


def read_json(path: Path, default):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return default


def main() -> None:
    if len(sys.argv) not in {3, 4, 5}:
        raise SystemExit("usage: render_status.py LATEST OUTPUT [SUMMARY] [SERVER]")
    source, target = map(Path, sys.argv[1:3])
    summary_path = Path(sys.argv[3]) if len(sys.argv) >= 4 else Path("/opt/scripts/crawler-guard/state/dashboard-summary.json")
    report = read_json(source, {})
    summary = read_json(summary_path, {})
    # Iris-specific branding and server name
    server_name = "Iris" if len(sys.argv) == 5 and "iris" in sys.argv[4].lower() else "Digisteden"
    brand_name = "Maxigraphx" if server_name == "Iris" else "Avant"
    base_path = "/crawl-throttle" if server_name == "Iris" else "/cfstatus"
    logo_url = "https://maxigraphx.nl/images/2024/09/11/logo_mgx.svg" if server_name == "Iris" else f"{base_path}/avant-webdiensten.svg"
    page_title = f"{brand_name} · Crawler Security"
    header_title = f"{brand_name} Crawler Throttle"
    attribution = "" if server_name != "Iris" else f"<div style='margin-top:8px;opacity:0.7;font-size:11px'>Powered by <img src='{base_path}/avant-webdiensten.svg' alt='Avant' style='height:14px;vertical-align:middle;filter:brightness(0) invert(1)'></div>"
    
    generated = datetime.now(ZoneInfo("Europe/Amsterdam")).strftime("%d %b %Y · %H:%M:%S %Z")
    mode = summary.get("mode", report.get("mode", "dry-run"))
    # Server load card values and colour
    load_1 = summary.get("load_1")
    load_5 = summary.get("load_5")
    load_15 = summary.get("load_15")
    cpu_count = summary.get("cpu_count", 1)
    load_per_core = summary.get("load_per_core")
    load_level = summary.get("load_level", "unknown")
    load_colors = {"green": "#1f9d55", "amber": "#e8730c", "red": "#b42318", "unknown": "#667789"}
    load_bg = {"green": "#e7f6ec", "amber": "#fdeede", "red": "#fbe6e4", "unknown": "#eef2f6"}
    load_display = f"{load_1:.2f}" if isinstance(load_1, (int, float)) else "—"
    load_sub = (f"{load_5:.2f} · {load_15:.2f} avg · {cpu_count} cores · {load_per_core}/core" if isinstance(load_5, (int, float)) else "load average unavailable")
    active = summary.get("active_temp_blocks", [])
    permanent = summary.get("permanent_blocks", [])
    nominations = summary.get("recidive_nominations", [])
    transitions = summary.get("recent_transitions", [])
    counts = summary.get("transition_counts_24h", {})
    slow_queries = summary.get("slow_queries", [])
    top_urls = summary.get("top_urls_1h", report.get("top_urls_1h", []))
    patterns = report.get("pattern_alerts", [])

    tooling = summary.get("tooling_enabled", True)
    dry_run = summary.get("dry_run_enabled", False)
    mode_label = "TOOLING DISABLED — DRY-RUN ONLY" if not tooling else ("DRY-RUN ACTIVE" if dry_run else "LIVE ENFORCEMENT ACTIVE")
    header_status = "TOOLING DISABLED — DRY-RUN ONLY" if not tooling else ("DRY-RUN — NO LIVE BLOCKS" if dry_run else "LIVE ENFORCEMENT ACTIVE")
    header_status_style = "background:#b42318;border-color:#ffb3ac" if not tooling else ("background:#d68a00;border-color:#ffd28a" if dry_run else "background:#117a43;border-color:#82e2aa")
    filters = """<section class='panel dashboard-filters'><div class='panel-head'><div><h2>Dashboard filters</h2><p>Search IPs, domains, owners, ASNs, reasons, or URLs. Filters affect only the visible tables.</p></div><span class='count' id='filter-count'>—</span></div><div class='filter-controls'><input id='dashboard-search' type='search' placeholder='Search…'><select id='dashboard-type'><option value='all'>All sections</option><option value='active-temporary-blocks'>Active temporary blocks</option><option value='permanent-blocks'>Permanent blocks</option><option value='recidivism-nominations'>Recidivism nominations</option><option value='recent-policy-transitions'>Recent policy transitions</option><option value='slow-database-queries'>Slow database queries</option><option value='top-10-urls-last-hour'>Top URLs</option><option value='detected-patterns'>Detected patterns</option></select><select id='dashboard-subject'><option value='all'>All subjects/domains</option></select><button type='button' onclick='resetDashboardFilters()'>Reset</button></div></section>"""
    filter_script = """function applyDashboardFilters() {
  const query = (document.getElementById('dashboard-search')?.value || '').toLowerCase().trim();
  const type = document.getElementById('dashboard-type')?.value || 'all';
  const subject = document.getElementById('dashboard-subject')?.value || 'all';
  let visible = 0;
  document.querySelectorAll('.data-panel').forEach(panel => {
    const panelMatches = type === 'all' || panel.dataset.panelType === type;
    const rows = [...panel.querySelectorAll('tbody tr')].filter(row => !row.querySelector('.empty'));
    const more = panel.querySelector('.show-more');
    rows.forEach((row, index) => {
      const match = panelMatches && (!query || row.textContent.toLowerCase().includes(query)) && (subject === 'all' || row.dataset.subject === subject);
      const compactHidden = panel.dataset.expanded !== 'true' && index >= 20;
      row.style.display = match && !compactHidden ? '' : 'none';
    });
    if (more) { more.hidden = rows.length <= 20; more.textContent = panel.dataset.expanded === 'true' ? 'Show fewer' : 'Show all (' + rows.length + ')'; }
    visible += rows.filter(row => row.style.display !== 'none').length;
  });
  const count = document.getElementById('filter-count'); if (count) count.textContent = visible + ' visible rows';
}
function resetDashboardFilters() { document.getElementById('dashboard-search').value=''; document.getElementById('dashboard-type').value='all'; document.getElementById('dashboard-subject').value='all'; document.querySelectorAll('.data-panel').forEach(panel => { panel.dataset.expanded='false'; }); applyDashboardFilters(); }
function initDashboardFilters() { const select=document.getElementById('dashboard-subject'); const subjects=new Set(); document.querySelectorAll('.data-panel tbody tr[data-subject]').forEach(row=>{if(row.dataset.subject)subjects.add(row.dataset.subject);}); [...subjects].sort().forEach(subject=>{const option=document.createElement('option');option.value=subject;option.textContent=subject;select.appendChild(option);}); document.querySelectorAll('.data-panel').forEach(panel => { panel.dataset.expanded='false'; const more=panel.querySelector('.show-more'); if(more) more.addEventListener('click',()=>{panel.dataset.expanded=panel.dataset.expanded==='true'?'false':'true';applyDashboardFilters();}); }); document.getElementById('dashboard-search').addEventListener('input',applyDashboardFilters); document.getElementById('dashboard-type').addEventListener('change',applyDashboardFilters); select.addEventListener('change',applyDashboardFilters); applyDashboardFilters(); }
function hasLookupValue(value) { return value !== undefined && value !== null && value !== '' && value !== '—'; }
function escapeLookup(value) { return String(value).replace(/[&<>\"']/g,function(ch){return {'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',"'":'&#39;'}[ch];}); }
function flag(value) { return value === true ? 'yes' : value === false ? 'no' : '—'; }
function detail(label,value) { return hasLookupValue(value) ? "<span><em>"+escapeLookup(label)+"</em>"+escapeLookup(value)+"</span>" : ""; }
function section(title,lines) { const content=lines.filter(Boolean).join(''); return content ? "<div class='ip-profile-section'><b>"+escapeLookup(title)+"</b>"+content+"</div>" : ""; }
function formatIpLookup(data) { const reputation=data.reputation||{}; const classification=data.classification||{}; const routing=data.routing||{}; const rawScore=reputation.risk_score; const hasScore=hasLookupValue(rawScore); const score=Math.max(0,Math.min(100,Number(rawScore)||0)); const tone=score>=75?'danger':score>=50?'warning':'safe'; const evidence=Array.isArray(reputation.evidence)&&reputation.evidence.length?reputation.evidence.join(', '):''; const traits=Array.isArray(classification.traits)&&classification.traits.length?classification.traits.join(', '):''; const flags=[['Proxy',classification.proxy],['VPN',classification.vpn],['Tor',classification.tor],['Datacenter',classification.datacenter],['Cloud',classification.cloud],['Mobile',classification.mobile]].filter(item=>item[1]===true||item[1]===false).map(item=>item[0]+': '+flag(item[1])).join(' · '); const riskCard=hasScore ? "<div class='ip-risk-head'><span>Risk <strong>"+score+"</strong>/100</span><span class='ip-risk-badge "+tone+"'>"+escapeLookup(reputation.band||'unrated')+" · "+escapeLookup(reputation.verdict||'—')+"</span></div><div class='ip-risk-track'><i class='"+tone+"' style='width:"+score+"%'></i></div>" : ""; const network=section('Network',[detail('Owner',data.owner),detail('ASN / country',(hasLookupValue(data.asn)?data.asn:'')+(hasLookupValue(data.country)?' · '+data.country:'')),detail('Range',data.network_range)]); const classificationSection=section('Classification',[detail('Usage',classification.usage_type),detail('Threat level',reputation.threat_level),detail('Flags',flags),detail('Traits',traits)]); const signals=section('Signals',[detail('Verdict',reputation.verdict),detail('Recommended action',reputation.recommended_action),detail('RPKI / prefix',(hasLookupValue(routing.rpki_status)?routing.rpki_status:'')+(hasLookupValue(routing.prefix)?' · '+routing.prefix:'')),detail('Evidence',evidence)]); return "<div class='ip-profile'><div class='ip-profile-title'>IP network profile</div>"+riskCard+network+classificationSection+signals+"<div class='ip-profile-source'>Source: "+escapeLookup(data.source)+(data.cached?' · cached':'')+"</div></div>"; }
const ipLookupCache = new Map();
async function getIpLookup(ip) { if (ipLookupCache.has(ip)) return ipLookupCache.get(ip); const response=await fetch(ipLookupEndpoint,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip:ip})}); const body=await response.json(); if (!response.ok || !body.ok) throw new Error(body.error||'Lookup failed'); ipLookupCache.set(ip,body.result); return body.result; }
function initIpTooltips() { const tooltip=document.createElement('div'); tooltip.className='global-tooltip'; document.body.appendChild(tooltip); const hide=()=>tooltip.classList.remove('visible'); const show=async(icon)=>{const rect=icon.getBoundingClientRect(); tooltip.style.left=Math.max(12,Math.min(window.innerWidth-332,rect.left-8))+'px'; tooltip.style.top=Math.max(12,rect.top-44)+'px'; tooltip.textContent=icon.dataset.tooltip||''; tooltip.classList.add('visible'); const ip=icon.dataset.ip; if (!ip) return; tooltip.textContent='Looking up registry data…'; try { tooltip.innerHTML=formatIpLookup(await getIpLookup(ip)); } catch(error) { tooltip.textContent='Lookup unavailable: '+error.message; }}; document.querySelectorAll('.ip-info[data-tooltip]').forEach(icon=>{icon.addEventListener('mouseenter',()=>show(icon)); icon.addEventListener('focus',()=>show(icon)); icon.addEventListener('mouseleave',hide); icon.addEventListener('blur',hide); }); window.addEventListener('scroll',hide,true); }
"""
    controls = f"""<section class='panel'><div class='panel-head'><div><h2>Enforcement control</h2><p><strong>{mode_label}</strong> · Office-only server-side control.</p></div></div><div style='padding:16px;display:flex;gap:8px;flex-wrap:wrap'><button onclick=\"setMode('on',false)\">Enable live enforcement</button><button class='remove' onclick=\"setMode('off',false)\">Disable + clear all permanent blocks</button><button onclick=\"setMode('on',true)\">Enable dry-run</button><button onclick=\"setMode('on',false)\">Disable dry-run</button><input id='control-ip' placeholder='IP-adres' style='padding:10px;min-width:200px'><button onclick=\"act('urgent')\">Urgent temporary action</button><button onclick=\"act('remove')\">Delete block</button><button onclick=\"whitelistIp(document.getElementById('control-ip').value.trim())\">Whitelist IP</button><span id='control-result'></span></div></section>"""
    scraper_html = scraper_panel(summary.get("scraper"))
    body = filters + controls + scraper_html + "".join((
        panel("Active temporary blocks", "Local control-plane status; nothing is enforced at Cloudflare during dry-run.", active, [("ip", "IP"), ("remove", "") , ("domain", "Domein"), ("network_class", "Netwerk"), ("owner", "Owner"), ("asn", "ASN"), ("country", "Land"), ("level", "Level"), ("until", "Until"), ("reason", "Reason"), ("status", "Status")]),
        panel("Permanent blocks", "Only proposals are shown during dry-run; permanent enforcement is not automatically enabled.", permanent, [("ip", "IP"), ("remove", ""), ("whitelist", ""), ("domain", "Domein"), ("network_class", "Netwerk"), ("owner", "Owner"), ("asn", "ASN"), ("country", "Land"), ("level", "Level"), ("reason", "Reason"), ("status", "Status")]),
        panel("Recidivism nominations", "Nominations tracked by the local escalation ladder.", nominations, [("ip", "IP"), ("domain", "Domein"), ("network_class", "Netwerk"), ("owner", "Owner"), ("asn", "ASN"), ("country", "Land"), ("level", "Level"), ("until", "Until"), ("reason", "Reason")]),
        panel("Recent policy transitions", f"24 hours: {counts.get('temporary_started', 0)} temporary starts · {counts.get('temporary_expired', 0)} expired · {counts.get('permanent_proposed', 0)} permanent proposals.", transitions, [("at", "Time"), ("description", "Transition"), ("ip", "IP"), ("domain", "Domein"), ("level", "Level"), ("reason", "Reason")]),
        panel("Slow database queries", "Most recent MariaDB queries from the slow log, sorted by duration.", slow_queries, [("query_time", "Query"), ("lock_time", "Lock"), ("rows_examined", "Rows"), ("user", "Database user"), ("database", "Database"), ("query", "SQL preview")]),
        panel("Top 10 URLs · last hour", "Rolling overview from the lightweight incremental monitor.", top_urls, [("url", "URL"), ("requests", "Requests")]),
        panel("Detected patterns", "Slow periodic crawlers and other detections.", patterns, [("ip", "IP-adres"), ("domain", "Domein"), ("reason", "Patroon"), ("avg_interval_seconds", "Gem. interval"), ("matching_intervals", "Passende intervallen"), ("unique_urls", "Unieke URLs")]),
    ))
    target.write_text(f"""<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>{page_title}</title><style>:root{{--navy:#091d33;--blue:#0e497b;--cyan:#31d4e7;--lime:#b8dc45;--paper:#f3f6fa;--ink:#102234;--muted:#667789;--line:#dce5ed}}*{{box-sizing:border-box}}body{{margin:0;background:var(--paper);color:var(--ink);font:15px/1.45 Inter,ui-sans-serif,system-ui,-apple-system,sans-serif}}.top{{background:linear-gradient(115deg,var(--navy),var(--blue));color:#fff;padding:30px max(24px,calc((100vw - 1280px)/2));border-bottom:4px solid var(--cyan)}}.brand{{display:flex;align-items:center;gap:10px}}.mark{{max-width:220px;max-height:60px;object-fit:contain;object-position:left center}}.eyebrow{{margin:0;color:var(--cyan);font-size:11px;font-weight:800;letter-spacing:.16em}}h1{{margin:1px 0 0;font-size:26px;letter-spacing:-.03em}}.meta{{display:flex;gap:10px;flex-wrap:wrap;margin-top:21px}}.badge{{padding:6px 10px;border:1px solid #ffffff33;border-radius:99px;background:#ffffff12;font-size:12px}}.layout{{max-width:1600px;margin:25px auto;padding:0 24px 40px}}.grid{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px;margin-bottom:18px}}.metric{{min-width:0;background:#fff;border-radius:12px;padding:18px;border:1px solid var(--line)}}.metric span{{color:var(--muted);font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.08em}}.metric strong{{display:block;font-size:27px;margin-top:4px}}.panel{{background:#fff;border:1px solid var(--line);border-radius:12px;margin:15px 0;overflow:hidden}}.panel-head{{padding:16px 18px;display:flex;justify-content:space-between;gap:15px;align-items:center;border-bottom:1px solid var(--line)}}h2{{font-size:16px;margin:0}}p{{margin:3px 0 0;color:var(--muted);font-size:13px}}.count{{background:#e9f8fb;color:#076577;padding:3px 9px;border-radius:99px;font-weight:800}}.dashboard-filters{{margin-bottom:18px}}.filter-controls{{padding:14px 18px;display:flex;gap:8px;flex-wrap:wrap}}.filter-controls input,.filter-controls select{{padding:9px 10px;border:1px solid var(--line);border-radius:6px;min-width:190px;background:#fff;color:var(--ink)}}.filter-controls button{{padding:9px 14px}}.data-panel>.show-more{{margin:0 18px 15px;padding:7px 12px;background:#eef6fa;color:#0e497b;border:1px solid #c9e3eb;border-radius:6px;cursor:pointer}}.table-wrap{{overflow:auto}}table{{width:100%;border-collapse:collapse;min-width:1240px;table-layout:fixed}}th,td{{padding:8px 8px;text-align:left;border-bottom:1px solid #edf1f5;font-size:12px;vertical-align:top;overflow:hidden}}th{{background:#f8fafc;color:var(--muted);font-size:10px;text-transform:uppercase;letter-spacing:.05em;white-space:nowrap;text-overflow:ellipsis}}td.cell-ip{{width:190px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}}td.cell-domain{{width:135px}}td.cell-owner{{width:145px}}td.cell-asn{{width:72px}}td.cell-country{{width:55px}}td.cell-network_class{{width:96px}}td.cell-url{{width:260px}}td.cell-reason{{width:130px}}td.cell-description{{width:180px}}td.cell-status{{width:135px}}td.cell-at{{width:112px}}td.cell-until{{width:110px}}td.cell-level{{width:48px}}td.cell-requests,td.cell-unique_urls,td.cell-not_found{{width:70px}}td.cell-query,td.cell-query_time,td.cell-lock_time,td.cell-rows_examined,td.cell-user,td.cell-database,td.cell-ip,td.cell-domain,td.cell-owner,td.cell-asn,td.cell-country,td.cell-network_class,td.cell-url,td.cell-reason,td.cell-description,td.cell-status,td.cell-at,td.cell-until,td.cell-level,td.cell-requests,td.cell-unique_urls,td.cell-not_found{{white-space:nowrap;text-overflow:ellipsis}}.data-panel[data-panel-type='active-temporary-blocks'] th:nth-child(2),.data-panel[data-panel-type='active-temporary-blocks'] td:nth-child(2){{width:58px}}.data-panel[data-panel-type='permanent-blocks'] th:nth-child(2),.data-panel[data-panel-type='permanent-blocks'] td:nth-child(2),.data-panel[data-panel-type='permanent-blocks'] th:nth-child(3),.data-panel[data-panel-type='permanent-blocks'] td:nth-child(3){{width:62px}}.data-panel[data-panel-type='recent-policy-transitions'] th:nth-child(1),.data-panel[data-panel-type='recent-policy-transitions'] td:nth-child(1){{width:90px}}.data-panel[data-panel-type='recent-policy-transitions'] th:nth-child(2),.data-panel[data-panel-type='recent-policy-transitions'] td:nth-child(2){{width:400px}}.data-panel[data-panel-type='recent-policy-transitions'] th:nth-child(3),.data-panel[data-panel-type='recent-policy-transitions'] td:nth-child(3){{width:124px}}.data-panel[data-panel-type='recent-policy-transitions'] th:nth-child(4),.data-panel[data-panel-type='recent-policy-transitions'] td:nth-child(4){{width:120px}}.data-panel[data-panel-type='recent-policy-transitions'] th:nth-child(5),.data-panel[data-panel-type='recent-policy-transitions'] td:nth-child(5){{width:44px}}.data-panel[data-panel-type='recent-policy-transitions'] th:nth-child(6),.data-panel[data-panel-type='recent-policy-transitions'] td:nth-child(6){{width:140px}}.data-panel .table-wrap td button{{padding:4px 6px;font-size:10px;line-height:1.15;white-space:nowrap;border-radius:5px}}.data-panel .table-wrap td button.remove{{padding:4px 6px;font-size:10px}}.data-panel[data-panel-type='active-temporary-blocks'] th:nth-child(2),.data-panel[data-panel-type='active-temporary-blocks'] td:nth-child(2){{width:42px}}.data-panel[data-panel-type='permanent-blocks'] th:nth-child(2),.data-panel[data-panel-type='permanent-blocks'] td:nth-child(2){{width:42px}}.data-panel[data-panel-type='permanent-blocks'] th:nth-child(3),.data-panel[data-panel-type='permanent-blocks'] td:nth-child(3){{width:52px}}.data-panel .table-wrap td button.whois{{margin-left:4px;padding:2px 4px;border:1px solid #9fc5de;border-radius:4px;color:#0e497b;background:#f4f9fc;font:700 9px/1.15 system-ui,sans-serif;text-decoration:none;vertical-align:middle}}.data-panel .table-wrap td button.whois:hover{{background:#e0f1f7;text-decoration:none}}.empty{{color:var(--muted);text-align:center;padding:20px}}#events{{margin:0;padding:16px 18px;background:#081522;color:#b9e7ee;max-height:360px;overflow:auto;font:12px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap}}.pulse{{display:inline-block;width:8px;height:8px;background:var(--lime);border-radius:50%;margin-right:6px;box-shadow:0 0 0 4px #b8dc4533}}.refresh{{height:4px;background:#ffffff26;position:relative;margin-top:20px;overflow:hidden;border-radius:99px}}.refresh i{{display:block;height:100%;width:100%;background:linear-gradient(90deg,var(--cyan),var(--lime));transform-origin:left center}}.refresh-label{{margin-top:7px;color:#d5e7f4;font-size:12px}}.ip-info{{display:inline-block;color:#0e497b;font-weight:800;cursor:help}}.whois{{display:inline-block;margin-left:4px;padding:2px 4px;border:1px solid #9fc5de;border-radius:4px;color:#0e497b;background:#f4f9fc;font:700 9px/1.15 system-ui,sans-serif;text-decoration:none;vertical-align:middle}}.whois:hover{{background:#e0f1f7;text-decoration:none}}.global-tooltip{{position:fixed;z-index:9999;width:min(440px,calc(100vw - 24px));max-height:min(520px,calc(100vh - 24px));overflow:auto;padding:13px 14px;border:1px solid #315879;border-radius:9px;background:linear-gradient(145deg,#071827,#102c40);color:#eef7fc;font:12px/1.42 Inter,ui-sans-serif,system-ui,sans-serif;text-align:left;box-shadow:0 12px 32px #0008;pointer-events:none;visibility:hidden;opacity:0;transition:opacity .12s}}.global-tooltip.visible{{visibility:visible;opacity:1}}.ip-profile-title{{font-size:13px;font-weight:800;color:#fff;margin-bottom:8px}}.ip-risk-head{{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:5px;color:#dbeef8}}.ip-risk-head strong{{color:#fff;font-size:15px}}.ip-risk-badge{{padding:2px 6px;border-radius:99px;font-size:10px;font-weight:800;text-transform:uppercase}}.ip-risk-badge.safe{{background:#1f7a46;color:#e8fff0}}.ip-risk-badge.warning{{background:#a55a00;color:#fff5db}}.ip-risk-badge.danger{{background:#b42318;color:#fff0ef}}.ip-risk-track{{height:7px;background:#294257;border-radius:99px;overflow:hidden;margin-bottom:10px}}.ip-risk-track i{{display:block;height:100%;border-radius:99px}}.ip-risk-track i.safe{{background:#3dcc73}}.ip-risk-track i.warning{{background:#f0a229}}.ip-risk-track i.danger{{background:#f15a50}}.ip-profile-section{{border-top:1px solid #31506a;padding-top:8px;margin-top:8px}}.ip-profile-section b{{display:block;color:#8bdaf0;font-size:10px;letter-spacing:.08em;text-transform:uppercase;margin-bottom:3px}}.ip-profile-section span{{display:block;overflow-wrap:anywhere;color:#e3eef5}}.ip-profile-section em{{display:inline-block;min-width:108px;margin-right:8px;color:#9fc5d8;font-style:normal;font-weight:700}}.ip-profile-section em::after{{content:':'}}.ip-profile-source{{border-top:1px solid #31506a;padding-top:8px;margin-top:8px;color:#9fb7c8;font-size:10px}}button{{background:#0e497b;color:#fff;border:0;border-radius:6px;padding:9px 12px;cursor:pointer;font-weight:700}}button.remove{{background:#b42318;padding:6px 9px;font-size:12px}}button:hover{{filter:brightness(1.08)}}@media(max-width:900px){{.grid{{grid-template-columns:repeat(2,1fr)}}}}@media(max-width:760px){{.grid{{grid-template-columns:1fr}}.top{{padding:24px}}.layout{{padding:0 12px}}}}</style></head><body><header class='top'><div class='brand'><img class='mark' src='{logo_url}' alt='{brand_name}'><div><p class='eyebrow'>{brand_name.upper()} · SECURITY OPERATIONS</p><h1>{header_title}</h1>{attribution}</div></div><div class='meta'><span class='badge' style='{header_status_style}'>{header_status}</span><span class='badge'>Policy mode: {esc(mode)}</span><span class='badge'>Log window: {esc(report.get('window_seconds', '?'))} seconds</span><span class='badge'>Updated: {generated}</span></div><div class='refresh'><i id='refresh-bar'></i></div><div class='refresh-label' id='refresh-label'>Next monitor refresh in 60 seconds</div></header><main class='layout'><div class='grid'><div class='metric' id='load-card' style='background:{load_bg.get(load_level,"#eef2f6")};border-color:{load_colors.get(load_level,"#dce5ed")}'><span>Server load (1m)</span><strong id='loadval' style='color:{load_colors.get(load_level,"#102234")}'>{load_display}</strong><div style='font-size:11px;color:var(--muted);margin-top:4px' id='loadsub'>{esc(load_sub)}</div></div><div class='metric'><span>Requests/s</span><strong id='rps'>—</strong></div><div class='metric'><span>Active workers</span><strong id='conns'>—</strong></div><div class='metric'><span>Recidivism nominations</span><strong>{len(nominations)}</strong></div><div class='metric'><span>Temporary Nginx 429 active</span><strong>{len(active)}</strong></div><div class='metric'><span>Permanent proposals</span><strong>{len(permanent)}</strong></div><div class='metric'><span>Transitions · 24 hours</span><strong>{sum(counts.values())}</strong></div></div>{body}<section class='panel'><div class='panel-head'><div><h2>Live policy event feed</h2><p>Refreshes every 5 seconds; shows readable local control-plane decisions.</p></div><span class='count'>STREAM</span></div><pre id='events'>Loading event feed…</pre></section></main><script>const ipLookupEndpoint='{base_path}/action/lookup';{filter_script}initDashboardFilters();initIpTooltips();async function updateStats(){{try{{const r=await fetch('/nginx_status',{{cache:'no-store'}});const t=await r.text();if(t.includes('Active connections')){{const active=t.match(/Active connections: (\\d+)/);const accepts=t.match(/\\s+(\\d+)\\s+(\\d+)\\s+(\\d+)/);if(active)document.getElementById('conns').textContent=active[1];if(accepts){{const reqs=parseInt(accepts[3]);const storedReqs=localStorage.getItem('nginx_reqs');const storedTs=localStorage.getItem('nginx_ts');if(storedReqs&&storedTs){{const elapsed=(Date.now()-parseInt(storedTs))/1000;if(elapsed>1){{const rps=Math.round((reqs-parseInt(storedReqs))/elapsed);document.getElementById('rps').textContent=rps}}}}localStorage.setItem('nginx_reqs',reqs);localStorage.setItem('nginx_ts',Date.now())}}}}else{{const lines=t.split('\\n');const data={{}};lines.forEach(l=>{{const m=l.match(/^(\\w+):\\s+(.+)$/);if(m)data[m[1]]=m[2]}});if(data.ReqPerSec)document.getElementById('rps').textContent=parseFloat(data.ReqPerSec).toFixed(1);if(data.BusyWorkers&&data.IdleWorkers)document.getElementById('conns').textContent=parseInt(data.BusyWorkers)+parseInt(data.IdleWorkers)}}}}catch(e){{console.error('updateStats error:',e)}}}}function readable(e){{const level=e.level||'—',reason=e.reason?' · '+e.reason:'';if(e.type==='php_fpm_restart')return'PHP-FPM 8.4 restart completed · load '+e.load+' · active workers '+e.active+' · Digisteden pool '+e.digisteden_pool+'/'+e.digisteden_pool;if(e.type==='php_fpm_overload_sample')return'PHP-FPM overload sample · load '+e.load+' · samples '+e.samples+'/3';if(e.type==='temporary_403')return'Temporary Nginx 429 scheduled: '+e.ip+' · level '+level+' · '+((e.duration_seconds||0)/60)+' min'+reason;if(e.type==='temporary_expired')return'Temporary Nginx 429 expired: '+e.ip+' · level '+level;if(e.type==='permanent_block')return'Permanent block proposed: '+e.ip+' · level 4'+reason;if(e.type==='permanent_expired')return'Permanent block expired and removed: '+e.ip;if(e.type==='temporary_removed')return'Temporary block removed: '+e.ip;if(e.type==='whitelisted')return'IP whitelisted and current enforcement removed: '+e.ip;if(e.type==='unblocked')return'Block deleted; IP may be detected again: '+e.ip;if(e.type==='residential_ignored')return'Residential traffic observed; no crawler enforcement: '+e.ip;if(e.type==='residential_unblocked')return'Residential enforcement removed by network guard: '+e.ip;if(e.type==='internal_unblocked')return'Internal/loopback enforcement removed: '+e.ip;if(e.type==='tooling_disabled')return'Crawler tooling disabled; enforcement cleared';return'Unknown policy transition: '+(e.type||'missing type')}}let pollBusy=false;async function poll(){{if(pollBusy)return;pollBusy=true;try{{let r=await fetch('{base_path}/events-tail?limit=150&ts='+Date.now(),{{cache:'no-store'}});if(!r.ok)r=await fetch('{base_path}/events?ts='+Date.now(),{{cache:'no-store'}});const t=await r.text();document.getElementById('events').textContent=t.split('\\n').filter(Boolean).slice(-150).reverse().map(line=>{{try{{const e=JSON.parse(line),at=new Date(e.at).toLocaleString('en-US',{{hour:'2-digit',minute:'2-digit',second:'2-digit'}});return at+' · '+readable(e)}}catch(_){{return line}}}}).join('\\n')||'No policy events yet.'}}catch(e){{document.getElementById('events').textContent='Event feed unavailable: '+e}}finally{{pollBusy=false}}}}async function setMode(tooling,dry_run){{const out=document.getElementById('control-result');if(tooling==='off'&&!confirm('DISABLE CRAWLER TOOLING? This immediately clears ALL permanent and temporary crawler-guard blocks, firewall/IP-set blocks, managed Cloudflare crawler blocks, pressure 429s, and web crawler fail2ban bans. Static server safety rules remain. Continue?'))return;out.textContent='Updating…';try{{const r=await fetch('{base_path}/action/mode',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{tooling,dry_run}})}});const d=await r.json();out.textContent=d.ok?'Mode updated':'Error: '+d.error;setTimeout(()=>location.reload(),800)}}catch(e){{out.textContent='Error: '+e}}}}async function deleteIp(ip){{if(!confirm('Delete the block for '+ip+'? This removes current enforcement but does not whitelist the IP.'))return;act('remove',ip)}}async function whitelistIp(ip){{if(!ip){{document.getElementById('control-result').textContent='Enter an IP address';return}}if(!confirm('Whitelist '+ip+' and remove its current block? Future crawler detection for this IP will be skipped.'))return;act('whitelist',ip)}}async function act(kind,selected){{const ip=selected||document.getElementById('control-ip').value.trim(),out=document.getElementById('control-result');if(!ip){{out.textContent='Enter an IP address';return}}out.textContent='Working…';try{{const r=await fetch('{base_path}/action/'+kind,{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{ip}})}});const d=await r.json();out.textContent=d.ok?'Success: '+ip:'Error: '+d.error;setTimeout(()=>location.reload(),800)}}catch(e){{out.textContent='Error: '+e}}}}const loadColors={{green:'#1f9d55',amber:'#e8730c',red:'#b42318',unknown:'#667789'}},loadBg={{green:'#e7f6ec',amber:'#fdeede',red:'#fbe6e4',unknown:'#eef2f6'}};let loadBusy=false;async function updateLoad(){{if(loadBusy)return;loadBusy=true;try{{const r=await fetch('{base_path}/load?ts='+Date.now(),{{cache:'no-store',signal:AbortSignal.timeout(5000)}});if(!r.ok)return;const d=await r.json();if(!d.ok)return;const lvl=d.load_level||'unknown';const v=document.getElementById('loadval');v.textContent=d.load_1.toFixed(2);v.style.color=loadColors[lvl];const c=document.getElementById('load-card');c.style.background=loadBg[lvl];c.style.borderColor=loadColors[lvl];const p=(d.cpu_pressure_avg10==null)?'':' · CPU pressure 10s '+d.cpu_pressure_avg10.toFixed(1)+'%';document.getElementById('loadsub').textContent=d.load_5.toFixed(2)+' · '+d.load_15.toFixed(2)+' avg · '+d.cpu_count+' cores · '+d.load_per_core+'/core'+p+' · live '+new Date(d.at*1000).toLocaleTimeString('nl-NL')}}catch(e){{}}finally{{loadBusy=false}}}}document.addEventListener('visibilitychange',()=>{{if(!document.hidden){{updateLoad();poll()}}}});updateLoad();setInterval(updateLoad,3000);updateStats();setInterval(updateStats,3000);poll();setInterval(poll,5000);const refreshSeconds=60,started=Date.now();function countdown(){{const elapsed=(Date.now()-started)/1000,remaining=Math.max(0,refreshSeconds-(elapsed%refreshSeconds));document.getElementById('refresh-bar').style.transform='scaleX('+remaining/refreshSeconds+')';document.getElementById('refresh-label').textContent='Next monitor refresh in '+Math.ceil(remaining)+' seconds'}}countdown();setInterval(countdown,250)</script></body></html>""", encoding="utf-8")


if __name__ == "__main__":
    main()
