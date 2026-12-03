#!/usr/bin/env python3
"""Incremental low-load access-log reader for crawler detection."""
import ipaddress,json,os,sys
from collections import Counter
from datetime import datetime,timedelta,timezone
from pathlib import Path
FMT='%d/%b/%Y:%H:%M:%S %z'
def env(p):
 d={}
 for l in Path(p).read_text().splitlines():
  if '=' in l and not l.lstrip().startswith('#'):a,b=l.split('=',1);d[a.strip()]=b.strip()
 return d
def nets(files):
 r=[]
 for f in files.split(':'):
  for l in Path(f).read_text().splitlines():
   try:r.append(ipaddress.ip_network(l.split()[0].rstrip(';'),strict=False))
   except:pass
 return r
def trusted(ip,ns):return any(ip in n for n in ns)
from plesk_trust import refresh as refresh_plesk_trust
import re
_PORT=re.compile(r':\d+$')
def clean_host(host):
 # Strip trailing :port that Apache vhost_combined appends (e.g. example.nl:443)
 return _PORT.sub('',host) if host else host

def normalise_host(host):
 # Exact, case-insensitive vhost matching; deliberately no suffix matching.
 return clean_host(str(host or '')).strip().lower().rstrip('.')

def full_url(host,path):
 return ('https://'+host+path) if host and host!='-' else path
def subnets_of(ipobj,v4prefixes,v6prefixes):
 # Aggregate at multiple prefix levels to catch distributed crawlers
 # (e.g. a whole /19 or /24 hammering across many individual IPs)
 out=[]
 prefixes=v4prefixes if ipobj.version==4 else v6prefixes
 for p in prefixes:
  try:out.append(str(ipaddress.ip_network((ipobj,p),strict=False)))
  except Exception:pass
 return out
def top_domains(ev):
 # Most frequent host across an IP's events (host stored as 3rd element when available)
 hosts=Counter(x[2] for x in ev if len(x)>2 and x[2] and x[2]!='-')
 return [h for h,_ in hosts.most_common()]
def main():
 c=env(sys.argv[1]); state_p,latest_p,slow_p=map(Path,sys.argv[2:5]); log=Path(c['ACCESS_LOG']); now=datetime.now(timezone.utc); plesk_networks,_=refresh_plesk_trust(c); ns=nets(c['TRUSTED_LISTS'])+plesk_networks; dyn=tuple(x for x in c['DYNAMIC_PREFIXES'].split(',') if x); exc=tuple(x for x in c['EXCLUDED_PREFIXES'].split(',') if x); excluded_hosts={normalise_host(x) for x in c.get('EXCLUDED_HOSTS','').split(',') if normalise_host(x)}; window_sec=int(c.get('WINDOW_SECONDS',60)); ip_thresh=int(c.get('IP_THRESHOLD',15)); min_urls=int(c.get('MIN_UNIQUE_URLS',5))
 # Subnet aggregation: catch distributed crawlers/scanners spanning a network.
 # Per-prefix rules "prefix:req:minips" — broader prefixes (e.g. /16 for a whole
 # Azure/GCP/hosting range) need a higher request bar AND more distinct IPs so we
 # only block genuine distributed floods, not incidental cloud traffic.
 # Defaults: /24 -> 60 req / 4 IPs, /19 -> 120 req / 6 IPs, /16 -> 300 req / 10 IPs.
 def _parse_rules(spec):
  out={}
  for part in spec.split(','):
   part=part.strip()
   if not part:continue
   try:p,rq,mi=part.split(':');out[int(p)]=(int(rq),int(mi))
   except Exception:pass
  return out
 v4rules=_parse_rules(c.get('SUBNET_V4_RULES','24:60:4,19:120:6,16:300:10'))
 v6rules=_parse_rules(c.get('SUBNET_V6_RULES','48:60:4,32:300:10'))
 v4pref=tuple(sorted(v4rules,reverse=True)); v6pref=tuple(sorted(v6rules,reverse=True))
 # Aggressive burst crawler pattern thresholds (retained-window totals; window holds up to 120 events/IP).
 pat_req=int(c.get('PATTERN_REQ_THRESHOLD',40)); pat_urls=int(c.get('PATTERN_URL_THRESHOLD',15))
 # Instant-block: an IP is flagged for immediate hard blocking (skips the gentle
 # escalation ladder) when, in the current window, it exceeds INSTANT_REQ_THRESHOLD
 # total requests OR INSTANT_404_THRESHOLD not-found responses (scanner signature).
 # 0 disables that check.
 instant_req=int(c.get('INSTANT_REQ_THRESHOLD',60)); instant_404=int(c.get('INSTANT_404_THRESHOLD',20))
 # Instant-block: an IP exceeding this many requests in the window is flagged for
 # immediate hard blocking (skips the gentle escalation ladder). 0 disables it.
 instant_thresh=int(c.get('INSTANT_BLOCK_THRESHOLD',60))
 st=json.loads(state_p.read_text()) if state_p.exists() else {'inode':None,'offset':None,'ips':{}}
 # Purge retained observations for explicitly excluded vhosts before any
 # candidate, subnet, or slow-pattern aggregation can consume them.
 if excluded_hosts or plesk_networks:
  for key,events in list(st.get('ips',{}).items()):
   try:is_plesk_trusted=trusted(ipaddress.ip_address(key),plesk_networks)
   except ValueError:is_plesk_trusted=False
   kept=[event for event in events if not is_plesk_trusted and not (len(event)>2 and normalise_host(event[2]) in excluded_hosts)]
   if kept:st['ips'][key]=kept
   else:del st['ips'][key]
 info=log.stat(); inode=str(info.st_ino)
 # Logrotate-aware positioning. Three cases:
 #  1. First run ever (offset is None): start at EOF so we don't replay the whole
 #     historical log, then build state going forward.
 #  2. Rotation: inode changed OR offset is past current size (file was replaced
 #     or truncated). Read the NEW file from the beginning (offset 0) so we keep
 #     scanning without losing a detection cycle, preserving per-IP history.
 #  3. Normal: continue from the saved offset.
 if st['offset'] is None:
  st['inode'],st['offset']=inode,info.st_size; state_p.write_text(json.dumps(st)); latest_p.write_text(json.dumps({'mode':c.get('MODE','dry-run'),'window_seconds':window_sec,'local_candidates':[],'block_candidates':[],'pattern_alerts':[]})); slow_p.write_text(json.dumps({'slow_candidates':[]})); return
 if st['inode']!=inode or st['offset']>info.st_size:
  st['inode'],st['offset']=inode,0  # rotated: read fresh file from the start
 with log.open('rb') as f:f.seek(st['offset']);data=f.read(1048576);st['offset']=f.tell()
 cutoff=(now-timedelta(seconds=int(c.get('STATE_RETENTION_SECONDS',3600)))).timestamp(); recent=(now-timedelta(seconds=window_sec)).timestamp(); top_urls=Counter()
 for line in data.decode(errors='replace').splitlines():
  q=line.split('"');h=q[0].split() if len(q)>1 else [];req=q[1].split() if len(q)>1 else []
  if len(h)<6 or len(req)<2:continue
  try:
   # vhost_combined format: host[:port] ip - - [date tz] "request" ...
   host=normalise_host(h[0]);ip=ipaddress.ip_address(h[1].strip('[]'));t=datetime.strptime(h[4].lstrip('[')+' '+h[5].rstrip(']'),FMT).timestamp()
  except:continue
  path=req[1].split('?',1)[0]
  if host in excluded_hosts or ip.is_loopback or trusted(ip,ns) or any(path.startswith(x) for x in exc):continue
  # status code is the first token after the closing quote of the request (q[2]=" 404 1234 ")
  try:status=int(q[2].split()[0]) if len(q)>2 and q[2].split() else 0
  except:status=0
  k=str(ip);top_urls[full_url(host,path)]+=1;st['ips'].setdefault(k,[]).append([t,path,host,status])
 candidates=[];slow=[];patterns=Counter()
 # Per-subnet accumulators for the current window: request count, distinct IPs, urls, domains
 sub_req=Counter();sub_ips={};sub_urls={};sub_doms={};cand_ips=set()
 for ip,ev in list(st['ips'].items()):
  try:
   if ipaddress.ip_address(ip).is_loopback:
    del st['ips'][ip];continue
  except ValueError: pass
  ev=[x for x in ev if x[0]>=cutoff][-120:]
  if not ev:del st['ips'][ip];continue
  st['ips'][ip]=ev;one=[x for x in ev if x[0]>=recent];urls={x[1] for x in one};doms=top_domains(one) or top_domains(ev)
  # Count 404s in the window (status stored as 4th tuple element when available).
  win404=sum(1 for x in one if len(x)>3 and x[3]==404)
  instant=(instant_req and len(one)>=instant_req) or (instant_404 and win404>=instant_404)
  if len(one)>=ip_thresh and len(urls)>=min_urls:
   cand={'ip':ip,'requests':len(one),'unique_urls':len(urls),'not_found':win404,'429_events':0,'domains':doms,'domain':(doms[0] if doms else '—')}
   if instant:cand['instant_block']=True;cand['reason']='instant_rate_or_404_flood'
   candidates.append(cand);cand_ips.add(ip)
  elif instant:
   # Flood with few unique URLs (e.g. hammering one endpoint or pure 404 scan)
   # still gets instant-blocked even if it misses the unique-URL threshold.
   candidates.append({'ip':ip,'requests':len(one),'unique_urls':len(urls),'not_found':win404,'429_events':0,'instant_block':True,'reason':'instant_rate_or_404_flood','domains':doms,'domain':(doms[0] if doms else '—')});cand_ips.add(ip)
  # Feed subnet aggregation from this IP's current-window activity
  if one:
   try:ipobj=ipaddress.ip_address(ip)
   except ValueError:ipobj=None
   if ipobj is not None:
    for net in subnets_of(ipobj,v4pref,v6pref):
     sub_req[net]+=len(one);sub_ips.setdefault(net,set()).add(ip);sub_urls.setdefault(net,set()).update(urls)
     for d in doms:sub_doms.setdefault(net,[]);(sub_doms[net].append(d) if d not in sub_doms[net] else None)
  tip='Not in Google/Facebook/office/known-good crawler IP lists'
  intervals=[ev[i][0]-ev[i-1][0] for i in range(1,len(ev))];periodic=[x for x in intervals if 55<=x<=70]
  if len(periodic)>=4 and len({x[1] for x in ev[-20:]})>=3:pdoms=top_domains(ev);slow.append({'ip':ip,'ip_tooltip':tip,'requests_24h':len(ev),'unique_urls':len({x[1] for x in ev[-20:]}),'avg_interval_seconds':round(sum(periodic)/len(periodic),1),'matching_intervals':len(periodic),'reason':'slow_periodic_crawler','domains':pdoms,'domain':(pdoms[0] if pdoms else '—')})
  # Aggressive burst crawler: high sustained volume + broad URL coverage over the retained window.
  elif len(ev)>=pat_req and len({x[1] for x in ev})>=pat_urls:
   pdoms=top_domains(ev);span=max(1.0,ev[-1][0]-ev[0][0]);slow.append({'ip':ip,'ip_tooltip':tip,'requests_24h':len(ev),'unique_urls':len({x[1] for x in ev}),'avg_interval_seconds':round(span/max(1,len(ev)-1),1),'matching_intervals':len(ev),'reason':'aggressive_burst_crawler','domains':pdoms,'domain':(pdoms[0] if pdoms else '—')})
 # Emit subnet candidates when a network floods across several distinct IPs.
 subnet_candidates=[]
 for net,rq in sub_req.items():
  ipcount=len(sub_ips.get(net,()))
  # Pick the threshold rule for this network's prefix length (v4 or v6).
  try:prefixlen=int(net.split('/')[1]);isv6=':' in net
  except Exception:continue
  rules=v6rules if isv6 else v4rules
  rule=rules.get(prefixlen)
  if not rule:continue
  req_min,ip_min=rule
  if rq>=req_min and ipcount>=ip_min:
   sdoms=sub_doms.get(net,[])
   subnet_candidates.append({'subnet':net,'requests':rq,'unique_ips':ipcount,'unique_urls':len(sub_urls.get(net,())),'reason':'distributed_subnet_flood','domains':sdoms,'domain':(sdoms[0] if sdoms else '—')})
 # Prefer the most specific (largest prefix) match per overlapping network so we
 # don't emit /24, /19 and /16 for the same flood; keep the broadest that fires
 # only when tighter ones don't cover enough. Simplest: keep all, sort by requests.
 subnet_candidates.sort(key=lambda x:x['requests'],reverse=True)
 hour_cutoff=(now-timedelta(hours=1)).timestamp();hour_urls=Counter(full_url(x[2] if len(x)>2 else '',x[1]) for ev in st['ips'].values() for x in ev if x[0]>=hour_cutoff)
 st['inode']=inode;state_p.write_text(json.dumps(st));latest_p.write_text(json.dumps({'mode':c.get('MODE','dry-run'),'window_seconds':window_sec,'local_candidates':candidates,'subnet_candidates':subnet_candidates,'block_candidates':[],'pattern_alerts':slow,'top_urls':[{'url':u,'requests':n} for u,n in top_urls.most_common(10)],'top_urls_1h':[{'url':u,'requests':n} for u,n in hour_urls.most_common(10)]}));slow_p.write_text(json.dumps({'generated_at':now.isoformat(),'slow_candidates':slow}))
if __name__=='__main__':main()
