#!/usr/bin/env python3
import json
import re
import subprocess
from collections import defaultdict
from pathlib import Path

path = Path('/var/log/slow/mysql-slow.log')
text = path.read_text(errors='replace')
groups = defaultdict(list)
for block in text.split('# Time:')[1:]:
    block = block.lstrip()
    qt = re.search(r'# Query_time: ([0-9.]+)', block)
    rows = re.search(r'Rows_examined: (\d+)', block)
    schema = re.search(r'# Thread_id: \d+  Schema:\s*([^ ]*)', block)
    marker = re.search(r'\nSET timestamp=\d+;\n', block)
    if not (qt and rows and marker):
        continue
    sql = block[marker.end():].strip()
    sql = re.split(r'\n# Time:', sql, maxsplit=1)[0].strip()
    sql = re.sub(r'^use\s+[^;]+;\s*', '', sql, flags=re.I)
    sql = re.sub(r'\s+', ' ', sql).strip()
    normalized = re.sub(r"'[^']*'", "'?'", sql)
    normalized = re.sub(r'\b\d+\b', '?', normalized)[:2000]
    groups[normalized].append({'query_time':float(qt.group(1)), 'rows_examined':int(rows.group(1)), 'schema':schema.group(1) if schema else '', 'sql':sql})
patterns=[]
for normalized, items in groups.items():
    patterns.append({'normalized':normalized,'items':items,'total':sum(x['query_time'] for x in items),'count':len(items)})
patterns.sort(key=lambda x:x['total'], reverse=True)
results=[]
for pattern in patterns[:12]:
    item=max(pattern['items'], key=lambda x:x['query_time'])
    schema=item['schema']
    sql=item['sql']
    if not re.match(r'(?is)^(select|update|delete|insert|replace|with)\b', sql):
        continue
    command=['mysql','-uroot','-NBe']
    explain=('USE `' + schema.replace('`','``') + '`; ' if schema else '') + 'EXPLAIN ' + sql
    run=subprocess.run(command+[explain], capture_output=True, text=True, timeout=30)
    results.append({'normalized':pattern['normalized'],'count':pattern['count'],'total_seconds':round(pattern['total'],2),'example_query_time':item['query_time'],'rows_examined':item['rows_examined'],'schema':schema,'explain_exit':run.returncode,'explain_stdout':run.stdout[:8000],'explain_stderr':run.stderr[:2000]})
print(json.dumps(results, indent=2, ensure_ascii=False))
