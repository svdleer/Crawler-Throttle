#!/usr/bin/env python3
import json
import re
from collections import defaultdict
from pathlib import Path

path = Path('/var/log/slow/mysql-slow.log')
text = path.read_text(errors='replace')
rows = []
for block in text.split('# Time:')[1:]:
    block = block.lstrip()
    tm = re.search(r'^(\S+)', block)
    qt = re.search(r'# Query_time: ([0-9.]+)', block)
    examined = re.search(r'Rows_examined: (\d+)', block)
    user = re.search(r'# User@Host: ([^\n]+)', block)
    marker = re.search(r'\nSET timestamp=\d+;\n', block)
    if not (tm and qt and examined and marker):
        continue
    sql = block[marker.end():].strip()
    if not sql:
        continue
    sql = re.split(r'\n# Time:', sql, maxsplit=1)[0].strip()
    sql = re.sub(r'^use\s+[^;]+;\s*', '', sql, flags=re.I)
    sql = re.sub(r'\s+', ' ', sql).strip()
    normalized = re.sub(r"'[^']*'", "'?'", sql)
    normalized = re.sub(r'\b\d+\b', '?', normalized)
    normalized = normalized[:2000]
    rows.append({
        'time': tm.group(1),
        'query_time': float(qt.group(1)),
        'rows_examined': int(examined.group(1)),
        'user': user.group(1).strip() if user else 'unknown',
        'sql': sql,
        'normalized': normalized,
    })

groups = defaultdict(list)
for row in rows:
    groups[row['normalized']].append(row)
summary=[]
for normalized, items in groups.items():
    summary.append({
        'count': len(items),
        'total_seconds': round(sum(x['query_time'] for x in items), 3),
        'max_seconds': max(x['query_time'] for x in items),
        'avg_seconds': round(sum(x['query_time'] for x in items)/len(items), 3),
        'max_rows_examined': max(x['rows_examined'] for x in items),
        'total_rows_examined': sum(x['rows_examined'] for x in items),
        'users': sorted({x['user'] for x in items}),
        'last_time': max(x['time'] for x in items),
        'normalized_sql': normalized,
        'example_sql': max(items, key=lambda x: x['query_time'])['sql'],
    })
summary.sort(key=lambda x: (x['total_seconds'], x['max_rows_examined']), reverse=True)
print(json.dumps({'log_bytes': path.stat().st_size, 'parsed_queries': len(rows), 'patterns': summary[:30]}, indent=2, ensure_ascii=False))
