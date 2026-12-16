"""Count each feature once per domain. Run after main.py."""
import sqlite3,json,csv,sys
from collections import Counter
from pathlib import Path
mode=sys.argv[1]
assert mode in ('demo','pilot','study')
out=Path('results')/mode
db=sqlite3.connect(out/'results.db')
counts=Counter()
for rank,raw in db.execute('select rank,details from observations'):
    band='all' if rank is None else ('1-1000' if rank<=1000 else '1001-10000' if rank<=10000 else '10001-100000' if rank<=100000 else '100001+')
    counts[band,'coverage','listed']+=1
    if not raw: continue
    counts[band,'coverage','observed']+=1
    row=json.loads(raw)
    cert=row['certificate']
    if cert:
        counts[band,'coverage','parsed']+=1
        for field in ('validation','signature','wildcard','san_count','days'):
            counts[band,field,str(cert[field])]+=1
        for field in ('policies','usage','eku'):
            for item in set(cert[field]):
                counts[band,field,item]+=1
        for oid,critical in cert['extensions'].items():
            counts[band,'extension',oid]+=1
            if critical: counts[band,'critical',oid]+=1
    for kind in ('caa','tlsa'):
        result=row.get(kind,{})
        counts[band,kind,result.get('status','missing')]+=1
        if 'inherited' in result: counts[band,'CAA inherited',str(result['inherited'])]+=1
        for key in ('tag','value','flags') if kind=='caa' else ('usage','selector','matching','length'):
            for value in {str(r[key]) for r in result.get('records',[]) if key in r}:
                counts[band,kind+' '+key,value]+=1
with open(out/'details.csv','w',newline='',encoding='utf8') as f:
    w=csv.writer(f)
    w.writerow(['rank_group','feature','value','domains'])
    for key,n in sorted(counts.items()): w.writerow([*key,n])
