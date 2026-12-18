"""Summarize a saved batch_scan.py database without making network requests."""
import argparse, csv, json, sqlite3
from collections import Counter, defaultdict
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

cli = argparse.ArgumentParser(description=__doc__)
cli.add_argument('--db', type=Path, default=Path('data/scan.db'))
cli.add_argument('--out', type=Path, default=Path('results/scan'))
args = cli.parse_args()
if not args.db.is_file():
    cli.error(f'{args.db} is missing. This report requires a saved scans database.')
db = sqlite3.connect(args.db.resolve().as_uri()+'?mode=ro', uri=True)
db.row_factory = sqlite3.Row
columns='rank,domain,host_scanned,tls_error,verify_error,parse_error,parsed,caa,tlsa'
if set(columns.split(',')) - {r[1] for r in db.execute('pragma table_info(scans)')}:
    cli.error('Expected the scans table from batch_scan.py.')
counts = defaultdict(Counter)
def obj(raw):
    try:
        x=json.loads(raw or '{}')
        return x if isinstance(x,dict) else {}
    except ValueError:
        return {}

for r in db.execute('SELECT '+columns+' FROM scans'):
    rank=r['rank']
    band=('unranked' if not rank else '1-1000' if rank<=1000 else '1001-10000'
          if rank<=10000 else '10001-100000' if rank<=100000 else '100001+')
    def add(metric,value):
        for group in ('all',band):
            counts[group,metric][str(value)] += 1
    add('coverage','stored')
    other=r['host_scanned'] and r['host_scanned']!=r['domain']
    if other: add('coverage','different host')
    if r['tls_error']: add('coverage','TLS or worker error')
    if r['verify_error']: add('coverage','verification error')
    if r['parse_error']: add('coverage','parse error')
    cert=obj(r['parsed'])
    if cert:
        add('coverage','parsed any host')
    # Keep certificate statistics for the listed domain, not a www fallback.
    if cert and not other and r['host_scanned']:
        add('coverage','parsed exact host')
        if not r['verify_error'] and not r['tls_error']:
            add('coverage','parsed exact host without TLS or verification error')
        for key in ('ca','validation','key_type','signature','wildcard','san_count','days','version','bits'):
            add(key,cert.get(key,'Unknown'))
        for key in ('policies','usage','eku'):
            for value in set(cert.get(key,[])): add(key,value)
        for oid,critical in cert.get('extensions',{}).items():
            add('extension',oid)
            if critical: add('critical among present',oid)
    for kind in ('caa','tlsa'):
        data=obj(r[kind])
        status=data.get('status','missing')
        add(kind+' status',status)
        if status in ('present','absent'): add(kind+' conclusive',status)
        if status!='present': continue
        if kind=='caa': add('caa inherited',data.get('inherited','unknown'))
        features=set()
        for rec in data.get('records',[]):
            if kind=='caa':
                tag=str(rec.get('tag','')).lower()
                features.add(('caa tag',tag))
                features.add(('caa flags',str(rec.get('flags'))))
                if tag in ('issue','issuewild'):
                    issuer=rec.get('value','').split(';')[0].strip().lower()
                    features.add(('caa '+tag+' value',issuer or '(empty issuer)'))
            else:
                for key in ('usage','selector','matching','length'):
                    features.add(('tlsa '+key,str(rec.get(key))))
        for field,value in features: add(field,value)
db.close()
if not counts: cli.error('The scans table has no saved rows.')
args.out.mkdir(parents=True,exist_ok=True)
with (args.out/'summary.csv').open('w',encoding='utf-8-sig',newline='') as f:
    writer=csv.writer(f)
    writer.writerow(['rank_group','metric','category','domains','denominator','percent'])
    for (group,field),values in sorted(counts.items()):
        if field=='critical among present': continue
        for value,n in values.most_common():
            # Show the denominator used for each percentage in the CSV.
            if field=='coverage' or field.endswith(' status'): total=counts[group,'coverage']['stored']
            elif field.endswith(' conclusive'): total=sum(values.values())
            elif field.startswith(('caa ','tlsa ')): total=counts[group,field.split()[0]+' status']['present']
            else: total=counts[group,'coverage']['parsed exact host']
            label="'"+value if value.lstrip().startswith(('=','+','-','@')) else value
            writer.writerow([group,field,label,n,total,round(100*n/total,5)])
            if field=='extension':
                k=counts.get((group,'critical among present'),{}).get(value,0)
                writer.writerow([group,'critical among present',value,k,n,round(100*k/n,5)])
for field,title in [('ca','Issuer organizations'),('validation','Certificate policy classification'),
                    ('key_type','Public key types'),('extension','Extension OIDs'),
                    ('caa status','CAA lookup outcomes'),('tlsa status','HTTPS TLSA lookup outcomes')]:
    path=args.out/(field.replace(' ','_')+'.png')
    values=counts.get(('all',field))
    if not values:
        path.unlink(missing_ok=True)
        continue
    labels,nums=zip(*values.most_common(10)[::-1])
    fig,ax=plt.subplots(figsize=(10,5),layout='constrained')
    bars=ax.barh(labels,nums,color='#176977')
    ax.bar_label(bars,padding=4,fmt='%.0f')
    ax.margins(x=.2)
    ax.set(title=title+(' (top 10)' if len(values)>10 else ''),xlabel='Stored domains' if field.endswith('status') else 'Domains with parsed exact-host certificates')
    fig.savefig(path,dpi=150)
    plt.close(fig)
print(dict(counts['all','coverage']))
print('Report:',args.out)
