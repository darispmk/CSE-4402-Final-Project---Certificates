"""Aggregate local observations. No network access."""
import base64, csv, json, sqlite3, sys
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from certificate_parser import parse

mode = sys.argv[1] if len(sys.argv)>1 else 'demo'
if mode not in ('demo','pilot','study'):
    raise SystemExit('Choose demo, pilot or study')
out=Path('results')/mode
out.mkdir(parents=True,exist_ok=True)
db=sqlite3.connect(out/'results.db')
db.executescript("""
DROP TABLE IF EXISTS observations;
CREATE TABLE observations(domain TEXT PRIMARY KEY, rank INTEGER, ca TEXT, validation TEXT,
 key_type TEXT, caa TEXT, tlsa TEXT, details TEXT);
""")
if mode=='study':
    with open('data/tranco.csv',encoding='utf-8-sig') as f:
        db.executemany("INSERT INTO observations(domain,rank) VALUES (?,?)",
                       ((d.lower().rstrip('.'),int(r)) for r,d in csv.reader(f)))
sql = """UPDATE observations SET ca=?,validation=?,key_type=?,caa=?,tlsa=?,details=?
         WHERE domain=?"""
with open('demo.jsonl' if mode=='demo' else f'data/{mode}.jsonl',encoding='utf8') as f:
    for line in f:
        row=json.loads(line)
        domain=row['domain'].lower().rstrip('.')
        if mode!='study':
            db.execute('INSERT OR IGNORE INTO observations(domain) VALUES (?)',(domain,))
        info={}
        if 'der' in row:
            try:
                info=parse(base64.b64decode(row.pop('der'),validate=True))
            except Exception as exc:
                row['parse_error']=str(exc)
        row['certificate']=info
        db.execute(sql,(info.get('ca'),info.get('validation'),info.get('key_type'),
                        row.get('caa',{}).get('status','missing'),
                        row.get('tlsa',{}).get('status','missing'),json.dumps(row),domain))
db.commit()
print('Domains, observed, certificates:',*db.execute(
    'SELECT count(*),count(details),count(validation) FROM observations').fetchone())
with open(out/'summary.csv','w',newline='',encoding='utf8') as f:
    writer=csv.writer(f)
    writer.writerow(['mode','metric','category','domains','denominator','percent'])
    for field in ['ca','validation','key_type','caa','tlsa']:
        counts=db.execute(f'SELECT {field},count(*) FROM observations WHERE {field} IS NOT NULL GROUP BY 1 ORDER BY 2 DESC').fetchall()
        total=sum(n for _,n in counts)
        for label,n in counts:
            writer.writerow([mode,field,label,n,total,round(n*100/total,3)])
        path=out/(field+'.png')
        path.unlink(missing_ok=True)
        if counts:
            labels,values=zip(*counts[:10][::-1])
            fig,ax=plt.subplots(figsize=(9,4),layout='constrained')
            bars=ax.barh(labels,values,color='#186888')
            ax.bar_label(bars,padding=4)
            ax.margins(x=.2)
            ax.set(title=f'{mode.upper()} | {field} by domain (n={total:,}, up to 10 categories)',xlabel='Domains')
            fig.savefig(path,dpi=150)
            plt.close(fig)
db.close()
print('Saved',out)
