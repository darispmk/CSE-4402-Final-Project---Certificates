"""Observe one HTTPS hostname for the course pilot."""
import base64, json, socket, ssl
from datetime import datetime, timezone
from pathlib import Path
import dns.exception, dns.resolver
from certificate_parser import parse

def lookup(name, kind):
    try:
        answer = dns.resolver.resolve(name+'.',kind,lifetime=5)
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return dict(status='absent', name=name, records=[])
    except dns.exception.DNSException as exc:
        return dict(status='error', name=name, reason=str(exc))
    if kind=='CAA':
        records = [dict(flags=r.flags, tag=r.tag.decode(errors='replace'),
                        value=r.value.decode(errors='replace')) for r in answer]
    else:
        records = [dict(usage=r.usage, selector=r.selector, matching=r.mtype,
                        length=len(r.cert), value=r.cert.hex()) for r in answer]
    return dict(status='present', name=name, records=records)

def caa(host):
    name = host
    while name:
        result = lookup(name,'CAA')
        if result['status']!='absent':
            if result['status']=='present':
                result['inherited'] = name!=host
            return result
        name = name.partition('.')[2]
    return dict(status='absent',records=[])

if __name__=='__main__':
    host=input('Enter one hostname, e.g. example.org (no https:// or path) > ').strip().lower().rstrip('.').encode('idna').decode()
    if not host or any(c not in 'abcdefghijklmnopqrstuvwxyz0123456789.-' for c in host):
        raise SystemExit('Please enter a hostname only.')
    row=dict(domain=host, observed=datetime.now(timezone.utc).isoformat(), dnssec='unchecked')
    try:
        context=ssl.create_default_context()
        with socket.create_connection((host,443),timeout=8) as sock:
            with context.wrap_socket(sock,server_hostname=host) as tls:
                raw=tls.getpeercert(binary_form=True)
                row['der']=base64.b64encode(raw).decode()
    except OSError as exc:
        row['tls_error']=str(exc)
    row['caa']=caa(host)
    row['tlsa']=lookup('_443._tcp.'+host,'TLSA')
    Path('data').mkdir(exist_ok=True)
    with open('data/pilot.jsonl','a',encoding='utf8') as f:
        print(json.dumps(row),file=f)
    print(json.dumps({k:v for k,v in row.items() if k!='der'},indent=2))
    if 'der' in row:
        print(json.dumps(parse(raw),indent=2))
