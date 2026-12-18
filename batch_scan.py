"""Collect TLS certificate, CAA, and TLSA results for ranked domains.

Results go to a SQLite database. Rerunning skips domains already saved.
Only scan domains that are in your authorized scope.
"""
import argparse, base64, csv, json, socket, sqlite3, ssl, sys, threading, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

import dns.exception, dns.resolver
from certificate_parser import parse

TLS_TIMEOUT = 8
DNS_LIFETIME = 5
_local = threading.local()


# Each worker keeps its own DNS resolver so threads do not share resolver state.
def resolver():
    if not hasattr(_local, "r"):
        r = dns.resolver.Resolver()
        if ARGS.nameservers:
            r.nameservers = ARGS.nameservers
        r.lifetime = DNS_LIFETIME
        _local.r = r
    return _local.r


def lookup(name, kind):
    try:
        answer = resolver().resolve(name + ".", kind, lifetime=DNS_LIFETIME)
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return dict(status="absent", name=name, records=[])
    except dns.exception.DNSException as exc:
        return dict(status="error", name=name, reason=type(exc).__name__ + ": " + str(exc))
    if kind == "CAA":
        records = [dict(flags=r.flags, tag=r.tag.decode(errors="replace"),
                        value=r.value.decode(errors="replace")) for r in answer]
    else:
        records = [dict(usage=r.usage, selector=r.selector, matching=r.mtype,
                        length=len(r.cert), value=r.cert.hex()) for r in answer]
    return dict(status="present", name=name, records=records)


def caa(host):
    """Walk up the tree (RFC 8659), but stop before the bare TLD."""
    name = host
    while name.count(".") >= 1:
        result = lookup(name, "CAA")
        if result["status"] == "error":
            return result
        if result["status"] == "present":
            result["inherited"] = name != host
            return result
        name = name.partition(".")[2]
    return dict(status="absent", records=[])


# ---------- TLS ----------
def fetch_cert(host):
    """Return (der_bytes|None, verify_error|None, tls_error|None, tls_version)."""
    verify_error = None
    for verify in (True, False):
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, 443), timeout=TLS_TIMEOUT) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    return tls.getpeercert(binary_form=True), verify_error, None, tls.version()
        except ssl.SSLCertVerificationError as exc:
            # Retry without verification to record the certificate and the verification error.
            verify_error = exc.verify_message or str(exc)
        except (OSError, ssl.SSLError) as exc:
            return None, verify_error, type(exc).__name__ + ": " + str(exc), None
    return None, verify_error, "unverified retry failed", None


def scan(rank, domain):
    row = dict(domain=domain, rank=rank, observed=datetime.now(timezone.utc).isoformat())
    host = domain
    der, verify_err, tls_err, ver = fetch_cert(host)
    if der is None and ARGS.www_fallback and not domain.startswith("www."):
        host = "www." + domain
        der, verify_err, tls_err, ver = fetch_cert(host)
    row.update(host_scanned=host, verify_error=verify_err, tls_error=tls_err, tls_version=ver,
               der=None, parsed=None, parse_error=None)
    if der:
        if not ARGS.no_der:
            row["der"] = base64.b64encode(der).decode()
        try:
            row["parsed"] = json.dumps(parse(der))
        except Exception as exc:
            row["parse_error"] = repr(exc)
    row["caa"] = json.dumps(caa(domain))
    row["tlsa"] = json.dumps(lookup("_443._tcp." + domain, "TLSA"))
    return row


# Store each domain once and keep the original ranking position.
COLS = ["domain", "rank", "observed", "host_scanned", "verify_error", "tls_error",
        "tls_version", "der", "parsed", "parse_error", "caa", "tlsa"]


def open_db(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute(f"CREATE TABLE IF NOT EXISTS scans (domain TEXT PRIMARY KEY, rank INTEGER, "
               "observed TEXT, host_scanned TEXT, verify_error TEXT, tls_error TEXT, "
               "tls_version TEXT, der TEXT, parsed TEXT, parse_error TEXT, caa TEXT, tlsa TEXT)")
    return db


def read_tranco(path):
    """Yield (rank, domain); handles files with or without a header row."""
    with open(path, newline="", encoding="utf8") as f:
        for line in csv.reader(f):
            if len(line) < 2 or not line[0].strip().isdigit():
                continue
            yield int(line[0]), line[1].strip().lower().rstrip(".")


def valid(host):
    return host and all(c in "abcdefghijklmnopqrstuvwxyz0123456789.-_" for c in host)


def fmt_eta(s):
    h, m = divmod(int(s) // 60, 60)
    return f"{h}h{m:02d}m"


def run_batch(db, batch, batch_no, total_remaining):
    t0, done, ok, errs = time.time(), 0, 0, 0
    pending = []
    ex = ThreadPoolExecutor(max_workers=ARGS.workers)
    futs = {}
    try:
        futs = {ex.submit(scan, r, d): d for r, d in batch}
        for fut in as_completed(futs):
            try:
                row = fut.result()
            except Exception as exc:   # never let one domain kill the run
                row = dict(domain=futs[fut], rank=None, observed=datetime.now(timezone.utc).isoformat(),
                           tls_error="worker crash: " + repr(exc))
            pending.append(tuple(row.get(c) for c in COLS))
            done += 1
            if row.get("tls_error") or row.get("rank") is None and row.get("tls_error"):
                errs += 1
            else:
                ok += 1
            if len(pending) >= 200:
                # Save completed rows regularly so an interruption loses less work.
                db.executemany(f"INSERT OR REPLACE INTO scans VALUES ({','.join('?'*len(COLS))})", pending)
                db.commit(); pending.clear()
            if done % 50 == 0 or done == len(batch):
                rate = done / (time.time() - t0)
                eta = (total_remaining - done) / rate if rate else 0
                print(f"\r[batch {batch_no}] {done}/{len(batch)}  ok={ok} err={errs}  "
                      f"{rate:.1f} dom/s  full-run ETA {fmt_eta(eta)}   ", end="", flush=True)
    except KeyboardInterrupt:
        print("\nInterrupted: saving finished results...")
        for f in futs:
            f.cancel()
        ex.shutdown(wait=False, cancel_futures=True)
        if pending:
            db.executemany(f"INSERT OR REPLACE INTO scans VALUES ({','.join('?'*len(COLS))})", pending)
            db.commit()
        print("Saved. Re-run the same command to resume.")
        sys.exit(0)
    if pending:
        db.executemany(f"INSERT OR REPLACE INTO scans VALUES ({','.join('?'*len(COLS))})", pending)
        db.commit()
    ex.shutdown()
    print(f"\n[batch {batch_no}] finished in {time.time()-t0:.0f}s")


def main():
    db = open_db(ARGS.db)
    already = {r[0] for r in db.execute("SELECT domain FROM scans")}
    todo = []
    # Skip saved domains so rerunning the same range can resume the scan.
    for i, (rank, dom) in enumerate(read_tranco(ARGS.input)):
        if i < ARGS.start:
            continue
        if ARGS.limit and len(todo) + len(already & {dom}) >= ARGS.limit and i >= ARGS.start + ARGS.limit:
            break
        if i >= ARGS.start + (ARGS.limit or 10**9):
            break
        if dom not in already and valid(dom):
            todo.append((rank, dom))
    print(f"{len(already)} already in DB; {len(todo)} to scan; workers={ARGS.workers}; "
          f"batch size={ARGS.batch_size}")
    remaining = len(todo)
    for n, i in enumerate(range(0, len(todo), ARGS.batch_size), 1):
        if ARGS.max_batches and n > ARGS.max_batches:
            break
        batch = todo[i:i + ARGS.batch_size]
        run_batch(db, batch, n, remaining - i)
    print("Done. Total rows:", db.execute("SELECT COUNT(*) FROM scans").fetchone()[0])


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="tranco.csv")
    ap.add_argument("--db", default="data/scan.db")
    ap.add_argument("--start", type=int, default=0, help="skip this many rows of the list")
    ap.add_argument("--limit", type=int, default=0, help="only consider this many rows from --start (0 = all)")
    ap.add_argument("--batch-size", type=int, default=10000)
    ap.add_argument("--max-batches", type=int, default=0, help="stop after N batches (0 = all)")
    ap.add_argument("--workers", type=int, default=200, help="concurrent threads")
    ap.add_argument("--nameservers", nargs="*", help="e.g. 1.1.1.1 8.8.8.8 (default: system resolver)")
    ap.add_argument("--www-fallback", action="store_true", help="retry www.<domain> if apex has no TLS")
    ap.add_argument("--no-der", action="store_true", help="don't store raw DER (saves ~3GB at 1M)")
    ARGS = ap.parse_args()
    main()
