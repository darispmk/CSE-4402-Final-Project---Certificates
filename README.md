# CSE 4402 | Certificate analysis starter

Run in the extracted folder, using Windows PowerShell and Python 3.11 or 3.12.

    py -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    .\.venv\Scripts\python.exe -m unittest -v
    .\.venv\Scripts\python.exe main.py demo
    .\.venv\Scripts\python.exe details.py demo

Expected counts are 5 listed, 5 observed and 4 parsed. The demo contains synthetic self-signed certificates with illustrative policy identifiers and invented DNS statuses. Never use it as research evidence.

## Pilot

    .\.venv\Scripts\python.exe check_one.py
    .\.venv\Scripts\python.exe main.py pilot
    .\.venv\Scripts\python.exe details.py pilot

Enter a single hostname such as example.org. The check uses the system's trust configuration and a verified HTTPS handshake. Untrusted or expired certificates can therefore be missing. DNS checks run independently. The resolver follows aliases during lookups and the CAA search stops at the first populated level or error. TLSA presence is measured without DNSSEC authentication or matching against the certificate. CAA presence can include reporting-only records. Do not infer issuer compliance.

## Study with local measurement data

Save an unzipped, headerless rank,domain list as data/tranco.csv. Record list ID, date and observation source. Supply data/study.jsonl from compatible measurements. Study mode only joins and analyzes files. A ranking alone contains no measurements. The single-host pilot does not collect a million-domain dataset.

Use one JSON object per line. See data/pilot.jsonl after your pilot. Required field is domain. Include observed (UTC time), der (base64 DER leaf) or tls_error, caa and tlsa (objects with status present, absent, error or missing and a records array), and dnssec. CAA records use flags, tag and value. TLSA records use usage, selector, matching, length and value. Retain the effective CAA name and inherited flag. Convert other data formats to this schema before import. Match exact hostnames. Do not silently substitute www. Last row wins for duplicate domains. Keep one snapshot per run. Archive outputs before rerunning a mode.

    .\.venv\Scripts\python.exe main.py study
    .\.venv\Scripts\python.exe details.py study

Review results/study. The SQLite observations table stores details as JSON. Compare listed, observed and parsed totals. summary.csv uses parsed certificates for certificate metrics and observed domains including errors for DNS status distributions. For adoption among conclusive answers divide present by present plus absent. Use details.csv to compare rank groups and count policy, extension and key usage OIDs. Divide critical counts by the corresponding extension count for criticality. Multi-valued features can sum above 100%. CA labels use issuer organization or full issuer name, not verified root ownership. Unknown policies remain unknown. IV is separate and can be grouped under Other for reporting.

## Submission

Replace this starter description with your scope, list ID, data source, actual counts, method, limitations, reproduction steps and AI disclosure. Put selected aggregate figures in a tracked figures folder. Keep raw data and databases out of Git. Include the GitHub link in the submission.

References: [Tranco](https://tranco-list.eu/), [CA/B Forum](https://cabforum.org/object-registry/), [RFC 8659](https://www.rfc-editor.org/rfc/rfc8659), [RFC 6698](https://www.rfc-editor.org/rfc/rfc6698).
