# CSE 4402 | Certificate and DNS measurements

This project records TLS certificate and DNS measurements for domains in a Tranco ranking, then summarizes the saved results. The scan makes live network requests; only run it for a scope and at a rate approved by your instructor or network administrator.

## Project files

- `batch_scan.py` collects measurements and saves them in SQLite.
- `certificate_parser.py` extracts fields from a certificate.
- `analyze_scan.py` reads a saved scan database and creates a CSV summary and charts. It does not contact websites.
- `data/tranco.csv` is the input ranking. Keep its list ID and download date with your method notes.
- `results/final/` contains the summary and charts from the final analysis.

The project code is hosted at [GitHub](https://github.com/darispmk/CSE-4402-Final-Project---Certificates).

The database and ranking are excluded from Git because they are large or raw data. Preserve your scan database separately if you need to rerun the analysis.

## Set up

Run these commands in Windows PowerShell from the project folder, using Python 3.11 or 3.12:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Analyze an existing scan

To create or refresh the report from the saved database:

```powershell
.\.venv\Scripts\python.exe .\analyze_scan.py --db .\data\test-scan.db --out .\results\final
```

The script prints coverage counts and writes `summary.csv` and charts to `results/final`. The percentages in `summary.csv` use the denominator shown in each row. Some error categories overlap, so do not add them together.

## Interpreting the measurements

- A saved row means the domain was recorded by the scan; it does not mean every request succeeded.
- A parsed certificate means the certificate data was available and could be interpreted. It does not by itself prove the website is safe.
- A certificate verification error is recorded separately from certificate parsing.
- CAA and TLSA outcomes describe DNS answers. TLSA records are not authenticated with DNSSEC or checked against the certificate by this project.
- CAA presence does not alone prove that a certificate issuer followed the domain's policy.
- Include the Tranco list ID and date, measurement dates, scan settings, counts, denominators, limitations, and code link in the report. Do not guess missing method details.

## References

- [Tranco](https://tranco-list.eu/)
- [CA/Browser Forum](https://cabforum.org/object-registry/)
- [RFC 8659: DNS Certification Authority Authorization](https://www.rfc-editor.org/rfc/rfc8659)
- [RFC 6698: The DNS-Based Authentication of Named Entities (DANE)](https://www.rfc-editor.org/rfc/rfc6698)
