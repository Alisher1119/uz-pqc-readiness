# Post-quantum readiness of Uzbekistan's internet services

How far have Uzbek public internet services (government, banks, payments, telecoms, universities, popular sites) moved to post-quantum cryptography? The main measure is whether an HTTPS server negotiates the hybrid ML-KEM key exchange **X25519MLKEM768** (FIPS 203, RFC 9954-style hybrid) when a client offers it.

## What is measured per domain

- TLS 1.3 key exchange: hand-built ClientHello probes offering X25519MLKEM768, SecP256r1MLKEM768, the pre-standard X25519Kyber768Draft00, and classical groups. Only the server's first reply is read; the handshake is never completed, so no local ML-KEM library is needed.
- Ordinary TLS handshake: negotiated version and cipher, certificate chain (key type and size, signature algorithm, issuer, validity, size), TLS 1.0-1.3 support, HTTP `Server` header.
- Mail servers: STARTTLS on the primary MX, same key-exchange probe.
- DNS: A/CNAME, MX, DNSSEC (DNSKEY algorithms), hosting network (origin ASN via Team Cymru).

All probes are ordinary client handshakes to public websites: no logins, no vulnerability probing. Results are published as aggregates per sector and per hosting provider, not per organisation.

## Layout

- `src/pqscan.py`: probes. `src/run_scan.py`: standalone runner (`python src/run_scan.py --controls`, then `python src/run_scan.py`; `--tag scan_v2` for a repeat scan; `--mail` for mail servers via SMTP STARTTLS, no mail is sent).
- `src/run_home.py`: one command for the home PC: `python src/run_home.py` (mail hosting via DNS, then the STARTTLS mail scan if port 25 is open); add `--web` for the monthly repeat web scan (`scan_v2`, `scan_v3`, …). Per-domain results stay in `runs/` (not published).
- `src/analysis/`: sector labels (local models), sector/hosting tables, provider-leverage curve and regression. `figures.py` draws `results/figures/` from the aggregate tables (needs `matplotlib`).
- `src/build_domain_list.py`: builds `data/lists/domains_v1.csv` (772 .uz domains) from the Tranco top-1M list, the Central Bank of Uzbekistan's bank list, Wikipedia lists and the government portal.
- `src/pq_readiness.ipynb`: analysis of `runs/scan_v1.jsonl` into `results/`.

Requirements: Python 3.10+, `pip install dnspython cryptography` (plus `pandas`, `beautifulsoup4`, `jupyter` for the list builder and notebook).
