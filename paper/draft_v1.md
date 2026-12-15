# Who decides post-quantum readiness? A measurement of hybrid ML-KEM deployment across Uzbekistan's public web

*Draft v1, 2026-12-14; numbers corrected 2026-12-15 after the classification fix (commit f87ea4e: a ServerHello counts as PQ only if its key_share names the PQ group). Web results only (scan_v1); the mail-server section and the time series come later. Citations marked [CHECK] need verifying before submission.*

## Abstract

Hybrid post-quantum key exchange (X25519MLKEM768) protects TLS traffic against "harvest now, decrypt later" attacks. Its deployment has been measured globally and for single high-income countries, but not for an emerging digital economy where most public services are hosted on domestic networks. We probed 772 Uzbek (.uz) domains, covering government, banks, payment services, telecoms, universities and the most visited sites, with a purpose-built TLS 1.3 client that offers ML-KEM hybrids and reads only the server's first reply. Of 709 sites reachable over HTTPS, 227 (32.0%, 95% CI 28.7–35.5) negotiated hybrid ML-KEM. Adoption depended almost entirely on where a site is hosted, not on what sector it belongs to: 85% of Cloudflare-fronted sites, 39% of other foreign-hosted sites and 17% of sites on Uzbek networks used it. Hosting explained over ten times more variance than sector (pseudo-R² 0.218 vs 0.017), and once hosting was held fixed no sector except e-commerce differed significantly. On shared hosting, every one of the 66 shared IP addresses outside Cloudflare gave the same answer for all of its sites. Counterfactually, if the single largest domestic network enabled hybrid key exchange, national coverage would rise from 32% to 48% at most; if the ten largest did, to 73%. Government sites were among the least ready (19%), largely because 31% of them still cannot negotiate TLS 1.3 at all, and none of 11 payment and fintech sites used post-quantum key exchange. We argue that, in hosting-concentrated ecosystems, migration policy should target a few infrastructure providers rather than thousands of organisations, and we release the scanner and aggregate data.

**Keywords:** post-quantum cryptography; ML-KEM; TLS 1.3; internet measurement; hosting concentration; Central Asia

## 1. Introduction

- Quantum threat to key exchange; "harvest now, decrypt later" makes key exchange more urgent than signatures. NIST FIPS 203 (ML-KEM, 2024). Hybrid X25519MLKEM768 is now the default in major browsers and CDNs.
- What we know: global deployment measurements (Wickramasinghe et al., IMC 2026 [CHECK]); a UK sector study found 44% of HTTPS and 6.4% of SMTP endpoints PQ-ready (Loizou & Ghadafi 2026 [CHECK]). These show adoption driven by a few large providers, but in ecosystems where those providers dominate hosting.
- Gap: no measurement for a country where public services sit mostly on domestic networks with no global CDN default. Such countries are many (Central Asia, much of Africa, parts of South-East Asia), and for them the policy question differs: who has to act?
- Uzbekistan as a case: fast e-government growth (my.gov.uz, E-IMZO e-signature), a national crypto standard family (O'z DSt 1092/1105/1106), no published PQC migration plan [CHECK regulator documents].
- Contributions:
  1. First measurement of PQ key-exchange deployment across a Central Asian country's public web: 772 domains with sector labels, released with the scanner.
  2. Evidence that hosting, not sector, predicts adoption: regression with ASN-clustered errors, plus a shared-IP consistency test showing the provider decides on shared hosting.
  3. A provider-leverage analysis: how much national coverage each provider could add. This turns the measurement into a prioritised migration target list (pseudonymised here).
  4. A lightweight, OpenSSL-independent probe that tests for ML-KEM hybrids from any machine with Python.

## 2. Background and related work

- **PQ key exchange in TLS.** ML-KEM; hybrid groups 0x11EC (X25519MLKEM768), 0x11EB (SecP256r1MLKEM768), and the pre-standard 0x6399 (X25519Kyber768Draft00); the IETF hybrid design draft [CHECK]. Large ClientHellos and middlebox issues.
- **Deployment measurements.** Global scans and browser telemetry (Cloudflare Radar reports; Wickramasinghe et al. [CHECK]); the UK sector study [CHECK]; earlier work on TLS 1.3 and certificate hygiene by country. Probe-based classification pitfalls (servers answering an unsupported group with a ServerHello) [CHECK whether reported before].
- **Hosting concentration and security.** Studies show that defaults of large providers drive adoption of HTTPS, HSTS, TLS 1.3 and DNSSEC [CHECK: add 2–3 citations]. Our result extends this to PQC and quantifies a counterfactual.
- **National-standard ecosystems.** China (SM2 + lattice hybrids), Ukraine (DSTU 8961 "Skelya"), Russia (domestic PQ signatures): countries that build their own PQC. Uzbekistan mandates national algorithms (O'z DSt 1092) but has no PQC programme of its own. E-government PKI migration studies: Estonia (Vakarjuk et al. 2024), India, Türkiye [CHECK]. Section 7 returns to this.

## 3. Method

### 3.1 Domain list

- 772 registrable .uz domains (Table 1):
  - all 727 .uz entries in the Tranco top-1M list (ID 382KL, 2026-11-10 to 2026-12-09);
  - head offices of commercial banks from the Central Bank register;
  - the 91 authorities of the government portal API (all hosted under gov.uz, so counted once);
  - university and bank links from English Wikipedia;
  - a short manual list of national services (tax, e-government ID, telecom operators, card and payment schemes).
- Bias: Tranco favours popular sites, so the list is a "most visible services" sample, not all .uz.

### 3.2 Sector labels

- 89 domains have a sector from a trusted source (Central Bank register, gov.uz portal, Wikipedia, manual list).
- The other 683 were labelled by two local LLMs (qwen3:14b, gemma3:27b) from the domain name and the certificate's organisation field only.
  - A label is kept only when both models agree with at least medium confidence; otherwise the domain is "sector unclear" (380 domains).
  - On the 89 trusted domains, each model was correct 84% of the time [75–90], and consensus labels 96% (72/75).
  - Caveat: the prompt's note on Uzbek university abbreviations was refined on the same trusted set, so these figures are optimistic.
- No page content was fetched for labelling.

### 3.3 Probe

- For each domain (falling back to www. if the bare domain has no HTTPS), we send hand-built TLS 1.3 ClientHellos and read only the first server message (ServerHello, HelloRetryRequest or alert):
  - (a) preference order X25519MLKEM768, X25519, P-256, with key shares for the first two;
  - (b) X25519MLKEM768 only;
  - (c) SecP256r1MLKEM768 only;
  - (d) X25519Kyber768Draft00 only;
  - (e) classical only.
- A site is **PQ hybrid** if it selects 0x11EC in (a) or accepts (b).
- The ML-KEM encapsulation key is synthesised with valid structure; we never complete the handshake.
- A second, ordinary handshake with Python's ssl module records the certificate chain, key type, validity and HTTP Server header, and whether TLS 1.0/1.1 are accepted.
- DNS: A/CNAME, MX, DNSKEY. Origin AS via Team Cymru.
- Why hand-built: the OpenSSL builds available to Python on the measurement host had no ML-KEM; the probe needs no special library.

### 3.4 Validation and ethics

- Controls before and after the scan: cloudflare.com, google.com and example.com are PQ hybrid; github.com and amazon.com are classical (as of December 2026). All were classified correctly on both machines.
- Scan from a single residential vantage point in Tashkent, 2026-12-12, at most 8 parallel connections, one handshake attempt per probe, no logins, no vulnerability probing.
- Results are reported per sector and per hosting provider. Providers are pseudonymised, and organisations are not named before notification.

### 3.5 Analysis

- Proportions with Wilson 95% CIs.
- Hosting groups: Cloudflare, other foreign AS, AS registered in Uzbekistan.
- Logistic regression of PQ on sector and hosting group (and server software), with standard errors clustered by AS.
- Shared-IP consistency: among IPs serving at least two reachable domains, the share where all domains give the same PQ answer.
- Leverage curve: rank domestic ASes by number of non-PQ sites, and add them cumulatively, assuming TLS terminates at the provider (an upper bound).

## 4. Results

### 4.1 Overall

- 709 of 772 domains answered on port 443 (91.8%). 227/709 = **32.0% [28.7, 35.5]** negotiated X25519MLKEM768.
- 89/709 = 12.6% [10.3, 15.2] support at most TLS 1.2, so PQ key exchange is out of reach for them without a stack upgrade. **Measurement note:** offered only an ML-KEM group, many TLS 1.2 servers still answer with a ServerHello using RSA key exchange. A probe that counts any ServerHello as support overstates adoption (here by 56 sites); classification must check the key_share group.
- 98 sites still accept the pre-standard X25519Kyber768Draft00 group, and all but one of them also accept X25519MLKEM768. The one that accepts only the draft is classified separately. 18 sites also accept SecP256r1MLKEM768, always alongside X25519MLKEM768. Legacy Kyber support is a sign of stacks upgraded through the draft period, and a candidate for removal.
- For comparison, the UK sector study found 44% of HTTPS [CHECK]; Uzbekistan is lower, and almost all of its PQ sites sit on foreign infrastructure (Section 4.2). [CHECK whether the UK study's classifier had the same ServerHello pitfall.]

### 4.2 Hosting decides (Fig. 1, Fig. 4)

- Cloudflare 94/111 = 85% [77, 90]; other foreign 54/138 = 39% [31, 48]; Uzbek networks 79/460 = 17% [14, 21]. Domestic networks host 65% of sites but only 35% of PQ sites.
- 65% of reachable sites are hosted domestically; this rises to 94% for government and 83% for universities (Fig. 4).
- Logit (n = 709, SEs clustered by AS): Cloudflare vs Uzbek OR **28.0 [18.3, 42.7]**; other foreign vs Uzbek 3.1 [1.4, 7.0]. Pseudo-R² is 0.017 for sector alone and 0.218 with hosting.
- **Shared IPs.** 216 domains share an IP with at least one other reachable domain. Outside Cloudflare, all 66 such IPs (49 domestic, 17 foreign) gave the same answer for every domain on them [95% CI for domestic: 93–100%]. On shared hosting, the organisation has no say; the provider's TLS terminator decides.
- The one Cloudflare IP shared by 40 domains gave mixed answers: under investigation (per-zone settings or a separate Cloudflare network).

### 4.3 Sector, net of hosting (Fig. 2)

- All hosting: e-commerce 50% [28, 72], banks 41% [28, 57], universities 24% [17, 32], government 19% [9, 35], payments/fintech 0/11 [0, 26].
- On Uzbek networks the sectors converge: banks 10/30 = 33%, government 5/30 = 17%, universities 16/97 = 16%, payments 0/8.
- Logit, holding hosting fixed: only e-commerce differs from other/unclear (OR 2.4 [1.1, 4.9]). Banks 2.2 [0.7, 6.4], government 1.05 [0.3, 4.0] and universities 1.2 [0.7, 2.1] do not. Sector adds almost nothing once hosting is known.
- **Government lags on the basics:** 10/32 = 31% [18, 49] of government sites support at most TLS 1.2, against 12.6% overall. For them, PQ migration first needs a TLS stack upgrade.
- Payments: none of 11 sites. These are the most valuable targets for harvested traffic; treat this as a flag, given the small n.

### 4.4 Provider leverage (Fig. 3)

- Domestic ASes ranked by non-PQ sites: enabling hybrid key exchange at the largest one alone adds up to 116 sites (32% → 48% nationally). The top 4 reach 60%, the top 10 73%.
- Upper bound: some sites in these ASes are colocated servers run by the organisation. The shared-IP result suggests a large share are not.

### 4.5 Other quantum-relevant hygiene

- Leaf keys: RSA-2048 (395) and ECDSA P-256 (245) dominate, all quantum-vulnerable (expected; no PQ certificates are deployed on the web yet).
- TLS 1.0 still accepted by 21.7% (65.8% of Cloudflare sites, its default minimum; 13.5% elsewhere). Invalid certificate chain 6.3%. DNSSEC 7.5%.
- Point: PQ key exchange and legacy-protocol hygiene are separate; Cloudflare sites lead on one and lag on the other because both follow provider defaults.

## 5. Discussion

- **Policy:** in a hosting-concentrated ecosystem, a regulator (e.g. via the state information-security body [CHECK name]) can reach most public services by working with fewer than ten hosting operators. This is cheaper and faster than sector-by-sector mandates. Default-on settings at the provider's terminator (nginx with OpenSSL 3.5+, or BoringSSL/AWS-LC fronting) are the lever.
- **Server software:** nginx dominates (429/709; 18% PQ), Apache 3/37 = 8%. PQ support there depends on the linked OpenSSL version (3.5+). Distribution upgrade cycles likely explain the lag on domestic hosting. [Future: fingerprint OpenSSL versions passively.]
- **Beyond TLS:** e-government signatures (E-IMZO, O'z DSt 1092) are not touched by TLS hybrids. Migrating them is a separate, harder problem: no national PQ signature exists, and a choice must be made between NIST ML-DSA, a GOST-family scheme or a domestic design (Section 7 / future work).
- **Generalisation:** other countries with high domestic hosting shares likely show the same pattern. The probe and method are portable.

## 6. Limitations

- One vantage point, one date (the panel is ongoing).
- The domain list is biased towards popular sites.
- 380 domains are "sector unclear", and LLM labels are optimistic (see 3.2).
- AS-level hosting is a proxy for who terminates TLS.
- The leverage curve is an upper bound.
- External view only: no inference about internal systems.
- Payments n is small.

## 7. Conclusion and future work

- Hosting, not sector, decides post-quantum readiness on the Uzbek public web. A few domestic providers hold most of the remaining gap.
- Next: mail servers (STARTTLS, port 25); monthly repeat scans for adoption dynamics and an event study around provider upgrades; notification of providers and a follow-up measurement (does notification work?); e-government PKI (E-IMZO / O'z DSt 1092) hybrid signatures.

## Figures and tables

Figures from `src/analysis/figures.py` (in the repo, PNG + SVG in `results/figures/`):
- Fig. 1 `fig1_pq_by_sector`: PQ key exchange by sector, Wilson 95% CI.
- Fig. 2 `fig2_posture_by_hosting`: PQ, TLS 1.0, RSA leaf and DNSSEC by hosting group.
- Fig. 3 `fig3_provider_leverage`: national coverage as domestic providers enable PQ (upper bound).
- Fig. 4 `fig4_logit_odds_ratios`: odds ratios, sector + hosting logit.
- Table 1: domain sources and counts (to build).
- Table 2: logit odds ratios (`results/analysis/logit_pq.csv`).
- Table 3: other hygiene by hosting (`results/analysis/by_hosting.csv`).

## Open items before submission

- [ ] Verify all [CHECK] citations; add hosting-concentration and HTTPS-adoption references.
- [ ] Mail-server results (needs `--mail` run from home).
- [ ] At least one more scan for stability (scan_v2, ~2027-01-12).
- [ ] Explain the mixed Cloudflare IP.
- [ ] Decide on provider notification before publication (rule: no naming before notification).
- [ ] Target venue: Computers & Security, or IMC/PAM short paper first.
