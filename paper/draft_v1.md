# Who decides post-quantum readiness? A measurement of hybrid ML-KEM deployment across Uzbekistan's public web and mail

*Draft v1, 2026-12-14; updated 2026-12-16.*
- *Web numbers use the classification fix (commit f87ea4e: a ServerHello counts as PQ only if its key_share names the PQ group) and the author's manual sector review (`data/lists/sector_overrides.csv`, 52 domains).*
- *The mail section uses the fixed SMTP probe (commit e4699ef).*
- *Citations marked [CHECK] are still unverified. All others were checked against the source on 2026-12-14/16; reference numbers point to the list at the end.*

## Abstract

Hybrid post-quantum key exchange (X25519MLKEM768) protects TLS traffic against "harvest now, decrypt later" attacks. Its deployment has been measured globally and for single high-income countries, but not for an emerging digital economy where most public services are hosted on domestic networks.

We probed 772 Uzbek (.uz) domains with a purpose-built TLS 1.3 client that offers ML-KEM hybrids and reads only the server's first reply. The domains cover government, banks, payment services, telecoms, universities and the most visited sites. We probed both their web servers and their primary mail servers (SMTP STARTTLS).

**Web.** Of 709 sites reachable over HTTPS, 227 (32.0%, 95% CI 28.7–35.5) negotiated hybrid ML-KEM. Adoption depended almost entirely on where a site is hosted, not on its sector:
- 85% of Cloudflare-fronted sites, 39% of other foreign-hosted sites and 17% of sites on Uzbek networks used it.
- Hosting raised the explained variance from 0.041 to 0.226 (pseudo-R²). Once hosting was held fixed, no sector except e-commerce differed significantly.
- Every shared IP address gave the same answer for all of its sites. On Cloudflare, the only exception was explained by a per-site switch: every Cloudflare site with TLS 1.3 enabled negotiated ML-KEM.
- If the single largest domestic network enabled hybrid key exchange, national coverage would rise from 32% to at most 48%. If the ten largest did, it would reach at most 73%.

**Mail.** Mail lagged the web: 95 of 493 mail servers that completed STARTTLS (19.3%; about 16% after re-weighting for non-response) negotiated ML-KEM. Mail outcomes were all-or-nothing per provider: Google and Cloudflare 100%, Microsoft and Yandex 0%, and domestically hosted mail 5%.

**Sectors.** Universities (13%) and government (23%) were among the least ready on the web. None of 11 payment and fintech sites negotiated ML-KEM, and almost no bank, telecom or government mail server did.

**Implications.** In hosting-concentrated ecosystems, migration policy should target a few infrastructure providers rather than thousands of organisations. We also report two classification pitfalls that inflate PQ measurements, and release the scanner and aggregate data.

**Keywords:** post-quantum cryptography; ML-KEM; TLS 1.3; SMTP STARTTLS; internet measurement; hosting concentration; Central Asia

## 1. Introduction

- **The threat.** The quantum threat to key exchange, and "harvest now, decrypt later", make key exchange more urgent than signatures. NIST standardised ML-KEM in FIPS 203 (2024) [1]. Hybrid X25519MLKEM768 is specified in RFC 10024 [2] on top of the generic hybrid construction of RFC 9954 [3]. It is offered by default in Chrome since version 131 [4] and Firefox since 132 [5], and accepted at Cloudflare's edge [14].
- **What we know.**
  - *Global scans.* 49.2% of a 684k-domain panel negotiated X25519MLKEM768 by default in March 2026 [7]; Dubey and Varshney report 49.3% of 32k domains [8]; Cloudflare reports 12.8% of origins behind it support PQ key exchange [6].
  - *UK sector study.* 44.0% of HTTPS and 6.4% of SMTP services support a PQ group, and infrastructure provider predicts deployment better than sector [17].
  - *Mail.* PQ is concentrated in a few providers [16].
  
  All of these come from ecosystems where large global providers dominate hosting.
- **The gap.** There is no measurement for a country where public services sit mostly on domestic networks with no global-CDN default. Such countries are many (Central Asia, much of Africa, parts of South-East Asia), and for them the policy question is different: who has to act?
- **Uzbekistan as a case.** E-government is growing fast (my.gov.uz, E-IMZO e-signature), and the country has a national cryptographic standard family (O'z DSt 1092/1105/1106) but no published PQC migration plan [CHECK regulator documents].
- **Contributions:**
  1. The first measurement of PQ key exchange across a Central Asian country's public web and mail: 772 domains with sector labels, released with the scanner.
  2. Evidence that hosting, not sector, predicts adoption: a regression with AS-clustered errors, a shared-IP consistency test, and an all-or-nothing pattern per mail provider.
  3. A provider-leverage analysis: how much national coverage each provider could add, which turns the measurement into a prioritised migration list (pseudonymised here).
  4. Two measurement pitfalls that inflate PQ figures: counting any ServerHello as support, and offering an HTTP ALPN to mail servers. Also a lightweight, OpenSSL-independent probe.

## 2. Background and related work

- **PQ key exchange in TLS.**
  - ML-KEM [1]. Hybrid groups 0x11EC (X25519MLKEM768) and 0x11EB (SecP256r1MLKEM768) are defined in RFC 10024 [2], and the hybrid construction in RFC 9954 [3].
  - The pre-standard 0x6399 (X25519Kyber768Draft00) was replaced by ML-KEM in Chrome 131 [4].
  - Large ClientHellos and middlebox issues.
  - Authentication stays classical. Chrome plans Merkle Tree Certificates rather than PQ X.509 certificates [9], partly because an ML-DSA-44 signature is 2,420 bytes against 64 bytes for ECDSA P-256 [10].
- **Deployment measurements.**
  - *Global scans:* [7], [8], and Cloudflare's origin data [6].
  - *Country and sector studies:* the UK [17].
  - *Mail:* delivery paths [16], and inbound SMTP, where 8.93% of TLS 1.3 endpoints chose the hybrid under a hybrid-first offer [18].
  - *Classification pitfalls:* a lab ground-truth study of common TLS scanners found no false positives on ML-KEM support [19]. The pitfall in §4.6 affects custom probes that classify by message type, not those tools.
- **Hosting concentration and security.** Large providers' defaults decide adoption of earlier protocols:
  - Cloudflare alone brought TLS 1.3 deployment to sizable numbers [20];
  - DNSSEC deployment is largely determined by whether hosting providers and registrars support it [21];
  - [17] finds the same for PQ in the UK.
  
  Our result extends this to an ecosystem dominated by domestic hosting, and quantifies a counterfactual.
- **National-standard ecosystems.** Some countries build their own PQC: China (SM2 + lattice hybrids), Ukraine (DSTU 8961 "Skelya") and Russia (domestic PQ signatures) [CHECK; see `paper/theme3_groundwork.md`]. Uzbekistan mandates national algorithms (O'z DSt 1092) but has no PQC programme of its own. E-government PKI migration studies exist for Estonia (Vakarjuk et al. 2024), India and Türkiye [CHECK]. Section 7 returns to this.

## 3. Method

### 3.1 Domain list (Table 1)

| Source | Domains | Sector from source |
|---|---|---|
| Tranco top-1M, list 382KL (2026-11-10 to 2026-12-09) [11]: all .uz entries | 726 (727 entries) | no (name-based guesses not trusted) |
| English Wikipedia: lists of universities and banks in Uzbekistan | 62 | yes |
| Central Bank of Uzbekistan: head offices of commercial banks | 33 | yes |
| Manual list of national services (tax, e-government ID, telecom operators, card and payment schemes) | 22 | yes |
| Government portal API: 91 authorities, all under gov.uz | 1 | yes |
| **Total (sources overlap)** | **772** | **89 with a trusted sector** |

- Bias: Tranco favours popular sites, so the list is a "most visible services" sample, not all of .uz.

### 3.2 Sector labels

- **From sources:** 89 domains have a sector from a trusted source (Central Bank register, gov.uz portal, Wikipedia, manual list).
- **From models:** the other 683 were labelled by two local LLMs (qwen3:14b, gemma3:27b) from the domain name and the certificate's organisation field only.
  - A model label is kept only when both models agree with at least medium confidence. Otherwise the domain is "sector unclear".
  - On the 89 trusted domains, each model was correct 84% of the time [75–90], and consensus labels 96% (72/75).
  - Caveat: the prompt's note on Uzbek university abbreviations was refined on the same trusted set, so these figures are optimistic.
- **Manual review:** model labels for universities were weakest (17/27 on the trusted set), so the author reviewed all 97 model-labelled universities and 105 likely misses by hand. 52 labels were corrected (`data/lists/sector_overrides.csv`, with reasons):
  - ministries and state portals mislabelled as universities;
  - a fintech and two banks;
  - 19 state universities and institutes the models had left "unclear".
- **Final provenance:** 89 source, 52 manual, 631 model. 363 domains in all are "unclear" (360 model, 3 manual).
- No page content was fetched for labelling.

### 3.3 Probes

- **Web.** For each domain (falling back to www. if the bare domain has no HTTPS), we send hand-built TLS 1.3 ClientHellos and read only the first server message (ServerHello, HelloRetryRequest or alert). The ClientHellos offer:
  - (a) X25519MLKEM768, X25519, P-256 in that preference order, with key shares for the first two;
  - (b) X25519MLKEM768 only;
  - (c) SecP256r1MLKEM768 only;
  - (d) X25519Kyber768Draft00 only;
  - (e) classical groups only.
- **PQ classification.** A site is **PQ hybrid** if the ServerHello's key_share names X25519MLKEM768 in (a) or (b). The ML-KEM encapsulation key has a valid structure, and the handshake is never completed.
- **Second handshake.** An ordinary handshake with Python's ssl module records the certificate chain, key type, validity, HTTP Server header and the accepted TLS versions (1.0–1.3). DNS: A/CNAME, MX, DNSKEY. Origin AS via Team Cymru [12].
- **Mail.**
  - *Which server:* for each domain's most-preferred MX host (454 hosts serving 654 domains), we connect on port 25, send EHLO and STARTTLS, then send the same ClientHellos (a) and (b). No mail is sent.
  - *No ALPN:* the mail ClientHello offers no ALPN (§4.6).
  - *Resolution:* MX names are resolved with retries before connecting.
  - *Retry:* servers that did not answer were retried once, and a retry answer replaces "unreachable".
- **Why hand-built:** the OpenSSL builds available to Python on the measurement host had no ML-KEM. OpenSSL enables X25519MLKEM768 by default only from 3.5 [15].

### 3.4 Validation and ethics

- **Controls.**
  - *Web:* cloudflare.com, google.com and example.com are PQ hybrid; github.com and amazon.com are classical (December 2026).
  - *Mail:* Google and Cloudflare MX hosts are PQ hybrid; Microsoft, Yandex and iCloud are classical.
  
  All were classified correctly before and after each scan.
- **Vantage points.** Web from a single residential connection in Tashkent (2026-12-12). Mail from a mobile network (2026-12-15), because the residential ISP blocks outbound port 25.
- **Load and safeguards.** At most 8 parallel connections. One handshake attempt per probe. No logins, no vulnerability probing. [CHECK: ethics/IRB statement; opt-out contact for the scanning host.]
- **Reporting.** Results are reported per sector and per hosting provider. Providers are pseudonymised, and organisations are not named before notification.

### 3.5 Analysis

- Proportions with Wilson 95% CIs [13].
- Hosting groups: Cloudflare, other foreign AS, AS registered in Uzbekistan. For mail: global mail provider (Google, Microsoft, Yandex, Mail.ru, Cloudflare), Uzbek network, other foreign network.
- Logistic regression of PQ on sector and hosting group (and server software), with standard errors clustered by AS.
- Shared-IP consistency: among IPs serving at least two reachable domains, the share where all domains give the same PQ answer.
- Leverage curve: rank domestic ASes by number of non-PQ sites and add them cumulatively, assuming TLS terminates at the provider (an upper bound).
- Mail non-response: the PQ share re-weighted so each mail-provider type counts with all its domains, plus bounds.

## 4. Results

### 4.1 Overall

- **Reachability:** 709 of 772 domains answered on port 443 (91.8%).
- **Headline:** 227/709 = **32.0% [28.7, 35.5]** negotiated X25519MLKEM768. Of these, 226 also select it when X25519 is offered alongside, as browsers do.
- **TLS 1.2 ceiling:** 89/709 = 12.6% [10.3, 15.2] support at most TLS 1.2, so PQ key exchange is out of reach for them without a stack upgrade.
- **Older and alternative groups:** 98 sites still accept the pre-standard X25519Kyber768Draft00 group, and all but one also accept X25519MLKEM768. 18 accept SecP256r1MLKEM768, always alongside X25519MLKEM768. Legacy Kyber support signals stacks upgraded through the draft period, and is a candidate for removal.
- **UK comparison:** the UK study found 44.0% of HTTPS services [17]. Uzbekistan is lower, and two thirds of its PQ sites sit on foreign infrastructure (§4.2). [CHECK whether [17]'s classifier is exposed to the ServerHello pitfall of §4.6.]

### 4.2 Hosting decides (Fig. 2, Fig. 4)

- **By hosting group:** Cloudflare 94/111 = 85% [77, 90]; other foreign 54/138 = 39% [31, 48]; Uzbek networks 79/460 = 17% [14, 21].
- **Domestic share:** domestic networks host 65% of reachable sites but only 35% of PQ sites. The domestic share rises to 95% for government (37/39) and 93% for universities (100/107).
- **Logit** (n = 709, SEs clustered by AS): Cloudflare vs Uzbek OR **25.9 [17.3, 38.7]**; other foreign vs Uzbek 2.8 [1.3, 5.9]. Pseudo-R² is 0.041 for sector alone and 0.226 with hosting (0.247 adding server software).
- **Shared IPs:** 216 domains share an IP with at least one other reachable domain.
  - Outside Cloudflare, all 66 such IPs (49 domestic, 17 foreign) gave the same answer for every domain on them [95% CI for domestic: 93–100%]. On shared hosting, the organisation has no say: the provider's TLS terminator decides.
  - The one Cloudflare IP, shared by 40 domains, splits exactly on a per-site setting. The 30 sites with TLS 1.3 enabled all negotiate ML-KEM, and the 10 without TLS 1.3 cannot.
  - Across all Cloudflare sites: 94/94 with TLS 1.3 enabled are PQ [96, 100], 0/17 without (`results/analysis/cloudflare_tls13.csv`). On Cloudflare, PQ is automatic unless the site owner has disabled TLS 1.3.

### 4.3 Sector, net of hosting (Fig. 1)

- **All hosting:**

  | Sector | PQ | 95% CI |
  |---|---|---|
  | Schools and edtech | 14/26 = 54% | 36–71 |
  | E-commerce | 9/18 = 50% | 29–71 |
  | Banks | 19/43 = 44% | 30–59 |
  | Telecom | 8/34 = 24% | 12–40 |
  | Government | 9/39 = 23% | 13–38 |
  | Universities | 14/107 = 13% | 8–21 |
  | Payments and fintech | 0/11 | 0–26 |

- **On Uzbek networks the sectors converge:** banks 10/30 = 33%, government 8/37 = 22%, universities 11/100 = 11%, payments 0/8.
- **Logit, holding hosting fixed:** only e-commerce differs from other/unclear (OR 2.4 [1.1, 5.0]). Banks 2.2 [0.8, 6.1], government 1.35 [0.6, 2.9] and universities 0.62 [0.3, 1.3] do not. Sector adds little once hosting is known.
- **Universities are the least-ready large sector.** 93% are hosted domestically, and 11% of those are PQ.
- **Government lags on the basics:** 10/39 = 26% [15, 41] of government sites support at most TLS 1.2, against 12.6% overall. For them, PQ migration first needs a TLS stack upgrade.
- **Payments:** none of 11 sites. These are the most valuable targets for harvested traffic, so treat this as a flag, given the small n.

### 4.4 Provider leverage (Fig. 3)

- Domestic ASes are ranked by number of non-PQ sites. Enabling hybrid key exchange at the largest one alone adds up to 116 sites (32% → 48% nationally). The top 4 reach 60%, and the top 10 reach 73%.
- This is an upper bound, because some sites in these ASes are colocated servers run by the organisation. The shared-IP result suggests a large share are not.

### 4.5 Mail servers (Fig. 5, Fig. 6)

- **Coverage:** 654 of 772 domains have an MX record. Their 454 primary MX hosts were probed, and 493 domains got a usable STARTTLS answer.
- **Headline:** 95/493 = **19.3% [16.0, 23.0]** negotiated X25519MLKEM768. 101 domains (15%) have mail servers that support at most TLS 1.2, and 10 offer no STARTTLS.
- **All-or-nothing per provider** (`results/analysis/mail_by_provider_measured.csv`): every domain on Google (64) and Cloudflare (10) is PQ; every domain on Microsoft (17) and Yandex (54) is classical TLS 1.3; every domain on Mail.ru (25) supports only TLS 1.2. Domains that run mail on their own domain: 12/236 = 5%.
- **Hosting:** mail on Uzbek networks 13/241 = 5.4% [3.2, 9.0], with 28% of those servers TLS 1.2-only. Global mail providers 74/170 = 43.5%.
- **Sectors:** banks 0/35, telecom 0/25, government 1/24, universities 11/85.
- **Web and mail are separate decisions.** Of 194 domains with a PQ website and an MX record, only 51 have PQ mail. 41 domains have PQ mail, mostly via Google, but a classical website.
- **Non-response** (`results/analysis/mail_nonresponse.csv`): 161 domains (24.6%) got no usable answer (unreachable, refused, no STARTTLS or unresolvable MX). Non-response is concentrated in self-hosted mail (37%) and is near zero at global providers. Answered domains therefore over-represent global providers, which supply most PQ mail.
  - Re-weighting by provider type gives **15.9%** of all domains with MX.
  - Extreme bounds are 14.5% and 39.1%.
- **UK and global comparison:** the UK study reports 6.4% of SMTP services [17], and a global inbound-SMTP study 8.93% of TLS 1.3 endpoints [18]. Uzbek mail is ahead of both, largely through Google-hosted mail, while the Uzbek web is behind the UK's.

### 4.6 Measurement pitfalls

- **ServerHello is not support.** Offered only an ML-KEM group, 56 TLS 1.2-only servers answered with a TLS 1.2 ServerHello using static-RSA key exchange (TLS_RSA_WITH_AES_128_GCM_SHA256, …_256_GCM_SHA384, …_256_CBC_SHA). Counting any ServerHello as support would report 283 PQ sites (39.9%) instead of 227 (32.0%). The error concentrates in government (47% vs 19%) and banks (54% vs 41%). Classification must check the key_share group.
- **No HTTP ALPN on mail.** Our first mail run reused the web ClientHello, including ALPN http/1.1. 23 mail servers rejected it with alert 120 (no_application_protocol), hiding their key-exchange answer.
- **Resolver flakiness.** On the mobile network, the system resolver failed under parallel load: 88 MX names did not resolve, and most of them resolved fine on retry. Resolving MX hosts with retries and probing the IP, without ALPN and with one retry pass, cut unreachable hosts from 186 to 107.

### 4.7 Other quantum-relevant hygiene (Fig. 2)

- **Certificates:** leaf keys are RSA-2048 (395) and ECDSA P-256 (245) for the most part, all quantum-vulnerable. That is expected, since no PQ certificates are deployed on the web yet [9].
- **Legacy protocols:** TLS 1.0 is still accepted by 21.7% of sites: 65.8% of Cloudflare sites, where TLS 1.0 is the default minimum [14], and 13.5% elsewhere.
- **Other:** 6.3% present an invalid certificate chain. 7.5% are DNSSEC-signed.
- **The point:** PQ key exchange and legacy-protocol hygiene are separate settings. Cloudflare sites lead on one and lag on the other, because both follow provider defaults.

## 5. Discussion

- **Policy.** In a hosting-concentrated ecosystem, a regulator can reach most public services by working with fewer than ten hosting operators, for example through the state information-security body [CHECK name]. This is cheaper and faster than sector-by-sector mandates.
  - *Web:* the lever is default-on settings at the provider's TLS terminator: nginx with OpenSSL 3.5+ [15], or BoringSSL/AWS-LC fronting.
  - *Mail:* the lever is the choice of mail provider, and for self-hosted mail the MTA's TLS library.
- **Server software.** nginx dominates (429/709 sites; 18% PQ), and Apache is at 3/37 = 8%. PQ support there depends on the linked OpenSSL version. Distribution upgrade cycles likely explain the lag on domestic hosting. [Future: fingerprint OpenSSL versions passively.]
- **Sector priorities.** Banks, telecoms and government have almost no PQ mail, and government and universities lag on the web. The services with the longest-lived confidential traffic are not ahead.
- **Beyond TLS.** E-government signatures (E-IMZO, O'z DSt 1092) are not touched by TLS hybrids. Migrating them is a separate, harder problem: no national PQ signature exists, and a choice must be made between NIST ML-DSA, a GOST-family scheme or a domestic design (§7 and future work).
- **Generalisation.** Other countries with high domestic hosting shares likely show the same pattern. The UK study's provider finding [17] in a very different ecosystem supports this. The probe and method are portable.

## 6. Limitations

- **Snapshot:** one web vantage point and date, and one mail vantage point and date. The panel is ongoing.
- **Mail vantage point:** a mobile network. Some of the 107 unreachable mail hosts may reflect carrier filtering rather than the server.
- **Population:** the domain list is biased towards popular sites.
- **Sector labels:** 363 domains are "sector unclear". Model labels are optimistic (§3.2), though manual review corrected the largest error class.
- **Hosting proxy:** AS-level hosting stands in for who terminates TLS.
- **Leverage:** the curve is an upper bound.
- **External view only:** no inference about internal systems.
- **Small groups:** payments and health have n < 15.

## 7. Conclusion and future work

- Hosting, not sector, decides post-quantum readiness on the Uzbek public web and mail, and a few domestic providers hold most of the remaining gap.
- Next:
  - monthly repeat scans (web and mail) for adoption dynamics, and an event study around provider upgrades;
  - notification of providers, and a follow-up measurement (does notification work?);
  - e-government PKI (E-IMZO / O'z DSt 1092) hybrid signatures.

## Figures and tables

Figures from `src/analysis/figures.py` (PNG + SVG in `results/figures/`):
- Fig. 1 `fig1_pq_by_sector`: PQ key exchange by sector, Wilson 95% CI.
- Fig. 2 `fig2_posture_by_hosting`: PQ, TLS 1.0, RSA leaf and DNSSEC by hosting group.
- Fig. 3 `fig3_provider_leverage`: national coverage as domestic providers enable PQ (upper bound).
- Fig. 4 `fig4_logit_odds_ratios`: odds ratios, sector + hosting logit.
- Fig. 5 `fig5_mail_by_provider`: key exchange of each domain's primary mail server, by mail provider.
- Fig. 6 `fig6_web_vs_mail_by_sector`: web vs mail PQ share by sector.
- Table 1: domain sources and counts (§3.1).
- Table 2: logit odds ratios (`results/analysis/logit_pq.csv`).
- Table 3: other hygiene by hosting (`results/analysis/by_hosting.csv`).
- Table 4: mail by sector and hosting (`results/analysis/mail_by_sector.csv`, `mail_by_hosting.csv`).

## References

1. NIST. *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard.* August 2024. https://doi.org/10.6028/NIST.FIPS.203
2. K. Kwiatkowski, P. Kampanakis, B. E. Westerbaan, D. Stebila. *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3.* RFC 10024, Proposed Standard, August 2026.
3. D. Stebila, S. Fluhrer, S. Gueron. *Hybrid Key Exchange in TLS 1.3.* RFC 9954, Informational, July 2026.
4. D. Adrian, D. Benjamin, B. Beck, D. O'Brien. *A new path for Kyber on the web.* Google Security Blog, 13 September 2024 (ML-KEM replaces Kyber 0x6399 in Chrome 131).
5. Mozilla Bugzilla, bug 1919097: X25519 + ML-KEM-768 enabled by default on desktop (fixed in Firefox 132).
6. S. Ahmad, Y. Jamal, A. Krivit. *Automatic Key Exchange: faster, post-quantum secure origin handshakes for 45 billion daily connections (and counting).* Cloudflare Blog, 8 September 2026.
7. N. Wickramasinghe, F. Li, S. Jha, A. Shaghaghi. *Mind the Gap: Policy vs Reality in Post-Quantum TLS Deployment.* ACM IMC 2026. arXiv:2607.29005.
8. V. M. Dubey, G. Varshney. *Measurement Study of Post-Quantum Readiness of Internet: 2026.* arXiv:2606.16473.
9. Chrome Security. *Cultivating a robust and efficient quantum-safe HTTPS.* February 2026.
10. L. Valenta, V. Gonçalves, B. Westerbaan. *Keeping the Internet fast and secure: introducing Merkle Tree Certificates.* Cloudflare Blog, 28 October 2025.
11. V. Le Pochat et al. *Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation.* NDSS 2019.
12. Team Cymru. *IP to ASN Mapping Service.* https://team-cymru.com/ip-asn-mapping
13. E. B. Wilson. *Probable Inference, the Law of Succession, and Statistical Inference.* JASA 22(158), 1927.
14. Cloudflare Docs. *TLS protocols*; *Minimum TLS Version* (default minimum TLS 1.0).
15. OpenSSL. *OpenSSL 3.5 Series Release Notes* (X25519MLKEM768 offered and preferred by default).
16. J. Park, S. Park, K. Nam, D. Kim. *They Will See Johnny's Message: A Measurement Study of Post-Quantum Cryptography Across Email Delivery Paths.* arXiv:2610.36145.
17. K. Loizou, E. Ghadafi. *Measuring Post-Quantum TLS Deployment Across UK Internet Sectors.* arXiv:2608.02147, 2026.
18. M. S. Arifin, T. Chung. *Who Chooses Post-Quantum? Hybrid Key Exchange on Inbound SMTP.* arXiv:2612.10319, December 2026. [abstract read; full text not yet]
19. G. Feretzakis, A. Papaspyridis. *A Ground-Truth Lab Dataset for Testing How TLS Scanners Report ML-KEM Key Exchange.* arXiv:2612.05462, December 2026. [abstract read; full text not yet]
20. R. Holz et al. *Tracking the deployment of TLS 1.3 on the Web: A story of experimentation and centralization.* ACM SIGCOMM Computer Communication Review, 2020. Preprint: arXiv:1907.12762. [CHECK final author list]
21. T. Chung et al. *A Longitudinal, End-to-End View of the DNSSEC Ecosystem.* USENIX Security 2017.

## Open items before submission

- [x] Mail-server results (mobile network, 2026-12-15).
- [x] Explain the mixed Cloudflare IP (per-zone TLS 1.3 setting).
- [x] Manual check of university labels (52 overrides, 2026-12-16).
- [ ] Remaining [CHECK] citations: Uzbek regulator documents and the state information-security body, national-standard ecosystems, e-government PKI studies, ref 20 author list. Read full texts of [18] and [19].
- [ ] At least one more scan for stability (scan_v2 web from home and mail from mobile, ~2027-01-12).
- [ ] Decide on provider notification before publication (rule: no naming before notification).
- [ ] Ethics/IRB statement and an opt-out contact.
- [ ] Target venue: Computers & Security, or an IMC/PAM short paper first.
