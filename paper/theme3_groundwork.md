# Theme 3 groundwork: post-quantum migration of O'z DSt 1092 and E-IMZO

Desk research, 2026-12-15. No scanning and no connections to E-IMZO services. The only .uz material read was public documents (lex.uz, two bank tender specifications), plus third-party pages about E-IMZO.
Labels: **[V]** = verified from the primary text or by my own decoding. **[S]** = stated by a secondary source and not checked against the standard. **[I]** = my own inference.

---

## 1. The standard and how E-IMZO uses it

### 1.1 O'z DSt 1092 versions

| Version | Status | Notes |
|---|---|---|
| O'z DSt 1092:2005 | superseded | first national signature standard [S] (Uzbek course material) |
| O'z DSt 1092:2009 | in force as far as any source shows | "Information technology. Cryptographic protection of information. Processes of formation and verification of electronic digital signature". Has **two algorithms**: Algorithm 1 and Algorithm 2 [V: Aloev & Nurullaev 2020; Alaev 2021] |
| **O'zMSt 286:2024** | **probable successor** (found 2026-12-15) | Same title ("Processes of generating and verifying electronic digital signatures"), two algorithms: Alg 1 keeps the R-operation x®y = x + (1+xR)y mod p; Alg 2 is a short-Weierstrass elliptic curve whose parameter requirements are "close to GOST R 34.10-2012" [V: Zaynalov et al. 2026; Xayitov & Isakov 2026, a PQ-293 topic-7 output]. Siblings: O'zMSt 285:2024 (hash), O'zMSt 270:2024 (encryption). A 2026 draft standard cites 270/285/286 and no longer 1092/1105/1106 [S]. Formal cancellation of 1092:2009 **not confirmed** |

**Update 2026-12-15:** an earlier draft of this file said no edition later than 2009 had been found. That was wrong: see the O'zMSt 286:2024 row above. In the paper, write "O'z DSt 1092:2009 and its 2024 successor O'zMSt 286:2024" until the official register confirms the status, and frame the novelty claim around both. E-IMZO OIDs still show the 1092 names, and whether E-IMZO has moved to 286 is unknown. The official PDF linked from search results (csec.uz/ru/docs/OzDSt_1092.pdf) returns 404, so the standard text itself was **not** read. Everything below comes from secondary papers and procurement specifications.

Developer: the standards family (1092 signature, 1105 cipher, 1106 hash) is credited to the cryptography school of SUE "UNICON.UZ" (Prof. P. Khasanov) [S: ictnews.uz 2020, a UNICON piece. That piece swaps the titles of 1105 and 1106; the IIUM paper's references give 1105 = cipher and 1106 = hash.]

### 1.2 Algorithm 1: finite-field discrete log with a "parameter R" and two key pairs [V, from Alaev 2021, Sect. III]

- Group: subgroup of order q in Z_p*, with p < 2^1023 for the software module (as printed) and 2^254 < q < 2^256. Hash H = O'z DSt 1106.
- Non-standard group law: `X ** Y = X + (1 + X·R)·Y mod p`, inverse `X^-1 = -X(1 + X·R)^-1`, and exponentiation "with parameter R".
- Private key: **two** integers (x, u). Public key: (y, z) = (g^x, g^u), with the exponentiation taken in the R-group.
- Two modes: md = 0 gives signature (r, s). md = 1 ("session key" mode) gives (r, s, y1), using a "control key" R1. Its stated purpose is "a backup path for detecting a fake digital signature" [V: Aloev 2020].
- **Observation (now known to be published):** the map φ(X) = 1 + R·X turns `**` into ordinary multiplication mod p: φ(X)·φ(Y) = φ(X ** Y). So the "R-group" is isomorphic to Z_p* (for R invertible), the parameter R adds no hardness, and Shor's algorithm breaks it just as it breaks plain DSA. A 1024-bit p is also only about 80-bit secure classically.
  - The algebra is **already published**: Zaynalov et al. 2026 (as a speed-up: x^(k) = ((Rx+1)^k − 1)R⁻¹ mod p), Khudoykulov et al. 2026 IJACSA 17(4) (same formula, yet claims R "enhances cryptographic resilience"), and Godneva 2012 (MSU), which cites O'z DSt 1092 directly, decomposes the group for all (n, R) and gives a discrete-log algorithm (with Ishmatova 2011, not found online). The construction goes back to Khasanov, Akbarov & Akhmadaliev 2009 [metadata].
  - **What remains ours:** no source draws the security conclusion (classical DL in Z_p*, quantum-broken). State it in one paragraph, citing these as the algebraic basis, not as a new result.

### 1.3 Algorithm 2: elliptic curve, GOST R 34.10-2001 parameters (the one E-IMZO uses)

- Two bank tender specifications require "O'z DSt 1092 (algorithm II)", with domain parameters that "correspond to RFC 4357 §8.4, §11.4 (id-GostR3410-2001-CryptoPro-XchA-ParamSet, -XchB-ParamSet)". The same specifications require the public-key format of RFC 4491 §2.3.2 and the signature format of RFC 4491 §2.2.2, which are the GOST R 34.10-2001 X.509 encodings [V: text extracted from both public PDFs]. XchA and XchB are 256-bit prime-field curves [V, RFC 4357 §11.4 dumps compared: XchA's a, b, p, q, x, y are byte-identical to CryptoPro-A, and XchB's to CryptoPro-C. The RFC itself does not say "same as".]
- So Algorithm 2 is a 256-bit elliptic-curve signature using the GOST R 34.10-2001 curves and encodings. **[S/I]** Whether its signing equation is exactly GOST R 34.10-2001 (s = rd + ke mod q) has **not** been checked, because the standard text was not available. This is the single most important fact to confirm (section 3.4). **Update:** no source in the 2026-12-15 sweep states the equation for 1092 or 286. The indirect evidence is consistent:
  - Xayitov & Isakov 2026 call 286 Alg 2 "close to GOST R 34.10-2012" in its parameter requirements.
  - Isakov & Xayitov 2026 give conditions identical to GOST's: r > 2^255, 2^254 < t < 2^256, MOV degree up to 31, J(E) ∉ {0, 1728}.
  - The gost-engine issue #548 (Nov–Dec 2026) prototypes an OpenSSL provider for O'zMSt 270/285/286 whose 286 test verifies fixtures produced by Bouncy Castle.
  Paper wording: "parameter requirements coincide with GOST R 34.10-2012; the signing equation is assumed to be of GOST form pending the standard text."
- Sizes [V, by decoding E-IMZO sample data from the qo0p/e-imzo-doc guide with `openssl asn1parse`]:
  - SubjectPublicKeyInfo is 96 bytes. Algorithm OID `1.2.860.3.15.1.1.2.1` (O'z DSt 1092 Alg 2), parameter OID `1.2.860.3.15.1.1.2.1.1`. The BIT STRING holds an OCTET STRING of **64 bytes**, which is exactly the RFC 4491 §2.3.2 GOST layout (little-endian x, then little-endian y).
  - Certificate signature: **64 bytes**. RFC 4491 §2.2.2 orders this as **s||r**, each 32 bytes big-endian. A prototype must get this order right.
- Classical security is about 128 bits. Quantum security is none: Shor breaks ECDLP.

### 1.4 Hash O'z DSt 1106:2009

- Also two algorithms. **Algorithm II** uses the S-box "id-GostR3411-94-CryptoProParamSet" (RFC 4357 §11.2) [V: bank specifications], so it is a GOST R 34.11-94-type 256-bit hash [S/I]. The 32-byte digests in E-IMZO timestamp tokens are consistent with this [V].
- Known weakness of GOST R 34.11-94: a collision attack at about **2^105** and (second) preimages at about **2^192**, Mendel, Pramstaller, Rechberger, Kontak & Szmidt, CRYPTO 2008, LNCS 5157:162–178, doi:10.1007/978-3-540-85174-5_10 [V for figures and bibliography via OpenAlex, the FSE 2008 predecessor and Courtois & Mourouzis 2011; the CRYPTO PDF itself was blocked]. **Resolved [V, CRYPTO 2008 full text, TU Graz open copy]:** the attack does not depend on the S-boxes. The paper says it does not need their definition. It uses structural fixed points of GOST 28147, the linear map ψ, multicollisions and a generalised birthday attack on the checksum. So it carries over to the CryptoPro S-box. Applying it to O'z DSt 1106 / O'zMSt 285 still assumes the hash is structurally identical to GOST 34.11-94 [I]. It is not broken in practice, but it is weak as a pre-hash for a 30-year PQ design.
- OIDs seen: `1.2.860.3.15.1.3.2.1.1` (1106 Alg 2, E-IMZO timestamps) [V]. Alaev 2021 lists `1.2.860.3.15.1.3.1/.2` for the 1106 algorithms (printed as "1006", a typo) [V].

### 1.5 Two OID arcs: two national PKIs

| Arc | Used by | OIDs |
|---|---|---|
| `1.2.860.3.15.1.*` | E-IMZO (government/e-gov PKI) | 1092 Alg1 sign `…1.1.1.1`, test params `…1.1.1.1.1`; 1092 Alg2 `…1.1.2.1`, params `…1.1.2.1.1`; combined 1106+1092 Alg2 `1.2.860.3.15.1.1.2.2.2.2` [V Alaev 2021]; E-IMZO name "OZDST-1106-2009-2-AwithOZDST-1092-2009-2" [V] |
| `1.2.860.1.7.*` | Central Bank / interbank PKI | public key `1.2.860.1.7.3`, signature `1.2.860.1.7.5`, hash `1.2.860.1.7.9`, sign paramsets `1.2.860.1.7.36.0/.1`, S-box `1.2.860.1.7.30.1` [V: bank specifications] |

Subject attributes: `1.2.860.3.16.1.1` = legal-entity TIN, `1.2.860.3.16.1.2` = PINFL (personal ID) [V]. TSA policy `1.2.860.3.2.11.1` [V].
Bank systems also have to handle GOST R 34.10-2001, GOST R 34.11-94, GOST 28147-89 and RSA alongside the national algorithms [V]. Uzbekistan is algorithmically inside the GOST family while keeping its own OIDs.

### 1.6 E-IMZO architecture [V from the integration guide unless marked]

- Client: desktop app E-IMZO (Java). Browsers reach it through the CAPIWS JS API over a local WebSocket (`127.0.0.1:64646`). Functions include `list_all_certificates`, `load_key`, `create_pkcs7(data, keyId, detached)`.
- Key storage: password-protected **PFX files**, the national **ID card** (`idcard`), the **BAIK** USB token (`baikey`), and "compatible" tokens (`ckc`). A mobile app flow (E-IMZO mobile via deeplink) also exists.
- Container: CMS/PKCS#7 SignedData, attached or detached, with RFC 3161 timestamps. OCSP status is fetched by the relying party's **e-imzo-server** (Java 8 REST, `/backend/pkcs7/verify/...`) over a VPN to the E-IMZO central services. The relying party needs an API key from the developer, the Scientific-Information Center of New Technologies (НИЦ НТ / "Yangi texnologiyalar ilmiy-axborot markazi").
- Hierarchy (from the test environment): Root → CA → end entity and TSA. Production roots are run by the state key-certification centres; I did not research the production CA names here.
- Legal base: Law ZRU-793 "On electronic digital signature" (12.10.2022), which replaced Law 562-II (2003). It does not name algorithms [S].
- Tokens: banks buy domestic tokens "with support of national standards UzDST 1106, UzDST 1092": on-chip keygen, non-exportable keys, 96-bit serial, USB 1.1 [V, tender]. Their RAM, APDU limits and upgradability are **unknown**, and they are critical for section 3.

The guide (github.com/qo0p/e-imzo-doc) is third-party and unofficial, and the decoder repo is third-party too. Both are good enough for a design paper but should not be cited as authoritative.

---

## 2. Russian- and Uzbek-language literature and official plans

### 2.1 Official plan: PQC is now state policy (key finding)

**Presidential Resolution PQ-293 of 15.08.2024**, "On additional measures for developing education and science in cryptology" (lex.uz/docs/-7067656) [V, full text read]:
- The preamble names quantum computers as the reason cryptographic algorithms must be updated.
- Annex 2 is a research programme for 2024–2028 of 15 topics, each funded at about 1.72 bn UZS, all **awarded by competitions run by the State Security Service (DXX)**, with results owned by DXX. Topics include **#8 post-quantum asymmetric encryption algorithm, #9 post-quantum electronic digital signature algorithm, #10 post-quantum key-generation protocol** and #7 parameter generation for EC signatures.
- An Interagency Expert Group on cryptology under DXX **reviews draft national cryptographic standards**.
- New outlets: the journal "Axborot xavfsizligi muammolari" (TUIT) and an annual conference "CyberCryptUz" (from 2025).
- There is no deadline for a PQ *standard* and no mention of NIST, ML-DSA, hybrids, O'z DSt 1092 or E-IMZO.

Implication: Uzbekistan's stated path is a **domestic PQ signature algorithm** (the Russia, Ukraine and China pattern), not adopting ML-DSA. That makes the "follower country" framing stronger: the country is building its own algorithm, but its PKI (E-IMZO, bank tokens) has no migration design for the years before that algorithm exists. That gap is what this theme would fill.

### 2.2 Prior academic work found

| Work | What it does | Relevance |
|---|---|---|
| Yuldashev R. (2026) "Kvant hisoblash davriga tayyorgarlik: milliy axborot tizimlarini postkvant kriptografiyaga bosqichma-bosqich o'tkazish modeli", *Synapses* 3(9):90–94, doi:10.5281/zenodo.22938723 (Uzbek) | A 5-page conceptual paper: five-stage migration model (inventory → … → **hybrid mode** → full switch), mentions ML-DSA-44 size versus tokens, recommends a national roadmap and a hybrid pilot in e-gov and banking. Read in full. | **Closest prior work.** It names neither O'z DSt 1092, E-IMZO nor PQ-293, has no design or benchmarks, and is a low-tier venue. It says the national migration "has not yet been studied systematically". Cite it as motivation; it does not pre-empt the theme. |
| Aloev & Nurullaev (2020) IIUM Eng. J. 21(1):142–166, doi:10.31436/iiumej.v21i1.1179 | CSP implementing 1092 Alg 1/2, 1105, 1106 and GOST R 34.10-2001 for Windows | Classical implementation; best public description of the standards |
| Alaev R. (2021) IJACSA 12(7) "Applying custom algorithms in Windows Active Directory" | CNG providers for 1092/1106 in AD CS; Alg 1 equations; OID list | Classical; key source for §1 |
| Aripov & Alaev (2019) ICEMIS, doi:10.1145/3330431.3330434 | O'z DSt 1105 for MS Office encryption | Classical |
| Ospanov R., Seitkulov Ye. N., Utebayev K., Yergaliyeva B. B., Sergazin G. (2024) "О методах проектирования постквантового криптографического алгоритма ЭЦП", Вестник КазАТК 134(5):157–167, doi:10.52167/1609-1817-2024-134-5-157-167 | Survey of PQ signature design families; favours hash-based | **Kazakh** (Gumilyov Eurasian National University, Astana), not Uzbek. Abstract only (identified via OpenAlex; the full-text host had a TLS error). Kazakh comparator |
| TUIT thesis on McEliece-based signatures (ziyonet.uz) | Student work | Adjacent |

Also found through OpenAlex, Consensus, SciSpace and web search. These are at abstract or snippet level only; none of them touches PQ for O'z DSt 1092 or E-IMZO:

| Work | What it does | Relevance |
|---|---|---|
| G'ofurova M., Tursunova S. (2026) "Tashkilot axborot tizimlarini kvant tahdidlaridan himoyalashda post-kvant kriptografik algoritmlarni qo'llash", *Muhandislik va Iqtisodiyot* (special issue of bachelor students' papers), version doi:10.5281/zenodo.19199805 (Uzbek). Read in full | Undergraduate review of NIST PQC; four-stage migration plan; cites PQ-293; hybrid only for key exchange; no O'z DSt 1092 or E-IMZO | Adjacent; low weight |
| Abdikhakimov I. (2025) J. Hukum Magnum Opus, doi:10.30996/jhmo.v8i2.13102 | Legal and regulatory gaps for PQC in Uzbekistan | Policy, adjacent |
| Shamshidinov M., Boitillaev M. (2026) Universum Tech. Sci. (CyberLeninka) | O'z DSt algorithms in IKEv2 (strongSwan) key management; "hybrid" here means the software stack, not PQ | Classical, adjacent |
| Khudaybergenov T. et al. (2025) IEEE APEIE, doi:10.1109/apeie66761.2025.11289437; Gulomov S. et al. (2024) IEEE PIERE, doi:10.1109/piere62470.2024.10805050 | Hybrid PQ frameworks for constrained settings; PQC survey (Uzbek authors) | Generic PQ |
| Kachmazov R. (2026) "PQ/T-гибридные схемы цифровой подписи как этап миграции к постквантовой криптографии", RusCrypto'26 slides, https://ruscrypto.ru/resource/archive/rc2026/files/09_kachmazov.pdf | Taxonomy and security notions for PQ/T hybrid signatures; GOST 34.10 + Hypericum given only as an example. Read in full, see §2.3 | Closest framing, but no concrete construction and no benchmarks |
| Shevchuk, Aydinyan (2026) "Hybrid Cryptographic Security for Unmanned Tractor Data Exchange", *Advanced Engineering Research* 26(4), doi:10.23947/2687-1653-2026-26-4-2721 | GOST 34.10-2018 + ML-DSA-65 hybrid signature (OpenSSL 3.5 + gost-engine 3.0.3 + liboqs 0.10.1); key agreement is Curve25519 ECDH + ML-KEM-768, not GOST VKO. About 20 ms sign+verify per command; critical-command latency 51.2 ms; handshake 108.5 ms vs 95.4 ms. **Full text read** (journal spells the name "Aidinyan") | **Closest construction found**, but informal security ("probability product"), and no encoding, OID, X.509/CMS profile or proof. Its own conclusion says a hybrid certificate infrastructure is still needed. A good foil |
| Komarova, Korobeynikov (ITMO) 2019–2020: SIN 2019 doi:10.1145/3357613.3357616; J. Phys. Conf. Ser. 1679:032101 doi:10.1088/1742-6596/1679/3/032101 | Combined or nested signatures joining a number-theoretic scheme with a SIS-lattice scheme; GOST 34.10-2012 named as motivation | Early Russian hybrid-signature theory; GOST instantiation not confirmed |
| Okhrimenko, Kovtun, Stokipnyi (2026) "Migrating Ukraine's national PKI to DSTU 7564:2014 and DSTU 7624:2014", CQPC'26, CEUR-WS Vol-4357 paper 8 | National PKI migration; lists a hybrid certificate profile and Vershyna/Sokil OIDs as future work | **Nearest national-PKI comparator** (Ukraine). Read in full |
| Coruh U. (2026), ISARC (Türkiye) | On-card ML-DSA timing on classic Java Cards for Türkiye's e-signature PQ timeline | Another "national e-signature + PQ" case; token evidence for §3.3 |
| Algazy K. et al. (2024) *Computation* 12(6):125, doi:10.3390/computation12060125 (Syrga-2); Syrga-1 in *Computers* 13(1):26 | Kazakh hash-based PQ signatures on the national HBC-256 hash | Kazakh comparator (domestic PQ candidate, not a standard) |
| Togzhanova K., Lakhno V. et al. (2026) J. Cybersecur. Priv. 6(5):143, doi:10.3390/jcp6050143 | Game model of PQ migration for critical infrastructure (KZ) | Kazakh comparator |
| Gorbenko I., Kandii S. (2025) doi:10.34229/kca2522-9664.25.4.12 | Ukrainian national PQ standards (Skelya, Vershyna) | Ukraine comparator |

Also found: a presidential decree (ПП-300) creating an Institute of Cryptology [S, snippet], and the CyberCryptUz 2025 conference (30 Oct 2025). Its visible agenda was classical only, and the programme PDF returned 404.

Searches that returned nothing on PQ migration or hybridisation of O'z DSt 1092 or E-IMZO: Russian ("постквантовая ЭЦП Узбекистан", "O'z DSt 1092 постквантов"), Uzbek ("postkvant elektron raqamli imzo O'zbekiston standart"), English, plus CyberLeninka-targeted and "Muhammad al-Xorazmiy avlodlari"/TUIT-bulletin-targeted queries. eLibrary.ru and the TUIT bulletin archive were not searched directly: eLibrary needs a login, and the TUIT site is a .uz host I kept away from. **Gap to close by hand:** browse the 2024–2026 issues of "Muhammad al-Xorazmiy avlodlari", "Axborot xavfsizligi muammolari" and the CyberCryptUz 2025/2026 proceedings, because PQ-293 competition outputs would most likely appear there.

### 2.3 Kachmazov, RusCrypto 2026 (read in full, 43 slides)

The author is a security engineer at Yandex Cloud and a student at HSE University (НИУ ВШЭ). This is a talk, not a paper.
- **Argument:** PQ/T hybrid key exchange is already widely deployed (X25519MLKEM768 in Cloudflare, Chrome, OpenSSH, iMessage, Signal), so signatures are next. Hybrids are presented as the intermediate step: direct migration is risky, and hybrids keep backward compatibility. Terminology follows RFC 9794.
- **Taxonomy, 7 design axes:**
  - A: PQ/T vs PQ/PQ. Examples: GOST 34.10 + Hypericum, ML-DSA + ECDSA; Hypericum + Shipovnik, ML-DSA + SLH-DSA.
  - B: representation. Composite, partially composite (wrapper), or non-composite (separate objects).
  - C: how the primitives are combined. Parallel (concatenation), nested, bound (e.g. a shared pre-hash), or fused.
  - D: acceptance policy. AND (more secure) or OR (backward compatible).
  - E: non-separability. None, weak (WNS), strong (SNS), or SNS + simultaneous verification.
  - F: where the "hybrid" marker lives. In the signature, the certificate or chain, the negotiation, or the message.
  - G: how it enters the PKI. A hybrid certificate or chain; parallel chains; or a mixed chain (PQ, traditional and hybrid certificates in one chain), which the slides call the most realistic gradual path (cites RFC 9763 Related Certificates).
- **Listed tensions:** SNS vs backward compatibility; hybrid unforgeability vs backward compatibility; composite representation vs a soft PKI migration; provable composability vs fused combiners; parallel combining vs SNS.
- **Security part:**
  - Uses the XyZ attacker model of Bindel et al. (eprint 2017/460): classical or quantum attacker, classical or quantum signing-oracle access, with the interpretable cases CcC, CcQ, QcQ, QqQ.
  - Argues that plain EUF-CMA on the hybrid object misses two attacks. **Stripping** removes one component. **Component-algorithm forgery** passes a component off as a stand-alone signature in another system.
  - Defences: no key reuse across hybrid and stand-alone use, or at least SNS.
  - Security should be stated as attacker model + forgery-resistance model + conditions excluding stripping and cross-algorithm effects.
- **Stated future work:** "deployment scenarios and mechanisms for PQ/T hybrid signatures in PKI". That is exactly what theme 3 does for E-IMZO.
- **Missing:** no GOST + Hypericum construction or encoding, no sizes, no benchmarks, no proofs, no national PKI case.

**Use for theme 3:** cite it as the closest Russian-language framing, and use its axes to place our design. §3.1 is A = PQ/T, B = composite, C = bound (shared pre-hash M'), D = AND, E = SNS (the RFC 10073 domain separation), F = in the signature, G = hybrid certificate. Parallel CMS SignerInfos (alternative 2) correspond to B = non-composite, E = none or weak, and G = parallel chains. The "mixed chain" axis suggests an extra option for E-IMZO: PQ/composite root and CA with classical end-entity certificates at first, so existing tokens keep working. Also adopt the rule of no key reuse between the classical-only and composite certificates.

### 2.3b Bindel, Herath, McKague, Stebila (2017): the foundation Kachmazov builds on

"Transitioning to a Quantum-Resistant Public Key Infrastructure", PQCrypto 2017, LNCS 10346, doi:10.1007/978-3-319-59879-6_22; full version eprint 2017/460. About 190 citations (OpenAlex). Read in full from the QUT open-access copy (eprints.qut.edu.au/112329); eprint.iacr.org refused automated access (403).

- **XyZ attacker model (§2):** X = attacker type while it can query the signer (C classical / Q quantum); y = how it queries the signing oracle (c classical / q superposition queries); Z = attacker type afterwards. Meaningful notions are CcC, CcQ, QcQ, QqQ, with strict hierarchy QqQ ⇒ QcQ ⇒ CcQ ⇒ CcC (Thm 1). Each step is separated by a counter-example (Thms 2–4). **CcQ** is the "classical today, quantum computer later" attacker, which is the one that matters for long-lived signed documents and certificates.
- **Non-separability (§3), new notion:** can an attacker turn a hybrid signature into a valid stand-alone signature of one component (a downgrade)? It is defined relative to a "recognizer" R, a generalisation of domain separation, that lets a verifier spot material that came from a hybrid.
- **Combiners (§4, Table 1):**
  - Concatenation C‖ (σ1 = Sign1(m), σ2 = Sign2(m)). Unforgeable if **either** component is (Thm 6), with the stronger notion of the two. **Not** non-separable: each half is a valid ordinary signature.
  - Weak nesting (Sign2(σ1)). Unforgeable only via Σ1; appendix.
  - **Strong nesting** C_str-nest (σ2 = Sign2(m, σ1)). Unforgeable if either is (Thm 7). 2-non-separable if the **outer** Σ2 is unforgeable (Thm 8).
  - **Dual-message nesting** D_nest (σ2 = Sign2(m1, σ1, m2)). This is how a "certificate inside a certificate extension" works. Unforgeable via Σ2, or in a restricted sense via Σ1 (Thm 9). Non-separable via Σ2 (Thm 10).
  - Adding labels (domain separation) to each component gives non-separability but breaks backward compatibility (§4.4). RFC 10073's prefix and label are exactly this choice.
- **Standards and software tests (§5), 2017 versions:**
  - X.509, approach 2: an RSA certificate carrying the PQ certificate in a **non-critical extension** (= D_nest). GnuTLS, Java SE 8, mbedTLS, NSS and OpenSSL 1.0.2 all parsed extensions of 1.5 to 1333 KiB.
  - TLS 1.2 handshakes: all libraries were fine up to about 9 KiB. mbedTLS failed at 43 KiB. GnuTLS and OpenSSL failed between 80 and 90 KiB. Only **Java 8** (and Safari) passed 1.3 MiB. Microsoft browsers failed at 43 KiB.
  - CMS/S/MIME: **parallel SignerInfos were rejected by 3 of 4 clients**, because the standards do not say whether multiple SignerInfos mean AND or OR. A second signature nested in a SignerInfo attribute works almost everywhere: signed attribute = C_str-nest, unsigned attribute = C‖.
  - TLS: two server signatures are not possible in TLS 1.2. In TLS 1.3, post-handshake client authentication and exported authenticators allow it.
- **Their conclusion (§5.4):** backward compatibility is easiest with PQ material placed as non-critical extensions or attributes of classical objects. **But then the classical algorithm is the "outer" signature, so non-separability rests on the classical scheme, not the PQ one.**

**Use for theme 3:**
1. Size. An ML-DSA-44 composite certificate (about 5 kB) and even ML-DSA-87 (about 8 kB) are inside the range that every library tested in 2017 handled. Size is not the problem for X.509; tokens and APDUs are (§3.3).
2. The "PQ in a non-critical extension of the existing O'z DSt 1092 certificate" migration (= D_nest, also the Catalyst / X.509 alt-signature route in §3.1, alternative 3) is the most backward-compatible for E-IMZO. Its non-separability rests on O'z DSt 1092, which a quantum attacker breaks. The paper should state that trade-off explicitly: compatibility now, non-separability only once the composite (labelled) form replaces it.
3. [I] For E-IMZO CMS: e-imzo-server already merges several SignerInfos for co-signing (`/frontend/pkcs7/join`). A PQ signature added as a second SignerInfo could therefore be read as a second co-signer. Use the nested-attribute form (signed attribute = C_str-nest) or a composite algorithm, not parallel SignerInfos. Test this against e-imzo-server's verifier.
4. [I] e-imzo-server runs on Java 8, the most tolerant stack in their tests, so the server side is unlikely to be the bottleneck. Re-test with current versions, because 2017 results may not hold.
5. Use the XyZ notation in the threat model. Long-term validity of signed legal documents means the **CcQ** attacker, and the hybrid then needs the PQ component to be CcQ-secure. Strong nesting with the PQ scheme outer, or the RFC 10073 composite, is the right shape.

### 2.4 Comparator countries (for the "follower" framing)

| Country | Classical standard | PQ path | Hybrid PKI work |
|---|---|---|---|
| Russia | GOST R 34.10-2012 | **No PQ standard adopted as of Nov 2026** (TC 26 working group since 2019; recommendations pending) [S, CNews 25 Nov 2026]. Signature candidates: **Shipovnik** (code-based, Kryptonite; universal forgery from the public key alone because the verifier does not check that an index list is a permutation, Fireblocks 28 Sep 2026 [V]); **Hypericum** (SPHINCS+C-style with Streebog, QApp; pk 64 B, sig 18–58 kB; second edition under TC 26 review) [V]; Kryzhovnik (lattice, BFU Kant) [S] | Kachmazov 2026 taxonomy only; Hypericum used in the PQC PAY payment pilot [S] |
| Ukraine | DSTU 4145-2002 (EC) | **Adopted:** DSTU 8961:2019 "Skelya" (lattice KEM/encryption) and **DSTU 9212:2023 "Vershyna"** (lattice signature, Dilithium-like Fiat–Shamir with aborts, Kupyna hash; 4 modes, sig 2.4–10.6 kB). "Sokil" (likely Falcon-like) is a draft [V: CEUR Vol-4357 paper 8 (2026); Lytvynenko & Fesenko, TACS 2023 (sizes are from the draft)] | **No hybrid profile yet.** Okhrimenko, Kovtun, Stokipnyi (CQPC'26, CEUR Vol-4357) on national PKI migration list a "hybrid certificate profile" and Vershyna/Sokil OIDs as **future work**. This is the nearest national-PKI comparator: cite it |
| China | SM2/SM3 | ICCS **NGCC** programme: launched 5 Feb 2025; formal call 9 Oct 2025; submissions closed 30 Jun 2026 [V, ICCS slides at IETF 125]. **119 first-round candidates published 20 Sep 2026** (34 signatures, 41 KEMs, 9 key-exchange protocols, 35 hashes) [S, PostQuantum.com; ePrint 2026/2266 not opened]. SM2MLKEM768 TLS group (codepoint 4590) [S, vendor claim] | **No official SM2+PQ certificate/signature standard found.** draft-chen-lamps-fndsa-composite-sigs (China Mobile/ZTE, individual draft -00, Oct 2026) pairs FN-DSA with ECDSA/EdDSA/RSA only, **no SM2** |
| Uzbekistan | O'z DSt 1092 Alg 2 (GOST-2001 curves) | PQ-293: domestic PQ signature by DXX competition, 2024–2028 | **none found** |
| Kazakhstan | moved from RSA / GOST 34.310-2004 to ST RK GOST R 34.10-2015 by 30 Apr 2024 (NUC RK notices) [S] | no national PQ standard or plan found; academic domestic candidates (Syrga-1/2, hash-based on HBC-256) [S] | none found |

**Correction to the earlier framing:** for Ukraine, "Skelya" is the KEM. The signature comparator is Vershyna (DSTU 9212:2023).

---

## 3. Prototype design: composite O'z DSt 1092 + ML-DSA

### 3.1 Design (RFC 10073 "Composite ML-DSA" pattern)

- **Composite key:** `pk = pk_MLDSA || pk_1092` (raw concatenation, as in RFC 10073), with one new OID per pair under the national arc, e.g. `1.2.860.3.15.1.1.9.x` (placeholder; the OID owner would assign it).
- **Signing:**
  `M' = Prefix || Label || len(ctx) || ctx || PH(M)`
  `σ = ML-DSA.Sign(sk1, M', ctx=Label) || 1092Alg2.Sign(sk2, M')`.
  Verification needs **both** halves (AND). That gives resistance to stripping, but only **weak** non-separability. RFC 9955 and the Silithium authors class the composite as not SNS, and RFC 10073 §9.2.2 itself says it is not SUF-CMA against a quantum adversary. Write "WNS plus label- and policy-based protection", never "SNS". If strong unforgeability matters for non-repudiation, consider the nested variant of draft-prabel-cfrg-suf-hybrid-sigs, s2 = ML-DSA.Sign(m'‖s_1092), which is SUF-CMA when the PQ part is and keeps both modules black-box.
  RFC 10073 itself [V, rfc-editor.org full text; published Nov 2026, Standards Track; Ounsworth, Gray, Pala, Klaußner, Fluhrer]:
  - Prefix = ASCII "CompositeAlgorithmSignatures2025". The label is fixed per algorithm, e.g. "COMPSIG-MLDSA65-ECDSA-P256-SHA512". len(ctx) is one byte, so ctx is at most 255 bytes.
  - ML-DSA uses the label as its context.
  - Encodings are raw concatenation: pk = mldsaPK || tradPK; sk = 32-byte ML-DSA seed || tradSK; sig = mldsaSig || tradSig.
  - The RFC claims EUF-CMA and weak non-separability (§9.2.3). It forbids reusing a component key alone or in another composite (§9.3).
- **Pairing:** 1092 Alg 2 is about 128-bit classical, so it matches **ML-DSA-44** (cat 2) or **ML-DSA-65** (cat 3). RFC 10073 defines 18 pairs (OIDs 1.3.6.1.5.5.7.6.37–.54). Examples: ML-DSA-44 with RSA-2048, Ed25519 or P-256; ML-DSA-65 with P-256, P-384, **brainpoolP256r1**, Ed25519 or RSA-3072/4096; ML-DSA-87 with P-384, **brainpoolP384r1**, P-521, Ed448 or RSA. No GOST pairs exist. The Brainpool entries are the precedent for a **national-curve composite**: a GOST/O'z DSt curve pair would follow the same pattern with an OID under 1.2.860. For long-lived roots: ML-DSA-87.
- **Pre-hash PH: the main national design question.** Options: (a) SHA-512 as in RFC 10073 (interoperable, but foreign); (b) O'z DSt 1106 Alg 2 (sovereign, but a 256-bit GOST-94 hash, see §1.4); (c) a hybrid hash or SHAKE256. Benchmark all three and argue the security trade-off. This is an Uzbek-specific contribution the IETF documents do not cover.
- **Where it applies:** X.509 certificates (root/CA/EE), CMS SignedData (E-IMZO PKCS#7), RFC 3161 timestamp tokens, OCSP responses. Long-term archives need PQ timestamps first: harvest-now-forge-later does not apply to signatures, but forgery after a quantum break does apply to 10–30-year legal documents.
- **Alternatives to compare:** (1) composite (above); (2) **parallel / dual certificates** (two chains, CMS with two SignerInfos), easy for legacy verifiers but stripping is possible; (3) **Catalyst / ITU-T X.509 alternative-signature extensions** (`altSignatureValue`), which are backward compatible with the existing e-imzo-server; (4) PQ-only with a future domestic algorithm (PQ-293 #9) as a drop-in for ML-DSA in the same composite frame. **Crypto-agility point:** design the frame so the PQ component is pluggable (ML-DSA now, the national PQ algorithm later). That turns the PQ-293 timeline into a feature, not a blocker.

### 3.2 Compared with China and Ukraine

| | Uzbekistan (proposed) | China | Ukraine |
|---|---|---|---|
| Classical half | 1092 Alg 2 (GOST-2001 curves, 64 B sig) | SM2 (64 B sig) | DSTU 4145 (EC, variable) |
| PQ half | ML-DSA now → national PQ-293 algorithm later | to be chosen by NGCC (2026: 34 signature candidates in round 1) | Vershyna DSTU 9212 (own lattice) |
| Standard frame | RFC 10073 composite with national OIDs and pre-hash | no national hybrid-certificate standard; IETF drafts from Chinese vendors omit SM2 | no public hybrid-certificate profile found |
| Constraint | domestic tokens and ID card; Java 8 server | GM/T compliance; SM3 pre-hash | own-algorithm-only policy |

### 3.3 What to benchmark

1. **Sizes (computed, no code needed):**

   | Object | Now (Alg 2) | + ML-DSA-44 | + ML-DSA-65 | + ML-DSA-87 |
   |---|---|---|---|---|
   | public key | 64 B | 1 376 B | 2 016 B | 2 656 B |
   | signature | 64 B | 2 484 B | 3 373 B | 4 691 B |
   | EE certificate (≈ +pk +CA sig) [I] | ≈1.0–1.3 kB | ≈ +3.8 kB | ≈ +5.3 kB | ≈ +7.3 kB |
   | CMS with 3 certs (EE+CA+TSA) + signer sig [I] | ≈4 kB | ≈ 18 kB | ≈ 23 kB | ≈ 30 kB |

   ML-DSA sizes are from FIPS 204: pk 1312/1952/2592, sig 2420/3309/4627. Measure the real values once a prototype exists.
2. **Time:** keygen, sign and verify for each half and the composite, across PH options, on (a) a desktop JVM (E-IMZO is Java), (b) native C, (c) an ARM phone (E-IMZO mobile), (d) a Cortex-M4 or JavaCard as a token proxy. Report median and 95% CI over ≥1000 runs.
3. **Token/card feasibility.** What is known [V/S; see the Sources list]:
   - On a Cortex-M4, Bos, Renes & Sprenkels (AFRICACRYPT 2022, doi:10.1007/978-3-031-17433-9_10): the abstract says **under 7 KiB** for keygen and signing and **under 3 KiB** for verification, for the recommended parameter set [abstract]. The "about 5 kB" figure in earlier drafts was pqm4's low-stack ML-DSA-44 signing (**5,020 B stack, 8.93 M cycles**), whose "m4fstack" variant is based on Bos et al. The fast pqm4 variant needs 44,816 B for ML-DSA-44 signing (3.94 M cycles average) [V, pqm4 benchmarks.md, 2026-12-15]. Low-stack ML-DSA-65: sign 17.24 M cycles / 6,556 B.
   - Other microcontrollers: ML-DSA-44 on a Cortex-M33 at 150 MHz (wolfSSL), sign 52.9 ms / verify 18.4 ms against ECDSA P-256 at 24.6 / 10.7 ms, stack 3.6 kB (Loh et al. 2026). On a Cortex-M0+ at 125 MHz, sign mean 158.9 ms with p99 at 584.2 ms (Chhetri et al. 2026). The rejection loop makes the tail long: report the p99, not just the mean.
   - On **classic Java Cards without a PQ coprocessor**, Coruh (2026, ISARC 22–23 Nov 2026; abstract only):
     - Card A: ML-DSA-44 keygen 104.8 s; sign **1,167 s / 1,837 s** (3 / 5 rejection rounds).
     - Card B: ML-DSA-44 sign about **1.2–4.3 h**; ML-DSA-65 about **4.7–8.6 h**; ML-DSA-87 keygen never finished.
     - Signatures verified on the host used keys generated off the card.
   - There is **no published ML-DSA measurement on a smart card with a PQ coprocessor**: only vendor press releases and Java Card 3.2 simulator APIs. There is also **no APDU-level study** for 2.4–4.6 kB signatures. Both are open measurement gaps.
   - JVM baseline: Bouncy Castle 1.83 on JDK 25 signs a 256 B message in 924.5 / 1518.0 / 1819.5 µs (ML-DSA-44/65/87). On JDK 17 verify takes 270.6 / 462.5 / 723.7 µs. Native JDK 25 ML-DSA-65 is slower (sign 1972 µs) [V, Oleksiichuk 2026, Tables 4–5]. **No Java 8 data exists**, and e-imzo-server runs on Java 8: that is a measurement gap we can fill.
   - Conclusion: today's BAIK tokens and ID cards are very unlikely to sign ML-DSA on-card. New secure elements with lattice accelerators would be needed (e.g. Dang et al., ACM TURC 2026, doi:10.1145/3833142.3833143; Navarro-Torrero et al., IEEE ISCC 2026).

   Still to measure: key storage (sk 2560 B for -44), APDU transfer of 2.4 kB signatures (extended length or chaining), and time per signature. If current BAIK tokens or ID cards cannot do it, evaluate **split custody**: classical key on the token, ML-DSA key in software or the mobile secure enclave. Quantify how much security that loses.
4. **System:** e-imzo-server verify throughput (verifications per second) and OCSP/TSA response size, with classical versus composite.

### 3.4 Feasibility without the official implementation

- **Doable now:** Algorithm 2 appears to reuse the GOST R 34.10-2001 curves and RFC 4491 encodings, and 1106 Alg 2 the GOST-94 CryptoPro S-box. Open implementations exist: Bouncy Castle (`ECGOST3410`, `GOST3411`, Java, which fits E-IMZO's stack), the OpenSSL gost-engine, and Python `pygost`. ML-DSA is in Bouncy Castle ≥1.79, liboqs and OpenSSL 3.5. A full composite prototype in Bouncy Castle is a few weeks of work.
- **Validation step (must come first):** check that a GOST R 34.10-2001 verifier with the CryptoPro-A/XchA parameters and a GOST-94 (CryptoPro) hash **accepts real O'z DSt 1092 Alg 2 signatures**. Sources: the sample chain in the E-IMZO integration guide (needs full TBSCertificate bytes, which the guide shortens), or a test key from the public demo test.e-imzo.uz (a .uz host: **author's decision**; generating a test key is more than reading a document). If it fails, the equation or byte order differs, and the official standard text is needed (Uzstandard or UNICON.UZ).
- **Not feasible without officials:** real BAIK token or ID card firmware, production CA integration, legal recognition. Algorithm 1 (finite-field, R-parameter) can be implemented from Alaev 2021, but it lacks test vectors.
- **Risk:** the "national algorithm must be used" rule and DXX ownership of the PQ-293 results may make ML-DSA politically unacceptable. The pluggable composite frame (§3.1, alternative 4) handles this.

---

## 4. Verdict

- **Novelty: holds, and is stronger than before.** No academic work found designs or measures PQ migration of O'z DSt 1092 or E-IMZO in any language. The Uzbek PQ-migration papers (Yuldashev 2026; G'ofurova & Tursunova 2026) are short conceptual pieces without a design. The nearest framing is a RusCrypto 2026 talk (Kachmazov), which gives a taxonomy of PQ/T hybrid signatures and names deployment in PKI as open future work. It has no construction, no benchmarks and no national-PKI case. A GOST 34.10-2018 + ML-DSA-65 hybrid exists only inside an application protocol (Shevchuk & Aydinyan 2026). Ukraine's national-PKI migration paper (CEUR Vol-4357, Dec 2026) leaves the hybrid certificate profile as future work. So nobody has published a hybrid certificate/CMS profile for a GOST-family national PKI: **claim that gap, and cite these two as the nearest work.** New facts to build on: (i) PQ-293 makes a domestic PQ signature state policy (DXX competitions, 2024–2028) but sets no migration path for the PKI; (ii) O'z DSt 1092 Alg 2 sits on GOST R 34.10-2001 curves, so Uzbekistan is a "GOST-family follower with its own OIDs". That makes the NIST vs GOST-family vs domestic choice concrete. Residual risk: unindexed Uzbek journals and CyberCryptUz proceedings (check by hand), and PQ-293 competition reports that may not be public.
- **Feasibility: good for a design-and-benchmark paper; weak for anything needing tokens or officials.** Sizes can be computed now. A Java prototype on Bouncy Castle is realistic within the PhD timeline, provided step 3.4 (GOST-compatibility check) succeeds. Token results need either vendor cooperation or a JavaCard/Cortex-M proxy.
- **Suggested paper shape:** "Hybrid post-quantum signatures for a GOST-family national PKI: Uzbekistan's O'z DSt 1092/E-IMZO" covering standard analysis (incl. the Alg 1 isomorphism note), composite design with national pre-hash options, benchmarks across platforms and token proxies, and a policy section comparing UZ/KZ/UA/RU/CN.
- **Do not send** anything about the author's employer or internal systems to any service while doing this. All of the above uses public sources only.

---

## 5. Literature analysis: full sweep, 2026-12-15

Five parallel searches (theory, measurements, GOST family / CIS, Uzbekistan, other countries) found about **120 sources**, roughly half read in full. Full per-source notes are outside the project, in the scratchpad (`lit_A` … `lit_E\notes.md`). These are temporary files; copy them if you want to keep them. eprint.iacr.org, dl.acm.org and some IEEE PDFs refused automated access; papers from them are abstract only. Key claims below were spot-checked against the saved texts (O'zMSt 286, the "close to GOST R 34.10-2012" wording, the Mendel S-box sentence, the CryptoPro composite slides, the BSI wording, and the Doynov DSS result).

### 5.1 How the field is organised

| Strand | What exists | What is missing (our opening) |
|---|---|---|
| **A. Hybrid-signature theory** | XyZ model and combiners (Bindel et al. 2017); WNS/SNS/SV notions (Bindel & Hale 2023 → **RFC 9955** "Hybrid Signature Spectrums", Jul 2026); terminology **RFC 9794**; SUF-preserving nesting (draft-prabel-cfrg-suf-hybrid-sigs); fused EC-Schnorr+ML-DSA "Silithium" (Devevey et al., PQCrypto 2026); BUFF-preserving combiners (Janneck, EUROCRYPT 2026); critical view (HAPKIDO D5.3, CWI 2026: plain concatenation with fresh keys is enough; non-separability matters less than claimed) | No analysis of an **ElGamal/GOST-type** component: Silithium needs Schnorr, and Kwon et al. 2024 (ECDSA+Falcon) is abstract-only. A GOST-form composite inherits the ECDSA position: EUF only, not SUF |
| **B. Standards / encodings** | RFC 10073 (composite ML-DSA, X.509), **RFC 10082** (composite in CMS: CMS digest SHALL equal the composite pre-hash, empty context, RFC 6211 protection SHOULD be present), RFC 9881/9882 (pure ML-DSA in X.509/CMS; HashML-DSA MUST NOT be used; external-μ for tokens), RFC 9763 (related certificates), chameleon/delta certificates (draft -07, expired), Catalyst / ITU-T X.509 alt-signature | No pair outside NIST/Brainpool curves. **RFC 9882 digest rule**: ML-DSA-65 needs SHA-384 or stronger and ML-DSA-87 needs SHA-512-class, so a 256-bit national hash as the CMS digest caps the composite at ML-DSA-44 strength. This turns our "pre-hash choice" (§3.1) into a hard constraint, not just a preference |
| **C. Measurements** | Microcontrollers well covered (pqm4; Greconici et al. TCHES 2021; Loh et al. 2026 M33/M0+ with full X.509; Chhetri et al. 2026); TLS chain sizes (Sikeridis et al. NDSS 2020; Westerbaan 2021); JVM (Oleksiichuk 2026, BC 1.83 on JDK 17/21/25); Java Card without accelerator (Coruh 2026: minutes to hours) | **No composite measured in CMS, OCSP or RFC 3161 tokens**; no Java 8; no Android JVM; no APDU study; no PQ-coprocessor card numbers; **no non-NIST national curve** except Brainpool (Trindade 2026, ICP-Brasil datasets, paper not found) |
| **D. Document signing / national e-signature** | **Doynov et al. 2026** (MDPI Cryptography 10:70): ML-DSA-65 counter-signature in the unsigned attributes of an ECDSA PAdES signature; an unmodified EU DSS validator reports TOTAL-PASSED; PAdES-LTA reached; +4.9 ms signing; **stripping admitted**. Milanez et al. (SBSeg 2026) sizing Brazil's regulated PKI; Dilly & Martina (SBSeg 2026) PQ evidence layer (Merkle root + ML-DSA timestamp) for legacy CMS; TNO EJBCA + DSS composite/catalyst/chameleon (Zenodo 2026); Dinh & Lê 2026 downgrade by truncating sequential hybrid PDFs (unreviewed) | Doynov is the **closest prior work in shape**, but it is NIST-curve, PAdES, counter-signature (separable) and Python. Our contribution differs on every axis: GOST-family curve, CMS/PKCS#7 as used by E-IMZO, composite (non-strippable) vs counter-signature (backward-compatible), Java stack, tokens |
| **E. GOST family / CIS** | **CryptoPro (Smyshlyaev, RusCrypto'24) publicly favours an AND-composite** (key = concatenation; fits CMS SignedData "with revised recommendations"; hybrids in mass CSPs within 5 years after TC 26 standards). Precedent: the GOST 2001→2012 switch, banned for 31.12.2018, postponed to 31.12.2019. Komarova et al. 2019–2021: GOST 34.10-2012 + Falcon-512 (sig 681 B, informal security). Shevchuk & Aidinyan 2026: GOST-2018 + ML-DSA-65 in a protocol. Russian PQ candidates: Shipovnik (forged, Sep 2026), Hypericum, Kryzhovnik (BFU lattice; probable precursor Kirshanova et al. 2020), Oblepikha (LIP), Spartium, Zemlyanika | **No RU/UA/BY/KZ source specifies a composite X.509/CMS encoding for GOST + PQ**: CryptoPro's is conceptual, Shevchuk's is protocol-level. Ukraine: Vershyna adopted, Sokil (= "Vershyna_2", Falcon-type) draft; classical Kupyna/Kalyna PKI migration finished 01.09.2026 (deadline moved once by Resolution 920). Belarus: no PQ draft (Nov 2026 STB TLS draft is classical). KZ: classical move to ST RK GOST R 34.10-2015 only |
| **F. Uzbekistan** | O'zMSt 286:2024 (§1.1); R-group isomorphism published 2026 (§1.2); PQ-293 outputs so far are **classical** (topic 7, EC parameter generation for 286 Alg 2); new non-commutative-algebra PQ signature (Juraev et al., APEIE 2025, Moldovyan style); gost-engine #548 open provider prototype for 270/285/286; about 12 Uzbek PQC surveys; Yuldashev 2026 and G'ofurova 2026 migration concepts | **No hybrid or PQ migration design for 1092, 286 or E-IMZO** in any language. The risk: PQ-293 topic 9 runs to 2028 and may publish in non-indexed outlets |
| **G. Policy** | **BSI TR-02102-1 (2026-01): PQ signatures "should be used hybrid, in suitable combination with a classical scheme"**; classical signatures recommended only to end 2035; Brainpool still recommended. EU roadmap v1.1 (Jun 2025): hybrid "whenever feasible", national roadmaps by end 2026, high-risk by 2030, and qualified signature devices with PQC must become available. ETSI ESI: AdES/EN 319 411 migration, STF 705 2026–27; national supervisors may override TS 119 312. NL handbook: hybrid as a way to stay "compliant with existing regulations". UK NCSC: hybrid only when necessary. US EO 14412 (Jun 2026): signatures by 2031, and pushes foreign governments to NIST PQC. Korea: KpqC (HAETAE, AIMer), critical systems 2031 (draft), ETRI tooling for composite/chameleon certificates. China: SM2+Falcon dual-signed CA (Lan et al. 2026, custom encoding), SM2+lattice dual certificates (Chen et al. 2026). Brazil: ML-DSA straight into ICP-Brasil, no hybrid. Türkiye: still RSA→ECC (deadline 31.12.2027) | Every state with **its own classical algorithm** (DE-Brainpool, KR, CN, RU, UA) leans hybrid; NIST-aligned states without one (BR, US, UK) do not. Uzbekistan is in the first group by structure. That is a citable policy argument for a composite with the national curve, and EO 14412's foreign-policy clause is the counter-pressure to discuss |

### 5.2 What the sweep changes in the plan

1. **Name the standard correctly**: "O'z DSt 1092:2009 / O'zMSt 286:2024". Check the register before submission.
2. **The pre-hash is constrained by RFC 9882/10082.** With a 256-bit national hash as the CMS digest, pair with ML-DSA-44, or use a 512-bit hash (SHA-512, or whatever O'zMSt 285 offers; its output length is unknown) for ML-DSA-65/87. Make this an explicit design table.
3. **Security claims**: EUF-CMA plus WNS for the composite; not SUF under a quantum adversary. Offer the nested SUF variant as an option. Use fresh keys, never reuse E-IMZO keys (RFC 10073 §9.3; Connolly & Schmieg; HAPKIDO). Cite RFC 9955 for the vocabulary.
4. **Two baselines to compare against**, both now in the literature: (a) a **Doynov-style counter-signature** in CMS unsigned attributes (backward-compatible, strippable); (b) the **composite** (not strippable, breaks legacy verifiers). Measuring both on E-IMZO-shaped CMS is a clean experiment, and it directly answers Bindel et al. §5.4's trade-off.
5. **Archive route**: add the Dilly & Martina evidence-layer option (PQ timestamp over legacy E-IMZO signatures, RFC 4998 style) as a third, low-cost path for existing signed documents.
6. **Measurement gaps we can fill without officials**: Java 8 / BC ML-DSA; composite in CMS, OCSP and TSA tokens; Android JVM; APDU chunking cost on a JavaCard or Cortex-M proxy; p99 signing latency.
7. **Policy section**: the "own-algorithm states go hybrid" pattern (Table 5.1 G), with CryptoPro's 5-year lag and the 2001→2012 postponement as realistic timeline evidence for a GOST-family country.

### 5.3 Updated novelty verdict

The claim survives the full sweep and can be stated more precisely:

> No published work defines or measures a composite (or any hybrid) post-quantum signature profile for X.509/CMS using a GOST-family national elliptic-curve signature, and none addresses O'z DSt 1092 / O'zMSt 286 or E-IMZO. The nearest works are a conceptual vendor proposal (CryptoPro, RusCrypto'24), a protocol-level GOST + ML-DSA hybrid without encoding or proof (Shevchuk & Aidinyan 2026), a NIST-curve PAdES counter-signature (Doynov et al. 2026), and the Brainpool pairs of RFC 10073.

The weakest points are the unread official texts (1092/286, the 1106/285 structure) and possible PQ-293 outputs in non-indexed Uzbek outlets. Both need a manual check, which the author would have to do.

### 5.4 Sources still not reached (worth getting by library access or by hand)

Bos et al. 2022 tables; Bindel & Hale 2023/423; Devevey et al. 2025/2059; Janneck 2025/1844; Kampanakis et al. 2018/063; Paul et al. AsiaCCS 2022; Gonzalez et al. 2021; Kwon et al. IEEE Access 2024; Coruh 2026 full text; Alekseev, Nikolaev & Smyshlyaev 2018 (GOST curve generation, Mat. Vopr. Kriptografii 9(3)); Ishmatova 2011; Khasanov–Akbarov–Akhmadaliev 2009; ETSI TS 119 312 v2.1.1 and TR 103 619; ANSSI position PDFs; NIST IR 8547 final; Trindade's ICP-Brasil paper; the issues of "Axborot xavfsizligi muammolari", "Muhammad al-Xorazmiy avlodlari" and the CyberCrypt proceedings.

---

## Sources

Primary / verified:
- Presidential Resolution PQ-293, 15.08.2024: https://lex.uz/uz/docs/-7067656
- Law ZRU-793 "On electronic digital signature", 12.10.2022: https://lex.uz/docs/-6234904
- Alaev R. (2021) "Applying Custom Algorithms in Windows Active Directory Certificate Services", IJACSA 12(7), paper 65: https://thesai.org/Downloads/Volume12No7/Paper_65-Applying_Custom_Algorithms_in_Windows_Active_Directory.pdf
- Nurullaev M.M., Aloev R.D. (2020) "Software, algorithms and methods of data encryption based on national standards", IIUM Engineering Journal 21(1):142–166, doi:10.31436/iiumej.v21i1.1179
- Turonbank KMS technical specification (public tender PDF): https://turonbank.uz/upload/main/Turon%20KMS%20TZ.pdf
- Microkreditbank e-key technical specification (public tender PDF): https://mkbank.uz/upload/iblock/163/htcdyeubsjyp4lf92vvm1racxub3kbwa/el.klyuch-TZ.pdf
- E-IMZO integration guide (third-party): https://github.com/qo0p/e-imzo-doc ; decoder: https://github.com/jafarallaberdiyev/eimzo-signature-decoder
- Yuldashev R. (2026) Synapses 3(9):90–94, doi:10.5281/zenodo.22938723: https://zenodo.org/records/22938723
- RFC 4357 (GOST parameter sets), RFC 4491 (GOST in X.509), FIPS 204 (ML-DSA), RFC 10073 (Composite ML-DSA; datatracker: https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/)

- RFC 10073 "Composite ML-DSA for Use in X.509 PKI" (Nov 2026): https://www.rfc-editor.org/rfc/rfc10073 [read in full]
- RFC 4357 https://www.rfc-editor.org/rfc/rfc4357 ; RFC 4491 https://www.rfc-editor.org/rfc/rfc4491 ; FIPS 204 https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf [read in full]
- Bindel, Herath, McKague, Stebila (2017) PQCrypto, doi:10.1007/978-3-319-59879-6_22; OA https://eprints.qut.edu.au/112329/ [read in full]
- Kachmazov R. (2026) RusCrypto'26: https://ruscrypto.ru/resource/archive/rc2026/files/09_kachmazov.pdf [read in full]
- Okhrimenko, Kovtun, Stokipnyi (2026) CEUR-WS Vol-4357 paper 8: https://ceur-ws.org/Vol-4357/paper8.pdf [read in full]
- Lytvynenko, Fesenko (2023) "Cryptanalysis of the «Vershyna» Digital Signature Algorithm", TACS 5(2):25–30, doi:10.20535/tacs.2664-29132023.2.288499 [read in full]
- Gorbenko, Ostrianska, Ponomar (2025) Computer Science and Cybersecurity 1(27), doi:10.26565/2519-2310-2025-1-01 [read in full]
- Grebnev, Turchenko (2025) "«Гиперикум» 2.0", RusCrypto'25: https://ruscrypto.ru/resource/archive/rc2025/files/02_grebnev_turchenko.pdf ; QApp Hypericum page https://qapp.tech/research/hypericum [read]
- Fireblocks (O. Yomtov, 28 Sep 2026) Shipovnik forgery: https://www.fireblocks.com/blog/shipovnik-signature-forgery-discovered [read]
- ICCS NGCC slides, IETF 125 SAAG (Mar 2026): https://datatracker.ietf.org/meeting/125/materials/slides-125-saag-introduction-to-the-next-generation-commercial-cryptographic-algorithms-program-01 ; Sina Finance 2025-02-08 https://finance.sina.com.cn/roll/2025-02-08/doc-ineiumyy8911273.shtml [read]
- draft-chen-lamps-fndsa-composite-sigs-00: https://datatracker.ietf.org/doc/draft-chen-lamps-fndsa-composite-sigs/ [read]
- Chen A. C. H. (2025) arXiv:2511.00111 (composite vs catalyst vs chameleon, qualitative only) [read in full]
- G'ofurova, Tursunova (2026) doi:10.5281/zenodo.19199805 [read in full]
- Algazy, Sakan, Nyssanbayeva, Lizunov (2024) "Syrga2", Computation 12(6):125, doi:10.3390/computation12060125 [article page read]

Abstract or metadata only (cite with care):
- Mendel, Pramstaller, Rechberger, Kontak, Szmidt (2008) CRYPTO, doi:10.1007/978-3-540-85174-5_10 (figures confirmed via the FSE 2008 paper and Courtois & Mourouzis, SECRYPT 2011)
- Bos, Renes, Sprenkels (2022) AFRICACRYPT, doi:10.1007/978-3-031-17433-9_10 (figures via the author's NXP slides https://www.joppebos.com/presentations/NXP_KUL_2025.pdf)
- Coruh U. (2026) ISARC, on-card ML-DSA on Java Cards (record at avesis.erdogan.edu.tr)
- Dang, Liu, Chen, Gao (2026) ACM TURC, doi:10.1145/3833142.3833143 ; Navarro-Torrero et al. (2026) IEEE ISCC, doi:10.1109/iscc70364.2026.11739977
- Shevchuk, Aydinyan (2026) Adv. Eng. Res. 26(4), doi:10.23947/2687-1653-2026-26-4-2721
- Komarova, Korobeynikov: doi:10.1145/3357613.3357616 ; doi:10.1088/1742-6596/1679/3/032101
- Ospanov, Seitkulov et al. (2024) Вестник КазАТК 134(5), doi:10.52167/1609-1817-2024-134-5-157-167 (Kazakh)
- Abdikhakimov I. B. (2025) J. Hukum Magnum Opus 8(2):207–219, doi:10.30996/jhmo.v8i2.13102
- Gorbenko, Kandii (2025) Cybernetics and Systems Analysis 61(4):659–670, doi:10.1007/s10559-025-00800-z (paywalled)
- Horbenko, Kachko, Yesina, Ponomar (2022) Radiotekhnika 3(210), doi:10.30837/rt.2022.3.210.01 ; Derevianko, Horbenko (2023) Radiotekhnika 1(212), doi:10.30837/rt.2023.1.212.02
- PostQuantum.com (M. Ivezic, 23 Sep 2026) on the 119 NGCC round-1 candidates: https://postquantum.com/security-pqc/china-ngcc-candidate-flaws/
- CNews (25 Nov 2026) and Panasenko, Rutoken Day 2025 slides on the TC 26 status
- ictnews.uz (2020) "UNICON.UZ: успехи в криптографии": https://ictnews.uz/07/01/2020/unicon-2/

Not opened: ePrint 2026/2266 (NGCC candidate analysis), niccs.org.cn official notices, the DSTU 9212:2023 text, any primary description of Sokil.

Added in the 2026-12-15 sweep. [F] = full text read, [A] = abstract or metadata only. Per-source notes: scratchpad lit_A–lit_E.
- Standards and drafts:
  - RFC 9955 Hybrid Signature Spectrums [F]
  - RFC 10082 Composite ML-DSA in CMS [F]
  - RFC 9794 [F]
  - RFC 9763 [F]
  - RFC 9881 / 9882 [F, in part]
  - draft-prabel-cfrg-suf-hybrid-sigs-01 [F]
  - draft-devevey-cfrg-silithium-00 [F]
  - draft-connolly-cfrg-hybrid-sig-considerations-00 [F]
  - draft-bonnell-lamps-chameleon-certs-07 [F, in part]
  - draft-truskovsky-lamps-pq-hybrid-x509-01 [F, in part]
- Hybrid-signature theory:
  - HAPKIDO D5.2 (2023) and D5.3 (2026), CWI/TNO [F]
  - Bindel & Hale, ePrint 2023/423 [A]
  - Devevey, Guerreau, Roméas, PQCrypto 2026 (ePrint 2025/2059) [A]
  - Janneck, EUROCRYPT 2026 (ePrint 2025/1844) [A]
  - Ghinea et al., ACNS-W 2023 [A]
  - Kwon, Bajuna, Lee, IEEE Access 2024 [A]
- Document signing and national PKI:
  - Doynov et al. (2026) Cryptography 10(5):70, doi:10.3390/cryptography10050070 [F]
  - Milanez et al., SBSeg 2026 [A]
  - Dilly & Martina, SBSeg 2026, doi:10.5753/sbseg.2026.27116 [A]
  - Trindade 2026, Zenodo 10.5281/zenodo.23104468 [A]
  - Kang, Jho, Youn, IEEE Access 2026, doi:10.1109/access.2026.3702164 [A]
  - Dinh & Lê 2026, Zenodo [A]
  - Thabet et al. (2026) Cryptography 10:11 [F]
- Measurements:
  - pqm4 benchmarks.md (accessed 2026-12-15) [F]
  - Greconici, Kannwischer, Sprenkels, TCHES 2021(1) [F]
  - Oleksiichuk (2026), doi:10.28925/2663-4023.2026.33.1210 [F]
  - Loh et al. 2026, eprints.gla.ac.uk/398634 [F]
  - Chhetri et al. 2026, arXiv:2603.19340 [F, in part]
  - Sikeridis, Kampanakis, Devetsikiotis, NDSS 2020 [F]
  - Westerbaan, Cloudflare blog, 2021-11-08 [F]
  - Paul et al., AsiaCCS 2022 [A]
  - Gonzalez et al., PQCrypto 2021 [A]
- GOST family and CIS:
  - Smyshlyaev, RusCrypto'24: https://ruscrypto.ru/resource/archive/rc2024/files/01_smyshlyaev.pdf [F]
  - Shevchuk & Aidinyan 2026 [F]
  - Mendel et al., CRYPTO 2008 (TU Graz open copy) [F]
  - Komarova & Korobeynikov (2019) Vestnik UrFO 2(32), doi:10.14529/secur190203 [F]
  - Komarova et al. (2020) J. Phys. Conf. Ser. 1679:032101 [F]
  - Komarova et al. (2021) J. Phys. Conf. Ser. 2094:032039 [F]
  - Panasenko, Rutoken Day 2025 [F]
  - Kirshanova, Kolesnikov, Malygina, Novoselov (2020) PDM Prilozhenie 13, doi:10.17223/2226308X/13/14 [F]
  - Gorbenko, Kachko, Potii et al. (2021) Radiotekhnika 207, doi:10.30837/rt.2021.4.207.01 [F]
  - Kuninets et al. RusCrypto'25/'26 (Oblepikha) [F]
  - Turchenko & Panasenko, RusCrypto'26 [F]
  - Agievich & Kalosha, draft-kalosha-stb-tls13-02 [F]
  - Alekseev, Nikolaev, Smyshlyaev (2018) Mat. Vopr. Kriptogr. 9(3), doi:10.4213/mvk260 [A]
- Uzbekistan:
  - Zaynalov, Sharipova, Ibrohimov, Oydinov (2026) Innovative 4(6):12–16, doi:10.51699/sx8rqc40 [F]
  - Xayitov & Isakov (2026) J. Int. Sci. Research 5(2):360ff [F]
  - Isakov & Xayitov (2026), same journal, 369ff [F]
  - Khudoykulov, Khudoynazarov, Muminova (2026) IJACSA 17(4) paper 48 [F]
  - Godneva (2012), Lomonosov-2012 abstract [F]
  - Akhmadaliev (2022) GIIRJ 10(12) [F]
  - Aloev & Nurullaev (2019) Systemics, Cybernetics and Informatics 17(1) [F]
  - Nurullaev & Aloev (2023) IJECE 13(1):911–919 [F]
  - Juraev et al., IEEE APEIE 2025, doi:10.1109/APEIE66761.2025.11289289 [A]
  - gost-engine GitHub issue #548 [F]
- Policy:
  - BSI TR-02102-1 v2026-01 [F]
  - EU Coordinated Implementation Roadmap v1.1 (Jun 2025) [F]
  - Barreira, ETSI ESI slides, PKI Consortium 2025 [F]
  - AIVD/CWI/TNO PQC Migration Handbook, 2nd ed. [F]
  - US EO 14412 (22 Jun 2026) [F]
  - Sim et al., Electronics 2025 (KpqC in X.509) [F]
  - Lan et al. (2026) Information 17(12):1221 [F]
  - Chen et al., EDPEE 2026 [A]
  - ITI Nota Técnica 1/2026 [F]
  - Uysal & Yalçın, JCC 2026 [F]
