# crypto-lab-curve448

## Curve status · Dec 2026

Reviewed **31 December 2026**. These entries record policy and advisory status. They do not disclose an attack.

### OFFICIAL ACTION

- **U.S. joint statement · 30 December:** ODNI, ONCD, NSA, CISA and NIST list what to move to post-quantum cryptography first. **Mitigate immediately:** DSA, deprecated Diffie–Hellman groups (such as IKE groups 22, 23 and 24) and **pairing-based cryptography**. **Transition quickly:** prime-field elliptic curves other than **P-384 and P-521**, such as P-256 and Ed25519. The statement publishes no attack, cost, or security level, and does not mention RSA. [Joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography)
- **NIST transition dates · 30 December:** These replace the dates in SP 800-131A and IR 8547. Elliptic curves smaller than 384 bits, including P-256 and Ed25519, are **deprecated now** and **disallowed after 2027**, except to verify signatures and recompute keys for information already protected. RSA, P-384 and P-521 are **deprecated after 2028**. NIST plans to disallow quantum-vulnerable public-key algorithms generally **after 2032**. The tables do not list X25519, secp256k1, pairings or hybrids by name. [NIST overview](https://csrc.nist.gov/projects/crypto-transitions) · [timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines)
- **NSA · 2 December:** National Security Systems must accelerate their move to post-quantum cryptography. The advisory's inventory step flags elliptic curves other than **P-384 and P-521** for ECDH or ECDSA, and separately flags EdDSA and pairing-based cryptography. Those two exceptions apply to that inventory wording; they are not post-quantum protection. **RSA-3072 or P-384** are named as interim classical roots. [NSA press release][nsa] · [advisory, §§1–3][nsa-pdf]
- **Chrome · 3 December, clarified 11 December:** From **15 March 2027**, Chrome intends to reject chains to a **Chrome Root Store** root if **any CA key**, including an intermediate, uses **ECDSA P-256 (secp256r1)**. Affected sites will show a full-page certificate warning. Replacement chains must have no P-256 CA key; CNSA 1.0 compliance is preferred. **Leaf P-256 keys are encouraged to migrate but are not blocked by this rule. Locally trusted private PKIs are excluded.** Chrome recommends hybrid **X25519MLKEM768** and plans Merkle Tree Certificate support in early 2027. It identifies no specific finding behind this policy. [Chrome announcement][chrome] · [Root Program scope][chrome-scope]
- **Ethereum Foundation · 6 December:** “BN254 should now be treated as insecure, including against classical, non-quantum attackers.” The warning publishes no attack, cost, or security level. It states that Ethereum L1 and ordinary wallets are unaffected. [EF warning][ef]

### REPORTED

The **New York Times** reported on 7 December that an unnamed source described a weakness in a weaker form of elliptic-curve cryptography. The curve was not named. Neither AI lab has confirmed that detail. [Original report][nyt] · [NYT reporting republished by the Inquirer, 8 December][nyt-copy]

### NOT NAMED

**Anthropic and OpenAI's 5 December joint statement** says tests of unreleased models found weaknesses in some internet cryptography. It names no affected curve or algorithm. **secp256k1 and BLS12-381 are not named as affected curves in that statement or the EF warning.** The 30 December statement names neither, but its categories cover both: BLS12-381 is a pairing curve, and secp256k1 is a prime-field curve other than P-384 or P-521. “Not named” is not a security guarantee. [Joint statement][joint]

## What It Is

Browser-based demo of Curve448 (X448 key exchange) and Ed448 (digital signatures) per RFC 7748 and RFC 8032. Curve448 has a nominal target of roughly 224-bit classical security under its mathematical assumptions. That target does not guarantee protection for long-lived data. The December 2026 notice below separates current policy, official warnings, and unnamed findings. The app uses `@noble/curves` (pinned `^2.4.0`; its latest independent audit is "at version 2.3.0, in Aug 2026, by [Trail of Bits]", so the shipped version is one release past it) for the curve arithmetic and implements protocol flows on top: X448 Diffie-Hellman handshake with matching shared secrets, Ed448 signatures with SHAKE256-based derivation, and side-by-side comparison against Curve25519/Ed25519. Validation includes RFC 7748 Section 5.2 and RFC 8032 Section 7.4 vectors.

Beyond showing *outcomes*, it teaches the *mechanisms*: an interactive toy-curve visualizer plots k·G on a small illustrative curve so "public = scalar · G" becomes a picture of hopping between points before you ever meet the 448-bit hex; on **Run Handshake** the public points visibly travel across the wire and the a·B = b·A = ab·G payoff is gated behind that crossing, so a first-timer plays with the inputs before seeing the answer; a side-by-side "you compute / they compute" derivation then makes the identity visible instead of asking you to take "the two blobs matched" on faith; a live bit-grid shows RFC 7748 clamping flipping the exact bits (two low bits → 0, top bit → 1); a log-scale security-margin visual replaces a misleading linear bar to compare the nominal work factors implied by the rounded tiers; a live "seed expansion into unpruned scalar input and a secret prefix" panel expands the current seed with both SHA-512 and SHAKE256 so you can see why an XOF is required for Ed448's larger field; and a guided domain-separation demo signs one message under two contexts and cross-checks them so the off-diagonal rejection is observable. Advanced exhibits (comparison table, RFC vectors, decision guide) are collapsed behind "Show me the numbers" / "Show the proof" toggles so the core DH story lands first. First-mention jargon (scalar, ECDLP, XOF, domain separation) carries plain-language glosses.

The X448 exchange illustrates computational Diffie–Hellman ([RFC 7748 §6.2](https://www.rfc-editor.org/rfc/rfc7748.html#section-6.2)). Ed25519 and Ed448 prune the first hash half to derive a secret scalar. The second half is one input to message-specific nonce derivation ([RFC 8032 §§5.1.5–5.1.6, 5.2.5–5.2.6](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.2.5)).

## When to Use It

- Understanding the nominal 224-bit classical target and the assumptions behind it
- Teaching the hash distinction: Ed25519 uses SHA-512 while Ed448 uses SHAKE256
- Comparing nominal classical targets with measured operation times and signature sizes
- Learning why data lifetime, compatibility, current policy, and separate authentication requirements matter in migration planning
- Do NOT use this as production code — it is a teaching demo built on `@noble/curves`, not a hardened protocol implementation.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-curve448](https://systemslibrarian.github.io/crypto-lab-curve448/)**

Six interactive exhibits:

1. **Why Curve448?** — the security-margin rationale and the Goldilocks prime, headed by a log-scale work-factor visual that compares the rounded classical security tiers. The ratio 2^96 comes from their exponents, 224 and 128.
2. **X448 Diffie-Hellman Live** — starts with an interactive toy-curve visualizer (drag the scalar and watch k·G hop between points on a small illustrative curve, with the real 448-bit public key shown alongside), then a "Diffie-Hellman in 10 seconds" primer, an animated wire step that sends the real public points across the channel on **Run Handshake**, and a "you compute / they compute" panel — gated behind the crossing — deriving a·B = b·A = ab·G; revealing the private scalars opens a live bit-grid that compares the actual first and last random input bytes with the clamped scalar bytes. Bits already set to the required values stay unchanged. Motion respects `prefers-reduced-motion`.
3. **Ed448 Signatures** — sign / verify / tamper (verification uses the displayed message and exact UTF-8 context), a live "seed expansion into unpruned scalar input and a secret prefix" comparison of SHA-512 vs SHAKE256, and a guided domain-separation demo that signs one message under two contexts and cross-checks them. Identical contexts reproduce the same signature. Contexts may contain up to 255 UTF-8 bytes, including spaces.
4. **Curve25519 vs Curve448** — behind "Show me the numbers": a live side-by-side comparison with averaged in-browser benchmarks, with the trade-off rows (114-byte vs 64-byte signatures, slower timings) highlighted as "the price of the margin."
5. **Verified Against the RFCs** — behind "Show the proof": recomputes the RFC 7748 §5.2 and RFC 8032 §7.4 test vectors in your browser on every load.
6. **When to Use Which** — behind "Show the decision guide": decision tree and real deployments.

Light and dark themes are both fully supported.

## What Can Go Wrong

- Classical target figures depend on assumptions; they do not rule out specialized weaknesses or certify present security. Curve448 and Curve25519 also face Shor's algorithm on a sufficiently large quantum computer, so neither alone provides post-quantum protection. Fault tolerance helps control errors. Q-Day for either curve would also require the scale and speed to compromise real keys in practice.
- **OFFICIAL ACTION:** NSA's December inventory covers X448 as ECDH outside its P-384/P-521 exceptions and separately covers Ed448 as EdDSA. On 30 December 2026, U.S. agencies asked for a quick move from prime-field curves other than P-384 and P-521, which as worded includes Curve448. NIST lists Ed448 as acceptable through 2028, deprecated from 2029 and disallowed from 2033 for signing; it does not list X448 by name. Chrome's P-256 CA-key rule has a different scope. **NOT NAMED:** X448 and Ed448 are not named in the EF BN254 warning or the AI labs' joint statement; that is not a security guarantee. [Dated sources and scope](https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md).
- RFC 7748 §5 specifies X448 scalar decoding: clear the two low bits of the first byte and set the top bit of the last byte. The demo exchanges self-generated peer values. Peer validation and side-channel assurance require separate evidence.
- Ed448 uses SHAKE256, not SHA-512. Porting Ed25519 code naively to Ed448 often fails RFC vectors for this reason.
- Ed448 signatures are 114 bytes; protocols hard-coded for 64-byte signatures will break.
- Ed448 context is domain separation: same message with different contexts yields different valid signatures.

## Real-World Usage

- Curve448 was designed by Mike Hamburg at Rambus Cryptography Research and described in [“Ed448-Goldilocks, a new elliptic curve”](https://eprint.iacr.org/2015/625) (2015), which names the prime after the golden ratio: “I call this the ‘Goldilocks’ prime because its form defines the golden ratio φ ≡ 2^224” (§3.2, of p = 2^448 − 2^224 − 1). It was then standardized in RFC 7748 (X448) and RFC 8032 (Ed448).
- TLS 1.3 includes X448 as an optional NamedGroup for key exchange; protocol support does not certify present security.
- SSH standardizes the `ssh-ed448` key type in RFC 8709 — implemented by PuTTY 0.75+ and WinSCP, though OpenSSH has not adopted it — and GnuPG supports Ed448 for long-lived identity keys.
- No CNSA profile includes Curve448. [RFC 9151](https://www.rfc-editor.org/rfc/rfc9151.html) (CNSA Suite Profile for TLS/DTLS 1.2 and 1.3) says "CNSA (D)TLS connections MUST use secp384r1" alongside 3072- or 4096-bit RSA, and NSA's CNSA 1.0 and 2.0 algorithm lists name only Curve P-384 for ECDH/ECDSA. The case for Curve448 is the one [RFC 7748 §7](https://www.rfc-editor.org/rfc/rfc7748.html#section-7) makes: its ~224-bit security level is "a trade-off between performance and paranoia" for designs that "wish to hedge against some amount of analytical advance against elliptic curves" — while most broad interoperability still centers on Curve25519.

**Standards reviewed 15 November 2026.** RFC 9151, NSA's [CNSA 2.0 advisory](https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF) (Tables II and V) and RFC 7748 §4.2 and §7 were re-read. The bullet above previously said CNSA-style profiles favor Curve448; no CNSA document mentions Curve448 or X448. The "What It Is" paragraph and the page's two compliance-profile asides were trimmed for the same reason. Hamburg's own paper §3.2 was also read: the “Goldilocks” name is a golden-ratio pun (“its form defines the golden ratio φ ≡ 2^224”), not the “prime's balanced structure” the first bullet claimed, and the design year given there as 2014 is not in the paper, so the bullet now cites the paper's own 2015 date.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-curve448
cd crypto-lab-curve448
npm install
npm run dev
```

## Development

```bash
npm install      # install dependencies
npm run dev      # start the Vite dev server
npm test         # run the Vitest suite (crypto vectors + DOM smoke tests)
npm run build    # type-check and produce the production bundle in dist/
```

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original Curve448 design paper.** Mike Hamburg. Ed448-Goldilocks, a new elliptic curve. Cryptology ePrint Archive, Paper 2015/625, 2015. [ePrint report](https://eprint.iacr.org/2015/625). Reports the design of Ed448-Goldilocks, a stronger curve than the common 128-bit-level ones that still performs well for its security level. It is the curve behind X448 and Ed448, and the source of the Goldilocks prime p = 2^448 - 2^224 - 1 in Exhibit 1.
- **X448 exchange.** A. Langley, M. Hamburg and S. Turner. Elliptic Curves for Security. RFC 7748, RFC Editor, 2016. [doi:10.17487/RFC7748](https://doi.org/10.17487/RFC7748). The exchange specification supports the handshake panel; §7 gives the original design rationale and classical security targets.
- **Ed448 signatures.** S. Josefsson and I. Liusvaara. Edwards-Curve Digital Signature Algorithm (EdDSA). RFC 8032, RFC Editor, 2017. [doi:10.17487/RFC8032](https://doi.org/10.17487/RFC8032). Defines the Ed25519 and Ed448 signature algorithms used by the comparison and signing panels.
- **EdDSA signature standard.** National Institute of Standards and Technology (US). Digital Signature Standard (DSS). FIPS 186-5, NIST, 2023. [doi:10.6028/NIST.FIPS.186-5](https://doi.org/10.6028/NIST.FIPS.186-5). Section 7 specifies EdDSA within NIST’s digital-signature standard. Read it alongside RFC 8032 for Ed448’s exact algorithms and encodings; the browser demonstration is a teaching implementation.
- **Ed448 domain parameters.** Lily Chen, Dustin Moody, Andrew Regenscheid, Angela Robinson, Karen Randall. Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters. NIST SP 800-186, 2023. [doi:10.6028/NIST.SP.800-186](https://doi.org/10.6028/NIST.SP.800-186). The authoritative parameter and representation reference for the Ed448 curve. RFC 7748 separately defines the X448 Montgomery function, and RFC 8032 supplies the signature rules.
- **Pollard's rho method for discrete logarithms.** John M. Pollard. Monte Carlo Methods for Index Computation (mod p). Mathematics of Computation 32(143), 1978, pp. 918-924. [doi:10.1090/S0025-5718-1978-0491431-9](https://doi.org/10.1090/S0025-5718-1978-0491431-9). Introduces the rho method, which computes a discrete logarithm modulo a prime p with no stored tables in about p^(1/2) operations, and the kangaroo method for a logarithm known to lie in an interval. The same square-root cost, carried over to an elliptic-curve group, is the generic attack behind the nominal classical targets in Exhibit 1: for Curve448's group of about 2^446 points it is about 2^223 operations, the 224-bit tier. Exhibit 2's 29-point toy curve shows the same problem small enough to solve by trying every k.
- **Small-subgroup and invalid-curve attacks.** Cas Cremers, Dennis Jackson. Prime, Order Please! Revisiting Small Subgroup and Invalid Curve Attacks on Protocols using Diffie-Hellman. 2019 IEEE Computer Security Foundations Symposium (CSF), IEEE, 2019. [doi:10.1109/CSF.2019.00013](https://doi.org/10.1109/CSF.2019.00013). Extends the symbolic model of Diffie-Hellman groups to capture small-subgroup and invalid-curve-point attacks on protocols that were proven secure only for prime-order groups, together with mitigations such as excluding low-order elements and single-coordinate ladders, and finds a new attack on the Secure Scuttlebutt Gossip protocol. Curve448 has cofactor 4 and X448 works on u-coordinates alone: Exhibit 2's clamping makes every X448 scalar a multiple of four, and the demo leaves checks on a peer's public value to separate evidence.
- **Quantum algorithm for discrete logarithms.** Peter W. Shor. Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer. SIAM Journal on Computing 26(5), 1997, pp. 1484-1509. [doi:10.1137/S0097539795293172](https://doi.org/10.1137/S0097539795293172). Gives polynomial-time algorithms for factoring and discrete logarithms on a quantum computer. It is why Exhibit 6 says neither Curve448 nor Curve25519 alone provides post-quantum protection, whatever its classical target.
- **Curve status · Dec 2026.** Crypto Lab. Curve status · Dec 2026: shared dated notice and source links. Reviewed 31 December 2026. [Dated notice and sources](https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md). The permanent home of the dismissible curve status notice on this page, with its dated official, reported and not-named entries and their sources.
- **Chrome's December announcement.** Google Chrome. December 2026 announcement on the Google blog, 3 December 2026, clarified 11 December 2026. [Chrome announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/). CA-key scope and hybrid key agreement recommendation.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`; run `npm run reading:write` after editing it, and the build runs `npm run reading:check`. DOI metadata and Master Catalog identities were checked on 21, 22 and 23 December 2026 UTC; see the [verification record](docs/doi-verification.json). **Policy and advisory copy reviewed 12 December 2026.** The earlier standards review remains dated to its actual review.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Curve Lens](https://systemslibrarian.github.io/crypto-lab-curve-lens/)
- [Ed25519 Forge](https://systemslibrarian.github.io/crypto-lab-ed25519-forge/)
- [Twist Trap](https://systemslibrarian.github.io/crypto-lab-twist-trap/)
- [Log Forge](https://systemslibrarian.github.io/crypto-lab-log-forge/)
- [Key Exchange](https://systemslibrarian.github.io/crypto-lab-key-exchange/)
- [SSH Handshake](https://systemslibrarian.github.io/crypto-lab-ssh-handshake/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*


[nsa]: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
[nsa-pdf]: https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
[nsa-copy]: https://omb.report/downloads/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-national-security-systems-national-security-agency-central-security-service-press-relea/pdf
[chrome]: https://blog.google/security/keeping-https-connections-safe-in-chrome/
[chrome-scope]: https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o
[ef]: https://blog.ethereum.org/2026/12/06/bn254-security-warning
[nyt]: https://www.nytimes.com/2026/12/07/us/politics/nsa-encryption-ai.html
[nyt-copy]: https://www.inquirer.com/news/nation-world/ai-national-security-break-encryption-elliptic-curve-cryptography-anthropic-openai-china-20261208.html
[joint]: https://www.anthropic.com/news/joint-statement-cryptography
