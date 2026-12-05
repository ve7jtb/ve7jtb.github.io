# Hash Substitution MITM Resistance in WebAuthn

> [!IMPORTANT]
> **Working draft for discussion.** This is a conditional security analysis and mitigation proposal, not a demonstrated exploit or an adopted FIDO or W3C specification.

**Draft technical note · 5 December 2026**

A hypothetical man in the middle (MITM) could relay a WebAuthn challenge through an attacker-controlled HTTPS site if the attacker could defeat both RP ID scoping and the signed client-data origin binding. For a fixed victim RP ID, generic SHA-256 analysis gives approximately **256-bit classical resistance and 128-bit quantum query resistance** to this particular hash-substitution route. These figures are conditional on the model below; they do not establish equivalent security for WebAuthn as a whole.

## Scope and protocol bindings

This analysis considers authentication using CTAP 2.3 and WebAuthn Level 3, with an honest browser and an uncompromised authenticator. The attacker operates a phishing site rather than breaking TLS for the legitimate origin. The hash-substitution analysis assumes an unforgeable credential signature; an approved ML-DSA-87 implementation is the assumed signature option when assessing post-quantum hash binding independently of conventional signature attacks. Let H denote SHA-256, Rv the victim RP ID, Ra the attacker RP ID, c a fresh victim challenge, and C the exact bytes of clientDataJSON.

```text
rpIdHash       = H(RP ID)
clientDataHash = H(C)
signature      = Sign(credentialKey, authenticatorData || H(C))
```

Authenticator data includes rpIdHash. The RP verifies the signature and checks the expected RP ID hash, challenge, operation type, origin, and applicable cross-origin context. CollectedClientData contains an origin, not an explicit RP ID field. [WebAuthn L3 §§5.8.1, 6.1 and 7.2](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/#sctn-verifying-assertion)

CTAP supplies the authenticator with an RP ID string and a host-computed clientDataHash. This attack specifically assumes that the relevant credential path accepts an RP ID based on its hash, with no additional comparison of the full RP ID that would reject Ra. It is not a claim that every authenticator or passkey provider uses only a hash for credential selection. [CTAP 2.3 §6.2](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html#authenticatorGetAssertion)

## Comparison with WebAuthn validation

For authentication, WebAuthn Level 3 §7.2 requires the following client-data checks and cryptographic binding. Registration uses webauthn.create instead of webauthn.get. [WebAuthn verification procedures](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/#sctn-verifying-assertion)

| Item | Verification | Consequence for substitution |
| --- | --- | --- |
| type | webauthn.get | Preserve the operation |
| challenge | Match the issued challenge’s base64url encoding | Preserve this ceremony’s c |
| origin | Accept only an expected origin | Satisfy the RP’s policy |
| crossOrigin | If true, verify expected cross-origin use | Preserve acceptable embedding context |
| topOrigin | If present, verify expected embedding origin | Satisfy embedding policy |
| Signed bytes | Hash original clientDataJSON; verify signature over authData and hash | Preserve the digest without reserialization |

Exact string allowlisting is one supported origin policy, not a universal requirement; structured policies are also allowed. Unknown fields and reordered keys must be tolerated for extensibility. [WebAuthn §§5.8.1 and 13.4.9](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/#sctn-collectedclientdata)

Consequently, validating the semantic fields does not require byte-for-byte equality with one predetermined JSON serialization. Extra admissible bytes can remain available to a hypothetical hash search. A collision would still have to preserve all required semantic checks and the exact-byte digest.

The specification requires trusted random challenge generation and matching, and recommends adequate length and limited validity. This paper additionally assumes the RP enforces single use; the authenticator does not consume the server’s challenge. [WebAuthn §13.4.3](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/#sctn-cryptographic-challenges)

## Attacker preconditions

1. **A usable RP ID second preimage.** Find Ra different from Rv with H(Ra) = H(Rv). Ra must be syntactically valid, under attacker control, and acceptable to the browser for the phishing origin. The attacker must be able to serve that origin with a trusted HTTPS certificate. An arbitrary binary SHA-256 preimage is insufficient.

2. **A relayable victim session.** Obtain the legitimate RP’s fresh, single-use challenge c and preserve its session state. Both client-data documents must contain that same c, encoded as required by WebAuthn; the attacker cannot vary it as a search parameter for this ceremony. Submit the completed response while c is valid and unused, and satisfy any preceding login requirements.

3. **Access to the victim credential through the phishing request.** The user has a suitable credential; browser, platform and authenticator processing permit its use under Ra. Obtain an allowed credential ID when necessary, or use an available discoverable-credential path.

4. **User participation.** Induce the required presence gesture and user verification. Successful PIN or biometric verification alone does not resolve the hash ambiguity assumed here.

5. **Acceptable substituted client data.** For the exact origin allowlist policy analyzed here, produce client-data bytes whose origin exactly matches an entry in the target RP’s allowlist and whose challenge is the outstanding c. Their digest must equal that of the browser-produced attacker-origin bytes. Arbitrary domains, ports, lookalike origins or suffix matches outside that policy do not qualify. Every other field checked by the RP must remain acceptable. Exact allowlisting is an assumption of this attack model; WebAuthn also permits other policies for determining expected origins.

## Hypothetical attack

First, the attacker finds Ra satisfying H(Ra) = H(Rv), potentially before contacting a victim. Next, the attacker obtains c from the legitimate RP and requests authentication on the phishing site using Ra and c.

Under the credential-scoping assumption, the authenticator selects the victim credential. The browser creates Ca containing the phishing origin and c. The authenticator returns A and a signature over A || H(Ca). Because A contains H(Ra), the victim RP’s expected RP ID hash matches.

Directly relaying Ca fails origin validation. To complete the attack, the attacker substitutes Cv whose origin exactly matches a value accepted by the legitimate RP and whose challenge equals the same outstanding, single-use c, with H(Cv) = H(Ca). The original signature then verifies unchanged. The attacker submits A, the signature, credential identifiers and Cv to the preserved victim session while c remains valid and unused. Success remains conditional on every other RP check passing.

## Domain length and candidate space

DNS limits each label to 63 octets and the complete uncompressed wire-format name to 255 octets, including length bytes and the root label. For ordinary ASCII hostnames this permits at most 253 characters including separating dots, without the final root dot, or 254 with it. IDN limits apply to the encoded ASCII labels. [RFC 9499 §2](https://www.rfc-editor.org/rfc/rfc9499.html#section-2)

These DNS limits should not be confused with a universal browser parsing limit: the URL Standard permits non-strict parsing without DNS-length verification. The attack need not depend on that behavior; the candidate family below stays within valid DNS syntax and length. [WHATWG URL Standard §3.3](https://url.spec.whatwg.org/#idna)

The candidate space must be counted after browser domain normalization to lowercase ASCII. Uppercase and lowercase spellings of the same host do not supply distinct hash candidates in this model; the search must hash the normalized RP ID bytes actually passed to the authenticator. [WHATWG URL processing](https://url.spec.whatwg.org/#idna) and [UTS #46 validity criteria](https://www.unicode.org/reports/tr46/#Validity_Criteria) apply. Consider Ra = L.S, where S is a sufficiently short real domain controlled by the attacker and L is a 63-character label drawn only from lowercase a–z. With S no longer than 189 ASCII characters, every such candidate fits the overall DNS length limit. There are 26^63 ≈ 2^296.13 distinct candidates under this one owned suffix, already more than the 2^256 possible SHA-256 outputs. This calculation already excludes case variants; lowercase normalization does not reduce it further.

Under the ideal-hash model, that family has approximately 2^40.13 expected matches for a fixed victim digest, with overwhelming probability of at least one match. Searching for a match still requires about 2^256 classical evaluations or 2^128 ideal quantum queries. The 296-bit candidate space is not 296-bit attack resistance; it establishes ample room for a valid preimage. If a more restricted family has N candidates, its probability of containing a match is approximately 1 − exp(−N/2^256).

The attacker can hash candidate strings offline without registering each subdomain or requesting a certificate for each trial. After finding a match, the attacker can provision that name under S. An appropriate wildcard certificate for *.S can also cover these single-label names; TLS wildcard matching covers one label. [RFC 9525 §6.3](https://www.rfc-editor.org/rfc/rfc9525.html#section-6.3)

Thus the maximum domain length does not, by itself, prevent a usable RP ID preimage or change the generic exponents. Browser, platform, authenticator and certificate acceptance still need to be established for the chosen name. This candidate-space calculation does not relax the exact accepted origin or fixed single-use challenge requirements for substituted client data.

## Classical and quantum resistance

The following estimates assume a single fixed victim RP ID, ideal generic hash behavior, sufficiently large usable candidate spaces, and short protocol messages. They measure hash evaluations or quantum oracle queries, not elapsed time or total hardware cost. SHA-256 has 256-bit preimage strength and approximately 256-bit second-preimage strength for short inputs; its generic classical collision strength is 128 bits. [NIST hash security strengths](https://csrc.nist.gov/Projects/Hash-Functions)

| Search problem | Classical work | Ideal quantum queries |
| --- | --- | --- |
| Fixed Rv to usable Ra with the same digest | About 2^256 | About 2^128 |
| Fixed Ca to acceptable Cv with the same digest | About 2^256 | About 2^128 |
| Jointly engineered Ca and Cv with fixed c and an exactly accepted Cv origin, if sufficient remaining freedom exists | Birthday scale, about 2^128 | Collision/claw scale, about 2^(256/3) |
| Complete route against a fixed Rv | Dominated by about 2^256 | Dominated by about 2^128 |

Grover search supplies the ideal square-root reduction for a fixed hash target. Actual reversible SHA-256 circuits and fault tolerance add substantial costs. [Amy et al., quantum preimage resource analysis](https://arxiv.org/abs/1603.09383)

The third row is a conditional alternative to fixing Ca first, with c fixed in both documents and the origin in Cv exactly matching an RP-accepted value. Only remaining admissible bytes provide search freedom: for example, browser-producible phishing origins under Ra on one side and additional data accepted by the RP on the other. Neither a new challenge nor an arbitrary legitimate-side origin is a free search parameter. Sufficient remaining input freedom and faithful prediction of browser serialization must be established before applying the collision estimates. Generic quantum collision/claw algorithms explain the theoretical exponent; they do not demonstrate a practical WebAuthn attack. [Brassard, Høyer and Tapp](https://arxiv.org/abs/quant-ph/9705002)

The two barriers do not multiply. In the fixed-Ca model, an illustrative classical sum is 2^256 + 2^256 = 2^257; asymptotically this remains Θ(2^256), conventionally described as 256-bit resistance. Quantum query costs likewise remain Θ(2^128). Engineering both client-data inputs could reduce that stage, but does not remove the fixed-Rv search.

A list of M distinct target RP ID hashes gives a limited advantage if a match against any one target is sufficient. A candidate domain can be compared with the whole list, reducing generic classical search to about 2^256/M evaluations and ideal quantum search to about 2^128/√M queries, assuming efficient target-set lookup. The savings are log2(M) classical bits or half that number in quantum query bits. For 100 targets, the first RP ID match costs about 2^249.36 classically or 2^124.68 quantum queries: savings of only 6.64 and 3.32 bits, respectively. This estimates finding the first match, not matches for every listed RP.

That static RP ID target list provides no corresponding speedup for substituting the client data of a fixed captured assertion. Its digest is bound to a particular fresh, single-use challenge and the substituted origin must exactly match an origin accepted by that RP. The RP ID search result is reusable, but it supplies no reusable client-data substitution across fresh ceremonies. In the fixed-Ca model, client-data second-preimage work therefore remains about 2^256 classically or 2^128 ideal quantum queries and dominates the complete attack. The separately discussed collision alternative still requires sufficient remaining admissible variation for that particular challenge.

The Ra result can be reused against the same RP. Client-data work generally depends on each fresh, single-use challenge and must finish while that challenge remains valid and unused. Single use prevents reuse after consumption; it does not limit the number of offline candidate hashes computed before submission. A newly issued challenge changes both client-data search spaces. Candidate restrictions can make a search harder or leave no usable solution; the estimates are not guarantees of feasibility.

## Mitigations for authenticators with constrained storage

An authenticator receiving the complete RP ID could supplement its stored SHA-256 digest with exact metadata captured at credential creation. These are proposed defenses; suffix-based comparisons require addressing CTAP 2.3 §6.8.7’s prohibition on comparing truncated RP IDs. The proposals retain the standardized assertion format and normal rpIdHash, while adding credential-selection checks under an amended or clarified specification.

### Storage comparison

The following costs are logical bytes per credential measured against a baseline containing only the existing 32-byte rpIdHash and no reusable RP ID text. They are not necessarily incremental costs for discoverable credentials, which may already retain RP ID text for credential management. Let m be the original normalized ASCII RP ID length and n a fixed suffix-buffer capacity. Counts exclude allocator alignment, record headers and integrity-protection overhead. Reuse existing equivalent metadata; the discoverable-credential comparison below gives the incremental view.

| Stored information | Additional bytes | Total including rpIdHash | Benefit and limit |
| --- | --- | --- | --- |
| Hash only | 0 | 32 | Baseline hash-based scoping |
| Original RP ID length | 1 | 33 | Prevents a longer candidate expanding the search space; weaker for long RP IDs |
| Suffix only, capacity n | n | 32 + n | Can enforce a DNS boundary; otherwise variable-length prefixes remain possible |
| Original length and 16-byte suffix | 17 | 49 | Restricts length and retains a short suffix |
| Original length and 24-byte suffix | 25 | 57 | Larger suffix at modest additional cost |
| Original length and 32-byte suffix | 33 | 65 | Recommended starting point when this budget is available |
| Original length and 48-byte suffix | 49 | 81 | Extends protection to longer domain suffixes |
| Original length and full RP ID | m + 1, at most 254 | m + 33, at most 286 | Exact identity comparison removes this RP ID hash-substitution route |

The suffix-only row assumes fixed-width storage with an unambiguous reserved padding value for short RP IDs, such as a zero octet excluded from accepted hostname inputs. Otherwise add a cached-length field. The combined designs store the full original length, not merely the truncated suffix length. One byte suffices for the 0–253 ASCII-byte range considered here.

### Discoverable credentials and existing display storage

For discoverable credentials, RP ID text retained for credential-management display can eliminate the need for a second suffix buffer. CTAP 2.3 §6.8.7 permits RP ID storage and truncation, requiring capacity of at least 32 bytes when RP IDs are stored. Its example algorithm retains short RP IDs completely and, for long ordinary domain IDs in a 32-byte buffer, stores a three-byte UTF-8 ellipsis followed by 29 actual suffix bytes. Scheme-bearing identifiers have different allocation behavior. [CTAP 2.3 §6.8.7](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html)

However, that section expressly forbids comparisons using truncated RP IDs. Reusing their retained suffix for this defense must therefore be described as a proposed specification change, not a currently permitted CTAP shortcut. A formatted display string is also distinct from its real suffix bytes; an ellipsis is not part of the RP ID.

| Existing credential metadata | Proposed defense | Incremental logical storage |
| --- | --- | --- |
| Exact suffix already cached | Reuse its actual RP ID bytes | 0 suffix bytes |
| Exact suffix cached; original length absent | Reuse suffix and enforce original length | Typically 1 byte |
| Exact suffix and original length already retained | Enforce both | Potentially 0 bytes |
| Complete original RP ID already retained | Exact full comparison | Potentially 0 bytes |
| No reusable RP ID text, including some non-discoverable designs | Add length and n-byte suffix | n + 1 bytes, excluding record overhead |

The stored display-string length is not the original RP ID length after truncation. Preserve the original normalized length separately at creation if it is unavailable. With the example 32-byte formatted cache, the existing 29-byte suffix could be reused with only that extra byte. An internal representation could instead retain raw suffix bytes and generate display decoration on enumeration; its external output must retain the required formatting, and the comparison prohibition still requires resolution.

Costs can be amortized per RP where the implementation already shares an RP metadata record across credentials. Do not assume every discoverable credential stores the same representation or that non-discoverable credentials have equivalent cached text. Existing truncated display data cannot reconstruct a lost original length.

### Length and suffix effectiveness

Length-only checking requires the requested RP ID to have the original length m. Over lowercase letters, digits, hyphen and dot, at most 38^m strings are possible. Excluding the original RP ID, the ideal-hash probability of any additional matching candidate is at most min(1, N/2^256), where N is the number of admissible alternatives. For lengths 16, 24, 32 and 40 bytes, the loose all-string bounds on this probability are approximately 2^-172, 2^-130, 2^-88 and 2^-46. Actual attacker-controlled hostname sets are smaller. These are existence estimates over an ideal hash, not per-attempt success rates or guarantees against structural cryptanalysis.

With length and an n-byte suffix enforced, a longer RP ID leaves at most k = m − n variable characters, giving N ≤ 38^k. If m ≤ n, compare the complete RP ID and its length. For a 40-byte RP ID, length alone allows at most about 2^210 strings; adding a 32-byte suffix reduces that bound to about 2^42, yielding an ideal-hash additional-match probability bounded by about 2^-214. Quantum search can accelerate a search over these candidates but cannot supply a missing preimage.

A suffix has a separate domain-control benefit when it includes the registrable domain and its preceding dot. For login.example.com, retaining .example.com forces matching hostnames beneath example.com; retaining only example.com also admits unrelated names such as evil-example.com. Public suffixes can span multiple labels, including private hosting suffixes. For a public suffix of p bytes and a registrant label of l bytes, retaining the preceding boundary requires n ≥ l + p + 2 when the RP ID has subdomains. A 32-byte suffix covers registrant labels up to 27 characters under .com, 25 under .co.uk, and 21 under .github.io. These are length thresholds, not measured deployment coverage. [Public Suffix List](https://publicsuffix.org/learn/)

### Compact encoding and implementation

For canonical ASCII hostnames using a–z, 0–9, hyphen and dot, an exact six-bit symbol encoding retains floor(8B/6) characters in B payload bytes. A 24-byte payload holds 32 characters; a 32-byte payload holds 42. Adding the original-length byte gives 25 or 33 additional bytes respectively. Reserve padding codes and define an unambiguous decoding rule. Count IDNs after conversion to their canonical ASCII representation; define a fallback for inputs outside the supported encoding alphabet.

First reuse suitable RP ID metadata already retained for discoverable-credential management, subject to the specification change discussed above. Preserve the original-length byte if it is not already available. Where no suffix is cached, a 24–32 byte suffix payload is a possible budget; compact encoding increases the retained character count. The authenticator need not embed the PSL for literal suffix and length comparisons. Measure deployment coverage using representative RP IDs and current public-suffix rules.

Capture the metadata at credential creation and integrity-protect it with the credential source. Existing credentials need a safe migration path; an arbitrary later request is not sufficient evidence of the original RP ID. These mitigations affect credential scoping. They do not alter clientDataHash, replace collected-client-data validation, or independently establish CNSA approval.

### Future WebAuthn extension binding DBSC session keys

A possible future client extension would bind Device Bound Session Credentials (DBSC) session establishment to the WebAuthn ceremony. This is a proposal, not a field or integration defined by current WebAuthn or DBSC specifications. DBSC provides session registration and refresh proofs; WebAuthn previously carried a Token Binding identifier in collected client data, a field now reserved in Level 3. [DBSC editor’s draft](https://w3c.github.io/webappsec-dbsc/) and [WebAuthn client data](https://www.w3.org/TR/webauthn-3/#sctn-collectedclientdata)

Before producing the WebAuthn assertion, the browser would create or select the actual key intended for the pending DBSC session and insert its public key, or an unambiguous identifier with defined canonicalization and algorithm, into collected client data. The browser must populate this from its own key-management state; echoing an arbitrary RP-supplied key would not establish the binding.

The RP would validate the ordinary WebAuthn fields and signature, require the DBSC registration key to match the key identified in the signed client data, verify possession of the corresponding private key, and issue a session bound to that same key. A policy requiring this protection must reject absent or mismatched binding data and prevent replacement or fallback from bypassing it. Browser and server changes are necessary; ordinary DBSC deployment does not provide this coupling.

This would prevent an attacker from attaching its own DBSC key after relaying an otherwise unchanged assertion. The remaining hypothetical substitution would have to satisfy:

```text
Ca: challenge c, phishing origin, browser DBSC key KV
Cv: challenge c, accepted legitimate origin, attacker DBSC key KA

SHA-256(Ca) = SHA-256(Cv)
DBSC registration must prove possession of KA.
```

The fixed single-use challenge, accepted origin and DBSC key binding must all pass validation. The attacker can prove possession of its own KA, so the extension adds a constraint on the client-data substitution rather than automatically adding an independent 256-bit barrier. For fixed Ca, it remains a constrained second-preimage problem; any jointly engineered collision alternative must establish sufficient admissible variation with the key binding included.

A previously trusted session key that cannot be silently replaced could impose a further possession barrier. A stronger future variant could protect the browser-selected key binding through an independently stronger signed construction rather than only the existing SHA-256 client-data digest. Neither improvement should be assumed merely from adding a new JSON member.

With the current CTAP clientDataHash interface retained, this proposal needs no additional persistent authenticator credential storage: the authenticator still receives a 32-byte digest. It adds browser session-key state, RP session-to-key records and client-data bytes. For example, a SHA-384 key identifier is 48 bytes, or 64 base64url characters, before JSON framing; this specifies a possible representation, not an independent strengthening of the enclosing SHA-256 binding. Existing DBSC state may be reusable.

Under the paper’s ML-DSA-87 assumption for the WebAuthn credential, DBSC proof signatures and transport must still be assessed separately for quantum resistance. The extension does not by itself establish CNSA compliance.

## Limits of the post quantum claim

**The 128-bit quantum figure applies to this hash-substitution route, not to the complete authentication system.** A sufficiently capable quantum attacker with the credential public key could instead attack RSA or elliptic-curve credential signatures using Shor’s algorithm, bypassing both hash searches. Those signature families are not quantum resistant. [NIST digital signature guidance](https://csrc.nist.gov/News/2023/nist-releases-fips-186-5-and-sp-800-186) [Shor’s algorithm](https://arxiv.org/abs/quant-ph/9508027)

Full post quantum authentication therefore also requires suitable credential signatures and protection of the surrounding transport and trust infrastructure. Browser compromise, overly broad origin acceptance, and signature forgery are separate attack routes with different costs.

The described MITM is a conditional cryptographic construction, not a demonstrated exploit. For the baseline hash-only scoping model, WebAuthn’s RP ID and client-data bindings impose approximately 256-bit classical and 128-bit quantum query resistance to this route. Correct origin validation remains a distinct barrier even if RP ID hash scoping were defeated.
