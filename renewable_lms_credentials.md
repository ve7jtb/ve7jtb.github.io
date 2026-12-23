# Renewable LMS credentials — Executive summary

22 December 2026 · John Bradley · Engineering results for Draft 24

## 1. What the prototype showed

**Keep H5/W4 for the next prototype and take the renewal proposal to standards discussion.** Both credential types averaged less than 400 ms for signing while preparing a replacement key, and both used less than 7,000 bytes of working memory on a Nordic microcontroller. Individual calls exceeded 400 ms.

The main question is now **when the authenticator can safely delete the old key**. A service can receive and store a replacement, but the authenticator needs a trustworthy way to know that happened. Until that problem and rollback-safe storage are resolved, the prototype is not ready for deployment.

## 2. How renewal works

The prototype uses single-level HSS with LMS tree height 5 and LM-OTS width 4 (H5/W4). These standard parameters give a **60-byte public key, a 2,352-byte signature and 32 one-time signing slots per generation**. Each slot can be used only once. If signing is interrupted after reservation, that slot is spent even if the service never receives a signature.

The authenticator builds the first tree before enrollment. It then prepares two leaves of the next tree per reservation during the first 16 reservations, spreading the cost across logins. With 16 slots left, it starts offering the replacement public key in assertions signed by the old key. If a response is lost, it can offer the same replacement again with a fresh signature without spending a replacement slot.

Under Draft 24, the relying party (RP) opts in to rotation without changing algorithms. With 1–16 slots left, the authenticator refuses to spend a slot unless the request permits rotation and the authenticator can include the offer. At zero, the old key cannot sign. **This guard and same-algorithm rotation are proposals**, not assumptions about deployed WebAuthn clients.

## 3. Performance and storage

The post-enrollment trial ran on a **64 MHz Nordic nRF52840**, not an Infineon secure element. The timings include internal signature verification and software framing of CTAP messages for USB HID. They exclude physical USB transfers, user interaction, secure storage writes and operating-system overhead.

| Measurement | Discoverable | Non-discoverable |
|:---|---:|---:|
| Signing with successor preparation, mean | 383.94 ms | 357.05 ms |
| 95th percentile | 415.30 ms | 417.49 ms |
| 99th percentile and maximum | 415.62 ms | 418.92 ms |
| Preparation calls over 400 ms | 64 of 94 | 14 of 94 |
| Rotation retry, mean | 202.96 ms | 221.24 ms |
| Peak observed working RAM | 4,996 bytes | 6,720 bytes |
| Modeled persistent record per credential | 928 bytes | 752 bytes |
| Credential ID | 32 bytes | 544 bytes |
| Response including rotation offer | 2,704 bytes | 3,660 bytes |

The discoverable credential keeps its data on the authenticator. The non-discoverable version moves protected, immutable data into the credential ID returned by the RP. It saves 176 bytes of modeled device storage but leaves only **280 bytes of working RAM** under the test limit. Both profiles keep the mutable signing state on the device.

Restarting an interrupted retirement took **2.26 seconds** for discoverable credentials versus **4.08 ms** for non-discoverable credentials. These were simulated interruptions in RAM, not physical power cuts.

## 4. Reliability checks

- **Host tests:** Two campaigns of 1,000 consecutive generations each recorded 48,018 distinct signing reservations. The prototype released 46,084 verified signatures and intentionally discarded 1,934 reservations. No one-time key reuse was observed.
- **Nordic tests:** All 858 scored operations matched expectations: 560 successful assertions, 40 altered signatures withheld, 222 refusals before reservation with state unchanged, and 36 retirement or recovery steps. The two builds repeated fixed inputs, so these are checks, not independent statistical samples.
- **Local RP replay:** Each replay completed three rotations despite dropping 16 offers and the first response signed by a successor. The trial supplied retirement authorization separately. It did not demonstrate a trusted acknowledgment from a live RP.

## 5. What remains before deployment

**Define safe retirement.** Selecting the new credential or producing a signature does not prove the RP has saved the new key. Draft 25 should specify when trusted confirmation or independent recovery permits deletion of the old key. The proposed WebAuthn change should be reviewed separately by the working group.

**Test secure persistence.** Both modeled records fit the provisional 1,000-byte limit, but the discoverable record leaves just 72 bytes for additional overhead. Measure real allocation and transaction costs on the target secure element. Verify that power loss or rollback cannot restore a spent slot, and test fault resistance before releasing signatures.

**Test interoperability.** Check message sizes and timing with actual USB drivers, browsers and authenticators. The common design also targets holder binding for OpenID4VCI and OpenID4VP. Those profiles still need implementation and testing; the integrated trial focused on WebAuthn.

## 6. Standards and related work

- [RFC 8554: Leighton-Micali Hash-Based Signatures](https://www.rfc-editor.org/rfc/rfc8554)
- [RFC 8778: HSS/LMS in COSE](https://www.rfc-editor.org/rfc/rfc8778)
- [WebAuthn algorithm upgrade discussion (W3C pull request 2523)](https://github.com/w3c/webauthn/pull/2523) — background for the separate same-algorithm rotation proposal.
