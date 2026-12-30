# verify-java — Offline INTYGA receipt verification for Java

[![Release gated by INTYGA](https://www.intyga.com/badges/release-gated-by-intyga.svg)](https://www.intyga.com/use-cases/package-publishing)

Independently confirm that a human cryptographically approved **exactly** the action you are about to run — in your own process, with no INTYGA secret and no network call. You recompute the canonical payload from your own parameters, check it byte-matches what was signed, and verify the human's **ES256** or **WebAuthn** signature.

Java 17 or newer. One declared runtime dependency — `jackson-databind`, for JSON, since Java has no stdlib JSON — which brings `jackson-core` and `jackson-annotations` transitively, so three jars in total. All cryptography is the JDK's own: SHA-256 and P-256 ECDSA, no crypto library. Its canonicalization is held byte-identical to the TypeScript, Python, Go and Rust verifiers by the shared cross-language test vectors in `packages/mcp-schemas/vectors/`.

## Install

```xml
<dependency>
  <groupId>com.intyga</groupId>
  <artifactId>intyga-verify</artifactId>
  <version>2.6.1</version>
</dependency>
```

`com.intyga:intyga-sdk` (the [Java client](https://github.com/intyga-dev/sdk-java)) already depends on this package, so a service that requests approvals can verify them without adding a second dependency.

## Verify an approval receipt

The approver keys, the WebAuthn origin and the RP ID below can all come from one file, the
**trust anchor**. An administrator exports it in the INTYGA console: open **Governance → Approval Rules**, expand
**Export trust anchor for independent verification** and select **Download**
([direct link](https://app.intyga.com/approvals?open=trust-anchor)). Review it and ship it with your
deployment; never take these values from a receipt.

```java
import com.intyga.verify.*;
import java.util.List;
import java.util.Map;

// `expected` is what you are ABOUT to execute. target is YOUR OWN identifier (Target Isolation),
// nonce is the challenge YOU issued, and approvers is the key set YOU trust — all required, and
// none of them ever read from the receipt.
VerifyResult res = Verify.verifyApprovalReceipt(
    receipt,
    new Expected(
        "prod-db-cluster-01",
        nonce,
        "wipe_production",
        Map.of("database", "prod-db-1"),
        ApproverTrustAnchor.ofPublicKeys(List.of(approverSpkiB64)))
        .withTenantId(System.getenv("INTYGA_TENANT_ID")),
    // REQUIRED for passkey receipts (the normal flow): the approval console's exact origin and RP
    // ID, from the trust-anchor file exported in the console (its `webauthn` block).
    VerifyOptions.builder()
        .expectedOrigin(System.getenv("INTYGA_WEBAUTHN_ORIGIN"))
        .expectedRpId(System.getenv("INTYGA_WEBAUTHN_RP_ID"))
        .build());
if (!res.ok()) {
  throw new IllegalStateException("refusing to proceed: " + res.reason());
}
```

**Build the expected `params` from what you are about to run, never from `receipt.params()`.** The
`params`, `target` and `actionType` on the receipt are an unsigned echo for display (DIV §4.4.1): anyone
who holds the receipt can edit them, and the verifier ignores them. Passing them back as the expectation
only compares the receipt with itself, and says nothing about what your code will execute.

A receipt arrives from the client as raw JSON; `ApprovalReceipt.parse(...)` accepts either a `String` or the `JsonNode` that `com.intyga.sdk.ApprovalResult.receipt()` returns.

**Quorum trust.** Key-only trust is accepted only for a one-approval requirement without
`requesterCannotApprove`. Multi-approver quorums and separation of duties require a DID/identity
anchor and otherwise fail closed (DIV §5 step 3b). Several credentials for one DID count as one
approver. Delegations require identity trust regardless of quorum size.

**Requirement floor (DIV §5 step 3d).** The signed `requirement` is the signers' own statement: its
signature stops a third party from altering it, not the approvers it constrains from writing a weaker
one. One approver who is also the requester can sign a 1-of-1 payload alone. **Without a floor this
verifier proves only the quorum the signers stated.** When you know the rule, pass
`expected.withRequirement(new RequirementFloor(3, true, false))` (or the seven-argument `Expected`
constructor; `AgentAuthorityExpected` takes it as a fourth argument). Null keeps the previous
behaviour, and the existing constructors are unchanged.
A signed requirement weaker on any field — fewer approvals, no four-eyes or no hardware key where the
floor demands one — is refused before any signature is counted, with a reason starting "signed
requirement is weaker than the relying party's policy"; an equal or stricter one passes. A malformed
floor (quorum below 1) is refused rather than ignored. The same field exists on the delegation
expectation (pass the ordinary rule) and the agent-authority expectation (your sealing policy).
The floor's `excludedSignerDids` is a typed list: null means no exclusion floor, and an empty list
demands that the signed field be present. Unlike the TypeScript and Python floors, which are plain
objects and refuse an explicit JSON `null` as malformed, a Java caller passes no JSON here. Receipts
are different: an explicit `null` issuer or exclusion set inside a receipt is refused, never read as
absent. A floor kept as JSON policy goes through `RequirementFloor.fromJson(node)`, which throws
`IllegalArgumentException` with the same malformed-floor text for a non-integer quorum, a flag that
is not a boolean, or an exclusion set that is not a string array, instead of coercing it.

**Enrolled approver devices (DIV §4.3.2).** A signed `requirement.requireEnrolledDevice: true` means
only an approver device key counts: an ES256 witness that verifies under a key you list in
`expected.withEnrolledDeviceKeys(keys)` (base64 SPKI or COSE, from your own enrollment records, for
example a console trust-anchor export's `enrolledDeviceKeys`). Every listed key must also be a trusted
key for its signer in `expected.approvers()`; the list narrows, it never adds trust. A WebAuthn witness
never counts toward it. Without the list such a receipt is refused, and a null or empty entry is
refused as malformed. The field is absent or exactly `true`: `false`, `null` or any other value is
refused, as is the field on an offline intent, delegation or agent authority, or beside
`requireHardwareKey` / `allowedAaguids`. `RequirementFloor.withRequireEnrolledDevice(true)` (or the
five-argument constructor) refuses a signed requirement that does not demand one. In
`ApprovalRequirement` the component is a `Boolean`: null when absent, `TRUE` when signed; the builders
emit it only when `TRUE`.

One byte of drift — a swapped target, an appended region — and verification fails, because the signature was over the exact bytes you just recomputed.

**Refusals that are the design, not a bug.** A receipt whose signed `requirement.signerClass` is absent, or is anything other than `human`, is refused (DIV §4.3.2): `human` is the only class defined today, and a verifier that treated an unrecognized one as human-approved would be the failure mode the registry exists to prevent. A deployed verifier refusing a class it predates is the intended migration path for the future delegated-agent work. A signed `requiredApprovals` below 1 is refused for the same fail-closed reason — "at least 0" is satisfied by counting nothing.

## WebAuthn (passkey) receipts

A passkey assertion harvested at *any* relying party would otherwise verify, so WebAuthn receipts require you to pin the expected origin and RP ID:

```java
VerifyOptions opts = VerifyOptions.builder()
    .expectedOrigin("https://app.example.com")
    .expectedRpId("app.example.com")
    .build();
```

`requireUserVerification` defaults to true (demands the User-Verified flag); set it to `false` to accept mere user presence (`verifyPlatformReceipt` ignores it: DIV §5c.3 requires user verification unconditionally). Policy `AUTO_APPROVED` receipts carry no human signature and fail closed unless you opt in with `allowAutoApproved(true)`.

## Hybrid ES256+ML-DSA-65 witnesses (ADR 032)

A witness with `sigAlg` `ES256+ML-DSA-65` (DIV §4.4.2a) is verified as a dual signature — ECDSA P-256 and pure ML-DSA-65 (FIPS 204, empty context) over one tagged message, both required — or refused; it is never retried as plain ES256, and a trusted dual key never verifies a plain ES256 witness. A signed `requirePostQuantum: true` counts only such witnesses. DEWP leaves with that `sigAlg`, `ML-DSA-65` anchors and the anchor policy's `requiredAlgorithms` are supported too.

ML-DSA-65 comes from the JDK on Java 24 or newer. On Java 17 or 21, add BouncyCastle yourself if you need it (`org.bouncycastle:bcprov-jdk18on`, 1.79 or newer); it is found on the classpath and used without being registered as a global provider. With neither, this library refuses dual witnesses and ML-DSA-65 anchors as unsupported, and reports dual DEWP leaves as `not_checked` — it never skips or counts them. `MlDsa.supported()` tells you which case you are in.

## Offline approvals and delegations

`Verify.verifyDelegation(...)` checks a DIV §5a.5 delegation — a statement, signed in advance by the ordinary quorum, naming local operators who may approve one pre-declared action while the gateway is unreachable. It is a separate method because a delegation authorizes nothing on its own: `verifyApprovalReceipt` refuses that payload type outright, with no opt-in. Pass the resulting `VerifiedDelegation` as `VerifyOptions.delegation(...)` together with `allowOffline(true)` when verifying the offline approval the delegated operators signed. The 60-minute offline window and 72-hour delegation window are enforced here, not merely at mint, and neither may be dated in the future.

`verifyDelegation` requires a **DID-mode** trust anchor (`ApproverTrustAnchor.ofDids` / `ofDidsMultiKey`) and refuses a public-keys anchor at seal verification, whatever the quorum size: the sealing quorum names people, and a key set cannot associate identities (DIV §4.4.6). Every port refuses this identically.

## DEWP conformance

This port implements the TypeScript verifier's in-memory DEWP surface: the Core primitives,
single-proof and evidence-bundle JSON readers, the §7.1 verification properties and levels,
embedded ES256 verification, gapless committed `tenantSeq` validation, the `0x04` checkpoint
continuity chain, and anchor quorum for ES256, Ed25519, RSA-PSS, and caller-pinned Rekor SET
evidence. Byte parity is pinned by the shared vectors in `packages/mcp-schemas/vectors/`.

Additional receipt APIs and remaining limits:

- **NDJSON evidence streaming** (§6.4). The TypeScript reference also does not implement it, so
  no implementation currently claims the complete §9.2 Extended Profile.
- **DIV §4.4.4 verification-code derivation.** The short display code is a human-factors aid that MUST NOT be treated as authentication, so this port carries `verificationCode` as an unvalidated field (TypeScript and Python assert those vectors).
- **DIV §5b Agent Authority** is verified separately with `Verify.verifyAgentAuthority`; the
  ordinary approval verifier continues to refuse it because a scope grant approves no action.
- **DIV §5c Platform Hash-Only Intent** is verified separately with
  `Verify.verifyPlatformReceipt`, including mandatory WebAuthn origin/RP binding.
- **A single stored WebAuthn assertion** is verified on its own with
  `Verify.verifyWebAuthnWitness(WebAuthnWitness, WebAuthnWitnessExpectation)`: the expected
  origin(s) and RP ID are mandatory, the credential key (DER SPKI or COSE_Key) must come from your
  own record of the credential, and the same assertion check the receipt path runs applies (DER
  signature only).
- **The document-signing payload** (`canonicalDocumentPayload`). This port carries no document canonicalization and does not assert the `documentPayloads` vector section — as `verify-go`, `verify-rust` and `sdk-python` also deliberately do not: the section's own note marks it TS-only (document signing is a gateway-side ceremony, not part of the relying-party offline surface). Approval and ledger canonicalization are unaffected — it is document *signing* that is out of scope here.

One further precision about the portable-number rule (DEWP §4.3.1). This port refuses a non-portable number rather than best-effort serializing it, like `verify-go` — with a single exception it is not able to see: Jackson normalizes an integer-form `-0` to `0` while parsing, so the sign is gone before the check runs and that one value is serialized as `0`. The float form `-0.0` is refused correctly. No conformant producer emits either (JavaScript's `JSON.stringify(-0)` is already `"0"`, and the reference producer refuses at ingestion), so this is reachable only from a hand-authored or foreign document. The spec permits both responses, so the behaviour is conformant either way; it is stated here because "refuses" would otherwise be very slightly overclaiming.

Use `Dewp.verifyBundle` for one proof and `Dewp.verifyEvidenceBundle` for a multi-entry audit export.
Anchors sign the root, timestamp, issuer, algorithm, sequence range and checkpoint chain hash;
anchors missing the position fields are refused. Evidence bundles compare those fields against
their checkpoint and recompute its chain hash. For direct `Ledger.verifyAnchorQuorum` calls,
pass an `ExpectedCheckpoint` containing every checkpoint field you know.

`AnchorPolicy.maxAnchorLagSeconds` defaults to 86400 seconds. Rekor's authenticated
`integratedTime` and the TSA's `genTime` must fall between 300 seconds before the checkpoint's
claimed time and that lag limit after it. `witnessTimes` on quorum results, proof-bundle results
and evidence-bundle roots reports the earliest authenticated time per issuer, including evidence
rejected for excessive lag. SELF anchors supply no independent witness time. To restrict who
submitted a Rekor entry, configure `rekorSubmitterKeys` with the producer's PEM or base64 SPKI
public keys; without those pins the log proves inclusion and time, not producer identity.

A supplied root is labelled `rootSource: "caller-supplied"`; the verifier cannot determine whether
the caller obtained it independently. Both bundle APIs require caller-supplied roots for a
trustworthy verdict; quorum keys likewise come from the
caller's policy, never the bundle. Bundle-carried anchors cannot establish divergence; use the
checkpoint-keyed caller anchor map for that. RFC 3161 anchors count when caller-owned
`Rfc3161.Trust` is supplied by issuer. The optional adapter invokes an installed OpenSSL 3 binary
without network access, pins the CA and signer certificate digest, and requires an explicit
`crl` (with offline CRL) or `unchecked` revocation choice. A caller-selected evaluation time is
supported; the default rounds now up by at most one second for fresh fractional timestamps.
Historical verification checks certificate validity at issuance but cannot reconstruct historical
revocation state. WEBHOOK evidence does not count toward
quorum. For a multi-issuer policy, pass `rekorIssuer` with the Rekor public key; an unscoped legacy
key is accepted only when exactly one issuer is trusted, so producer-selected labels cannot turn one
log into multiple quorum witnesses. Authority verification checks the seal but cannot discover
later online revocation.

## Also available in
- TypeScript — [`@intyga/verify`](https://github.com/intyga-dev/verify)
- Python — [`verify-python`](https://github.com/intyga-dev/verify-python)
- Go — [`verify-go`](https://github.com/intyga-dev/verify-go)
- Rust — [`intyga-verify`](https://github.com/intyga-dev/verify-rust)

For a full client that *requests* approvals (not just verifies them), see [`sdk-java`](https://github.com/intyga-dev/sdk-java).

## License

Apache-2.0.


### Audit event signatures

The `trust.intyga.audit.v1` profile carries WebAuthn assertion data in the committed
`canonical.metadata.webauthn.authenticatorData` and `clientDataJSON` fields. Both single-proof and
bulk-evidence verification check these assertions when given caller-owned signer trust. This is a
signature over the exact `signedPayload`, not approval quorum, action authorization, hardware
attestation, current credential status or proof that the deploy executed. Verify the full DIV receipt
against the expected operation and approval policy for those authorization checks.

The per-event signature result distinguishes `verified`, `invalid`, `not_checked` (missing trust,
missing material or unsupported algorithm) and `not_applicable` (unsigned/system or AUTO_APPROVED).
A reason accompanies each status. `trusted: true` requires a valid signature under a caller-supplied
key mapped to that signer DID. WebAuthn requires caller-selected origin and RP ID, user presence and
user verification, and refuses cross-origin assertions. Supply COSE keys for WebAuthn and SPKI keys
for ES256. Multiple keys per DID support deliberate key rotation; the evidence's key is never added
to the caller's trusted set.

Without a signature policy, legacy ES256 checks still use the embedded key and report `trusted: false`;
WebAuthn reports `not_checked`. Diagnostic ledger validity does not imply signature validity. The
strict signature option requires **every selected entry** to have a verified, caller-trusted signature;
unsigned, redacted, incomplete and invalid entries fail that option. Anchor quorum is a separate policy.

Pass `new AuditSignatures.Policy(trustedSigners, expectedOrigin, expectedRpId)` and the
`requireSignatures` boolean in the full `Dewp.BundleOptions` / `Dewp.EvidenceOptions` constructors.

### Execution evidence (DEWP 1.1 §4.7)

`Dewp.verifyEvidenceBundle` additionally reports `execution`: a §4.7.3 check per Evidence Record and
a §4.7.4 Execution Status per approval nonce — Approval Records included, so an approval with no
dispatch and no evidence reads `not_reported` rather than being passed over. Evidence-source trust is
a separate `ExecutionEvidence.Policy` (source → base64 SPKI P-256 keys, bare or as
`ExecutionEvidence.SourceKey` with `notBefore`/`notAfter`, or a parsed `{key, notBefore?, notAfter?}`
map), never the approver policy: an approver key never verifies a statement and a source key never
verifies an approval (§4.7.5). A key with a validity interval establishes trust only at the record's
**anchored time** — the earliest external witness time (Rekor `integratedTime`, TSA `genTime`) among
the anchors that counted toward quorum for the checkpoint the record's own inclusion proof names, and
only while its seq lies within the range those anchors were held to — and never at the statement's
own `observedAt`/`sampledAt` or at another checkpoint's time; with no counting anchor it establishes
nothing, and the check's reason says so. A bundle listing one root twice with differing fields is
refused. A map entry with any other member (a misspelt `notafter`), or a bound that is present but
not a string, verifies a signature but establishes no trust; an entry with no usable key is dropped.
The §4.6.1 signature report (`signatures.checks`) is held to the same anchored time, so it agrees
with the statement check. Both bundle verifiers compute that time themselves;
`ExecutionEvidence.Options.anchoredTime` is the hook for a direct `evaluate` call, and
`AuditSignatures.verify(c, p, evidence, anchoredTimeMs)` the one for a single leaf.

The statement carries `sampledAt` (when the measurement was taken; the evidence window is evaluated
on it) and the source's gapless per-log `sequence` (an integer from 1; `418.0`, `"418"` and `0` are
malformed). A statement binds to any Dispatch Record whose `payloadSha256` matches — the lowest-seq
one governs — so an early record carrying another hash cannot unbind it; Dispatch Records for one
nonce that disagree are reported as a `dispatchConflict`. The effective deadline is the record's
`evidenceDeadline` cut to `EvidenceOptions.maxEvidenceWindowSeconds` (default 86 400 s;
`windowCapped` says when the cut applied) and `evidenceSkewSeconds` defaults to 30 s before
dispatch; a negative value for either falls back to its default. A trusted, bound `contradicted`
sampled after the deadline stays `stale` but is reported as a `lateContradiction` rather than folded
into `unconfirmed`, and a trusted, bound `confirmed` sampled after it is a `lateConfirmation`: the
effect was seen, but it never counts as confirmed; a bound, in-window or late `contradicted` whose signature verified under a provisioned
key that established no trust (no anchored time, outside its interval, or a malformed entry) is
reported as an `untrustedContradiction` — it cannot decide the status, and it is never silent. An
embedded-key contradiction with no policy is neither. `sources` carries per-source continuity
(first, last, gaps as inclusive ranges, divergent counter values) over the statements whose signature
verified, which exposes a statement withheld from inside the exported range.
`requireExecutionConfirmed` fails on any nonce that is not `confirmed`, on a dispatch conflict, a
late contradiction, an untrusted contradiction, a gap or a divergence, and on a bundle that reports
no nonce. A late confirmation neither satisfies it nor fails it. It also rejects any `COMMITMENT_ONLY` entry in the covered bundle, because undisclosed
content could hide a contradiction. Without the strict option, inclusion-only verification remains
valid and reports the redaction. A single proof (`Dewp.verifyBundle`) can evaluate steps 1–4 only and reports `unbound`; its
anchored time comes from the proof's own quorum and is given to its signature check as well.
`confirmed` reports what a caller-trusted source observed, never physical truth (§4.7.6).
