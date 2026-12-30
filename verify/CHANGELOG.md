# Changelog

All notable changes to `com.intyga:intyga-verify` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [SemVer](https://semver.org/).

## [2.6.1]

- README: build the expected `params` from what you are about to run, never from `receipt.params()`, which is an
  unsigned echo (DIV §4.4.1). A new test pins that editing the echo cannot carry a swapped action. No
  change to verification.
- README: where the console exports the trust-anchor file, with a direct link.

## [2.6.0]

- DEWP 1.3.0 **late confirmation** (§4.7.4, specification edition 1.6.0): a trusted, bound `confirmed`
  statement sampled after the effective deadline is now reported as `lateConfirmation()`
  (per nonce) and `lateConfirmed()` (the nonces). The statement's own
  check is still `stale` and the nonce's status is unchanged: the finding never confirms, never
  extends the window and never permits another execution. Under the policy that requires confirmation
  it does not satisfy the policy, and it does not fail a nonce an in-window statement confirmed.
- **Source-breaking** only for code that constructs or deconstructs the result records
  `ExecutionEvidence.NonceStatus` and `ExecutionEvidence.Verification`: each gains one component.
  Reading them through their accessors is unaffected.
- Pinned by five new `executionEvidence` cases and the `lateConfirmed` finding in
  `verifier-parity-vectors.json`. Every existing case keeps its status, checks and acceptance result.

## [2.5.1]

- Depends on `com.fasterxml.jackson.core:jackson-databind` 2.23.1 (was 2.23.0). No change to this
  verifier's own code or behaviour.

## [2.5.0]

- ADR 032 hybrid post-quantum witnesses (DIV 1.4.0 §4.4.2a, DEWP 1.2.0; specification edition 1.5.0). The `sigAlg` `ES256+ML-DSA-65` is recognised
  and verified as a dual signature or refused, never retried as ES256: `M = "INTYGA-DUAL-SIG-V1:ES256+ML-DSA-65" ‖ 0x00 ‖ UTF-8(payload)`,
  a 2065-byte key (P-256 SPKI ‖ ML-DSA-65 SPKI, both prefixes and the point checked) and a 3373-byte
  signature (P1363 r ‖ s ‖ ML-DSA-65), both halves required. New public `DualSignature` and `MlDsa`.
- ML-DSA-65 comes from the JDK on 24+ (JEP 497) or, on 17/21, from BouncyCastle `bcprov-jdk18on`
  (1.79+) when the application puts it on the classpath — loaded reflectively, never registered
  globally, never a transitive dependency. With neither, every dual witness is refused with "ES256+ML-DSA-65
  is unsupported: …", a dual DEWP leaf is `not_checked` with that reason, and ML-DSA-65 anchors and a
  `ML-DSA-65` `requiredAlgorithms` entry refuse: never skipped, never counted.
- `ApprovalRequirement` gains `Boolean requirePostQuantum` (strict true-only binding, like
  `requireEnrolledDevice`; existing constructors unchanged). Builders sign it only as `true`, only on
  ordinary intents and never with a hardware requirement; verifiers refuse it elsewhere (DIV §5 step
  3f, after 3e, before the 3d floor) and, under it, count only `ES256+ML-DSA-65` witnesses.
  `RequirementFloor` gains `requirePostQuantum` (also read by `fromJson`).
- Key identity: a trusted dual key never verifies a plain ES256 witness (the SPKI parser now refuses
  trailing bytes, which JDK 17's EC `KeyFactory` accepted, and checks the point is on the curve);
  quorum and §4.4.6 aliasing treat a dual key and its P-256 component as one key
  (`Verify.signingKeyAliasIdentity`); enrolled-device matching is exact.
- DEWP: dual leaves verify from `signedPayload` (embedded or caller-trusted key); anchor `algorithm`
  `ML-DSA-65` (pure, empty context, raw 32-byte digest, exact 1974-byte SPKI, 3309-byte signature);
  `AnchorPolicy.requiredAlgorithms` (only counted SELF anchors satisfy an entry; malformed and unknown
  entries refuse; the quorum shortfall reason wins).
- Pinned by the shared `postQuantum` section of `verifier-parity-vectors.json` and the two new
  `canonical-vectors.json` intents.
- Compatibility: verifiers before 2.5.0 refuse dual witnesses and report dual DEWP leaves as
  `not_checked`, which fails `requireSignatures`. Upgrade before relying on receipts or bundles that
  carry them. The published runtime dependencies are unchanged: BouncyCastle appears only as a
  `provided`, optional dependency in a build profile and is never resolved transitively.

## [2.4.1]

- Depends on `com.fasterxml.jackson.core:jackson-databind` 2.23.0 (was 2.22.4). No change to this
  verifier's own code or behaviour.

## [2.4.0]

- Malformed witnesses are a refusal, never an exception or a dropped element (audit A-04, 6 Nov
  2026): a `null` element, an empty object, or a missing, empty or non-string `signature` in
  `signatures` returns a refusal ("receipt carries a malformed witness…"; `delegation …` /
  `authority …`) from all four verifiers before any witness is counted. `witnessesOf` used to drop
  such elements silently.
- Pinned by the new shared `tenant-binding-vectors.json` cases (subsecond authority interval and
  containment, malformed and empty-signature witness beside a valid one).

## [2.3.0]

- DIV §4.3.2 "Enrolled approver devices" (targets DIV 1.3.0). `ApprovalRequirement` gains a
  `Boolean requireEnrolledDevice` component (null when absent; existing constructors unchanged) and
  `requiresEnrolledDevice()`. The intent builder signs it only when `TRUE`, as `true`; the offline,
  delegation and agent-authority builders throw "requireEnrolledDevice is defined only for ordinary
  approval intents (DIV §4.3.2)", and every builder throws "requireEnrolledDevice cannot be combined
  with requireHardwareKey or allowedAaguids (DIV §4.3.2)". Jackson binds the field strictly: absent
  stays null, only the literal `true` is `TRUE`, and `false`, `null` or any other value is refused as
  malformed by the verifiers (no boolean coercion).
- `verifyApprovalReceipt` checks the field after the signer class and before the requirement floor
  (malformed, offline intent, hardware combination), then, under a signed `true` and before counting,
  requires `Expected.enrolledDeviceKeys()` (new component; `withEnrolledDeviceKeys(...)`; the
  nine-argument constructor is kept). A witness then counts only if it is ES256 and the TRUSTED key
  it verified under is one of those keys, compared by key identity so SPKI and COSE spellings match.
  `verifyDelegation` and `verifyAgentAuthority` refuse any `requireEnrolledDevice`. New public reason
  constants `Verify.ENROLLED_DEVICE_*_REASON`.
- `RequirementFloor` gains `requireEnrolledDevice` (the three- and four-argument constructors are
  kept; `withRequireEnrolledDevice`): a signed requirement without it is refused as weaker ("it does
  not require an enrolled approver device (DIV §5 step 3d)"). New `RequirementFloor.fromJson`, which
  refuses a wrongly typed floor with the verifier's malformed-floor text.
- Pinned by the `enrolledDevice` section of `verifier-parity-vectors.json` and the new
  `intentPayloads` vector of `canonical-vectors.json`, on JDK 17 and 21.

## [2.2.0]

- An explicit `null` `requester.credentialIssuerDid` in a receipt, or `null` signed
  `requirement.excludedSignerDids`, is refused as malformed with the reference's reasons instead of
  being bound as Java `null` (DIV §4.3.2): Jackson now binds it as `""` / `[""]`. No record component
  changes type. The canonical builders now throw `NonPortableValueException` for a malformed issuer
  DID ("credentialIssuerDid must be a valid DID") or exclusion entry ("excludedSignerDids must be a
  DID array"), as the other ports do. Pinned by `null-credential-issuer-refused-not-dropped` and
  `null-signed-excluded-signer-dids-refused-not-dropped`.
- A WebAuthn assertion signature must be ASN.1 DER, as in every other port; the raw r‖s encoding is
  refused (bare-key ES256 witnesses still accept both). Pinned by `webauthn-raw-signature-refused`.
- An empty, non-JSON or untypable `canonicalPayload` is refused as "unsupported DIV payload version
  (unparseable)" by every verifier, as in TS (was "canonicalPayload is not valid JSON" / "missing
  canonicalPayload"). Pinned by `unparseable-payload-refused`.
- A DID-mode resolver that throws while resolving an EXCLUDED identity's keys now refuses the
  verification instead of contributing no keys; returning no keys is unchanged.
- Requirement floors accept repeated `excludedSignerDids` and refuse malformed DIDs as malformed.
- `requireExecutionConfirmed` now fails closed on any covered `COMMITMENT_ONLY` entry; ordinary
  inclusion verification remains compatible and reports the redaction.
- Refusal reasons and check order now match the TypeScript reference exactly, pinned by exact
  `reason` assertions on the shared parity vectors. Identity extensions are checked after the
  quorum minimum and before the signer class: a malformed `credentialIssuerDid`, then a malformed
  `excludedSignerDids` ("must be an array of valid DIDs", every entry checked before repetition),
  then a repeated DID ("must not contain duplicates").
- A key aliased to an excluded identity is no longer refused through a separate taint set: the
  excluded identities' keys are counted first, so the alias is reported with the shared-key reason
  ("… already counted for excluded identity <did> …", DIV §4.4.6). Verdicts are unchanged.
- Trust-anchor candidate refusals, tenant-binding refusals, the agent-authority and platform
  verifiers, delegation use-time checks (tenant, then expiry, target, action, params, quorum) and the
  approval path (`agent context was expected …`, dedicated agent-authority and platform-intent type
  refusals, the requester check after expiry) use the reference's texts and order. A delegation
  whose `delegatedTo` lists an empty or null entry is refused as malformed; an empty list reports
  the distinct-operator count. Window lengths print like JavaScript's `toFixed(1)` in every locale.
- Refusal texts that name a caller-facing option, field or function use the Java API names
  (`VerifyOptions.builder().allowExpired(true)`, `expected.target()`, `Verify.verifyDelegation`,
  `ApproverTrustAnchor.ofDids / ofDidsMultiKey`, …), recorded in the `java` map of
  `api-name-hints.json`; the rest of each text is the reference's. The parity harness rewrites the
  vectors' TypeScript names through that map before comparing.
- An empty expected nonce refuses with "expected.nonce() is required — it must be the challenge YOU
  issued (DIV §5 step 10)" immediately before the nonce comparison, on the approval and platform
  paths alike.
- A malformed requirement floor reports one text, and the floor checks run in the reference's order
  (exclusions first: "it omits a required signer exclusion").
- The parity harness runs the new `delegation` section, maps `expected.tenantId`, and supports a
  DID-mode anchor with no resolver.
- New `Verify.verifyWebAuthnWitness(WebAuthnWitness, WebAuthnWitnessExpectation)` verifies one
  stored WebAuthn assertion on its own, as the reference's `verifyWebAuthnWitness`: expectations,
  then each field ("WebAuthn witness missing <field>"), then the assertion check the receipt path
  runs, now one shared implementation. It returns a `VerifyResult` and never throws. That shared
  check now reads base64 as the reference does and reports key and clientDataJSON parse failures as
  "WebAuthn verification failed: …"; COSE refusals carry the reference's texts. Pinned by the new
  `webauthnWitness` parity section and golden-vector tests.

## [2.1.0]

- **DEWP 1.1 §4.7 execution evidence** (`ExecutionEvidence`). `Dewp.EvidenceOptions` and
  `BundleOptions` gain evidence options and results gain `execution`; previous record constructors
  remain as delegating overloads. `AuditSignatures.verify(c, p, evidence)` keeps evidence-source trust
  separate from approver trust. The approval verifier refuses the statement type. JDK 17 and 21.
  As published after the pre-publication review (October 2026): the statement has nine members —
  `sampledAt` (never later than `observedAt`; the window is evaluated on it) and a per-source gapless
  integer `sequence` (`418.0`, `"418"`, `0` are malformed) — and `Statement`/`canonicalStatement` take
  both. Evidence-source keys may be `ExecutionEvidence.SourceKey` entries (or `{key, notBefore?,
  notAfter?}` maps) with a validity interval that is held to the record's **anchored time** — the
  earliest external witness time among the anchors that counted toward quorum for the checkpoint the
  record's OWN inclusion proof names, and only while its seq lies within the range those anchors were
  held to (the caller's trusted checkpoint record where it states one, else the bundle's first
  checkpoint for that root) — never another checkpoint's time and never the statement's own clock;
  both bundle verifiers compute it and `ExecutionEvidence.Options.anchoredTime` is the hook. A bundle
  that lists one root twice with differing fields is refused (identical duplicates are tolerated). A
  map key entry with any member other than `key`/`notBefore`/`notAfter`, or with a bound that is
  present but not a string, verifies a signature but establishes no trust, and an entry with no
  usable string key is dropped. `AuditSignatures.verify(c, p, evidence, anchoredTimeMs)` holds the
  §4.6.1 report to the same anchored time (the three-argument form passes none), and both bundle
  verifiers run it after the anchor quorum, so `signatures.checks` and `execution.checks` agree on a
  bounded key. A statement binds to any Dispatch Record whose hash matches (the lowest-seq one
  governs), records for one nonce that disagree are a `dispatchConflict`, the effective deadline is
  the dispatch's cut to `EvidenceOptions.maxEvidenceWindowSeconds` (default 86 400 s,
  `windowCapped`), the default skew is 30 s (a negative skew or window falls back to the default), a
  trusted bound `contradicted` sampled late is a `lateContradiction`, a bound in-window or late
  `contradicted` whose signature verified under a provisioned key that established no trust is an
  `untrustedContradiction` (never under the embedded key alone), every Approval Record's nonce is
  reported, and `sources` carries per-source continuity (first, last, gaps, divergent). `Check` gains
  `source` and `sequence`; `requireExecutionConfirmed` also fails on a dispatch conflict, a late
  contradiction, an untrusted contradiction, a gap or a divergence. Pinned by the regenerated
  `executionEvidence` vectors.
- Keep bound, late contradictions signed by caller-provisioned keys as untrusted-contradiction
  findings when key trust is not established. Requiring confirmed execution rejects them even
  alongside a trusted confirmation; execution status and trust are unchanged.

## [2.0.0]

- Bind delegation verification to the independently expected requester; a workload cannot reuse
  another workload's otherwise valid delegation.

- **Breaking: tenant-bound DIV v2 receipts.** All five payload kinds bind an independently
  supplied, nonempty tenant identifier. A tenant expectation refuses v1; omitting it permits
  historical v1 verification only. Upgrade before the gateway begins issuing v2 receipts.
- Reconstruct v2 signing bytes without a JSON parse/serialize round trip. Shared vectors pin
  fractional parameters, requester mismatches, legacy-kind refusal and tenant-bound authority chains.
- Count quorum by distinct public-key value as well as identity, including equivalent supported
  key encodings. Delegated-agent receipt digests use UTF-16 witness ordering in every port.
- Verify delegated-agent receipts through the dedicated authority-chain path, including tenant
  continuity, receipt digest links, scope and expiry.

## [1.2.0]

- No code change. The matched set moves together (`pnpm test:versions`); this release carries the
  DIV §5a offline-approval layer in every SDK (`docs/OFFLINE-APPROVAL-SDK.md`).

## [1.1.0]

- No code change. The matched set moves together (`pnpm test:versions`); this release carries the
  new `@intyga/sdk` CLI options and the `require-approval` Action update.

## [1.0.0]

- Packaging: add Central developer/SCM metadata and a `release` profile producing source and Javadoc
  jars; include the license and changelog in the runtime jar. Signing and publishing remain in the
  separate release enforcer.

- Verify profile-carried WebAuthn audit signatures with caller-trusted signer keys, origin and RP ID.
  Report explicit per-event signature status and key trust; add strict signature acceptance for
  single and bulk evidence. Audit signature checks do not replace full approval-receipt verification.

- **DIV/DEWP 1.0 pre-release correction (2026-09-27 review L15-L18, L20, I7, I8):** signed timestamps
  use one strict RFC 3339 grammar (`OffsetDateTime.parse` accepted a missing seconds field and
  lowercase separators; offsets beyond ±18:00 are now accepted like the other ports). RFC 3161
  `genTime` parses with the STRICT resolver (`uuuuMMddHHmmss`), so 30 February is refused rather than
  read as 28 February. `Canonical.stableStringify` refuses an unpaired surrogate instead of escaping
  it (DIV §4.1). A WebAuthn `topOrigin` differing from `origin` is refused. `verifyPlatformReceipt`
  ignores `requireUserVerification(false)`. A key mapped to two DIDs counts once toward a quorum.
  RSA-PSS anchors require a 32-byte salt and a 2048-bit modulus (the salt used to be recovered from
  the signature). Divergence evidence is held to the quorum's seq-range and witness-time rules; a
  Rekor entry establishes divergence only with submitter keys pinned. Pinned in all five languages by the `verifierInputHardening` parity vectors; no canonical bytes change for valid input.
- **DIV 1.0 pre-release correction (H1):** add `RequirementFloor` and a `requirement` component to
  `Expected` (`withRequirement(...)`, seven-argument constructor) and `AgentAuthorityExpected`
  (four-argument constructor), applied by `verifyApprovalReceipt`, `verifyDelegation` and
  `verifyAgentAuthority`. The existing constructors are unchanged. The signed `requirement` is
  authored by the signers, so one approver (possibly the requester) could self-compose a 1-of-1
  receipt for a 3-of-3 four-eyes action and it verified. A weaker signed requirement is now refused
  before any signature is counted when the caller supplies its own rule (DIV §5 step 3d), on approval,
  offline, delegation and agent-authority verification; the reason starts "signed requirement is
  weaker than the relying party's policy". Omitting the floor keeps the previous behaviour, which
  proves only the quorum the signers stated. No signed byte changes; shared parity vectors pin it in
  all five languages.
- **DEWP evidence verification (1.0 pre-release correction, Sep 2026):** an entry with a canonical
  preimage reads `tenantSeq` only from it (null ⇒ no counter) and fails when its redaction counter
  disagrees; a tenant-bound entry fails when the bundle declares no tenant; a preimage under an
  unknown profile fails; repeated leaves/seqs and inconsistent leaf counts fail; a checkpoint with no
  `chainHash`/`anchoredAt` is never anchored. New trailing record components
  `EvidenceOptions.trustedCheckpoints` and `BundleOptions.trustedCheckpoint`
  (`Ledger.TrustedCheckpoint`, previous constructors kept) take caller-held roots-file records; a
  single proof counts a Rekor/TSA anchor only against one. `Ledger.isWellFormedAnchor` requires a
  registered algorithm. Pinned by the shared `dewpEvidenceHardening` vectors.
- **DIV 1.0 pre-release correction (PK-11):** under a signed `requireHardwareKey`, a WEBAUTHN witness
  whose signed authenticatorData carries the Backup Eligible or Backup State flag no longer counts
  toward the quorum (DIV §4.4.5 rule 6) — a relying party now catches an issuer that let a synced
  passkey sign a hardware-pinned action. No signed byte changes; shared parity vectors pin it in all
  five languages.
- **Breaking (DEWP 1.0 pre-release correction):** the anchored preimage is now
  `[dailyRoot, timestamp, issuer, algorithm, seqStart, seqEnd, chainHash]`; anchors lacking the
  position fields never verify. External witness times (Rekor `integratedTime`, TSA `genTime`) must
  fall within `maxAnchorLagSeconds` (default 86400) after — or 300 s before — the checkpoint's claimed
  time; anchors must match the checkpoint's seq range, chain hash and `anchoredAt`; evidence-bundle
  chain hashes are recomputed; verdicts expose per-issuer witness times; an optional pinned Rekor
  submitter key is enforced. A supplied root is reported as `rootSource: "caller-supplied"` (was
  `"independent"`).
- A non-empty `allowedAaguids` is refused exactly like `requireHardwareKey`: bare-key witnesses do not
  count and offline proofs are rejected (DIV §4.3.2/§5a.3).

- Add opt-in RFC 3161 TimeStampToken verification through OpenSSL 3, with caller-pinned TSA
  certificate/CA trust, explicit offline CRL or unchecked revocation, and quorum/bundle integration.
- Scope Rekor log-key trust to one issuer for multi-issuer policies; legacy unscoped keys remain
  accepted only when the policy trusts exactly one issuer.

- Enforce DIV §5 identity trust for multi-approver quorums; preserve DIV §4.4.2 ES256
  compatibility for absent/null/unknown witness labels, while refusing AUTO_APPROVED witnesses.
- Validate DEWP protocol, version and declared hash/serialization/Merkle algorithms before
  accepting proof or evidence bundles. Legacy numeric revisions 1/2 remain supported without
  a protocol declaration. Shared cross-language fixtures cover these contracts.

- **Wire format: DIV v1 agent intents now sign `action`, `agent`, `session`, `nbf`, and `exp` instead of ordinary `expiresAt`; `div-agent-authority` requires `parentReceiptHash` (null for a root).** Older §5b seals lacking that key cannot verify under this pre-release profile and must be re-sealed. All canonical producers, five verifier ports and vectors must move together; the ordinary HUMAN/SERVICE intent keeps `expiresAt`.

- **Wire format: the DIV Intent Payload gained a REQUIRED `evidence` field, and it must be `null`.**
  `div-intent-verification` and `div-offline-intent` now carry `"evidence":null` in the signed bytes
  (DIV §4.3.4); `div-delegation`, `div-agent-authority` and `div-platform-intent` deliberately do
  not. `null` is signed and load-bearing, exactly as `requester.attestation`'s null is: it is the
  payload's explicit statement that the authorization was not conditioned on any external fact.
  Verification refuses a payload whose `evidence` key is absent, and refuses any non-`null` value
  rather than treating it as unconditioned — the same fail-closed-on-unknown rule as the
  `signerClass` registry, and checked before Local Payload Reconstruction so an unsupported payload
  shape does not surface as a parameter mismatch. Absent and `null` are distinguished explicitly;
  collapsing them would make the check a no-op. All golden vectors were regenerated.

- Align cross-language receipt and audit verification: platform receipts, agent-authority seals,
  self-certifying DID trust, single/multi-event bundles, embedded ES256 signatures, tenant sequence
  checks, checkpoint continuity, anchor quorum and Rekor. Shared executable fixtures cover valid
  artifacts and refusals; no wire format changes.
- Refuse unknown witness signature algorithms. Require identity-bound trust when the signed
  `requesterCannotApprove` rule is set; key-only trust cannot enforce requester identity.
- **`verifyRootsChain` range-checks the FIRST entry.** The non-integer and self-inverted seq-range
  checks were gated on having a predecessor, so the first entry was never range-checked — and a
  single-entry `roots.jsonl` (a new tenant, or the first day after a truncation) is exactly where
  the first entry is the only one. Such a file verified clean here while Go and Rust refused it.
  Only the overlap check is relational now. New `single-entry-inverted-seq-range` and
  `single-entry-non-integer-seq-range` parity vectors pin it in all five ports.
- Report a partially chained roots file as `roots file mixes chained and unchained entries` with
  `verifiedCount` 0, decided before the loop — it used to fall into the loop and credit the entries
  preceding the splice, under a reason string no other port used.

- Recheck a verified delegation's expiry when it is used, under the approval call's `asOf`, clock
  skew and explicit `allowExpired` forensic override.
- **Refuse a forward-dated offline proof or delegation (DIV §5a.3 rule 3, §5a.6 step 1).** The
  window caps bounded a proof's WIDTH but never its POSITION, so a quorum-signed proof dated years
  ahead with a compliant 60-minute (or 72-hour) window verified today and kept verifying until that
  date. The check is unconditional — the audit/`allowExpired` override re-examines a proof that was
  valid and has lapsed, and does not reach one dated in the future.
- **Refuse a signed `requirement.requiredApprovals` below 1 (DIV §4.3.2).** §5 step 7's "at least
  `requiredApprovals`" is satisfied vacuously by 0, so the minimum is now enforced explicitly
  instead of by an undocumented floor.
- **Range-check ECDSA `r` and `s` before handing a signature to the platform provider.** On JDK
  15-18 before 17.0.3 (CVE-2022-21449) an all-zero signature verifies under any key, which in this
  library is a total verification bypass. `verify-go` and `verify-rust` reject zero scalars inside
  their crypto libraries; Java delegated the whole check to the JDK, and this port targets release
  17.
- **Fail closed on a missing `expected.Target`, `expected.Nonce` or `expected.Approvers`.**
  `verifyApprovalReceipt` coerced an absent target and nonce to `""` and dereferenced a null trust
  anchor; all three now return the refusal the TypeScript reference does (DIV Target Isolation, §5
  step 10, Invariant 3). `verifyDelegation` gained the same anchor guard, which it previously
  null-checked in one place and dereferenced in another.
- **Return a refusal instead of throwing on malformed attacker-supplied JSON.** A null entry inside
  `signatures`, a null inside `allowedAaguids`/`delegatedTo`, and a null `bounds`/proof step in
  `Ledger.verifyMerkleProof` each raised a `NullPointerException` out of a method documented to
  return a result. Canonicalization is unchanged: a null set element sorts as the text `null`,
  exactly as the TypeScript reference's default comparator does.
- **Canonicalize `BigDecimal` params** — the type a mapper configured with
  `USE_BIG_DECIMAL_FOR_FLOATS` produces — accepting it only when the shortest form of the
  corresponding double reads back as the same number, so Java can never emit digits another port
  would not.


Initial public release.

- Offline DIV receipt verification: canonical payload recomputation (RFC 8785 JCS), ES256 and
  WebAuthn signature checking, distinct-identity quorum counting, four-eyes, expiry with clock skew,
  and the fail-closed `signerClass` rule.
- Offline approvals (DIV §5a) behind an explicit opt-in, with the 60-minute window enforced at
  verification; `verifyDelegation` for §5a.5 delegations, with the 72-hour window and the refusal to
  let a delegation authorize anything by itself.
- DEWP Core Profile ledger verification: domain-separated hashing, duplicate-last Merkle trees,
  position-bounded inclusion proofs (§11.1), the `trust.intyga.audit.v1` preimage, and single-anchor
  ES256 signatures over the raw 32-byte digest.
- Canonicalization is pinned by the shared golden vectors in `packages/mcp-schemas/vectors/`, so
  Java is a sixth mirror of the canonical payload builder and moves with the other five.
- Doubles are formatted as the shortest round-tripping decimal rather than via `Double.toString`,
  which emits extra digits before JDK 19 — a receipt verified on Java 17 and one verified on Java 21
  must recompute identical bytes.
- Cryptography is the JDK's own (SHA-256, P-256 ECDSA); the only declared runtime dependency is
  `jackson-databind` (which brings `jackson-core` and `jackson-annotations` transitively), because
  Java has no standard-library JSON.
