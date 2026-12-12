package com.intyga.verify;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.interfaces.ECPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.time.format.DateTimeFormatter;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.Map;
import java.util.LinkedHashMap;
import java.util.Locale;

/**
 * Offline verification of DIV approval receipts: recompute the canonical payload from the caller's
 * OWN parameters, confirm it byte-matches what was signed, and verify the human's ES256 or WebAuthn
 * signature against a key the caller resolved — no Intyga secret, no network.
 */
public final class Verify {

  private static final DateTimeFormatter AGENT_TIME = DateTimeFormatter
      .ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

  private static boolean agentDigest(Object value) {
    return value instanceof String s && s.matches("sha256:[0-9a-f]{64}");
  }

  private static boolean agentMoney(Object value) {
    if (!(value instanceof Map<?, ?> m)) return false;
    return m.get("amount") instanceof String amount
        && amount.matches("(?:0|[1-9][0-9]{0,29})(?:\\.[0-9]{1,9})?")
        && m.get("currency") instanceof String currency && currency.matches("[A-Z]{3}");
  }

  private static String validateAgentContext(Map<String, Object> context, String exp, String sigAlg) {
    if (!(context.get("action") instanceof Map<?, ?> action)
        || !("reversible".equals(action.get("reversibility")) || "irreversible".equals(action.get("reversibility"))))
      return "invalid agent action reversibility";
    if (!(context.get("agent") instanceof Map<?, ?> agent)
        || !(agent.get("label") instanceof String label) || label.isEmpty() || label.length() > 200
        || !agentDigest(agent.get("configDigest"))) return "invalid agent identity or configuration digest";
    if (!(context.get("session") instanceof Map<?, ?> session)) return "invalid agent session identity or sequence";
    if (!Normalizer.isNormalized(label, Normalizer.Form.NFC)
        || !(session.get("id") instanceof String id) || !Normalizer.isNormalized(id, Normalizer.Form.NFC))
      return "agent labels and session identifiers must be NFC";
    if (!agent.containsKey("delegatedBy") || (agent.get("delegatedBy") != null && !agentDigest(agent.get("delegatedBy"))))
      return "invalid parent authority digest";
    if (!agentDigest(session.get("id")) || !(session.get("seq") instanceof String seq)
        || !seq.matches("[1-9][0-9]{0,17}")) return "invalid agent session identity or sequence";
    Object prev = session.get("prev");
    if (!session.containsKey("prev") || ("1".equals(seq)) != (prev == null) || (prev != null && !agentDigest(prev)))
      return "invalid agent session predecessor";
    Object amount = action.get("amount"), aggregate = session.get("aggregate");
    if (!action.containsKey("amount") || !session.containsKey("aggregate")) return "invalid agent monetary amount";
    if ((amount != null && !agentMoney(amount)) || (aggregate != null && !agentMoney(aggregate)))
      return "invalid agent monetary amount";
    if ((amount == null) != (aggregate == null)
        || (amount instanceof Map<?, ?> a && aggregate instanceof Map<?, ?> b
            && !Objects.equals(a.get("currency"), b.get("currency"))))
      return "agent monetary amount and aggregate disagree";
    try {
      if (!(context.get("nbf") instanceof String nbf)
          || !nbf.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z")
          || !exp.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z"))
        return "agent intent must use canonical UTC times within five minutes";
      Instant from = Instant.parse(nbf), to = Instant.parse(exp);
      if (!AGENT_TIME.format(from).equals(nbf) || !AGENT_TIME.format(to).equals(exp)
          || !to.isAfter(from) || Duration.between(from, to).toMillis() > 300_000)
        return "agent intent must use canonical UTC times within five minutes";
    } catch (RuntimeException e) { return "agent intent must use canonical UTC times within five minutes"; }
    if ("irreversible".equals(action.get("reversibility")) && "AUTO_APPROVED".equals(sigAlg))
      return "irreversible agent action requires a human signature";
    return null;
  }

  private static String tenantProblem(Integer version, String signedTenant, String expectedTenant) {
    // Texts and order of the reference's checkTenantBinding.
    if (version != null && version == Div.VERSION)
      return expectedTenant == null ? null : "legacy DIV v1 payload cannot be verified with an expected tenantId";
    if (version == null || version != Div.TENANT_VERSION)
      return "unsupported DIV payload version (" + (version == null || version == 0 ? "unparseable" : version) + ")";
    if (isEmpty(expectedTenant)) return "expected.tenantId() is required for tenant-bound DIV v2 payloads";
    if (isEmpty(signedTenant)) return "tenant-bound DIV v2 payload is missing a non-empty tenantId";
    if (!signedTenant.equals(expectedTenant)) return "receipt was signed for a different tenant";
    return null;
  }

  /** Byte-identical DIV §5c canonical platform intent. */
  public static String canonicalPlatformIntentPayload(
      String payloadHash, String rpId, String subjectExternalId,
      String signedAt, String expiresAt, String nonce) {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("v", Div.VERSION); m.put("type", Div.PLATFORM_INTENT_TYPE); m.put("hashAlg", "SHA-256");
    m.put("payloadHash", payloadHash); m.put("rpId", rpId);
    m.put("subject", Map.of("externalId", subjectExternalId));
    m.put("signedAt", signedAt); m.put("expiresAt", expiresAt); m.put("nonce", nonce);
    return Canonical.stableStringify(m);
  }

  public static String canonicalPlatformIntentPayloadWithTenant(
      String payloadHash, String rpId, String subjectExternalId, String signedAt,
      String expiresAt, String nonce, String tenantId) {
    return Canonical.withTenant(canonicalPlatformIntentPayload(payloadHash, rpId,
        subjectExternalId, signedAt, expiresAt, nonce), tenantId);
  }

  /** Byte-identical DIV §5b canonical authority statement. Set-valued fields are sorted. */
  public static String canonicalAgentAuthorityPayload(
      String target, List<String> actionPatterns, String display, String agentDid,
      RequesterIdentity requester, ApprovalRequirement requirement,
      String nonce, String sealedAt, String expiresAt) {
    return canonicalAgentAuthorityPayload(target, actionPatterns, display, agentDid, requester,
        requirement, nonce, sealedAt, expiresAt, null);
  }

  public static String canonicalAgentAuthorityPayloadWithTenant(
      String target, List<String> actionPatterns, String display, String agentDid,
      RequesterIdentity requester, ApprovalRequirement requirement,
      String nonce, String sealedAt, String expiresAt, String parentReceiptHash,
      String tenantId) {
    return Canonical.withTenant(canonicalAgentAuthorityPayload(target, actionPatterns, display,
        agentDid, requester, requirement, nonce, sealedAt, expiresAt, parentReceiptHash), tenantId);
  }

  public static String canonicalAgentAuthorityPayload(
      String target, List<String> actionPatterns, String display, String agentDid,
      RequesterIdentity requester, ApprovalRequirement requirement,
      String nonce, String sealedAt, String expiresAt, String parentReceiptHash) {
    Canonical.requireValidIdentityExtensions(requester, requirement);
    // DIV §4.3.2: this payload kind never carries requireEnrolledDevice or requirePostQuantum
    // (throws when either is TRUE).
    Canonical.enrolledDeviceField(requirement, false);
    Canonical.postQuantumField(requirement, false);
    List<String> patterns = new ArrayList<>(actionPatterns); Collections.sort(patterns);
    List<String> aaguids = new ArrayList<>(requirement.allowedAaguids()); Collections.sort(aaguids);
    Map<String, Object> req = new LinkedHashMap<>();
    req.put("requiredApprovals", requirement.requiredApprovals());
    req.put("requireHardwareKey", requirement.requireHardwareKey());
    req.put("allowedAaguids", aaguids); req.put("requesterCannotApprove", requirement.requesterCannotApprove());
    req.put("signerClass", requirement.signerClass());
    if (requirement.excludedSignerDids() != null) {
      List<String> excluded = new ArrayList<>(new LinkedHashSet<>(requirement.excludedSignerDids()));
      Collections.sort(excluded); req.put("excludedSignerDids", excluded);
    }
    Map<String, Object> requesterMap = new LinkedHashMap<>(); requesterMap.put("did", requester.did());
    RequesterAttestation a = requester.attestation();
    requesterMap.put("attestation", a == null ? null : Map.of("method", a.method(), "issuer", a.issuer(), "subject", a.subject()));
    if (requester.credentialIssuerDid() != null) requesterMap.put("credentialIssuerDid", requester.credentialIssuerDid());
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("v", Div.VERSION); m.put("type", Div.AGENT_AUTHORITY_TYPE); m.put("target", target);
    m.put("actionPatterns", patterns); m.put("display", display); m.put("agent", Map.of("did", agentDid));
    m.put("parentReceiptHash", parentReceiptHash);
    m.put("requester", requesterMap); m.put("requirement", req); m.put("nonce", nonce);
    m.put("sealedAt", sealedAt); m.put("expiresAt", expiresAt);
    return Canonical.stableStringify(m);
  }

  /** Verify a DIV §5c hash-only receipt. Every accepted witness is WebAuthn-bound to the RP. */
  public static PlatformVerification verifyPlatformReceipt(
      PlatformReceipt receipt, PlatformExpected expected, VerifyOptions opts) {
    try {
      return verifyPlatformReceiptChecked(receipt, expected, opts == null ? VerifyOptions.defaults() : opts);
    } catch (RuntimeException e) {
      return PlatformVerification.refuse("malformed receipt or verification input");
    }
  }

  /** TS reads an empty, non-JSON or wrongly typed payload as version 0 (checkTenantBinding). */
  private static final String UNPARSEABLE_PAYLOAD_REASON = "unsupported DIV payload version (unparseable)";

  private static PlatformVerification verifyPlatformReceiptChecked(
      PlatformReceipt receipt, PlatformExpected expected, VerifyOptions opts) {
    com.fasterxml.jackson.databind.JsonNode p;
    try { p = Records.JSON.readTree(receipt.canonicalPayload()); }
    catch (Exception e) { return PlatformVerification.refuse(UNPARSEABLE_PAYLOAD_REASON); }
    String tenantProblem = tenantProblem(p.path("v").isInt() ? p.path("v").asInt() : null,
        p.path("tenantId").isTextual() ? p.path("tenantId").asText() : null,
        expected == null ? null : expected.tenantId());
    if (tenantProblem != null) return PlatformVerification.refuse(tenantProblem);
    String type = p.path("type").asText("");
    if (!Div.PLATFORM_INTENT_TYPE.equals(type)) {
      return PlatformVerification.refuse(Div.INTENT_TYPE.equals(type) || Div.OFFLINE_INTENT_TYPE.equals(type)
          ? "this is an ordinary approval receipt — verify it with Verify.verifyApprovalReceipt"
          : "payload is not a div-platform-intent");
    }
    // The reference's order: the nonce binding, then the caller's own trust inputs.
    if (expected == null || isEmpty(expected.nonce()))
      return PlatformVerification.refuse("expected.nonce() is required — it must be the challenge YOU issued (DIV §5 step 10)");
    if (!p.path("nonce").asText("").equals(expected.nonce())) return PlatformVerification.refuse("receipt is for a different challenge");
    if (expected.approvers() == null) return PlatformVerification.refuse(
        "expected.approvers() is required — the subject's key MUST come from your own trust policy, never from the receipt (DIV Invariant 3)");
    if (expected.payloadHash() == null || !expected.payloadHash().matches("[0-9a-f]{64}"))
      return PlatformVerification.refuse("expected.payloadHash() must be the 64-character lowercase hex SHA-256 you recomputed yourself");
    if (isEmpty(expected.rpId())) return PlatformVerification.refuse(
        "expected.rpId() is required — it must be YOUR registered RP ID, asserted independently of the receipt");
    if (opts.expectedRpId() != null && !opts.expectedRpId().equals(expected.rpId()))
      return PlatformVerification.refuse("VerifyOptions.expectedRpId() conflicts with expected.rpId() — pass the RP ID once");
    String signedAt = p.path("signedAt").asText(""); String expiresAt = p.path("expiresAt").asText("");
    String subject = p.path("subject").path("externalId").asText("");
    if (isEmpty(signedAt)) return PlatformVerification.refuse("receipt missing signedAt");
    if (isEmpty(expiresAt)) return PlatformVerification.refuse("receipt missing expiresAt");
    if (isEmpty(subject)) return PlatformVerification.refuse("receipt missing subject.externalId");
    if (expected.subjectExternalId() != null && !expected.subjectExternalId().equals(subject))
      return PlatformVerification.refuse("receipt was signed by a different subject");
    String canonical;
    try {
      canonical = Canonical.withTenant(canonicalPlatformIntentPayload(expected.payloadHash(), expected.rpId(), subject, signedAt, expiresAt, expected.nonce()), expected.tenantId());
    } catch (Canonical.NonPortableValueException e) {
      return PlatformVerification.refuse("platform payload is not canonicalizable: " + e.getMessage());
    }
    if (!canonical.equals(receipt.canonicalPayload())) return PlatformVerification.refuse("payloadHash/rpId do not match what was signed");
    Instant signed; Instant expiry;
    try { signed = SignedTime.parse(signedAt).toInstant(); } catch (Exception e) { return PlatformVerification.refuse("signedAt is not a valid RFC3339 timestamp"); }
    try { expiry = SignedTime.parse(expiresAt).toInstant(); } catch (Exception e) { return PlatformVerification.refuse("expiresAt is not a valid RFC3339 timestamp"); }
    if (expiry.isBefore(signed)) return PlatformVerification.refuse("receipt expires before it was signed");
    Instant now = opts.asOf() == null ? Instant.now() : opts.asOf();
    long skew = opts.clockSkewSeconds() == null ? Div.DEFAULT_CLOCK_SKEW_SECONDS : opts.clockSkewSeconds();
    if (signed.isAfter(now.plusSeconds(skew))) return PlatformVerification.refuse("receipt is signed in the future (DIV §5c.3)");
    if (!opts.allowExpired() && now.isAfter(expiry.plusSeconds(skew))) return PlatformVerification.refuse("proof has expired (pass VerifyOptions.builder().allowExpired(true) for audit re-verification)");
    if ("AUTO_APPROVED".equals(receipt.sigAlg())) return PlatformVerification.refuse("a platform receipt cannot be auto-approved — there is no signature to verify");
    ApprovalReceipt ar = new ApprovalReceipt(receipt.canonicalPayload(), null, null, "", Map.of(), receipt.signatures(),
        receipt.signerDid(), receipt.signerPublicKey(), receipt.signature(), receipt.sigAlg(), receipt.authenticatorData(),
        receipt.clientDataJSON(), null, receipt.verificationCode());
    String malformedWitness = witnessProblem(ar);
    if (malformedWitness != null) return PlatformVerification.refuse(malformedWitness);
    List<ApprovalWitness> ws = witnessesOf(ar);
    if (ws.isEmpty()) return PlatformVerification.refuse("receipt missing signature material");
    if (ws.size() > Div.MAX_WITNESSES) return PlatformVerification.refuse("receipt carries " + ws.size() + " witnesses, above the " + Div.MAX_WITNESSES + " this verifier will process");
    VerifyOptions effective = VerifyOptions.builder().expectedOrigin(opts.expectedOrigin()).expectedRpId(expected.rpId())
        // User verification is UNCONDITIONAL on this plane (DIV §5c.3): the ordinary-receipt waiver
        // requireUserVerification(false) is overridden here, never honoured.
        .requireUserVerification(true)
        .allowCrossOrigin(opts.allowCrossOrigin()).asOf(now).clockSkewSeconds((int) skew).build();
    Set<String> verified = new LinkedHashSet<>(); Map<String, String> countedKeys = new LinkedHashMap<>(); List<String> failures = new ArrayList<>();
    for (ApprovalWitness w : ws) {
      if (!"WEBAUTHN".equals(w.sigAlg())) { failures.add("signer " + w.signerDid() + " used a bare key; platform receipts are WebAuthn-only"); continue; }
      ApproverTrustAnchor.Candidates cs = expected.approvers().candidatesRestricted(w.signerDid(), w.signerPublicKey(), null);
      if (cs.error() != null) { failures.add(cs.error()); continue; }
      boolean ok = false; String last = "signature does not verify against any trusted subject key";
      for (ApproverTrustAnchor.Candidate c : cs.list()) {
        last = verifyWitness(w, c.key(), ar, effective);
        if (last.isEmpty()) {
          String shared = sharedKeyProblem(countedKeys, c.key(), c.identity());
          if (shared == null) { verified.add(c.identity()); ok = true; } else { last = shared; }
          break;
        }
      }
      if (!ok) failures.add(last);
    }
    if (verified.isEmpty()) return PlatformVerification.refuse("no valid subject signature" + foldFailures(failures));
    List<String> signers = new ArrayList<>(verified); Collections.sort(signers);
    return new PlatformVerification(true, null, signers);
  }

  /**
   * Verifies one stored WebAuthn assertion on its own (the reference's {@code verifyWebAuthnWitness}):
   * the expectations first (fail closed without an origin and RP ID), then every witness field, then
   * the same assertion check the receipt path runs — ceremony type, origin, cross-origin frame,
   * challenge = base64url(signedPayload), RP ID hash, UP/UV flags and the DER ECDSA signature over
   * authenticatorData ‖ SHA-256(clientDataJSON) under {@code witness.publicKey()}, which must come
   * from YOUR record of the credential. Never throws: hostile input is a refusal.
   *
   * @return accepted with no signers, or refused with the reason
   */
  public static VerifyResult verifyWebAuthnWitness(WebAuthnWitness witness, WebAuthnWitnessExpectation expectation) {
    String problem;
    try {
      problem = WebAuthnSupport.verifyStandaloneWitness(witness, expectation);
    } catch (RuntimeException e) {
      problem = "WebAuthn verification failed: " + e.getClass().getSimpleName();
    }
    return problem.isEmpty() ? VerifyResult.accept(List.of()) : VerifyResult.refuse(problem);
  }

  /** Verify a quorum-sealed DIV §5b authority. It never verifies as an approval. */
  public static AgentAuthorityVerification verifyAgentAuthority(
      ApprovalReceipt receipt, AgentAuthorityExpected expected, VerifyOptions opts) {
    try {
      return verifyAgentAuthorityChecked(receipt, expected, opts == null ? VerifyOptions.defaults() : opts);
    } catch (RuntimeException e) {
      return AgentAuthorityVerification.refuse("malformed receipt or verification input");
    }
  }

  private static AgentAuthorityVerification verifyAgentAuthorityChecked(
      ApprovalReceipt receipt, AgentAuthorityExpected expected, VerifyOptions opts) {
    com.fasterxml.jackson.databind.JsonNode p;
    try { p = Records.JSON.readTree(receipt.canonicalPayload()); }
    catch (Exception e) { return AgentAuthorityVerification.refuse(UNPARSEABLE_PAYLOAD_REASON); }
    String tenantProblem = tenantProblem(p.path("v").isInt() ? p.path("v").asInt() : null,
        p.path("tenantId").isTextual() ? p.path("tenantId").asText() : null,
        expected == null ? null : expected.tenantId());
    if (tenantProblem != null) return AgentAuthorityVerification.refuse(tenantProblem);
    if (!Div.AGENT_AUTHORITY_TYPE.equals(p.path("type").asText())) return AgentAuthorityVerification.refuse("payload is not a div-agent-authority");
    // The reference's check order and texts (verifyAgentAuthority in @intyga/verify).
    com.fasterxml.jackson.databind.JsonNode parentNode = p.get("parentReceiptHash");
    String parentReceiptHash = null;
    if (parentNode == null || !parentNode.isNull()) {
      if (parentNode == null || !parentNode.isTextual() || !parentNode.asText().matches("sha256:[0-9a-f]{64}"))
        return AgentAuthorityVerification.refuse("authority is missing a valid parent receipt commitment");
      parentReceiptHash = parentNode.asText();
    }
    List<String> patterns = new ArrayList<>();
    if (!p.path("actionPatterns").isArray()) return AgentAuthorityVerification.refuse("authority is missing a valid actionPatterns set");
    for (com.fasterxml.jackson.databind.JsonNode n : p.path("actionPatterns")) { if (!n.isTextual() || n.asText().isEmpty()) return AgentAuthorityVerification.refuse("authority is missing a valid actionPatterns set"); patterns.add(n.asText()); }
    if (patterns.isEmpty()) return AgentAuthorityVerification.refuse("authority is missing a valid actionPatterns set");
    String sealedAt = p.path("sealedAt").isTextual() ? p.path("sealedAt").asText() : "";
    String expiresAt = p.path("expiresAt").isTextual() ? p.path("expiresAt").asText() : "";
    String nonce = p.path("nonce").asText("");
    if (sealedAt.isEmpty()) return AgentAuthorityVerification.refuse("authority is missing sealedAt");
    if (expiresAt.isEmpty()) return AgentAuthorityVerification.refuse("authority is missing expiresAt");
    Instant sealed; Instant expiry;
    try { sealed = SignedTime.parse(sealedAt).toInstant(); } catch (Exception e) { return AgentAuthorityVerification.refuse("sealedAt is not a valid RFC3339 timestamp"); }
    try { expiry = SignedTime.parse(expiresAt).toInstant(); } catch (Exception e) { return AgentAuthorityVerification.refuse("expiresAt is not a valid RFC3339 timestamp"); }
    if (expiry.isBefore(sealed)) return AgentAuthorityVerification.refuse("authority expires before it was sealed");
    Instant now = opts.asOf() == null ? Instant.now() : opts.asOf(); long skew = opts.clockSkewSeconds() == null ? Div.DEFAULT_CLOCK_SKEW_SECONDS : opts.clockSkewSeconds();
    if (sealed.isAfter(now.plusSeconds(skew))) return AgentAuthorityVerification.refuse("authority is sealed in the future (DIV §5b.2)");
    if (receipt.requester() == null) return AgentAuthorityVerification.refuse("authority missing requester");
    ApprovalRequirement requirement;
    try { requirement = p.path("requirement").path("requiredApprovals").isNumber()
        ? Records.JSON.treeToValue(p.path("requirement"), ApprovalRequirement.class) : null; }
    catch (Exception e) { requirement = null; }
    if (requirement == null) return AgentAuthorityVerification.refuse("authority payload is missing the signed approval requirement");
    if (requirement.requiredApprovals() < 1) return AgentAuthorityVerification.refuse(INVALID_QUORUM_REASON);
    String extensionProblem = checkIdentityExtensions(receipt.requester(), requirement);
    if (extensionProblem != null) return AgentAuthorityVerification.refuse(extensionProblem);
    String classProblem = checkSignerClass(requirement); if (classProblem != null) return AgentAuthorityVerification.refuse(classProblem);
    // DIV §5 steps 3e/3f: this payload kind can never carry requireEnrolledDevice or requirePostQuantum.
    String deviceStructure = signedFlagStructureProblem(requirement, false);
    if (deviceStructure != null) return AgentAuthorityVerification.refuse(deviceStructure);
    String floorProblem = expected == null ? null : RequirementFloor.problem(requirement, expected.requirement());
    if (floorProblem != null) return AgentAuthorityVerification.refuse(floorProblem);
    if (expected == null || isEmpty(expected.target()))
      return AgentAuthorityVerification.refuse("expected.target() is required — it must be YOUR target identifier, asserted independently of the authority (DIV Target Isolation)");
    if (isEmpty(expected.agentDid()))
      return AgentAuthorityVerification.refuse("expected.agentDid() is required — name the agent whose authority you are checking");
    if (expected.approvers() == null)
      return AgentAuthorityVerification.refuse("expected.approvers() is required — the sealing approvers MUST come from your own trust policy, never from the artifact (DIV Invariant 3)");
    String rebuilt;
    try {
      rebuilt = Canonical.withTenant(canonicalAgentAuthorityPayload(expected.target(), patterns, receipt.actionDescription(), expected.agentDid(), receipt.requester(), requirement, nonce, sealedAt, expiresAt, parentReceiptHash), expected.tenantId());
    } catch (Canonical.NonPortableValueException e) {
      return AgentAuthorityVerification.refuse("authority payload is not canonicalizable: " + e.getMessage());
    }
    if (!rebuilt.equals(receipt.canonicalPayload())) return AgentAuthorityVerification.refuse("target/agent/actionPatterns do not match what was sealed");
    if (!opts.allowExpired() && now.isAfter(expiry.plusSeconds(skew))) return AgentAuthorityVerification.refuse("authority has expired (pass VerifyOptions.builder().allowExpired(true) for audit re-verification)");
    if ("AUTO_APPROVED".equals(receipt.sigAlg())) return AgentAuthorityVerification.refuse("an agent authority cannot be auto-approved — granting agent scope requires human signatures");
    String malformedWitness = witnessProblem(receipt);
    if (malformedWitness != null) return AgentAuthorityVerification.refuse(malformedWitness.replace("receipt", "authority"));
    List<ApprovalWitness> ws = witnessesOf(receipt); if (ws.isEmpty()) return AgentAuthorityVerification.refuse("authority missing signature material");
    if (ws.size() > Div.MAX_WITNESSES) return AgentAuthorityVerification.refuse("authority carries " + ws.size() + " witnesses, above the " + Div.MAX_WITNESSES + " this verifier will process");
    if (requirement.requiredApprovals() > 1 && expected.approvers().isKeySetMode())
      return AgentAuthorityVerification.refuse("multi-approver quorum requires a DID-mode trust anchor (DIV §5 step 3b)");
    if ((requirement.requesterCannotApprove()
        || (requirement.excludedSignerDids() != null && !requirement.excludedSignerDids().isEmpty()))
        && expected.approvers().isKeySetMode())
      return AgentAuthorityVerification.refuse("requesterCannotApprove requires a DID-mode trust anchor; key-only mode cannot authenticate requester identity");
    Set<String> verified = new LinkedHashSet<>(); Map<String, String> countedKeys = new LinkedHashMap<>(); List<String> failures = new ArrayList<>();
    Set<String> excludedDids = excludedSignerDids(receipt.requester(), requirement);
    String seedProblem = seedExcludedSigningKeys(countedKeys, expected.approvers(), excludedDids);
    if (seedProblem != null) return AgentAuthorityVerification.refuse(seedProblem);
    for (ApprovalWitness w : ws) {
      ApproverTrustAnchor.Candidates cs = expected.approvers().candidatesRestricted(w.signerDid(), w.signerPublicKey(), null);
      if (cs.error() != null) { failures.add(cs.error()); continue; }
      String matched = null; String matchedKey = null; String last = "signature does not verify against any trusted approver key";
      for (ApproverTrustAnchor.Candidate c : cs.list()) { last = verifyWitness(w, c.key(), receipt, opts); if (last.isEmpty()) { matched = c.identity(); matchedKey = c.key(); break; } }
      if (matched == null) { failures.add(last); continue; }
      if (requirement.requiresHardwareCredential() && !"WEBAUTHN".equals(w.sigAlg())) { failures.add("signer " + w.signerDid() + " used a bare key, but the signed policy requires a hardware-backed WebAuthn credential"); continue; }
      if (requirement.requireHardwareKey()) { String synced = WebAuthnSupport.backupFlagsProblem(w); if (synced != null) { failures.add(synced); continue; } }
      if (excludedDids.contains(w.signerDid())) { failures.add("four-eyes: requester " + w.signerDid() + " cannot seal their own request"); continue; }
      String shared = sharedKeyProblem(countedKeys, matchedKey, matched);
      if (shared != null) { failures.add(shared); continue; }
      verified.add(matched);
    }
    if (verified.size() < requirement.requiredApprovals()) return AgentAuthorityVerification.refuse("authority sealing quorum not met: " + verified.size() + " of " + requirement.requiredApprovals() + " required approver signatures verified" + foldFailures(failures));
    List<String> signers = new ArrayList<>(verified); Collections.sort(signers);
    List<String> scope = new ArrayList<>(new LinkedHashSet<>(patterns)); Collections.sort(scope);
    return new AgentAuthorityVerification(true, null, new VerifiedAgentAuthority(expected.agentDid(), expected.target(), scope, nonce, signers, sealedAt, expiresAt, parentReceiptHash, expected.tenantId()));
  }

  /** Commits to an authority receipt and all its witnesses in canonical order. */
  public static String agentReceiptDigest(ApprovalReceipt receipt) {
    if (receipt.signatures() != null && !receipt.signatures().isEmpty()) {
      for (ApprovalWitness witness : receipt.signatures()) {
        if (witness == null || witness.signature() == null) {
          throw new IllegalArgumentException("authority receipt contains an incomplete witness");
        }
      }
    }
    List<Map<String, Object>> witnesses = new ArrayList<>();
    boolean legacyWitness = receipt.signatures() == null || receipt.signatures().isEmpty();
    for (ApprovalWitness w : witnessesOf(receipt)) {
      Map<String, Object> projected = new LinkedHashMap<>();
      projected.put("signerDid", legacyWitness && w.signerDid() == null ? "" : w.signerDid());
      projected.put("signerPublicKey", w.signerPublicKey());
      projected.put("signature", w.signature());
      projected.put("sigAlg", w.sigAlg());
      projected.put("authenticatorData", w.authenticatorData());
      projected.put("clientDataJSON", w.clientDataJSON());
      witnesses.add(projected);
    }
    witnesses.sort((a, b) -> Canonical.stableStringify(a).compareTo(Canonical.stableStringify(b)));
    String content = Canonical.stableStringify(Map.of(
        "canonicalPayload", receipt.canonicalPayload(), "witnesses", witnesses));
    try {
      MessageDigest digest = MessageDigest.getInstance("SHA-256");
      digest.update("intyga-agent-receipt-v1\0".getBytes(StandardCharsets.UTF_8));
      return "sha256:" + java.util.HexFormat.of().formatHex(digest.digest(content.getBytes(StandardCharsets.UTF_8)));
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is unavailable", e);
    }
  }

  /** Verifies a complete root-to-leaf human-sealed authority chain for a delegated agent action. */
  public static VerifyResult verifyAgentDelegationChain(
      List<AgentAuthorityChainLink> chain, AgentDelegatedAction action, VerifyOptions opts) {
    if (chain == null || chain.size() < 2 || action == null || !agentDigest(action.delegatedBy()))
      return VerifyResult.refuse("delegation requires a complete root-to-leaf authority chain");
    VerifiedAgentAuthority parent = null;
    String parentHash = null;
    for (int i = 0; i < chain.size(); i++) {
      AgentAuthorityChainLink link = chain.get(i);
      if (link == null || link.receipt() == null || link.expected() == null)
        return VerifyResult.refuse("authority chain has a missing link");
      AgentAuthorityVerification proof = verifyAgentAuthority(link.receipt(), link.expected(), opts);
      if (!proof.ok() || proof.authority() == null)
        return VerifyResult.refuse("authority link " + (i + 1) + ": " + proof.reason());
      VerifiedAgentAuthority authority = proof.authority();
      if (!Objects.equals(authority.tenantId(), action.tenantId()))
        return VerifyResult.refuse("authority chain and action belong to different tenants");
      if (!Objects.equals(authority.target(), action.target()))
        return VerifyResult.refuse("delegated authority changes target");
      if (!Objects.equals(authority.parentReceiptHash(), parentHash))
        return VerifyResult.refuse("delegated authority has a missing or different parent receipt");
      if (parent != null) {
        if (!Objects.equals(authority.tenantId(), parent.tenantId()))
          return VerifyResult.refuse("authority chain crosses tenant boundaries");
        try {
          Instant childSealed = SignedTime.parse(authority.sealedAt()).toInstant();
          Instant parentSealed = SignedTime.parse(parent.sealedAt()).toInstant();
          Instant childExpires = SignedTime.parse(authority.expiresAt()).toInstant();
          Instant parentExpires = SignedTime.parse(parent.expiresAt()).toInstant();
          if (childSealed.isBefore(parentSealed) || childExpires.isAfter(parentExpires))
            return VerifyResult.refuse("child authority outlives or predates its parent");
        } catch (RuntimeException e) {
          return VerifyResult.refuse("authority chain has an invalid validity window");
        }
        for (String child : authority.actionPatterns()) {
          boolean covered = parent.actionPatterns().stream().anyMatch(scope -> scope.equals("*")
              || child.toLowerCase(Locale.ROOT).contains(scope.toLowerCase(Locale.ROOT)));
          if (!covered) return VerifyResult.refuse("child authority escalates the parent's action scope");
        }
      }
      try {
        parentHash = agentReceiptDigest(link.receipt());
      } catch (RuntimeException e) {
        return VerifyResult.refuse("authority link " + (i + 1) + " cannot be digested");
      }
      parent = authority;
    }
    if (parent == null || !Objects.equals(parentHash, action.delegatedBy())
        || !Objects.equals(parent.agentDid(), action.agentDid()))
      return VerifyResult.refuse("action does not name its delegated agent and leaf authority receipt");
    boolean covered = parent.actionPatterns().stream().anyMatch(pattern -> pattern.equals("*")
        || action.actionType().toLowerCase(Locale.ROOT).contains(pattern.toLowerCase(Locale.ROOT)));
    return covered ? VerifyResult.accept(List.of())
        : VerifyResult.refuse("action falls outside the delegated authority");
  }

  /** One P-256 key maps to one identity even when serialized as COSE for one DID and SPKI for another. */
  static String sharedKeyProblem(Map<String, String> counted, String key, String identity) {
    String fingerprint = keyFingerprint(key);
    String owner = counted.get(fingerprint);
    if (owner != null && !owner.equals(identity)) {
      return "signer " + identity + " verified under a key already counted for " + owner
          + "; two approver identities sharing one key count once (DIV §4.4.6)";
    }
    counted.put(fingerprint, identity);
    return null;
  }

  /**
   * The distinct-key identity of a key string (DIV §4.4.6, ADR 032): the P-256 point for an SPKI, a
   * COSE_Key or a dual key's P-256 component — so encodings of one key, and a dual key and its P-256
   * component (or two dual keys sharing one), compare equal; otherwise the decoded bytes. For
   * duplicate and aliasing checks only, never a trust decision.
   */
  public static String signingKeyAliasIdentity(String key) {
    return keyFingerprint(key);
  }

  /**
   * Exact key identity for the enrolled-device list (DIV §4.3.2, ADR 032). Unlike
   * {@link #signingKeyAliasIdentity} it does NOT alias a dual key with its P-256 component.
   */
  private static String enrolledKeyIdentity(String key) {
    if (DualSignature.isDualPublicKey(key)) {
      return "dual:" + java.util.HexFormat.of().formatHex(MlDsa.sha256(Base64.getDecoder().decode(key)));
    }
    return keyFingerprint(key);
  }

  private static String keyFingerprint(String key) {
    if (key == null) return "";
    // ADR 032: for distinct-key counting a dual key and its P-256 component are the SAME key.
    String dualPoint = DualSignature.p256Identity(key);
    if (dualPoint != null) return dualPoint;
    String fingerprint = key;
    try {
      String std = key.replace('-', '+').replace('_', '/').replace("=", "");
      byte[] decoded = Base64.getDecoder().decode(
          std + "===".substring(0, (4 - std.length() % 4) % 4));
      fingerprint = java.util.HexFormat.of().formatHex(decoded);
      ECPublicKey point = null;
      try {
        point = decoded.length > 0 && decoded[0] == 0x30
            ? Ecdsa.parseSpkiP256(decoded)
            : WebAuthnSupport.parseCoseP256Key(decoded);
      } catch (Ecdsa.Refusal ignored) {
        // Unsupported and malformed keys retain their decoded-byte fingerprint.
      }
      if (point != null) {
        fingerprint = String.format(Locale.ROOT, "p256:%064x:%064x",
            point.getW().getAffineX(), point.getW().getAffineY());
      }
    } catch (IllegalArgumentException e) {
      // not base64: compare the text itself
    }
    return fingerprint;
  }

  /**
   * Seed the counted-key map with every excluded identity's trusted keys (DIV §4.4.6), exactly as
   * the reference's seedExcludedSigningKeys: each key is recorded as already counted for
   * "excluded identity &lt;did&gt;" (a later excluded identity sharing the key overwrites the label),
   * so an eligible alias verifying under it is refused by {@link #sharedKeyProblem} with the shared-key
   * reason. Eligibility is untouched. Key-set anchors carry no identities and seed nothing.
   *
   * @return the refusal reason when the resolver THROWS for an excluded identity, else null
   */
  private static String seedExcludedSigningKeys(Map<String, String> counted, ApproverTrustAnchor anchor,
      Set<String> excludedDids) {
    if (anchor.isKeySetMode()) return null;
    for (String did : excludedDids) {
      List<String> keys;
      try {
        keys = anchor.keysForIdentity(did);
      } catch (RuntimeException e) {
        // Fail closed: a lookup outage must not drop an excluded identity's keys from the alias
        // check. A resolver that returns null or no keys is not a failure.
        return "could not resolve keys for excluded identity " + did
            + "; refusing rather than ignoring its keys (DIV §4.4.6)";
      }
      for (String key : keys) counted.put(keyFingerprint(key), "excluded identity " + did);
    }
    return null;
  }

  /** Just enough of the DIV Intent Payload to gate version/type and read nonce/expiry back. */
  private record CanonicalFields(
      @JsonProperty("v") Integer v,
      String type,
      String nonce,
      String expiresAt,
      String exp,
      com.fasterxml.jackson.databind.JsonNode agent,
      String challengedAt,
      String sealedAt,
      String tenantId,
      List<String> delegatedTo,
      Integer delegatedQuorum,
      ApprovalRequirement requirement) {}

  /**
   * Verifies an {@link ApprovalReceipt} offline. A WEBAUTHN receipt additionally requires
   * {@code opts.expectedOrigin} and {@code opts.expectedRpId}.
   */
  public static VerifyResult verifyApprovalReceipt(
      ApprovalReceipt receipt, Expected expected, VerifyOptions opts) {
    if (isEmpty(receipt.canonicalPayload())) {
      return VerifyResult.refuse(UNPARSEABLE_PAYLOAD_REASON);
    }

    CanonicalFields fields;
    try {
      fields = Records.JSON.readValue(receipt.canonicalPayload(), CanonicalFields.class);
    } catch (Exception e) {
      return VerifyResult.refuse(UNPARSEABLE_PAYLOAD_REASON);
    }
    String tenantIssue = tenantProblem(fields.v(), fields.tenantId(), expected == null ? null : expected.tenantId());
    if (tenantIssue != null) return VerifyResult.refuse(tenantIssue);
    // A DELEGATION authorizes nothing (DIV §5a.5). Refused here unconditionally — there is
    // deliberately NO option that would let one through, because a delegation that could authorize
    // its own action would be exactly the pre-signed bearer capability the design exists to avoid.
    if (Div.DELEGATION_TYPE.equals(fields.type())) {
      return VerifyResult.refuse(
          "this is a delegation, which authorizes no action on its own — verify it with"
              + " Verify.verifyDelegation and pass the result as VerifyOptions.builder().delegation(...), together with an offline"
              + " approval signed by the delegated operators");
    }
    // Same structural rule for an agent authority and a platform hash-only intent: each is refused
    // with its own message (the reference's text) so a holder is pointed at the right verifier.
    if (Div.AGENT_AUTHORITY_TYPE.equals(fields.type())) {
      return VerifyResult.refuse("this is an agent authority, which authorizes no action on its own — verify"
          + " it with Verify.verifyAgentAuthority; execution still requires an approval receipt");
    }
    if (Div.PLATFORM_INTENT_TYPE.equals(fields.type())) {
      return VerifyResult.refuse(
          "this is a platform hash-only intent (DIV §5c) — verify it with Verify.verifyPlatformReceipt");
    }
    // A DEWP execution-evidence statement (DEWP §4.7) is a source's observation AFTER execution, not
    // an approval. Refused with its own reason, like the other non-approval kinds.
    if (ExecutionEvidence.TYPE.equals(fields.type())) {
      return VerifyResult.refuse("this is a DEWP execution-evidence statement, which approves nothing — evaluate it"
          + " with ExecutionEvidence.evaluate over an evidence bundle");
    }
    boolean offline = Div.OFFLINE_INTENT_TYPE.equals(fields.type());
    if (!offline && !Div.INTENT_TYPE.equals(fields.type())) {
      return VerifyResult.refuse("payload is not a div-intent-verification");
    }
    if (offline && !opts.allowOffline()) {
      return VerifyResult.refuse(
          "this is an offline approval; pass VerifyOptions.builder().allowOffline(true) at the specific call site permitted to run under one");
    }
    // A delegation only ever substitutes the approver set for an OFFLINE proof. Accepting it
    // against an ordinary gateway-mediated receipt would silently replace the quorum the gateway
    // enforced.
    if (opts.delegation() != null && !offline) {
      return VerifyResult.refuse("a delegation can only substitute the approver set for an offline approval");
    }
    // Naming the redeemed nonce is the caller's responsibility (DIV §5 steps 10-11), so an omitted
    // one refuses instead of being coerced to "" — coercion would let a payload carrying an empty
    // nonce satisfy a caller that never issued a challenge at all.
    if (isEmpty(expected.nonce())) {
      return VerifyResult.refuse(
          "expected.nonce() is required — it must be the challenge YOU issued (DIV §5 step 10)");
    }
    if (!Objects.equals(nz(fields.nonce()), expected.nonce())) {
      return VerifyResult.refuse("receipt is for a different challenge");
    }

    // NOTE: the AUTO_APPROVED decision deliberately does NOT live here. Accepting it before the
    // canonical payload has been recomputed would attest a receipt on the strength of a matching
    // nonce alone — see the block after the expiry check below.

    if (receipt.requester() == null) {
      return VerifyResult.refuse("receipt missing requester");
    }
    if (opts.delegation() != null && !Objects.equals(receipt.requester().did(), opts.delegation().requesterDid()))
      return VerifyResult.refuse("offline approval was requested by a different principal than the delegation");
    boolean agentIntent = fields.agent() != null;
    if (agentIntent && expected.agentContext() == null)
      return VerifyResult.refuse("agent receipt requires independently asserted PEP context");
    if (!agentIntent && expected.agentContext() != null)
      return VerifyResult.refuse("agent context was expected but is absent from the signed payload");
    String expiresAt = agentIntent ? fields.exp() : fields.expiresAt();
    if (isEmpty(expiresAt)) {
      return VerifyResult.refuse("receipt missing expiration");
    }
    if (agentIntent) {
      String contextProblem = validateAgentContext(expected.agentContext(), expiresAt, receipt.sigAlg());
      if (contextProblem != null) return VerifyResult.refuse("invalid independently asserted agent context: " + contextProblem);
      Object nestedAgent = expected.agentContext().get("agent");
      if (nestedAgent instanceof Map<?, ?> agentMap && agentMap.get("delegatedBy") != null) {
        String requesterDid = expected == null ? null : expected.requesterDid();
        if (opts.agentAuthorityChain().isEmpty() || isEmpty(requesterDid))
          return VerifyResult.refuse("delegated agent receipt requires a trusted root-to-leaf authority chain");
        VerifyResult chain = verifyAgentDelegationChain(
            opts.agentAuthorityChain(), new AgentDelegatedAction(
                expected == null ? null : expected.tenantId(),
                expected == null ? null : expected.target(),
                expected == null ? null : expected.actionType(),
                requesterDid,
                Objects.toString(agentMap.get("delegatedBy"), "")), opts);
        if (!chain.ok()) return chain;
      }
      try {
        Object rawNbf = expected.agentContext().get("nbf");
        if (!(rawNbf instanceof String nbf)) return VerifyResult.refuse("invalid agent nbf");
        Instant from = Instant.parse(nbf), to = Instant.parse(expiresAt);
        Instant now = opts.asOf() == null ? Instant.now() : opts.asOf();
        long skew = opts.clockSkewSeconds() == null ? Div.DEFAULT_CLOCK_SKEW_SECONDS : opts.clockSkewSeconds();
        if (from.isAfter(now.plusSeconds(skew))) return VerifyResult.refuse("agent approval is not valid yet");
      } catch (RuntimeException e) { return VerifyResult.refuse("invalid agent validity window"); }
    }
    // Both fail closed, as verifyDelegation already does for the target: an absent target would be
    // canonicalized as "" and let a receipt minted for another service verify here, and an absent
    // anchor would dereference to nothing instead of reaching the refusal it exists for.
    if (isEmpty(expected.target())) {
      return VerifyResult.refuse(
          "expected.target() is required — it must be YOUR target identifier, asserted independently"
              + " of the receipt (DIV Target Isolation)");
    }
    if (expected.approvers() == null) {
      return VerifyResult.refuse(
          "expected.approvers() is required — the Approver key MUST come from your own trust policy,"
              + " never from the receipt (DIV Invariant 3)");
    }

    // The requirement is part of the SIGNED bytes, so a third party cannot alter it: a forged value
    // changes the string and fails the byte comparison below. It does NOT bind the signers
    // themselves — they authored it — which is why step 3d compares it against
    // expected.requirement().
    if (fields.requirement() == null) {
      return VerifyResult.refuse("receipt payload is missing the signed approval requirement");
    }
    String quorumProblem = checkQuorumMinimum(fields.requirement());
    if (quorumProblem != null) {
      return VerifyResult.refuse(quorumProblem);
    }
    String extensionProblem = checkIdentityExtensions(receipt.requester(), fields.requirement());
    if (extensionProblem != null) return VerifyResult.refuse(extensionProblem);
    String classProblem = checkSignerClass(fields.requirement());
    if (classProblem != null) {
      return VerifyResult.refuse(classProblem);
    }
    // DIV §5 steps 3e/3f, structural half: an offline intent cannot carry requireEnrolledDevice or
    // requirePostQuantum, and an ordinary one carries each only as `true` without a hardware requirement.
    String deviceStructure = signedFlagStructureProblem(fields.requirement(), !offline);
    if (deviceStructure != null) {
      return VerifyResult.refuse(deviceStructure);
    }
    String floorProblem = RequirementFloor.problem(fields.requirement(), expected.requirement());
    if (floorProblem != null) {
      return VerifyResult.refuse(floorProblem);
    }
    // DIV §5-step-3c. Before Local Payload Reconstruction, so an unsupported payload shape does not
    // surface as a params mismatch.
    String evidenceProblem = checkEvidence(receipt.canonicalPayload());
    if (evidenceProblem != null) {
      return VerifyResult.refuse(evidenceProblem);
    }

    // Offline proofs carry challengedAt so the validity WINDOW can be bounded here, not merely at
    // mint. An unparseable expiresAt must be refused HERE rather than relying on the expiry check
    // further down — that check is disabled by AllowExpired, the documented forensic mode, which
    // would leave the cap unenforced on a proof whose window cannot be computed. DIV §5a.3 makes
    // the window the entire revocation story for an offline proof.
    if (offline) {
      if (isEmpty(fields.challengedAt())) {
        return VerifyResult.refuse("offline proof is missing challengedAt");
      }
      OffsetDateTime challenged;
      try {
        challenged = SignedTime.parse(fields.challengedAt());
      } catch (DateTimeParseException e) {
        return VerifyResult.refuse("challengedAt is not a valid RFC3339 timestamp");
      }
      OffsetDateTime expiry;
      try {
        expiry = SignedTime.parse(expiresAt);
      } catch (DateTimeParseException e) {
        return VerifyResult.refuse("expiresAt is not a valid RFC3339 timestamp");
      }
      Duration window = Duration.between(challenged, expiry);
      if (window.isNegative()) {
        return VerifyResult.refuse("offline proof expires before it was challenged");
      }
      if (window.compareTo(Duration.ofMinutes(Div.MAX_OFFLINE_WINDOW_MINUTES)) > 0) {
        return VerifyResult.refuse("offline window is " + Div.toFixed1(window.toMillis() / 60000.0)
            + " minutes, over the " + Div.MAX_OFFLINE_WINDOW_MINUTES + "-minute maximum");
      }
      // The cap above bounds the window's WIDTH; this bounds its POSITION (DIV §5a.3 rule 3).
      // Without it a proof challenged for a date years out, with a compliant 60-minute window,
      // verifies today and keeps verifying until that date — the pre-signed bearer capability
      // §5a.1 rejects. NOT gated on AllowExpired: that override re-examines a proof that WAS valid
      // and has lapsed, and says nothing about one dated in the future.
      if (challenged.toInstant().isAfter(latestAcceptableOrigin(opts))) {
        return VerifyResult.refuse("offline proof is challenged in the future (DIV §5a.3)");
      }
      // A hardware-key policy CANNOT be satisfied offline (DIV §5a.3 step 4): WebAuthn needs a
      // secure context and an RP ID an offline signing surface will not match, so an offline
      // witness is always a bare key. Fail closed, and say why. A non-empty model allowlist is the
      // same policy class: a bare key has no authenticator model at all.
      if (fields.requirement().requiresHardwareCredential()) {
        return VerifyResult.refuse(
            "the signed policy requires a hardware-backed WebAuthn credential, which cannot be"
                + " produced offline — this action cannot be approved out of band (DIV §5a.3)");
      }
    }

    // A delegation substitutes WHO may approve and HOW MANY, and nothing else (DIV §5a.6). Every
    // agreement check is on the SIGNED bytes of both proofs, so neither can widen the other.
    List<String> delegatedTo = null;
    int delegatedQuorum = 0;
    if (opts.delegation() != null) {
      VerifiedDelegation d = opts.delegation();
      // The reference's order: tenant, use-time expiry, then target / actionType / params / quorum.
      if (!Objects.equals(d.tenantId(), expected.tenantId()))
        return VerifyResult.refuse("delegation and approval belong to different tenants");
      OffsetDateTime delegationExpiry;
      try {
        delegationExpiry = SignedTime.parse(d.expiresAt());
      } catch (DateTimeParseException | NullPointerException e) {
        return VerifyResult.refuse("delegation expiresAt is not a valid RFC3339 timestamp");
      }
      if (!opts.allowExpired()) {
        Instant now = opts.asOf() != null ? opts.asOf() : Instant.now();
        int skew = opts.clockSkewSeconds() != null ? opts.clockSkewSeconds() : Div.DEFAULT_CLOCK_SKEW_SECONDS;
        if (now.isAfter(delegationExpiry.toInstant().plusSeconds(skew))) {
          return VerifyResult.refuse(
              "delegation has expired (pass VerifyOptions.builder().allowExpired(true) for audit re-verification)");
        }
      }
      if (!Objects.equals(nz(d.target()), nz(expected.target()))) {
        return VerifyResult.refuse("the delegation was issued for a different target");
      }
      if (!Objects.equals(nz(d.actionType()), nz(expected.actionType()))) {
        return VerifyResult.refuse("the delegation was issued for a different actionType");
      }
      String delegationParams;
      String executingParams;
      try {
        delegationParams = Canonical.stableStringify(d.params());
        executingParams = Canonical.stableStringify(expected.params());
      } catch (Canonical.NonPortableValueException e) {
        // A non-portable number, not a mismatch — say so, rather than sending the caller hunting
        // for a tampering that isn't there.
        return VerifyResult.refuse("params are not canonicalizable: " + e.getMessage());
      }
      if (!delegationParams.equals(executingParams)) {
        return VerifyResult.refuse("the delegation was issued for different params");
      }
      // The offline payload's signed quorum must equal the delegated one, so the operators signed
      // the policy their signatures are being counted toward rather than a different one.
      if (fields.requirement().requiredApprovals() != d.delegatedQuorum()) {
        return VerifyResult.refuse(String.format(Locale.ROOT,
            "offline proof declares %d required approval(s) but the delegation delegates a quorum of %d",
            fields.requirement().requiredApprovals(), d.delegatedQuorum()));
      }
      delegatedTo = d.delegatedTo();
      delegatedQuorum = d.delegatedQuorum();
    }

    String recomputed;
    try {
      if (offline) {
        recomputed = Canonical.canonicalOfflineIntentPayloadWithTenant(
            expected.target(),
            expected.actionType(),
            receipt.actionDescription(),
            expected.params(),
            receipt.requester(),
            fields.requirement(),
            fields.nonce(),
            fields.challengedAt(),
            expiresAt, expected.tenantId());
      } else {
        recomputed = Canonical.withTenant(Canonical.canonicalIntentPayload(
            expected.target(),
            expected.actionType(),
            receipt.actionDescription(),
            expected.params(),
            receipt.requester(),
            fields.requirement(),
            fields.nonce(),
            expiresAt,
            agentIntent ? expected.agentContext() : null), expected.tenantId());
      }
    } catch (Canonical.NonPortableValueException e) {
      // Almost always expected.params carrying a non-portable number. Deliberately DISTINCT from
      // the mismatch below: "do not match" would send an operator chasing a tampering that isn't there.
      return VerifyResult.refuse("expected.params() is not canonicalizable: " + e.getMessage());
    }

    if (!recomputed.equals(receipt.canonicalPayload())) {
      return VerifyResult.refuse("target/params/actionType do not match what was approved");
    }

    // Expiration (DIV §5.8/§6.2). Fail-closed by default; opt out only for audit re-verification.
    if (!opts.allowExpired()) {
      OffsetDateTime expiry;
      try {
        expiry = SignedTime.parse(expiresAt);
      } catch (DateTimeParseException e) {
        return VerifyResult.refuse("expiresAt is not a valid RFC3339 timestamp");
      }
      Instant now = opts.asOf() != null ? opts.asOf() : Instant.now();
      int skew = opts.clockSkewSeconds() != null ? opts.clockSkewSeconds() : Div.DEFAULT_CLOCK_SKEW_SECONDS;
      if (now.isAfter(expiry.toInstant().plusSeconds(skew))) {
        return VerifyResult.refuse("proof has expired (pass VerifyOptions.builder().allowExpired(true) for audit re-verification)");
      }
    }
    // Optional: assert WHICH workload the approval was granted to — after expiry, as in the reference.
    if (expected.requesterDid() != null
        && !Objects.equals(receipt.requester().did(), expected.requesterDid())) {
      return VerifyResult.refuse("approval was requested by a different principal");
    }

    // A policy AUTO_APPROVED receipt carries NO human signature, so there is nothing to verify
    // cryptographically and a relying party must opt in. Opting in waives the SIGNATURE
    // requirement — it does not waive DIV §5 steps 8 and 9, which is why this sits AFTER the
    // canonical payload comparison and the expiry check.
    if ("AUTO_APPROVED".equals(receipt.sigAlg())) {
      // An offline approval with no human signature is a contradiction: the entire premise is that
      // humans signed out of band, so AllowAutoApproved must not rescue it.
      if (offline) {
        return VerifyResult.refuseAutoApproved(
            "an offline approval cannot be auto-approved — there is no human signature to verify");
      }
      if (!opts.allowAutoApproved()) {
        return VerifyResult.refuseAutoApproved("auto-approved by policy — no human signature to verify"
            + " (pass VerifyOptions.builder().allowAutoApproved(true) to accept)");
      }
      return VerifyResult.acceptAutoApproved();
    }

    String malformedWitness = witnessProblem(receipt);
    if (malformedWitness != null) return VerifyResult.refuse(malformedWitness);
    List<ApprovalWitness> witnesses = witnessesOf(receipt);
    if (witnesses.isEmpty()) {
      return VerifyResult.refuse("receipt missing signature material");
    }
    // The witness list is attacker-supplied and every entry costs ECDSA verifications, in the
    // relying party's own process, immediately before the action it gates. Bound it.
    if (witnesses.size() > Div.MAX_WITNESSES) {
      return VerifyResult.refuse(String.format(Locale.ROOT,
          "receipt carries %d witnesses, above the %d this verifier will process",
          witnesses.size(), Div.MAX_WITNESSES));
    }

    if (fields.requirement().requiredApprovals() > 1 && expected.approvers().isKeySetMode())
      return VerifyResult.refuse("multi-approver quorum requires a DID-mode trust anchor (DIV §5 step 3b)");
    if (fields.requirement().requesterCannotApprove() && expected.approvers().isKeySetMode())
      return VerifyResult.refuse("requesterCannotApprove requires a DID-mode trust anchor; key-only mode cannot authenticate requester identity");
    if (fields.requirement().excludedSignerDids() != null
        && !fields.requirement().excludedSignerDids().isEmpty() && expected.approvers().isKeySetMode())
      return VerifyResult.refuse("requesterCannotApprove requires a DID-mode trust anchor; key-only mode cannot authenticate requester identity");
    // DIV §5 step 3e, list half: decided before counting, like the anchor-shape checks above, so a
    // caller missing its enrollment records is told so instead of reading a quorum shortfall.
    Set<String> enrolledDevices = null;
    if (fields.requirement().requiresEnrolledDevice()) {
      String keysProblem = enrolledDeviceKeysProblem(expected.enrolledDeviceKeys());
      if (keysProblem != null) return VerifyResult.refuse(keysProblem);
      enrolledDevices = new LinkedHashSet<>();
      for (String key : expected.enrolledDeviceKeys()) enrolledDevices.add(enrolledKeyIdentity(key));
    }
    // Count DISTINCT approvers whose signature verifies under a key we independently trust.
    // Distinct is load-bearing: without it, N copies of one approver's signature satisfy an N-of-M
    // quorum.
    Set<String> verified = new LinkedHashSet<>(); Map<String, String> countedKeys = new LinkedHashMap<>();
    List<String> failures = new ArrayList<>();
    Set<String> excludedDids = excludedSignerDids(receipt.requester(), fields.requirement());
    String seedProblem = seedExcludedSigningKeys(countedKeys, expected.approvers(), excludedDids);
    if (seedProblem != null) return VerifyResult.refuse(seedProblem);
    for (ApprovalWitness w : witnesses) {
      ApproverTrustAnchor.Candidates cands =
          expected.approvers().candidatesRestricted(w.signerDid(), w.signerPublicKey(), delegatedTo);
      if (cands.error() != null) {
        failures.add(cands.error());
        continue;
      }
      String matched = null; String matchedKey = null;
      String last = "signature does not verify against any trusted approver key";
      for (ApproverTrustAnchor.Candidate c : cands.list()) {
        String why = verifyWitness(w, c.key(), receipt, opts);
        if (why.isEmpty()) {
          matched = c.identity(); matchedKey = c.key();
          break;
        }
        last = why;
      }
      if (matched == null) {
        failures.add(last);
        continue;
      }
      // A hardware-key policy is only partially checkable offline: a bare P-256 key carries no
      // attestation at all, so it can never satisfy the requirement, while a WebAuthn assertion is
      // accepted without proving the authenticator's model.
      if (fields.requirement().requiresHardwareCredential() && !"WEBAUTHN".equals(w.sigAlg())) {
        failures.add("signer " + w.signerDid()
            + " used a bare key, but the signed policy requires a hardware-backed WebAuthn credential");
        continue;
      }
      if (fields.requirement().requireHardwareKey()) {
        String synced = WebAuthnSupport.backupFlagsProblem(w);
        if (synced != null) {
          failures.add(synced);
          continue;
        }
      }
      // ADR 032 (DIV §5 step 7 analogue): under requirePostQuantum only a verified dual witness counts.
      if (fields.requirement().requiresPostQuantum() && !DualSignature.DUAL_SIG_ALG.equals(w.sigAlg())) {
        failures.add("signer " + w.signerDid() + " did not sign with an ES256+ML-DSA-65 witness, but the"
            + " signed policy requires a post-quantum witness");
        continue;
      }
      // DIV §5 step 7: under requireEnrolledDevice only an ES256 (or dual) witness under one of the
      // caller's enrolled device keys counts. The key compared is the TRUSTED one it verified under,
      // never the witness's own claim, so SPKI and COSE spellings of one key match — by EXACT
      // identity: a dual key and its P-256 component are different enrolled keys (ADR 032).
      if (enrolledDevices != null
          && ("WEBAUTHN".equals(w.sigAlg()) || !enrolledDevices.contains(enrolledKeyIdentity(matchedKey)))) {
        failures.add("signer " + w.signerDid()
            + " did not sign with an enrolled approver device key, but the signed policy requires one");
        continue;
      }
      // Four-eyes, verified offline against the requester in the same signed payload.
      if (excludedDids.contains(w.signerDid())) {
        failures.add("four-eyes: requester " + w.signerDid() + " cannot approve their own action");
        continue;
      }
      String shared = sharedKeyProblem(countedKeys, matchedKey, matched);
      if (shared != null) { failures.add(shared); continue; }
      verified.add(matched);
    }

    // Under a delegation the quorum is the DELEGATED one. Already checked to equal the offline
    // payload's signed requiredApprovals, so this is the same number by a different route — stated
    // explicitly so the substitution is visible where it takes effect.
    int required = fields.requirement().requiredApprovals();
    if (delegatedQuorum > 0) {
      required = delegatedQuorum;
    }
    if (verified.size() < required) {
      return VerifyResult.refuse(String.format(Locale.ROOT,
          "quorum not met: %d of %d required approver signatures verified%s",
          verified.size(), required, foldFailures(failures)));
    }
    List<String> signers = new ArrayList<>(verified);
    Collections.sort(signers);
    return VerifyResult.accept(signers);
  }

  /**
   * Verifies a DELEGATION (DIV §5a.6 step 1) — a statement, signed in advance by the ordinary
   * quorum, naming local operators who may approve one pre-declared action while the gateway is
   * unreachable. Deliberately SEPARATE from {@link #verifyApprovalReceipt}, which refuses this
   * payload type outright: a delegation authorizes nothing, and the only way to keep that true
   * structurally is to make it impossible to hand one to the approval verifier and get an OK back.
   *
   * <p>{@code expected.approvers} MUST be the ORDINARY approver set, not the delegated operators:
   * the point of the check is that the people entitled to approve this action are the ones who
   * signed away that entitlement.
   */
  public static DelegationVerification verifyDelegation(
      ApprovalReceipt receipt, Expected expected, VerifyOptions opts) {
    if (isEmpty(receipt.canonicalPayload())) {
      return refuseDelegation(UNPARSEABLE_PAYLOAD_REASON);
    }
    CanonicalFields fields;
    try {
      fields = Records.JSON.readValue(receipt.canonicalPayload(), CanonicalFields.class);
    } catch (Exception e) {
      return refuseDelegation(UNPARSEABLE_PAYLOAD_REASON);
    }
    String tenantIssue = tenantProblem(fields.v(), fields.tenantId(), expected == null ? null : expected.tenantId());
    if (tenantIssue != null) return refuseDelegation(tenantIssue);
    if (!Div.DELEGATION_TYPE.equals(fields.type())) {
      return refuseDelegation("payload is not a div-delegation");
    }
    // DIV §4.4.6: a Delegation REQUIRES an identity-associating anchor and MUST be refused under a
    // key-set anchor — at seal verification too, not only when delegatedTo is enforced at use time.
    // The sealing quorum names PEOPLE; in public-keys mode it would count credentials instead.
    if (expected.approvers() != null && expected.approvers().isKeySetMode()) {
      return refuseDelegation(
          "a delegation requires a DID-mode trust anchor (ApproverTrustAnchor.ofDids / ofDidsMultiKey); a key-set anchor"
              + " cannot associate identities (DIV §4.4.6)");
    }
    if (fields.delegatedTo() == null
        || fields.delegatedTo().stream().anyMatch(d -> d == null || d.isEmpty())) {
      return refuseDelegation("delegation is missing a valid delegatedTo set");
    }
    if (fields.delegatedQuorum() == null || fields.delegatedQuorum() < 1) {
      return refuseDelegation("delegation is missing a valid delegatedQuorum");
    }
    // Deduplicate before the size check: a delegatedTo listing one operator three times would
    // otherwise appear to support a 3-of-3 quorum that one person could satisfy alone.
    Set<String> distinct = new LinkedHashSet<>();
    for (String d : fields.delegatedTo()) {
      if (d != null && !d.isEmpty()) {
        distinct.add(d);
      }
    }
    if (distinct.size() < fields.delegatedQuorum()) {
      return refuseDelegation(String.format(Locale.ROOT,
          "delegation names %d distinct operator(s) but delegates a quorum of %d — it can never be satisfied",
          distinct.size(), fields.delegatedQuorum()));
    }
    if (isEmpty(fields.sealedAt())) {
      return refuseDelegation("delegation is missing sealedAt");
    }
    if (isEmpty(fields.expiresAt())) {
      return refuseDelegation("delegation is missing expiresAt");
    }
    OffsetDateTime sealed;
    try {
      sealed = SignedTime.parse(fields.sealedAt());
    } catch (DateTimeParseException e) {
      return refuseDelegation("sealedAt is not a valid RFC3339 timestamp");
    }
    OffsetDateTime expiry;
    try {
      expiry = SignedTime.parse(fields.expiresAt());
    } catch (DateTimeParseException e) {
      return refuseDelegation("expiresAt is not a valid RFC3339 timestamp");
    }
    Duration window = Duration.between(sealed, expiry);
    if (window.isNegative()) {
      return refuseDelegation("delegation expires before it was sealed");
    }
    if (window.compareTo(Duration.ofHours(Div.MAX_DELEGATION_WINDOW_HOURS)) > 0) {
      return refuseDelegation("delegation window is " + Div.toFixed1(window.toMillis() / 3600000.0)
          + " hours, over the " + Div.MAX_DELEGATION_WINDOW_HOURS + "-hour maximum");
    }
    // Position, not just width (DIV §5a.6 step 1, mirroring §5a.3 rule 3). A forward-dated sealedAt
    // slides the 72-hour window arbitrarily far out, and §5a.8 names that cap as Delegation's ONLY
    // mitigation. Unconditional, like the offline mirror: AllowExpired does not reach it.
    if (sealed.toInstant().isAfter(latestAcceptableOrigin(opts))) {
      return refuseDelegation("delegation is sealed in the future (DIV §5a.6)");
    }
    if (receipt.requester() == null) {
      return refuseDelegation("delegation missing requester");
    }
    if (expected.requesterDid() != null
        && !Objects.equals(receipt.requester().did(), expected.requesterDid())) {
      return refuseDelegation("approval was requested by a different principal");
    }
    if (fields.requirement() == null) {
      return refuseDelegation("delegation payload is missing the signed approval requirement");
    }
    String quorumProblem = checkQuorumMinimum(fields.requirement());
    if (quorumProblem != null) {
      return refuseDelegation(quorumProblem);
    }
    String extensionProblem = checkIdentityExtensions(receipt.requester(), fields.requirement());
    if (extensionProblem != null) return refuseDelegation(extensionProblem);
    String classProblem = checkSignerClass(fields.requirement());
    if (classProblem != null) {
      return refuseDelegation(classProblem);
    }
    // DIV §5 steps 3e/3f: this payload kind can never carry requireEnrolledDevice or requirePostQuantum.
    String deviceStructure = signedFlagStructureProblem(fields.requirement(), false);
    if (deviceStructure != null) {
      return refuseDelegation(deviceStructure);
    }
    String floorProblem = RequirementFloor.problem(fields.requirement(), expected.requirement());
    if (floorProblem != null) {
      return refuseDelegation(floorProblem);
    }
    if (isEmpty(expected.target())) {
      return refuseDelegation(
          "expected.target() is required — it must be YOUR target identifier, asserted independently"
              + " of the delegation (DIV Target Isolation)");
    }
    if (expected.approvers() == null) {
      return refuseDelegation(
          "expected.approvers() is required — the delegating approvers MUST come from your own trust"
              + " policy, never from the delegation (DIV Invariant 3)");
    }

    String recomputed;
    try {
      recomputed = Canonical.canonicalDelegationPayloadWithTenant(
          expected.target(),
          expected.actionType(),
          receipt.actionDescription(),
          expected.params(),
          receipt.requester(),
          fields.requirement(),
          fields.delegatedTo(),
          fields.delegatedQuorum(),
          fields.nonce(),
          fields.sealedAt(),
          fields.expiresAt(), expected.tenantId());
    } catch (Canonical.NonPortableValueException e) {
      return refuseDelegation("expected.params() is not canonicalizable: " + e.getMessage());
    }
    if (!recomputed.equals(receipt.canonicalPayload())) {
      return refuseDelegation("target/params/actionType do not match what was delegated");
    }

    if (!opts.allowExpired()) {
      Instant now = opts.asOf() != null ? opts.asOf() : Instant.now();
      int skew = opts.clockSkewSeconds() != null ? opts.clockSkewSeconds() : Div.DEFAULT_CLOCK_SKEW_SECONDS;
      if (now.isAfter(expiry.toInstant().plusSeconds(skew))) {
        return refuseDelegation("delegation has expired (pass VerifyOptions.builder().allowExpired(true) for audit re-verification)");
      }
    }
    if ("AUTO_APPROVED".equals(receipt.sigAlg())) {
      return refuseDelegation(
          "a delegation cannot be auto-approved — delegating approval authority requires human signatures");
    }

    String malformedWitness = witnessProblem(receipt);
    if (malformedWitness != null) return refuseDelegation(malformedWitness.replace("receipt", "delegation"));
    List<ApprovalWitness> witnesses = witnessesOf(receipt);
    if (witnesses.isEmpty()) {
      return refuseDelegation("delegation missing signature material");
    }
    // Same denial-of-service bound as the approval path.
    if (witnesses.size() > Div.MAX_WITNESSES) {
      return refuseDelegation(String.format(Locale.ROOT,
          "delegation carries %d witnesses, above the %d this verifier will process",
          witnesses.size(), Div.MAX_WITNESSES));
    }
    Set<String> verified = new LinkedHashSet<>(); Map<String, String> countedKeys = new LinkedHashMap<>();
    List<String> failures = new ArrayList<>();
    Set<String> excludedDids = excludedSignerDids(receipt.requester(), fields.requirement());
    String seedProblem = seedExcludedSigningKeys(countedKeys, expected.approvers(), excludedDids);
    if (seedProblem != null) return refuseDelegation(seedProblem);
    for (ApprovalWitness w : witnesses) {
      ApproverTrustAnchor.Candidates cands =
          expected.approvers().candidatesRestricted(w.signerDid(), w.signerPublicKey(), null);
      if (cands.error() != null) {
        failures.add(cands.error());
        continue;
      }
      String matched = null; String matchedKey = null;
      String last = "signature does not verify against any trusted approver key";
      for (ApproverTrustAnchor.Candidate c : cands.list()) {
        String why = verifyWitness(w, c.key(), receipt, opts);
        if (why.isEmpty()) {
          matched = c.identity(); matchedKey = c.key();
          break;
        }
        last = why;
      }
      if (matched == null) {
        failures.add(last);
        continue;
      }
      if (fields.requirement().requiresHardwareCredential() && !"WEBAUTHN".equals(w.sigAlg())) {
        failures.add("signer " + w.signerDid()
            + " used a bare key, but the signed policy requires a hardware-backed WebAuthn credential");
        continue;
      }
      if (fields.requirement().requireHardwareKey()) {
        String synced = WebAuthnSupport.backupFlagsProblem(w);
        if (synced != null) {
          failures.add(synced);
          continue;
        }
      }
      if (excludedDids.contains(w.signerDid())) {
        failures.add("four-eyes: requester " + w.signerDid() + " cannot delegate to themselves");
        continue;
      }
      String shared = sharedKeyProblem(countedKeys, matchedKey, matched);
      if (shared != null) { failures.add(shared); continue; }
      verified.add(matched);
    }
    int required = fields.requirement().requiredApprovals();
    if (verified.size() < required) {
      return refuseDelegation(String.format(Locale.ROOT,
          "delegation quorum not met: %d of %d required approver signatures verified%s",
          verified.size(), required, foldFailures(failures)));
    }

    List<String> signers = new ArrayList<>(verified);
    Collections.sort(signers);
    return new DelegationVerification(
        new VerifyResult(true, null, false, List.of()),
        new VerifiedDelegation(
            // The DEDUPLICATED set: what gets enforced against witness DIDs later; a duplicate
            // entry must not create the illusion of a larger eligible pool.
            List.copyOf(distinct),
            fields.delegatedQuorum(),
            expected.target(),
            expected.actionType(),
            expected.params(),
            fields.nonce(),
            signers,
            fields.expiresAt(),
            expected.tenantId(),
            receipt.requester().did()));
  }

  /**
   * Validates requirement.signerClass out of the signed bytes. FAIL CLOSED both ways: an absent
   * class predates (or dropped) the field, and an unrecognized class must never verify as if it
   * were human-approved. "human" is the only class defined today (DIV §4.3.2). Returns null when
   * acceptable, else the refusal reason.
   */
  /**
   * Validate the reserved {@code evidence} field out of the signed bytes (DIV §4.3.4). REQUIRED to
   * be present and REQUIRED to be {@code null} in v1; a non-null value is an evidence-conditioned
   * authorization whose semantics this verifier has not been taught, and must never verify as if it
   * were unconditioned.
   *
   * <p>Uses the tree model rather than {@code CanonicalFields}: {@code Records.JSON} is configured
   * with {@code FAIL_ON_UNKNOWN_PROPERTIES=false} and maps both an absent key and an explicit null
   * onto the same {@code null} reference, so a record component cannot express the absent-vs-null
   * distinction this check is made of. {@code JsonNode.has} can.
   *
   * @return a refusal reason, or null when the field is present and null.
   */
  private static String checkEvidence(String canonicalPayload) {
    com.fasterxml.jackson.databind.JsonNode payload;
    try {
      payload = Records.JSON.readTree(canonicalPayload);
    } catch (Exception e) {
      return "the signed payload is not valid JSON";
    }
    if (!payload.has("evidence")) {
      return "the signed payload is missing evidence (DIV §4.3.4)";
    }
    if (!payload.get("evidence").isNull()) {
      return "the signed payload declares an evidence condition, which this verifier does not"
          + " support — refusing rather than treating it as unconditioned (DIV §4.3.4)";
    }
    return null;
  }

  private static String checkSignerClass(ApprovalRequirement requirement) {
    String signerClass = requirement.signerClass();
    if (signerClass == null || signerClass.isEmpty()) {
      return "the signed requirement is missing signerClass (DIV §4.3.2)";
    }
    if (!"human".equals(signerClass)) {
      return "the signed requirement declares signerClass \"" + signerClass
          + "\", which this verifier does not recognize — refusing rather than treating it as"
          + " human-approved (DIV §4.3.2)";
    }
    return null;
  }

  /** DIV §5 step 3e reasons. Identical text in every port (pinned by verifier-parity-vectors.json). */
  public static final String ENROLLED_DEVICE_MALFORMED_REASON =
      "requirement.requireEnrolledDevice must be omitted or true (DIV §4.3.2)";
  public static final String ENROLLED_DEVICE_ORDINARY_ONLY_REASON = Canonical.ENROLLED_DEVICE_ORDINARY_ONLY;
  public static final String ENROLLED_DEVICE_WITH_HARDWARE_REASON = Canonical.ENROLLED_DEVICE_WITH_HARDWARE;
  public static final String ENROLLED_DEVICE_KEYS_REQUIRED_REASON =
      "the signed policy requires an enrolled approver device; supply expected.enrolledDeviceKeys() from"
          + " your own enrollment records (DIV §4.3.2)";
  public static final String ENROLLED_DEVICE_KEYS_MALFORMED_REASON =
      "expected.enrolledDeviceKeys() must be an array of base64 public keys";

  /** ADR 032 / DIV §5 step 3f reasons. Identical text in every port (verifier-parity-vectors.json). */
  public static final String POST_QUANTUM_MALFORMED_REASON =
      "requirement.requirePostQuantum must be omitted or true (DIV §4.3.2)";
  public static final String POST_QUANTUM_ORDINARY_ONLY_REASON = Canonical.POST_QUANTUM_ORDINARY_ONLY;
  public static final String POST_QUANTUM_WITH_HARDWARE_REASON = Canonical.POST_QUANTUM_WITH_HARDWARE;

  /**
   * DIV §5 step 3f (ADR 032), the {@code requirePostQuantum} twin of the enrolled-device check: absent,
   * or exactly {@code true} on an ordinary intent with no hardware requirement — in that order.
   */
  private static String postQuantumStructureProblem(ApprovalRequirement requirement, boolean ordinary) {
    if (requirement.requirePostQuantum() == null) return null;
    if (!requirement.requirePostQuantum()) return POST_QUANTUM_MALFORMED_REASON;
    if (!ordinary) return POST_QUANTUM_ORDINARY_ONLY_REASON;
    if (requirement.requiresHardwareCredential()) return POST_QUANTUM_WITH_HARDWARE_REASON;
    return null;
  }

  /** DIV §5 steps 3e then 3f: the enrolled-device and post-quantum structural checks, in that order. */
  private static String signedFlagStructureProblem(ApprovalRequirement requirement, boolean ordinary) {
    String device = enrolledDeviceStructureProblem(requirement, ordinary);
    return device != null ? device : postQuantumStructureProblem(requirement, ordinary);
  }

  /**
   * DIV §5 step 3e, structural half: the field is absent, or exactly {@code true} on an ordinary
   * intent with no hardware requirement. {@code ordinary} is whether the payload type is
   * {@code div-intent-verification}. Read from the parsed signed requirement, where a present
   * {@code false} or {@code null} binds as FALSE (see NullIsMalformed) and is refused, not dropped.
   */
  private static String enrolledDeviceStructureProblem(ApprovalRequirement requirement, boolean ordinary) {
    if (requirement.requireEnrolledDevice() == null) return null;
    if (!requirement.requireEnrolledDevice()) return ENROLLED_DEVICE_MALFORMED_REASON;
    if (!ordinary) return ENROLLED_DEVICE_ORDINARY_ONLY_REASON;
    if (requirement.requiresHardwareCredential()) return ENROLLED_DEVICE_WITH_HARDWARE_REASON;
    return null;
  }

  /**
   * DIV §5 step 3e, list half. Only consulted under a signed requireEnrolledDevice; a malformed
   * entry is refused even then, never read as "no list". Null when the list is usable.
   */
  private static String enrolledDeviceKeysProblem(List<String> keys) {
    if (keys == null) return ENROLLED_DEVICE_KEYS_REQUIRED_REASON;
    for (String key : keys) {
      if (key == null || key.isEmpty()) return ENROLLED_DEVICE_KEYS_MALFORMED_REASON;
    }
    if (keys.isEmpty()) return ENROLLED_DEVICE_KEYS_REQUIRED_REASON;
    return null;
  }

  static boolean validDid(String did) {
    if (did == null || !did.startsWith("did:") || did.length() == 4
        || did.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 4096) return false;
    for (int i = 0; i < did.length(); i++) {
      char c = did.charAt(i);
      if (c <= 0x20 || c == 0x7f || Character.isSurrogate(c)
          && (i + 1 >= did.length() || !Character.isSurrogatePair(c, did.charAt(++i)))) return false;
    }
    return true;
  }

  private static String checkIdentityExtensions(RequesterIdentity requester, ApprovalRequirement requirement) {
    if (requester.credentialIssuerDid() != null && !validDid(requester.credentialIssuerDid()))
      return "signed requester.credentialIssuerDid must be a non-empty DID";
    if (requirement.excludedSignerDids() != null) {
      // Every entry's validity first, then repetition — the reference's order, so [bad, bad] is
      // reported as malformed in every port.
      for (String did : requirement.excludedSignerDids()) {
        if (!validDid(did)) return "signed requirement.excludedSignerDids must be an array of valid DIDs";
      }
      if (new LinkedHashSet<>(requirement.excludedSignerDids()).size() != requirement.excludedSignerDids().size())
        return "signed requirement.excludedSignerDids must not contain duplicates";
    }
    return null;
  }

  private static Set<String> excludedSignerDids(RequesterIdentity requester,
      ApprovalRequirement requirement) {
    Set<String> excluded = new LinkedHashSet<>();
    if (requirement.excludedSignerDids() != null) excluded.addAll(requirement.excludedSignerDids());
    if (requirement.requesterCannotApprove()) {
      excluded.add(requester.did());
      if (requester.credentialIssuerDid() != null) excluded.add(requester.credentialIssuerDid());
    }
    return excluded;
  }

  /** Shared refusal text for a signed quorum below DIV §4.3.2's minimum. */
  private static final String INVALID_QUORUM_REASON =
      "signed requirement.requiredApprovals must be an integer of at least 1 (DIV §4.3.2)";

  /**
   * Enforces DIV §4.3.2: requiredApprovals is an integer ≥ 1. Stated as its own refusal rather than
   * clamped, because §5 step 7 rejects unless the counted identities are AT LEAST this number — 0 is
   * satisfied by counting nothing, so an unenforced minimum would attest an envelope carrying no
   * valid witness signature. Returns null when acceptable, else the refusal reason.
   */
  private static String checkQuorumMinimum(ApprovalRequirement requirement) {
    return requirement.requiredApprovals() < 1 ? INVALID_QUORUM_REASON : null;
  }

  /**
   * The instant every time-based check shares — expiry (DIV §6.2) and the forward-dating rule of
   * §5a.3 rule 3 — already widened by the caller's skew tolerance.
   */
  private static Instant latestAcceptableOrigin(VerifyOptions opts) {
    Instant now = opts.asOf() != null ? opts.asOf() : Instant.now();
    int skew = opts.clockSkewSeconds() != null ? opts.clockSkewSeconds() : Div.DEFAULT_CLOCK_SKEW_SECONDS;
    return now.plusSeconds(skew);
  }

  /** Renders at most {@link Div#MAX_REPORTED_FAILURES} per-witness reasons, eliding the rest as "+N more". */
  private static String foldFailures(List<String> failures) {
    if (failures.isEmpty()) {
      return "";
    }
    List<String> shown = failures;
    int elided = 0;
    if (failures.size() > Div.MAX_REPORTED_FAILURES) {
      shown = failures.subList(0, Div.MAX_REPORTED_FAILURES);
      elided = failures.size() - Div.MAX_REPORTED_FAILURES;
    }
    String detail = " (" + String.join("; ", shown);
    if (elided > 0) {
      detail += "; +" + elided + " more";
    }
    return detail + ")";
  }

  /** Normalizes a receipt to a witness list: {@code signatures} if present, else the single-signature fields. */
  /**
   * A {@code signatures} array is attacker-supplied JSON: Jackson binds {@code [null]} to a null
   * element and {@code [{}]} to a witness with no signature. Either is a refusal of the whole
   * receipt (audit 2026-11-06 A-04), never a silently dropped element: the array is one artifact.
   * Returns the authored reason, or null when every element has the witness shape. An absent
   * {@code signerPublicKey} stays allowed (a DID-mode witness takes its key from the anchor).
   */
  static String witnessProblem(ApprovalReceipt receipt) {
    if (receipt.signatures() == null) return null;
    for (ApprovalWitness w : receipt.signatures()) {
      if (w == null) return "receipt carries a malformed witness";
      if (isEmpty(w.signature())) return "receipt carries a malformed witness: signature is not a string";
    }
    return null;
  }

  private static List<ApprovalWitness> witnessesOf(ApprovalReceipt receipt) {
    if (receipt.signatures() != null && !receipt.signatures().isEmpty()) {
      // Same guard the single-signature branch below applies, and for the same reason: the list is
      // attacker-supplied JSON, so "signatures":[null] or a witness with no signature must drop out
      // here rather than reach a base64 decoder as an NPE this method's callers do not catch.
      List<ApprovalWitness> usable = new ArrayList<>(receipt.signatures().size());
      for (ApprovalWitness w : receipt.signatures()) {
        if (w != null && w.signature() != null) {
          usable.add(w);
        }
      }
      return usable;
    }
    if (receipt.signerPublicKey() == null || receipt.signature() == null) {
      return List.of();
    }
    return List.of(new ApprovalWitness(
        receipt.signerDid(),
        receipt.signerPublicKey(),
        receipt.signature(),
        receipt.sigAlg(),
        receipt.authenticatorData(),
        receipt.clientDataJSON()));
  }

  /** Verifies one witness using an already-TRUSTED key. Returns "" on success. */
  private static String verifyWitness(
      ApprovalWitness w, String trustedKey, ApprovalReceipt receipt, VerifyOptions opts) {
    if ("WEBAUTHN".equals(w.sigAlg())) {
      return WebAuthnSupport.verifyWitness(w, trustedKey, receipt, opts);
    }
    // DIV §4.4.2: absent/unknown labels fall back to ES256; policy receipts never do.
    if ("AUTO_APPROVED".equals(w.sigAlg())) return "unsupported witness signature algorithm";
    // ADR 032: the dual label is recognised, so it is verified as dual or refused — never retried as
    // ES256. A trusted P-256-only key fails the dual layout check, and (below) a trusted dual key never
    // verifies a plain ES256 witness: the SPKI parser refuses trailing bytes.
    if (DualSignature.DUAL_SIG_ALG.equals(w.sigAlg())) {
      if (!MlDsa.supported()) return MlDsa.UNSUPPORTED_REASON;
      return DualSignature.verify(trustedKey, receipt.canonicalPayload(), w.signature())
          ? "" : "ES256+ML-DSA-65 dual signature does not verify against the trusted signer key";
    }
    // ES256: the human's key signed the canonical payload bytes directly.
    byte[] pubKeyBytes;
    try {
      pubKeyBytes = Base64.getDecoder().decode(trustedKey);
    } catch (IllegalArgumentException e) {
      return "invalid trusted key base64";
    }
    java.security.interfaces.ECPublicKey pub;
    try {
      pub = Ecdsa.parseSpkiP256(pubKeyBytes);
    } catch (Ecdsa.Refusal e) {
      return e.getMessage();
    }
    byte[] sigBytes;
    try {
      sigBytes = Base64.getDecoder().decode(w.signature());
    } catch (IllegalArgumentException e) {
      return "invalid signature base64";
    }
    if (!Ecdsa.verifySignature(
        pub, receipt.canonicalPayload().getBytes(StandardCharsets.UTF_8), sigBytes)) {
      return "signature does not verify against the trusted signer key";
    }
    return "";
  }

  private static DelegationVerification refuseDelegation(String reason) {
    return new DelegationVerification(VerifyResult.refuse(reason), null);
  }

  private static boolean isEmpty(String s) {
    return s == null || s.isEmpty();
  }

  private static String nz(String s) {
    return s == null ? "" : s;
  }

  private Verify() {}
}
