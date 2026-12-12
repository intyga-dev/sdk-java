package com.intyga.verify;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

/**
 * ADR 032 fail-closed path: a runtime with NO ML-DSA-65 provider (JDK 17/21 without BouncyCastle,
 * {@code mvn -DnoBouncyCastle test}). Every post-quantum vector still runs: a case that does not touch
 * ML-DSA keeps its exact expectation, while every dual witness, dual leaf, ML-DSA-65 anchor and
 * {@code ML-DSA-65} requiredAlgorithms entry must refuse (or stay unchecked) with the stated reason —
 * never verify, never be skipped, never count.
 */
final class PostQuantumUnsupportedTest {
  private static final String DUAL = DualSignature.DUAL_SIG_ALG;

  private static boolean hasDualWitness(JsonNode receipt) {
    if (DUAL.equals(receipt.path("sigAlg").asText())) return true;
    for (JsonNode w : receipt.path("signatures")) if (DUAL.equals(w.path("sigAlg").asText())) return true;
    return false;
  }

  /**
   * The section with its expectations rewritten for an unsupported runtime: an accepted case carrying
   * a dual witness must now refuse with the unsupported reason; a refused one stays refused (its reason
   * may now be the unsupported one, so the exact text is not pinned).
   */
  private static JsonNode unsupportedExpectations(JsonNode section) {
    ObjectNode copy = section.deepCopy();
    ArrayNode cases = (ArrayNode) copy.path("cases");
    for (JsonNode n : cases) {
      ObjectNode c = (ObjectNode) n;
      if (!hasDualWitness(c.path("receipt"))) continue;
      c.remove("reason");
      c.remove("signers");
      c.remove("delegatedTo");
      c.remove("delegatedQuorum");
      if (c.path("ok").asBoolean()) {
        c.put("ok", false);
        c.put("reasonIncludes", MlDsa.UNSUPPORTED_REASON);
      } else {
        c.remove("reasonIncludes");
      }
    }
    return copy;
  }

  @Test
  void everyPostQuantumCaseFailsClosedWithoutMlDsa() {
    Assumptions.assumeFalse(MlDsa.supported(), "this runtime has ML-DSA-65; the unsupported path needs -DnoBouncyCastle on JDK < 24");
    assertEquals("none", MlDsa.backendName());
    JsonNode section = SharedParityVectorsTest.loadVectors().path("postQuantum");
    Map<String, JsonNode> keys = SharedParityVectorsTest.keys(section);
    SharedParityVectorsTest.runApprovalCases(unsupportedExpectations(section.path("approvals")), keys);
    SharedParityVectorsTest.runDelegationCases(unsupportedExpectations(section.path("delegation")), keys);
    SharedParityVectorsTest.runAuthorityCases(unsupportedExpectations(section.path("agentAuthority")), keys);

    for (JsonNode c : section.path("bundles").path("cases")) {
      String name = c.path("name").asText();
      JsonNode policyNode = c.get("policy");
      Ledger.AnchorPolicy policy = policyNode == null ? null : Records.JSON.convertValue(policyNode, Ledger.AnchorPolicy.class);
      JsonNode o = c.path("options");
      AuditSignatures.Policy signaturePolicy = null;
      if (o.has("signerKeyIds")) {
        Map<String, List<String>> trusted = new java.util.HashMap<>();
        o.get("signerKeyIds").fields().forEachRemaining(e -> {
          List<String> ks = new java.util.ArrayList<>();
          e.getValue().forEach(id -> ks.add(keys.get(id.asText()).path("spkiB64").asText()));
          trusted.put(e.getKey(), ks);
        });
        signaturePolicy = new AuditSignatures.Policy(trusted, null, null);
      }
      Dewp.BundleVerification result = Dewp.verifyBundle(Dewp.ProofBundle.parse(c.path("bundle")),
          new Dewp.BundleOptions(o.path("trustedRoot").asText(null), null, policy,
              a -> { JsonNode k = keys.get(a.keyId()); return k == null ? null : Ledger.parseAnchorPublicKey(k.path("spkiB64").asText(), a.algorithm()); },
              null, null, null, null, null, signaturePolicy, o.path("requireSignatures").asBoolean(false)));
      boolean dualLeaf = DUAL.equals(c.path("bundle").path("event").path("sigAlg").asText());
      boolean mlDsaAnchor = false;
      for (JsonNode a : c.path("bundle").path("anchors")) mlDsaAnchor |= MlDsa.ML_DSA_65.equals(a.path("algorithm").asText());
      boolean mlDsaRequired = policyNode != null && policyNode.path("requiredAlgorithms").toString().contains(MlDsa.ML_DSA_65);
      if (!c.path("ok").asBoolean()) assertFalse(result.ok(), name + ": refused with ML-DSA, must stay refused without it");
      if (dualLeaf) {
        assertEquals("not_checked", result.signature().status(), name + ": a dual leaf is unchecked without ML-DSA");
        assertEquals(MlDsa.UNSUPPORTED_REASON, result.signature().reason(), name);
        assertFalse(result.signature().trusted(), name);
        if (o.path("requireSignatures").asBoolean(false)) assertFalse(result.ok(), name + ": requireSignatures fails closed");
      }
      if (mlDsaRequired) {
        assertFalse(result.ok(), name + ": an ML-DSA-65 requiredAlgorithms entry refuses");
        assertFalse(result.properties().anchorVerified(), name);
      } else if (mlDsaAnchor && policyNode != null
          && "[\"https://anchor-pq.example\"]".equals(policyNode.path("trustedIssuers").toString())) {
        // Only the ML-DSA-65 issuer is trusted: without ML-DSA its anchor never counts.
        assertFalse(result.properties().anchorVerified(), name + ": an ML-DSA-65 anchor never counts without ML-DSA");
      }
    }
  }

  @Test
  void anchorPolicyRequiringMlDsaRefusesAsUnsupported() {
    Assumptions.assumeFalse(MlDsa.supported());
    Ledger.AnchorQuorumResult r = Ledger.verifyAnchorQuorum(List.of(), "00".repeat(32),
        new Ledger.AnchorPolicy(1, List.of("https://a.example"), "N_OF_M", null, List.of("ML-DSA-65")),
        a -> null, null, null);
    assertFalse(r.ok());
    assertEquals("anchor policy requires algorithm \"ML-DSA-65\", which this verifier does not support", r.reason());
  }

  @Test
  void dualPrimitivesRefuseWithoutMlDsa() {
    Assumptions.assumeFalse(MlDsa.supported());
    JsonNode key = SharedParityVectorsTest.keys(SharedParityVectorsTest.loadVectors().path("postQuantum")).get("pq-alice-dual");
    assertTrue(DualSignature.isDualPublicKey(key.path("spkiB64").asText()), "layout parsing needs no ML-DSA");
    assertFalse(DualSignature.verify(key.path("spkiB64").asText(), "{}", "AAAA"));
    assertThrows(java.security.GeneralSecurityException.class, () -> MlDsa.keyPairFromSeed(new byte[32]));
    assertNull(Ledger.parseAnchorPublicKey(key.path("mlDsaSpkiB64").asText(), "ML-DSA-65"));
  }
}
