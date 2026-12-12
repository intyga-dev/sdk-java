package com.intyga.verify;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

/**
 * ADR 032 in the Java port beyond what the shared postQuantum vectors pin: the builder rules, the
 * strict binding of {@code requirePostQuantum}, the exact-SPKI rule, the dual layout, the seed-derived
 * key generation every SDK uses, and anchor-policy validation.
 */
final class PostQuantumTest {
  private static final RequesterIdentity REQUESTER = new RequesterIdentity("did:intyga:agent:ci", null, null);

  private static ApprovalRequirement requirement(boolean hardware, List<String> aaguids, Boolean device, Boolean pq) {
    return new ApprovalRequirement(1, hardware, aaguids, true, "human", null, device, pq);
  }

  private static String intent(ApprovalRequirement r) {
    return Canonical.canonicalIntentPayload("prod-deploy", "deploy.production", "Deploy", Map.of(),
        REQUESTER, r, "n-1", "2999-01-01T00:00:00.000Z");
  }

  private static JsonNode pqKeys(String id) {
    return SharedParityVectorsTest.keys(SharedParityVectorsTest.loadVectors().path("postQuantum")).get(id);
  }

  @Test
  void signedOnlyWhenTrueAndOmittedOtherwise() {
    String withField = intent(requirement(false, List.of(), null, Boolean.TRUE));
    assertTrue(withField.contains("\"requirePostQuantum\":true"), withField);
    String absent = intent(requirement(false, List.of(), null, null));
    assertEquals(absent, intent(requirement(false, List.of(), null, Boolean.FALSE)));
    assertFalse(absent.contains("requirePostQuantum"), absent);
    // Combinable with requireEnrolledDevice (ADR 032 decision 3).
    String both = intent(requirement(false, List.of(), Boolean.TRUE, Boolean.TRUE));
    assertTrue(both.contains("\"requireEnrolledDevice\":true,\"requireHardwareKey\":false,\"requirePostQuantum\":true"), both);
  }

  @Test
  void ordinaryIntentsOnlyAndNeverWithHardware() {
    ApprovalRequirement r = requirement(false, List.of(), null, Boolean.TRUE);
    String ordinaryOnly = "requirePostQuantum is defined only for ordinary approval intents (DIV §4.3.2)";
    assertEquals(ordinaryOnly, assertThrows(Canonical.NonPortableValueException.class, () ->
        Canonical.canonicalOfflineIntentPayload("t", "a", "d", Map.of(), REQUESTER, r, "n",
            "2026-01-01T00:00:00.000Z", "2026-01-01T00:30:00.000Z")).getMessage());
    assertEquals(ordinaryOnly, assertThrows(Canonical.NonPortableValueException.class, () ->
        Canonical.canonicalDelegationPayload("t", "a", "d", Map.of(), REQUESTER, r, List.of("did:intyga:x"), 1,
            "n", "2026-01-01T00:00:00.000Z", "2026-01-02T00:00:00.000Z")).getMessage());
    assertEquals(ordinaryOnly, assertThrows(Canonical.NonPortableValueException.class, () ->
        Verify.canonicalAgentAuthorityPayload("t", List.of("deploy"), "d", "did:intyga:agent:x", REQUESTER, r,
            "n", "2026-01-01T00:00:00.000Z", "2026-01-02T00:00:00.000Z")).getMessage());
    String combo = "requirePostQuantum cannot be combined with requireHardwareKey or allowedAaguids (DIV §4.3.2)";
    assertEquals(combo, assertThrows(Canonical.NonPortableValueException.class,
        () -> intent(requirement(true, List.of(), null, Boolean.TRUE))).getMessage());
    assertEquals(combo, assertThrows(Canonical.NonPortableValueException.class,
        () -> intent(requirement(false, List.of("cb69481e-8ff7-4039-93ec-0a2729a154a8"), null, Boolean.TRUE))).getMessage());
  }

  @Test
  void bindingDistinguishesAbsentTrueAndEveryOtherValue() throws IOException {
    String base = "{\"requiredApprovals\":1,\"requireHardwareKey\":false,\"allowedAaguids\":[],"
        + "\"requesterCannotApprove\":false,\"signerClass\":\"human\"";
    assertNull(Records.JSON.readValue(base + "}", ApprovalRequirement.class).requirePostQuantum());
    assertTrue(Records.JSON.readValue(base + ",\"requirePostQuantum\":true}", ApprovalRequirement.class).requiresPostQuantum());
    for (String bad : List.of("false", "null", "\"true\"", "1", "{}", "[true]")) {
      ApprovalRequirement r = Records.JSON.readValue(base + ",\"requirePostQuantum\":" + bad + "}", ApprovalRequirement.class);
      assertEquals(Boolean.FALSE, r.requirePostQuantum(), bad);
    }
  }

  @Test
  void floorFromJsonReadsAndChecksTheFlag() {
    RequirementFloor f = RequirementFloor.fromJson(Records.JSON.valueToTree(Map.of("requiredApprovals", 1, "requirePostQuantum", true)));
    assertTrue(f.requirePostQuantum());
    assertEquals(RequirementFloor.WEAKER_REASON + ": it does not require a post-quantum witness (DIV §5 step 3d)",
        RequirementFloor.problem(requirement(false, List.of(), null, null), f));
    assertNull(RequirementFloor.problem(requirement(false, List.of(), null, Boolean.TRUE), f));
    assertThrows(IllegalArgumentException.class, () -> RequirementFloor.fromJson(
        Records.JSON.valueToTree(Map.of("requiredApprovals", 1, "requirePostQuantum", "yes"))));
  }

  @Test
  void goldenIntentVectorsCarryTheField() throws IOException {
    JsonNode doc = Records.JSON.readTree(Files.readString(Path.of("vectors", "canonical-vectors.json")));
    int carrying = 0;
    for (JsonNode c : doc.path("intentPayloads")) {
      if (!c.path("input").path("requirement").has("requirePostQuantum")) continue;
      carrying++;
      ApprovalRequirement r = Records.JSON.convertValue(c.path("input").path("requirement"), ApprovalRequirement.class);
      assertTrue(r.requiresPostQuantum());
      JsonNode in = c.path("input");
      @SuppressWarnings("unchecked")
      Map<String, Object> params = Records.JSON.convertValue(in.path("params"), Map.class);
      assertEquals(c.path("expected").asText(), Canonical.canonicalIntentPayload(in.path("target").asText(),
          in.path("actionType").asText(), in.path("actionDescription").asText(), params,
          new RequesterIdentity(in.path("requester").path("did").asText(), null, null), r,
          in.path("nonce").asText(), in.path("expiresAt").asText()));
    }
    assertEquals(2, carrying, "the two ADR 032 intent vectors");
  }

  /** JDK 17's EC KeyFactory accepts trailing bytes; the verifier must not (a dual key is NOT its P-256 half). */
  @Test
  void es256SpkiImportRefusesTrailingBytes() {
    JsonNode dual = pqKeys("pq-alice-dual");
    byte[] dualBytes = Base64.getDecoder().decode(dual.path("spkiB64").asText());
    assertThrows(Ecdsa.Refusal.class, () -> Ecdsa.parseSpkiP256(dualBytes));
    assertDoesNotThrow(() -> Ecdsa.parseSpkiP256(Base64.getDecoder().decode(dual.path("p256SpkiB64").asText())));
  }

  @Test
  void dualLayoutIsStrict() {
    JsonNode dual = pqKeys("pq-alice-dual");
    String key = dual.path("spkiB64").asText();
    assertTrue(DualSignature.isDualPublicKey(key));
    assertEquals(dual.path("p256SpkiB64").asText() + "", Base64.getEncoder().encodeToString(DualSignature.parse(key).p256Spki()));
    assertEquals(dual.path("mlDsaSpkiB64").asText(), Base64.getEncoder().encodeToString(DualSignature.parse(key).mlDsaSpki()));
    // Not canonical padded standard base64 → not a dual key.
    assertFalse(DualSignature.isDualPublicKey(key.replace('+', '-').replace('/', '_')));
    assertFalse(DualSignature.isDualPublicKey(" " + key));
    for (String id : List.of("pq-alice-dual-bad-p256-prefix", "pq-alice-dual-bad-mldsa-prefix", "pq-alice-dual-wrong-length"))
      assertFalse(DualSignature.isDualPublicKey(pqKeys(id).path("spkiB64").asText()), id);
    // Alias identity: a dual key and its P-256 component are one key for counting; exact for enrollment.
    assertEquals(Verify.signingKeyAliasIdentity(dual.path("p256SpkiB64").asText()), Verify.signingKeyAliasIdentity(key));
    assertTrue(Verify.signingKeyAliasIdentity(key).startsWith("p256:"));
    byte[] message = DualSignature.message("{}");
    assertEquals("INTYGA-DUAL-SIG-V1:ES256+ML-DSA-65\u0000{}", new String(message, StandardCharsets.UTF_8));
  }

  @Test
  void signAndVerifyRoundTripWithSeedDerivedKeys() throws Exception {
    Assumptions.assumeTrue(MlDsa.supported());
    KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
    ecGen.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair ec = ecGen.generateKeyPair();
    KeyPair ml = MlDsa.keyPairFromSeed(MlDsa.sha256("seed".getBytes(StandardCharsets.UTF_8)));
    String pub = DualSignature.encode((ECPublicKey) ec.getPublic(), ml.getPublic());
    String sig = DualSignature.sign("{\"a\":1}", (ECPrivateKey) ec.getPrivate(), ml.getPrivate());
    assertEquals(DualSignature.DUAL_SIGNATURE_LENGTH, Base64.getDecoder().decode(sig).length);
    assertTrue(DualSignature.verify(pub, "{\"a\":1}", sig));
    assertFalse(DualSignature.verify(pub, "{\"a\":2}", sig));
    // Neither half verifies as a standalone signature over the bare payload (the tag separates them).
    byte[] raw = Base64.getDecoder().decode(sig);
    java.security.Signature es = java.security.Signature.getInstance("SHA256withECDSAinP1363Format");
    es.initVerify(ec.getPublic());
    es.update("{\"a\":1}".getBytes(StandardCharsets.UTF_8));
    assertFalse(es.verify(java.util.Arrays.copyOf(raw, 64)));
    assertFalse(MlDsa.verify(ml.getPublic(), "{\"a\":1}".getBytes(StandardCharsets.UTF_8),
        java.util.Arrays.copyOfRange(raw, 64, raw.length)));
  }

  /** The offline-approval vectors' rule: ML-DSA-65 KeyGen from ξ = SHA-256(UTF-8(mlDsaSeed)). */
  @Test
  void seedDerivationReproducesTheSharedDualKeys() throws Exception {
    Assumptions.assumeTrue(MlDsa.supported());
    JsonNode doc = Records.JSON.readTree(Files.readString(Path.of("vectors", "offline-approval-vectors.json")));
    int n = 0;
    for (var it = doc.path("dualKeys").fields(); it.hasNext(); n++) {
      var e = it.next();
      byte[] xi = MlDsa.sha256(e.getValue().path("mlDsaSeed").asText().getBytes(StandardCharsets.UTF_8));
      KeyPair ml = MlDsa.keyPairFromSeed(xi);
      String expected = Base64.getEncoder().encodeToString(DualSignature.parse(e.getValue().path("publicKey").asText()).mlDsaSpki());
      assertEquals(expected, Base64.getEncoder().encodeToString(ml.getPublic().getEncoded()), e.getKey());
      // Seed-only PKCS#8 (RFC 9881) round trip through the reader every SDK uses.
      assertArrayEquals(xi, MlDsa.seedFromPkcs8(MlDsa.seedOnlyPkcs8(xi)));
    }
    assertTrue(n > 0);
  }

  /**
   * Whether the active provider imports the 54-byte seed-only PKCS#8 form directly (JDK 25 and
   * BouncyCastle do). The SDKs never rely on it — they read the seed and run KeyGen — so this only
   * documents the provider; a signature from the imported key must verify under the seed-derived key.
   */
  @Test
  void providerSeedOnlyPkcs8Import() throws Exception {
    Assumptions.assumeTrue(MlDsa.supported());
    byte[] xi = MlDsa.sha256("seed-only".getBytes(StandardCharsets.UTF_8));
    KeyPair derived = MlDsa.keyPairFromSeed(xi);
    java.security.PrivateKey imported;
    try {
      imported = (MlDsa.backendName().equals("JDK") ? KeyFactory.getInstance("ML-DSA")
          : KeyFactory.getInstance("ML-DSA", (java.security.Provider) Class.forName(
              "org.bouncycastle.jce.provider.BouncyCastleProvider").getDeclaredConstructor().newInstance()))
          .generatePrivate(new PKCS8EncodedKeySpec(MlDsa.seedOnlyPkcs8(xi)));
    } catch (Exception e) {
      System.out.println("[ADR 032] " + MlDsa.backendName() + " on " + Runtime.version()
          + ": seed-only PKCS#8 import refused: " + e);
      return;
    }
    byte[] m = "probe".getBytes(StandardCharsets.UTF_8);
    assertTrue(MlDsa.verify(derived.getPublic(), m, MlDsa.sign(imported, m)));
    System.out.println("[ADR 032] " + MlDsa.backendName() + " on " + Runtime.version()
        + ": seed-only PKCS#8 import OK, signature verifies under the seed-derived key");
  }

  @Test
  void seedReaderAcceptsOnlySeedForms() {
    byte[] xi = new byte[32];
    java.util.Arrays.fill(xi, (byte) 7);
    assertArrayEquals(xi, MlDsa.seedFromPkcs8(MlDsa.seedOnlyPkcs8(xi)));
    // "both": SEQUENCE { OCTET STRING seed(32), OCTET STRING expandedKey } — a short stand-in expanded key.
    String both = "3048020100300b0609608648016503040312043630340420" + HexFormat.of().formatHex(xi) + "0410" + "00".repeat(16);
    assertArrayEquals(xi, MlDsa.seedFromPkcs8(HexFormat.of().parseHex(both)));
    // expanded-only (an OCTET STRING directly): no seed → refused.
    String expandedOnly = "3026020100300b06096086480165030403120414" + "0412" + "00".repeat(18);
    assertNull(MlDsa.seedFromPkcs8(HexFormat.of().parseHex(expandedOnly)));
    // trailing byte → refused.
    byte[] trailing = java.util.Arrays.copyOf(MlDsa.seedOnlyPkcs8(xi), 55);
    assertNull(MlDsa.seedFromPkcs8(trailing));
  }

  @Test
  void anchorPolicyRequiredAlgorithmsValidation() throws IOException {
    Ledger.AnchorPolicy malformed = Records.JSON.readValue(
        "{\"requiredAnchors\":1,\"trustedIssuers\":[\"https://a\"],\"quorum\":\"N_OF_M\",\"requiredAlgorithms\":[\"ES256\",5]}",
        Ledger.AnchorPolicy.class);
    Ledger.AnchorQuorumResult r = Ledger.verifyAnchorQuorum(List.of(), "00".repeat(32), malformed, a -> null, null, null);
    assertEquals("anchor policy requiredAlgorithms must be an array of algorithm names", r.reason());
    Ledger.AnchorPolicy notArray = Records.JSON.readValue(
        "{\"requiredAnchors\":1,\"trustedIssuers\":[\"https://a\"],\"quorum\":\"N_OF_M\",\"requiredAlgorithms\":\"ES256\"}",
        Ledger.AnchorPolicy.class);
    assertEquals("anchor policy requiredAlgorithms must be an array of algorithm names",
        Ledger.verifyAnchorQuorum(List.of(), "00".repeat(32), notArray, a -> null, null, null).reason());
    Ledger.AnchorPolicy unknown = new Ledger.AnchorPolicy(1, List.of("https://a"), "N_OF_M", null, List.of("SLH-DSA-SHA2-128s"));
    assertEquals("anchor policy requires algorithm \"SLH-DSA-SHA2-128s\", which this verifier does not support",
        Ledger.verifyAnchorQuorum(List.of(), "00".repeat(32), unknown, a -> null, null, null).reason());
    // Absent: no requirement (and the quorum reason as before).
    Ledger.AnchorPolicy absent = new Ledger.AnchorPolicy(1, List.of("https://a"), "N_OF_M");
    assertEquals("anchor quorum not met (0/1)",
        Ledger.verifyAnchorQuorum(List.of(), "00".repeat(32), absent, a -> null, null, null).reason());
  }
}
