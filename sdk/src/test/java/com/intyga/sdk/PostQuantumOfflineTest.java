package com.intyga.sdk;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.intyga.sdk.offline.DualOfflineKey;
import com.intyga.sdk.offline.OfflineApproval;
import com.intyga.sdk.offline.P256;
import com.intyga.sdk.offline.TrustBundle;
import com.intyga.sdk.offline.TrustBundleResult;
import com.intyga.verify.DualSignature;
import com.intyga.verify.MlDsa;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * ADR 032 in the Java SDK beyond the shared offline-approval vectors: the dual key file format, the
 * registration proof of possession, trust-bundle co-signature files, and the unsupported path.
 */
final class PostQuantumOfflineTest {
  private static final ObjectMapper JSON = new ObjectMapper();
  @TempDir Path scratch;

  private static String pemBlock(String label, byte[] der) {
    return "-----BEGIN " + label + "-----\n" + Base64.getMimeEncoder().encodeToString(der) + "\n-----END " + label + "-----\n";
  }

  @Test
  void dualKeyFileRoundTripsAndIsSeedOnly() throws Exception {
    Assumptions.assumeTrue(MlDsa.supported());
    DualOfflineKey key = DualOfflineKey.generate();
    String pem = key.toPem();
    assertEquals(2, pem.split("-----BEGIN PRIVATE KEY-----", -1).length - 1); // gitleaks:allow — PEM header literal, no key material
    // The second block is the 54-byte seed-only PKCS#8 (RFC 9881 seed [0]).
    String second = pem.substring(pem.lastIndexOf("-----BEGIN PRIVATE KEY-----"));
    byte[] der = Base64.getMimeDecoder().decode(second.replace("-----BEGIN PRIVATE KEY-----", "") // gitleaks:allow — PEM header literal, no key material
        .replace("-----END PRIVATE KEY-----", "").trim());
    assertEquals(54, der.length);
    assertEquals(key.publicKey(), DualOfflineKey.parsePem(pem).publicKey());
    assertTrue(DualSignature.isDualPublicKey(key.publicKey()));
    String sig = key.sign("{}");
    assertTrue(DualSignature.verify(key.publicKey(), "{}", sig));
  }

  @Test
  void malformedDualKeyFilesAreRefusedWithTheSharedText() throws Exception {
    Assumptions.assumeTrue(MlDsa.supported());
    String pem = DualOfflineKey.generate().toPem();
    String first = pem.substring(0, pem.lastIndexOf("-----BEGIN PRIVATE KEY-----"));
    String second = pem.substring(pem.lastIndexOf("-----BEGIN PRIVATE KEY-----")); // gitleaks:allow — PEM header literal, no key material
    for (String bad : new String[] {
        pem + first,                                     // three blocks
        second + first,                                  // ML-DSA first
        first + first,                                   // two P-256 keys
        first + second.replace("PRIVATE KEY", "EC PRIVATE KEY")}) { // wrong block type
      assertEquals(DualOfflineKey.PEM_REASON,
          assertThrows(P256.KeyRefusal.class, () -> DualOfflineKey.parsePem(bad)).getMessage());
    }
  }

  @Test
  void registrationProofs() throws Exception {
    Assumptions.assumeTrue(MlDsa.supported());
    String did = "did:intyga:alice";
    DualOfflineKey dual = DualOfflineKey.generate();
    OfflineApproval.OfflineSigningKeyProof p = OfflineApproval.offlineSigningKeyProof(dual.toPem(), did);
    assertEquals(DualSignature.DUAL_SIG_ALG, p.algorithm());
    assertEquals(dual.publicKey(), p.publicKey());
    assertTrue(DualSignature.verify(p.publicKey(), "intyga-offline-signing-key:v1:" + did, p.proof()));
    // ES256: a DER signature over the bare message, as `openssl dgst -sha256 -sign` prints.
    String first = dual.toPem().substring(0, dual.toPem().lastIndexOf("-----BEGIN PRIVATE KEY-----"));
    OfflineApproval.OfflineSigningKeyProof es = OfflineApproval.offlineSigningKeyProof(first, did);
    assertEquals("ES256", es.algorithm());
    Signature v = Signature.getInstance("SHA256withECDSA");
    v.initVerify(KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(es.publicKey()))));
    v.update(("intyga-offline-signing-key:v1:" + did).getBytes(StandardCharsets.UTF_8));
    assertTrue(v.verify(Base64.getDecoder().decode(es.proof())));
  }

  /** A pinned PQ key file requires the co-signature; the co-signature file alone is ignored. */
  @Test
  void bundleFilesWithAPinnedPqKey() throws Exception {
    JsonNode v = JSON.readTree(Files.readString(Path.of("vectors/offline-approval-vectors.json")));
    JsonNode signed = null;
    for (JsonNode c : v.get("trustBundle")) if ("bundle-pq-signature-verifies".equals(c.path("name").asText())) signed = c;
    assertNotNull(signed);
    Instant asOf = Instant.parse(signed.get("asOf").textValue());
    JsonNode jwk = signed.hasNonNull("gatewayJwk") ? signed.get("gatewayJwk") : v.get("gatewayJwk");

    Path onlyCosig = scratch.resolve("only-cosig");
    TrustBundle.save(onlyCosig, signed.get("jws").textValue(), jwk, "not-a-jws", null);
    assertTrue(TrustBundle.load(onlyCosig, asOf).ok(), "a co-signature without a pinned key is ignored");

    Path pinnedNoCosig = scratch.resolve("pinned");
    TrustBundle.save(pinnedNoCosig, signed.get("jws").textValue(), jwk, null, signed.get("gatewayPqJwk"));
    TrustBundleResult r = TrustBundle.load(pinnedNoCosig, asOf);
    assertFalse(r.ok());
    assertEquals(MlDsa.supported() ? TrustBundle.PQ_SIGNATURE_MISSING_REASON : TrustBundle.PQ_UNSUPPORTED_REASON, r.reason());

    Path both = scratch.resolve("both");
    TrustBundle.save(both, signed.get("jws").textValue(), jwk, signed.get("pqSignature").textValue(), signed.get("gatewayPqJwk"));
    TrustBundleResult ok = TrustBundle.load(both, asOf);
    if (MlDsa.supported()) assertTrue(ok.ok(), ok.reason());
    else assertEquals(TrustBundle.PQ_UNSUPPORTED_REASON, ok.reason());

    Path garbage = scratch.resolve("garbage");
    TrustBundle.save(garbage, signed.get("jws").textValue(), jwk);
    Files.writeString(garbage.resolve("gateway-pq-key.jwk.json"), "{not json");
    assertEquals(TrustBundle.PQ_KEY_MALFORMED_REASON, TrustBundle.load(garbage, asOf).reason());
  }

  /** ADR 032 fail-closed: without ML-DSA-65 a dual key is never loaded, and never signs with one half. */
  @Test
  void unsupportedRuntimeRefusesDualKeys() {
    Assumptions.assumeFalse(MlDsa.supported(), "this runtime has ML-DSA-65");
    assertEquals(DualOfflineKey.UNSUPPORTED_REASON,
        assertThrows(P256.KeyRefusal.class, DualOfflineKey::generate).getMessage());
    String twoBlocks = pemBlock("PRIVATE KEY", new byte[] {0x30, 0x00}) + pemBlock("PRIVATE KEY", new byte[] {0x30, 0x00});
    assertEquals(DualOfflineKey.UNSUPPORTED_REASON,
        assertThrows(P256.KeyRefusal.class, () -> DualOfflineKey.parsePem(twoBlocks)).getMessage());
    // Shape is still checked first, exactly as the reference orders it.
    assertEquals(DualOfflineKey.PEM_REASON, assertThrows(P256.KeyRefusal.class,
        () -> DualOfflineKey.parsePem(twoBlocks + pemBlock("PRIVATE KEY", new byte[] {0x30, 0x00}))).getMessage());
  }
}
