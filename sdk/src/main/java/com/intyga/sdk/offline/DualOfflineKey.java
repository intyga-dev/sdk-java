package com.intyga.sdk.offline;

import com.intyga.verify.DualSignature;
import com.intyga.verify.MlDsa;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A dual offline signing key (ADR 032, DIV §4.4.2a): a P-256 key and an ML-DSA-65 key generated for
 * the pair. It signs an {@code ES256+ML-DSA-65} dual witness and never plain ES256 with its P-256
 * half. Port of {@code DualPrivateKey} and its helpers in {@code packages/sdk/src/offline.ts}.
 *
 * <p>The key file is PEM holding exactly two PKCS#8 {@code PRIVATE KEY} blocks, P-256 first and
 * ML-DSA-65 second (what {@code intyga keygen --offline --pq} writes). The ML-DSA-65 block is written
 * in the seed-only form (RFC 9881 {@code seed [0]}, 54 bytes DER); the reader accepts seed-only and
 * seed+expanded ("both") and derives the key from the seed by FIPS 204 KeyGen, so no provider's
 * private-key import format matters. An expanded-only ML-DSA key carries no seed and is refused.
 */
public final class DualOfflineKey {
  /** Refusal text for a malformed dual key file. Identical in every SDK. */
  public static final String PEM_REASON =
      "a dual offline key file must hold exactly two PRIVATE KEY (PKCS#8) blocks: the P-256 key, then the ML-DSA-65 key";
  /** Refusal text on a runtime without ML-DSA-65. Identical in every SDK. */
  public static final String UNSUPPORTED_REASON =
      "this is a dual ES256+ML-DSA-65 key, but this runtime has no ML-DSA-65 support — refusing rather than signing with one half";

  private static final Pattern PEM_BLOCK =
      Pattern.compile("-----BEGIN ([A-Z0-9 ]+)-----([\\s\\S]*?)-----END \\1-----");

  private final ECPrivateKey p256;
  private final ECPublicKey p256Public;
  private final byte[] mlDsaSeed;
  private final KeyPair mlDsa;
  private final String publicKey;

  private DualOfflineKey(ECPrivateKey p256, ECPublicKey p256Public, byte[] mlDsaSeed, KeyPair mlDsa) {
    this.p256 = p256;
    this.p256Public = p256Public;
    this.mlDsaSeed = mlDsaSeed.clone();
    this.mlDsa = mlDsa;
    this.publicKey = DualSignature.encode(p256Public, mlDsa.getPublic());
  }

  /**
   * A dual key from a P-256 private key and the 32-byte ML-DSA-65 seed ξ (FIPS 204 KeyGen).
   *
   * @throws P256.KeyRefusal with {@link #UNSUPPORTED_REASON} on a runtime without ML-DSA-65, or when
   *     the P-256 key is not one
   */
  public static DualOfflineKey of(PrivateKey p256, byte[] mlDsaSeed) throws P256.KeyRefusal {
    if (!MlDsa.supported()) throw new P256.KeyRefusal(UNSUPPORTED_REASON);
    PrivateKey ec = P256.requireP256(p256);
    if (mlDsaSeed == null || mlDsaSeed.length != 32) throw new P256.KeyRefusal(PEM_REASON);
    KeyPair ml;
    try {
      ml = MlDsa.keyPairFromSeed(mlDsaSeed);
    } catch (GeneralSecurityException e) {
      throw new P256.KeyRefusal(PEM_REASON);
    }
    byte[] probe = "intyga dual offline signing key".getBytes(StandardCharsets.UTF_8);
    try {
      ECPublicKey pub = P256.derivePublicKey(ec, probe, P256.sign(ec, probe));
      return new DualOfflineKey((ECPrivateKey) ec, pub, mlDsaSeed, ml);
    } catch (GeneralSecurityException | ClassCastException e) {
      throw new P256.KeyRefusal(PEM_REASON);
    }
  }

  /**
   * Whether {@code text} is a PEM with more than one private-key block — the dual path. A single-key
   * input (one key block, or DER) is the ES256 path and returns false. Only blocks whose label ends in
   * {@code PRIVATE KEY} are counted, so what {@code openssl ecparam -genkey} writes (an
   * {@code EC PARAMETERS} block, then one {@code EC PRIVATE KEY}) stays a single P-256 key.
   */
  static boolean isMultiBlockPem(String text) {
    if (text == null || !text.contains("-----BEGIN")) return false;
    Matcher m = PEM_BLOCK.matcher(text);
    int n = 0;
    while (m.find()) if (m.group(1).endsWith("PRIVATE KEY")) n++;
    return n > 1;
  }

  /**
   * Read a dual key file (see the class comment).
   *
   * @throws P256.KeyRefusal with {@link #PEM_REASON} for any other shape, or {@link #UNSUPPORTED_REASON}
   */
  public static DualOfflineKey parsePem(String text) throws P256.KeyRefusal {
    if (text == null) throw new P256.KeyRefusal(PEM_REASON);
    Matcher m = PEM_BLOCK.matcher(text);
    List<String[]> blocks = new ArrayList<>();
    while (m.find()) blocks.add(new String[] {m.group(1), m.group(2)});
    if (blocks.size() != 2 || blocks.stream().anyMatch(b -> !"PRIVATE KEY".equals(b[0])))
      throw new P256.KeyRefusal(PEM_REASON);
    if (!MlDsa.supported()) throw new P256.KeyRefusal(UNSUPPORTED_REASON);
    PrivateKey ec;
    byte[] seed;
    try {
      ec = P256.requireP256(P256.parsePkcs8(base64Body(blocks.get(0)[1])));
      seed = MlDsa.seedFromPkcs8(base64Body(blocks.get(1)[1]));
    } catch (P256.KeyRefusal | IllegalArgumentException e) {
      throw new P256.KeyRefusal(PEM_REASON);
    }
    if (seed == null) throw new P256.KeyRefusal(PEM_REASON);
    return of(ec, seed);
  }

  private static byte[] base64Body(String body) {
    if (body.indexOf(':') >= 0) throw new IllegalArgumentException("encrypted PEM");
    return Base64.getMimeDecoder().decode(body.trim());
  }

  /** Generate a fresh dual key (for {@code keygen --offline --pq}). */
  public static DualOfflineKey generate() throws P256.KeyRefusal {
    if (!MlDsa.supported()) throw new P256.KeyRefusal(UNSUPPORTED_REASON);
    try {
      KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
      ec.initialize(new ECGenParameterSpec("secp256r1"));
      byte[] seed = new byte[32];
      new SecureRandom().nextBytes(seed);
      return of(ec.generateKeyPair().getPrivate(), seed);
    } catch (GeneralSecurityException e) {
      throw new P256.KeyRefusal("could not generate a dual offline key: " + e.getMessage());
    }
  }

  /** The private key file: two PKCS#8 PEM blocks, P-256 first, ML-DSA-65 in the seed-only form. */
  public String toPem() {
    return pem(p256.getEncoded()) + pem(MlDsa.seedOnlyPkcs8(mlDsaSeed));
  }

  private static String pem(byte[] der) {
    String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(der);
    return "-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----\n";
  }

  /** The 2065-byte dual public key, base64 — what the approver registers and the envelope carries. */
  public String publicKey() {
    return publicKey;
  }

  /** The DIV §4.4.2a dual signature over {@code payload}: ES256 (P1363) ‖ ML-DSA-65 (pure, empty context). */
  public String sign(String payload) throws GeneralSecurityException {
    return DualSignature.sign(payload, p256, mlDsa.getPrivate());
  }

  /** The P-256 half's public key (for tests and diagnostics; never a key to trust on its own). */
  ECPublicKey p256Public() {
    return p256Public;
  }
}
