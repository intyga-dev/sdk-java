package com.intyga.verify;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.NamedParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * ML-DSA-65 (FIPS 204), pure, EMPTY context — the only ML-DSA this library uses (ADR 032).
 *
 * <p>No compile-time dependency. The JDK's own provider is used when it implements ML-DSA (JDK 24+,
 * JEP 497); otherwise BouncyCastle ({@code org.bouncycastle:bcprov-jdk18on}, 1.79 or later) is used
 * when it is on the classpath, instantiated reflectively and passed to the JCA by object — it is never
 * registered as a global provider. With neither, {@link #supported()} is false and every caller refuses
 * a dual witness or an ML-DSA-65 anchor with {@link #UNSUPPORTED_REASON}: never skipped, never counted.
 */
public final class MlDsa {
  /** The parameter-set label used everywhere in INTYGA (DEWP anchor {@code algorithm}, JWS {@code alg}). */
  public static final String ML_DSA_65 = "ML-DSA-65";
  /** DER prefix of an ML-DSA-65 SPKI: OID 2.16.840.1.101.3.4.3.18, absent parameters (22 bytes). */
  public static final String SPKI_PREFIX_HEX = "308207b2300b0609608648016503040312038207a100";
  /** A whole ML-DSA-65 SPKI: prefix plus the raw 1952-byte public key. */
  public static final int SPKI_LENGTH = 1974;
  /** The raw ML-DSA-65 public key (rho ‖ packed t1). */
  public static final int PUBLIC_KEY_LENGTH = 1952;
  /** ML-DSA-65 signature size; any other length is refused. */
  public static final int SIGNATURE_LENGTH = 3309;
  /** Seed-only PKCS#8 header (RFC 9881 {@code seed [0]}); the 32-byte seed follows. 54 bytes in all. */
  static final String SEED_ONLY_PKCS8_PREFIX_HEX = "3034020100300b060960864801650304031204228020";
  private static final String ALGORITHM_IDENTIFIER_HEX = "300b0609608648016503040312";

  /** The reason a runtime without ML-DSA-65 gives for a dual witness or an ML-DSA-65 anchor. */
  public static final String UNSUPPORTED_REASON =
      "ES256+ML-DSA-65 is unsupported: this runtime has no ML-DSA-65 implementation (JDK 24 or later,"
          + " or BouncyCastle bcprov 1.79 or later on the classpath, is required)";

  private static final byte[] SPKI_PREFIX = HexFormat.of().parseHex(SPKI_PREFIX_HEX);

  /** null = not probed; NONE = probed, unsupported; JDK = the default providers; else BouncyCastle. */
  private static volatile Object backend;
  private static final Object NONE = new Object();
  private static final Object JDK = new Object();

  private static Object backend() {
    Object b = backend;
    if (b == null) {
      synchronized (MlDsa.class) {
        b = backend;
        if (b == null) backend = b = probe();
      }
    }
    return b;
  }

  /** The JDK provider when it works, else BouncyCastle when present and working, else NONE. */
  private static Object probe() {
    if (works(null)) return JDK;
    try {
      Class<?> bc = Class.forName("org.bouncycastle.jce.provider.BouncyCastleProvider");
      Provider p = (Provider) bc.getDeclaredConstructor().newInstance();
      if (works(p)) return p;
    } catch (ReflectiveOperationException | LinkageError | RuntimeException e) {
      // BouncyCastle absent or unusable: unsupported, never a crash.
    }
    return NONE;
  }

  /**
   * A full self-test rather than a lookup: a provider that registers the name but implements a
   * different draft (or a non-empty default context) must not be trusted. Keygen from a fixed seed,
   * sign, verify, and a one-bit tamper refused.
   */
  private static boolean works(Provider p) {
    try {
      byte[] seed = new byte[32];
      Arrays.fill(seed, (byte) 0x5a);
      KeyPair kp = keyPair(p, seed);
      byte[] spki = kp.getPublic().getEncoded();
      if (spki.length != SPKI_LENGTH || !Arrays.equals(Arrays.copyOf(spki, SPKI_PREFIX.length), SPKI_PREFIX))
        return false;
      byte[] msg = "intyga-ml-dsa-self-test".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
      Signature s = signature(p);
      s.initSign(kp.getPrivate());
      s.update(msg);
      byte[] sig = s.sign();
      if (sig.length != SIGNATURE_LENGTH) return false;
      PublicKey reread = keyFactory(p).generatePublic(new X509EncodedKeySpec(spki));
      if (!verifyWith(p, reread, msg, sig)) return false;
      sig[0] ^= 1;
      return !verifyWith(p, reread, msg, sig);
    } catch (GeneralSecurityException | RuntimeException e) {
      return false;
    }
  }

  /** Whether this runtime can verify (and produce) ML-DSA-65. */
  public static boolean supported() {
    return backend() != NONE;
  }

  /** {@code "JDK"}, {@code "BouncyCastle"} or {@code "none"} — for diagnostics only. */
  public static String backendName() {
    Object b = backend();
    return b == NONE ? "none" : b == JDK ? "JDK" : "BouncyCastle";
  }

  private static Provider provider() {
    Object b = backend();
    if (b == NONE) throw new UnsupportedOperationException(UNSUPPORTED_REASON);
    return b == JDK ? null : (Provider) b;
  }

  private static KeyFactory keyFactory(Provider p) throws GeneralSecurityException {
    return p == null ? KeyFactory.getInstance("ML-DSA") : KeyFactory.getInstance("ML-DSA", p);
  }

  private static Signature signature(Provider p) throws GeneralSecurityException {
    return p == null ? Signature.getInstance("ML-DSA") : Signature.getInstance("ML-DSA", p);
  }

  private static boolean verifyWith(Provider p, PublicKey key, byte[] message, byte[] sig)
      throws GeneralSecurityException {
    Signature v = signature(p);
    v.initVerify(key);
    v.update(message);
    return v.verify(sig);
  }

  /**
   * FIPS 204 ML-DSA.KeyGen_internal(ξ): the providers draw ξ as exactly one 32-byte random read, so a
   * source that yields ξ once — and refuses any other read — reproduces the key the seed determines.
   */
  private static KeyPair keyPair(Provider p, byte[] xi) throws GeneralSecurityException {
    if (xi == null || xi.length != 32) throw new IllegalArgumentException("ML-DSA seed must be 32 bytes");
    KeyPairGenerator kpg = p == null ? KeyPairGenerator.getInstance("ML-DSA") : KeyPairGenerator.getInstance("ML-DSA", p);
    SeedOnce random = new SeedOnce(xi);
    kpg.initialize(new NamedParameterSpec(ML_DSA_65), random);
    KeyPair kp = kpg.generateKeyPair();
    if (!random.consumed) throw new GeneralSecurityException("ML-DSA key generation did not read its seed");
    return kp;
  }

  /** Yields the seed for exactly one 32-byte read; any other read fails rather than adding entropy. */
  private static final class SeedOnce extends SecureRandom {
    private static final long serialVersionUID = 1L;
    private final byte[] seed;
    private boolean consumed;

    SeedOnce(byte[] seed) {
      this.seed = seed.clone();
    }

    @Override
    public void nextBytes(byte[] bytes) {
      if (consumed || bytes.length != seed.length)
        throw new IllegalStateException("ML-DSA key generation asked for unexpected randomness");
      System.arraycopy(seed, 0, bytes, 0, seed.length);
      consumed = true;
    }
  }

  /**
   * An ML-DSA-65 public key from its exact 1974-byte SPKI (prefix checked byte for byte, so another
   * parameter set — ML-DSA-44 included — or trailing bytes never import under this label).
   *
   * @throws GeneralSecurityException when the bytes are not exactly that, or on an unsupported runtime
   */
  public static PublicKey publicKey(byte[] spki) throws GeneralSecurityException {
    if (spki == null || spki.length != SPKI_LENGTH
        || !Arrays.equals(Arrays.copyOf(spki, SPKI_PREFIX.length), SPKI_PREFIX))
      throw new GeneralSecurityException("not an ML-DSA-65 SPKI");
    Provider p;
    try {
      p = provider();
    } catch (UnsupportedOperationException e) {
      throw new GeneralSecurityException(UNSUPPORTED_REASON);
    }
    return keyFactory(p).generatePublic(new X509EncodedKeySpec(spki));
  }

  /** Whether {@code key} is an ML-DSA-65 public key (by its exact SPKI encoding). */
  public static boolean isMlDsa65(PublicKey key) {
    byte[] enc = key == null ? null : key.getEncoded();
    return enc != null && enc.length == SPKI_LENGTH
        && Arrays.equals(Arrays.copyOf(enc, SPKI_PREFIX.length), SPKI_PREFIX);
  }

  /** Pure ML-DSA-65, empty context. False on any malformed input, wrong key type or length. Never throws. */
  public static boolean verify(PublicKey key, byte[] message, byte[] signature) {
    try {
      if (!isMlDsa65(key) || signature == null || signature.length != SIGNATURE_LENGTH || message == null)
        return false;
      Provider p = provider();
      // Re-import under the active backend: a caller-built key from another provider is re-read from
      // its exact encoding instead of being handed to a provider that does not know its class.
      PublicKey k = keyFactory(p).generatePublic(new X509EncodedKeySpec(key.getEncoded()));
      return verifyWith(p, k, message, signature);
    } catch (GeneralSecurityException | RuntimeException e) {
      return false;
    }
  }

  /** Pure ML-DSA-65 (hedged, empty context) over {@code message}. */
  public static byte[] sign(PrivateKey key, byte[] message) throws GeneralSecurityException {
    Provider p;
    try {
      p = provider();
    } catch (UnsupportedOperationException e) {
      throw new GeneralSecurityException(UNSUPPORTED_REASON);
    }
    Signature s = signature(p);
    s.initSign(key);
    s.update(message);
    return s.sign();
  }

  /** The ML-DSA-65 key pair FIPS 204 KeyGen derives from the 32-byte seed ξ. */
  public static KeyPair keyPairFromSeed(byte[] xi) throws GeneralSecurityException {
    Provider p;
    try {
      p = provider();
    } catch (UnsupportedOperationException e) {
      throw new GeneralSecurityException(UNSUPPORTED_REASON);
    }
    return keyPair(p, xi);
  }

  /** The 54-byte seed-only PKCS#8 encoding (RFC 9881 {@code seed [0]}) of the seed ξ. */
  public static byte[] seedOnlyPkcs8(byte[] xi) {
    if (xi == null || xi.length != 32) throw new IllegalArgumentException("ML-DSA seed must be 32 bytes");
    byte[] prefix = HexFormat.of().parseHex(SEED_ONLY_PKCS8_PREFIX_HEX);
    byte[] out = Arrays.copyOf(prefix, prefix.length + 32);
    System.arraycopy(xi, 0, out, prefix.length, 32);
    return out;
  }

  /**
   * The seed ξ from an ML-DSA-65 PKCS#8 private key in the seed-only ({@code [0]}) or both
   * ({@code SEQUENCE { seed, expandedKey }}) form (RFC 9881). An expanded-only key carries no seed and
   * is refused (null), as is anything that is not exactly one of those layouts.
   */
  public static byte[] seedFromPkcs8(byte[] der) {
    try {
      byte[] algorithm = HexFormat.of().parseHex(ALGORITHM_IDENTIFIER_HEX);
      // PrivateKeyInfo ::= SEQUENCE { INTEGER 0, AlgorithmIdentifier, OCTET STRING privateKey }
      Der outer = Der.read(der, 0);
      if (outer == null || outer.tag != 0x30 || outer.end != der.length) return null;
      Der version = Der.read(der, outer.contentStart);
      if (version == null || version.tag != 0x02 || version.end - version.contentStart != 1
          || der[version.contentStart] != 0) return null;
      if (version.end + algorithm.length > der.length
          || !Arrays.equals(Arrays.copyOfRange(der, version.end, version.end + algorithm.length), algorithm))
        return null;
      Der octets = Der.read(der, version.end + algorithm.length);
      if (octets == null || octets.tag != 0x04 || octets.end != outer.end) return null;
      Der choice = Der.read(der, octets.contentStart);
      if (choice == null || choice.end != octets.end) return null;
      if (choice.tag == 0x80) {
        return choice.end - choice.contentStart == 32 ? Arrays.copyOfRange(der, choice.contentStart, choice.end) : null;
      }
      if (choice.tag == 0x30) {
        Der seed = Der.read(der, choice.contentStart);
        if (seed == null || seed.tag != 0x04 || seed.end - seed.contentStart != 32) return null;
        Der expanded = Der.read(der, seed.end);
        if (expanded == null || expanded.tag != 0x04 || expanded.end != choice.end) return null;
        return Arrays.copyOfRange(der, seed.contentStart, seed.end);
      }
      return null;
    } catch (RuntimeException e) {
      return null;
    }
  }

  /** One DER TLV header (definite lengths, at most 3 length bytes). */
  private record Der(int tag, int contentStart, int end) {
    static Der read(byte[] b, int at) {
      if (at + 2 > b.length) return null;
      int tag = b[at] & 0xff;
      int first = b[at + 1] & 0xff;
      int len;
      int start;
      if (first < 0x80) {
        len = first;
        start = at + 2;
      } else {
        int n = first & 0x7f;
        if (n < 1 || n > 3 || at + 2 + n > b.length) return null;
        len = 0;
        for (int i = 0; i < n; i++) len = (len << 8) | (b[at + 2 + i] & 0xff);
        start = at + 2 + n;
      }
      if (start + len > b.length) return null;
      return new Der(tag, start, start + len);
    }
  }

  /** SHA-256, for the vector derivation ξ = SHA-256(UTF-8(seed text)) and key fingerprints. */
  static byte[] sha256(byte[] data) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(data);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  private MlDsa() {}
}
