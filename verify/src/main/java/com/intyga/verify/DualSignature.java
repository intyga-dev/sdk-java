package com.intyga.verify;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;

/**
 * ADR 032 / DIV §4.4.2a: the INTYGA hybrid witness {@code ES256+ML-DSA-65}. Two standard primitives
 * over one tagged message, both of which MUST verify. Byte contract (identical in every port):
 *
 * <pre>
 *   M         = ASCII("INTYGA-DUAL-SIG-V1:ES256+ML-DSA-65") ‖ 0x00 ‖ UTF-8(signed payload)
 *   publicKey = P-256 SPKI (91 bytes, uncompressed point) ‖ ML-DSA-65 SPKI (1974 bytes) = 2065 bytes
 *   signature = ECDSA r ‖ s (IEEE P1363, 64 bytes) ‖ ML-DSA-65 signature (3309 bytes) = 3373 bytes
 * </pre>
 *
 * The ES256 half is ECDSA P-256 / SHA-256 over M; the ML-DSA half is pure ML-DSA-65 with an EMPTY
 * context over M. DER is never accepted inside the dual layout. A runtime without ML-DSA-65
 * ({@link MlDsa#supported()}) refuses every dual witness with {@link MlDsa#UNSUPPORTED_REASON}.
 */
public final class DualSignature {
  /** The {@code sigAlg} label of a dual witness: verified as dual or refused, never retried as ES256. */
  public static final String DUAL_SIG_ALG = "ES256+ML-DSA-65";
  /** Domain tag; the trailing 0x00 is appended by {@link #message} and never occurs in JCS. */
  public static final String DUAL_SIG_TAG = "INTYGA-DUAL-SIG-V1:ES256+ML-DSA-65";
  public static final String P256_SPKI_PREFIX_HEX = "3059301306072a8648ce3d020106082a8648ce3d030107034200";
  public static final int P256_SPKI_LENGTH = 91;
  public static final int DUAL_PUBLIC_KEY_LENGTH = P256_SPKI_LENGTH + MlDsa.SPKI_LENGTH; // 2065
  public static final int DUAL_SIGNATURE_LENGTH = 64 + MlDsa.SIGNATURE_LENGTH; // 3373

  private static final byte[] P256_PREFIX = HexFormat.of().parseHex(P256_SPKI_PREFIX_HEX);
  private static final byte[] ML_DSA_PREFIX = HexFormat.of().parseHex(MlDsa.SPKI_PREFIX_HEX);

  /** The two components of a decoded dual key, both still as SPKI DER. */
  public record Parts(byte[] p256Spki, byte[] mlDsaSpki) {}

  /**
   * RFC 4648 §4 base64, standard alphabet, padded and canonical — the only spelling ADR 032 defines
   * for the dual key and signature. Re-encoding must reproduce the input exactly (non-zero trailing
   * bits, missing padding, base64url and whitespace are all refused). Null when it is not.
   */
  static byte[] strictBase64(String value) {
    if (value == null || value.length() % 4 != 0) return null;
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
          || c == '+' || c == '/' || (c == '=' && i >= value.length() - 2);
      if (!ok) return null;
    }
    try {
      byte[] bytes = Base64.getDecoder().decode(value);
      return Base64.getEncoder().encodeToString(bytes).equals(value) ? bytes : null;
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  /** M = tag ‖ 0x00 ‖ UTF-8(payload). */
  public static byte[] message(String payload) {
    byte[] tag = DUAL_SIG_TAG.getBytes(StandardCharsets.US_ASCII);
    byte[] body = payload.getBytes(StandardCharsets.UTF_8);
    byte[] out = new byte[tag.length + 1 + body.length];
    System.arraycopy(tag, 0, out, 0, tag.length);
    out[tag.length] = 0;
    System.arraycopy(body, 0, out, tag.length + 1, body.length);
    return out;
  }

  /**
   * Split a decoded 2065-byte dual key after checking the length, both fixed prefixes byte for byte
   * and the uncompressed-point marker. On-curve is checked when the P-256 half is imported. Null on any
   * deviation.
   */
  public static Parts parseBytes(byte[] bytes) {
    if (bytes == null || bytes.length != DUAL_PUBLIC_KEY_LENGTH) return null;
    byte[] p256 = Arrays.copyOfRange(bytes, 0, P256_SPKI_LENGTH);
    byte[] mlDsa = Arrays.copyOfRange(bytes, P256_SPKI_LENGTH, bytes.length);
    if (!Arrays.equals(Arrays.copyOf(p256, P256_PREFIX.length), P256_PREFIX)) return null;
    if (!Arrays.equals(Arrays.copyOf(mlDsa, ML_DSA_PREFIX.length), ML_DSA_PREFIX)) return null;
    // 0x04 = uncompressed point (the prefix ends in the BIT STRING header, so this is the point byte).
    if (p256[P256_PREFIX.length] != 0x04) return null;
    return new Parts(p256, mlDsa);
  }

  /** Parse a base64 dual key (strict standard alphabet, padded). Null when it is not one. */
  public static Parts parse(String publicKeyB64) {
    byte[] bytes = strictBase64(publicKeyB64);
    return bytes == null ? null : parseBytes(bytes);
  }

  /** True when {@code publicKeyB64} is a well-formed dual key by layout (prefixes and length). */
  public static boolean isDualPublicKey(String publicKeyB64) {
    return parse(publicKeyB64) != null;
  }

  /** The P-256 component as a validated key (on-curve, exact SPKI). */
  private static ECPublicKey p256Of(Parts parts) throws Ecdsa.Refusal {
    return Ecdsa.parseSpkiP256(parts.p256Spki());
  }

  /**
   * The P-256 component's point as {@code p256:<x>:<y>} (lowercase hex, 64 digits each) — the same
   * identity the verifier gives a P-256 SPKI or COSE key. Used ONLY for distinct-key counting (quorum,
   * DIV §4.4.6), where a dual key and its P-256 component are the same key. Never a trust decision.
   */
  static String p256Identity(String publicKeyB64) {
    Parts parts = parse(publicKeyB64);
    if (parts == null) return null;
    try {
      ECPublicKey ec = p256Of(parts);
      return String.format(Locale.ROOT, "p256:%064x:%064x", ec.getW().getAffineX(), ec.getW().getAffineY());
    } catch (Ecdsa.Refusal e) {
      return null;
    }
  }

  /**
   * Verify an {@code ES256+ML-DSA-65} dual signature over {@code payload} (the canonical payload, or a
   * DEWP leaf's {@code signedPayload}) under a TRUSTED dual key. Both halves must verify; any other
   * outcome — including an unsupported runtime — is false. Never throws.
   */
  public static boolean verify(String publicKeyB64, String payload, String signatureB64) {
    try {
      if (payload == null) return false;
      Parts parts = parse(publicKeyB64);
      if (parts == null) return false;
      byte[] sig = strictBase64(signatureB64);
      if (sig == null || sig.length != DUAL_SIGNATURE_LENGTH) return false;
      ECPublicKey ec = p256Of(parts);
      PublicKey mlDsa = MlDsa.publicKey(parts.mlDsaSpki());
      byte[] m = message(payload);
      byte[] rs = Arrays.copyOfRange(sig, 0, 64);
      boolean ecOk = p1363InRange(rs) && verifyP1363(ec, m, rs);
      boolean mlOk = MlDsa.verify(mlDsa, m, Arrays.copyOfRange(sig, 64, sig.length));
      return ecOk && mlOk;
    } catch (Ecdsa.Refusal | GeneralSecurityException | RuntimeException e) {
      return false;
    }
  }

  /** r and s in [1, n-1] — the CVE-2022-21449 guard {@link Ecdsa} applies to every ES256 check. */
  private static boolean p1363InRange(byte[] rs) {
    BigInteger n = Ecdsa.P256.getOrder();
    BigInteger r = new BigInteger(1, Arrays.copyOfRange(rs, 0, 32));
    BigInteger s = new BigInteger(1, Arrays.copyOfRange(rs, 32, 64));
    return r.signum() > 0 && r.compareTo(n) < 0 && s.signum() > 0 && s.compareTo(n) < 0;
  }

  private static boolean verifyP1363(ECPublicKey key, byte[] message, byte[] rs) throws GeneralSecurityException {
    Signature v = Signature.getInstance("SHA256withECDSAinP1363Format");
    v.initVerify(key);
    v.update(message);
    return v.verify(rs);
  }

  /**
   * Produce a dual signature (for producers and tests; a relying party never needs it). The P-256 key
   * MUST be one generated for this pair and never used for a plain ES256 witness (ADR 032).
   */
  public static String sign(String payload, ECPrivateKey p256, PrivateKey mlDsa) throws GeneralSecurityException {
    if (!MlDsa.supported()) throw new GeneralSecurityException(MlDsa.UNSUPPORTED_REASON);
    byte[] m = message(payload);
    Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
    s.initSign(p256);
    s.update(m);
    byte[] ec = s.sign();
    byte[] ml = MlDsa.sign(mlDsa, m);
    if (ec.length != 64 || ml.length != MlDsa.SIGNATURE_LENGTH)
      throw new GeneralSecurityException("dual signature halves have unexpected lengths");
    byte[] out = Arrays.copyOf(ec, DUAL_SIGNATURE_LENGTH);
    System.arraycopy(ml, 0, out, 64, ml.length);
    return Base64.getEncoder().encodeToString(out);
  }

  /** Encode a dual public key from its two halves (P-256, ML-DSA-65); refuses anything else. */
  public static String encode(ECPublicKey p256, PublicKey mlDsa) {
    byte[] a = p256.getEncoded();
    byte[] b = mlDsa.getEncoded();
    byte[] out = Arrays.copyOf(a, a.length + b.length);
    System.arraycopy(b, 0, out, a.length, b.length);
    if (parseBytes(out) == null) throw new IllegalArgumentException("keys do not form an ES256+ML-DSA-65 dual key");
    return Base64.getEncoder().encodeToString(out);
  }

  /** The self-certifying DID of a key: {@code did:intyga:key:} + base64url(SHA-256(its bytes)). */
  public static String selfCertifyingDid(String publicKeyB64) {
    byte[] bytes = Base64.getDecoder().decode(publicKeyB64);
    return "did:intyga:key:" + Base64.getUrlEncoder().withoutPadding().encodeToString(MlDsa.sha256(bytes));
  }

  private DualSignature() {}
}
