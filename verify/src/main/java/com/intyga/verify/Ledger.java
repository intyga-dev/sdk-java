package com.intyga.verify;

import java.nio.charset.StandardCharsets;
import java.security.interfaces.ECPublicKey;
import java.security.PublicKey;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.Map;
import java.util.LinkedHashSet;
import java.util.function.Function;

/**
 * DEWP audit-ledger verification (docs/DEWP.md) — Java port. Its portable canonical primitives match
 * {@code @intyga/verify} (ledger-*.ts) and the Go/Rust/Python ports, locked by
 * {@code packages/mcp-schemas/vectors/ledger-vectors.json}.
 *
 * <p>Domain separation: 0x00 leaf, 0x01 node, 0x02 empty root, 0x03 anchor. Node children are
 * hex-decoded to raw bytes before hashing; the leaf {@code metadata} element is a JCS (sorted-key)
 * string.
 */
public final class Ledger {

  private static final HexFormat HEX = HexFormat.of();

  /** Lowercase hex SHA-256 of the UTF-8 bytes. */
  public static String sha256Hex(String data) {
    return HEX.formatHex(WebAuthnSupport.sha256(data.getBytes(StandardCharsets.UTF_8)));
  }

  private static String sha256Hex(byte[] data) {
    return HEX.formatHex(WebAuthnSupport.sha256(data));
  }

  /** sha256(0x00 || UTF8(preimage)). */
  public static String hashLeaf(String preimage) {
    byte[] utf8 = preimage.getBytes(StandardCharsets.UTF_8);
    byte[] buf = new byte[1 + utf8.length];
    buf[0] = 0x00;
    System.arraycopy(utf8, 0, buf, 1, utf8.length);
    return sha256Hex(buf);
  }

  /** sha256(0x01 || rawBytes(left) || rawBytes(right)). Order encodes position. */
  public static String hashPair(String leftHex, String rightHex) {
    byte[] left = HEX.parseHex(leftHex);
    byte[] right = HEX.parseHex(rightHex);
    byte[] buf = new byte[1 + left.length + right.length];
    buf[0] = 0x01;
    System.arraycopy(left, 0, buf, 1, left.length);
    System.arraycopy(right, 0, buf, 1 + left.length, right.length);
    return sha256Hex(buf);
  }

  /** sha256(0x02) (DEWP §5.1.1). */
  public static String emptyRoot() {
    return sha256Hex(new byte[] {0x02});
  }

  /** Merkle root over ordered leaves (duplicate-last on odd levels). Empty ⇒ {@link #emptyRoot()}. */
  public static String merkleRoot(List<String> leaves) {
    if (leaves.isEmpty()) {
      return emptyRoot();
    }
    List<String> level = leaves;
    while (level.size() > 1) {
      List<String> next = new ArrayList<>((level.size() + 1) / 2);
      for (int i = 0; i < level.size(); i += 2) {
        String left = level.get(i);
        String right = i + 1 < level.size() ? level.get(i + 1) : left; // duplicate-last
        next.add(hashPair(left, right));
      }
      level = next;
    }
    return level.get(0);
  }

  /** One leaf→root Merkle path step (DEWP §5.1.6). {@code siblingPosition} is "LEFT" or "RIGHT". */
  public record LedgerProofStep(String siblingHash, String siblingPosition) {}

  /**
   * The leaf's position and its tree's leaf count. REQUIRED, per DEWP §3 invariant 3 ("The bounds
   * are REQUIRED, not advisory") and §11.1: they turn "is there SOME path from this leaf to this
   * root" into "is this leaf at this position".
   */
  public record ProofBounds(int index, int leafCount) {}

  /**
   * Audit-path length for a duplicate-last tree of {@code leafCount} leaves: ceil(log2(n)), or 0
   * when n &lt;= 1 (DEWP §11.1 check 2).
   */
  public static int expectedPathLength(int leafCount) {
    if (leafCount <= 1) {
      return 0;
    }
    int n = 0;
    for (int size = leafCount; size > 1; size = (size + 1) / 2) {
      n++;
    }
    return n;
  }

  /** Whether s is exactly 64 lowercase hex characters (DEWP §4.4). */
  private static boolean isHash64(String s) {
    if (s == null || s.length() != 64) {
      return false;
    }
    for (int i = 0; i < 64; i++) {
      char c = s.charAt(i);
      if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
        return false;
      }
    }
    return true;
  }

  /**
   * Recomputes the root from a leaf + its leaf→root proof, bounded by the leaf's position (DEWP
   * §11.2 reference implementation).
   *
   * <p>Bounds are what make this a proof of MEMBERSHIP rather than a proof that A path exists:
   * this tree pads an unpaired trailing node by hashing it against ITSELF, so a path built for a
   * nonexistent index recomputes the real root exactly. DEWP §11.1 states outright that an
   * implementation stopping at root recomputation is non-conformant.
   */
  public static boolean verifyMerkleProof(
      String leaf, List<LedgerProofStep> proof, String root, ProofBounds bounds) {
    // A total boolean predicate, like the TS reference: this package is the trust anchor a relying
    // party calls, and a missing bounds/proof must refuse rather than throw out of a method whose
    // whole contract is "true or false".
    if (bounds == null || proof == null) {
      return false;
    }
    if (!isHash64(leaf) || !isHash64(root)) {
      return false;
    }
    if (bounds.leafCount() < 1 || bounds.index() < 0 || bounds.index() >= bounds.leafCount()) {
      return false;
    }
    if (proof.size() != expectedPathLength(bounds.leafCount())) {
      return false;
    }
    int idx = bounds.index();
    int levelSize = bounds.leafCount();
    String node = leaf;
    for (LedgerProofStep step : proof) {
      if (step == null || !isHash64(step.siblingHash())) {
        return false;
      }
      // The side follows from the index; a prover-chosen side would restore the flexibility the
      // length check just removed.
      String expectedSide = idx % 2 == 1 ? "LEFT" : "RIGHT";
      if (!expectedSide.equals(step.siblingPosition())) {
        return false;
      }
      // Self-pairing is legitimate ONLY at the unpaired end of an odd-sized level. Anywhere else
      // it is the signature of an index pointing into padding — this is the check that actually
      // closes the forgery, because leafCount arrives inside the proof and a prover can inflate it.
      boolean selfPaired = step.siblingHash().equals(node);
      boolean legitimatelyUnpaired = idx == levelSize - 1 && levelSize % 2 == 1;
      if (selfPaired && !legitimatelyUnpaired) {
        return false;
      }
      node = "LEFT".equals(step.siblingPosition())
          ? hashPair(step.siblingHash(), node)
          : hashPair(node, step.siblingHash());
      idx /= 2;
      levelSize = (levelSize + 1) / 2;
    }
    return node.equals(root);
  }

  /** The DEWP intyga.v1 profile row (18 fields, tenantSeq last). Nulls are significant and signed. */
  public record AuditLeaf(
      String seq,
      String tenantSeq,
      String createdAt,
      String event,
      String outcome,
      String detail,
      Object metadata,
      String signerDid,
      String signerPublicKey,
      String signedPayload,
      String signature,
      String sigAlg,
      boolean isBillable,
      String tenantId,
      String actorNodeId,
      String subjectNodeId,
      String edgeId,
      String challengeId) {}

  /**
   * The 18-element JCS array; {@code metadata} is embedded as its own JCS string. Throws
   * {@link Canonical.NonPortableValueException} when metadata carries a number the ports
   * canonicalize differently (DEWP §4.3.1) — a conformant producer never commits such a value, so
   * this is reachable only for a foreign or legacy leaf. This port refuses, like Go, surfacing "I
   * cannot canonicalize this" instead of a hash the TS/Rust/Python verifiers would compute
   * differently.
   */
  public static String canonicalPreimage(AuditLeaf row) {
    String metadataStr =
        row.metadata() == null ? "null" : Canonical.stableStringify(row.metadata());
    List<Object> arr = Arrays.asList(
        row.seq(),
        row.createdAt(),
        row.event(),
        row.outcome(),
        row.detail(),
        metadataStr,
        row.signerDid(),
        row.signerPublicKey(),
        row.signedPayload(),
        row.signature(),
        row.sigAlg(),
        row.isBillable(),
        row.tenantId(),
        row.actorNodeId(),
        row.subjectNodeId(),
        row.edgeId(),
        row.challengeId(),
        row.tenantSeq());
    return Canonical.stableStringify(arr);
  }

  /** Leaf hash over the full row content. Throws only when {@link #canonicalPreimage} does. */
  public static String leafHash(AuditLeaf row) {
    return hashLeaf(canonicalPreimage(row));
  }

  /**
   * A two-hop DEWP proof. The four position fields are REQUIRED by the normative inclusion-proof
   * JSON Schema and by DEWP §3 invariant 3; a proof that cannot say where its leaf sits does not
   * establish inclusion.
   */
  public record InclusionProof(
      String leaf,
      String blockRoot,
      List<LedgerProofStep> blockProof,
      int leafIndex,
      int blockLeafCount,
      List<LedgerProofStep> checkpointProof,
      int checkpointLeafIndex,
      int checkpointLeafCount,
      String checkpointRoot, String seq, String anchorRef, Boolean anchored,
      Boolean externallyAnchored, Integer externallyAnchoredRequired) {
    public InclusionProof(String leaf, String blockRoot, List<LedgerProofStep> blockProof,
        int leafIndex, int blockLeafCount, List<LedgerProofStep> checkpointProof,
        int checkpointLeafIndex, int checkpointLeafCount, String checkpointRoot) {
      this(leaf, blockRoot, blockProof, leafIndex, blockLeafCount, checkpointProof,
          checkpointLeafIndex, checkpointLeafCount, checkpointRoot, null, null, null, null, null);
    }
  }

  /**
   * Leaf → block root, then hashLeaf(block root) → daily root, each hop bounded by its position
   * (DEWP §3 invariant 3, steps 1 and 2).
   */
  public static boolean verifyInclusionProof(InclusionProof proof, String dailyRoot) {
    if (!verifyMerkleProof(
        proof.leaf(),
        proof.blockProof(),
        proof.blockRoot(),
        new ProofBounds(proof.leafIndex(), proof.blockLeafCount()))) {
      return false;
    }
    return verifyMerkleProof(
        hashLeaf(proof.blockRoot()),
        proof.checkpointProof(),
        dailyRoot,
        new ProofBounds(proof.checkpointLeafIndex(), proof.checkpointLeafCount()));
  }

  /**
   * The signable part of an anchor (DEWP §5.2): the root, the checkpoint's claimed time, the issuer
   * and algorithm, and the checkpoint's POSITION — its global seq range and §5.4 chain hash. The
   * position is what makes an external witness evidence about one checkpoint rather than about a
   * root string that could be recomputed and witnessed at any later time.
   */
  public record AnchorInput(String dailyRoot, String timestamp, String issuer, String algorithm,
      String seqStart, String seqEnd, String chainHash) {}

  /** JCS of [dailyRoot, timestamp, issuer, algorithm, seqStart, seqEnd, chainHash]. */
  public static String anchorPreimage(AnchorInput a) {
    // `issuer` is a URL and can carry a query string, so it needs JS-compatible string escaping
    // too. All seven elements are strings, so the non-portable-number refusal is unreachable here.
    return Canonical.stableStringify(
        Arrays.asList(nz(a.dailyRoot()), nz(a.timestamp()), nz(a.issuer()), nz(a.algorithm()),
            nz(a.seqStart()), nz(a.seqEnd()), nz(a.chainHash())));
  }

  private static final java.time.format.DateTimeFormatter DEWP_TIMESTAMP =
      java.time.format.DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'")
          .withZone(java.time.ZoneOffset.UTC)
          .withResolverStyle(java.time.format.ResolverStyle.STRICT);

  /**
   * Milliseconds since the epoch for an exact DEWP §4.3 timestamp (YYYY-MM-DDTHH:mm:ss.sssZ), or null.
   * Strict (and round-tripped) so every port reads the same instant from the same bytes.
   */
  public static Long parseAnchorTimestampMs(String ts) {
    if (ts == null || !ts.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z")) return null;
    try {
      java.time.Instant instant = java.time.Instant.from(DEWP_TIMESTAMP.parse(ts));
      return DEWP_TIMESTAMP.format(instant).equals(ts) ? instant.toEpochMilli() : null;
    } catch (RuntimeException e) {
      return null;
    }
  }

  /**
   * All seven signed fields have the shapes DEWP §5.2 requires. A missing position field is refused
   * rather than hashed: the preimage would not be one any conformant producer signed.
   */
  public static boolean isWellFormedAnchor(AnchorInput a) {
    // §5.2 algorithm registry: the label is signed, so any other one is not a §5.2 anchor at all.
    return a != null && a.dailyRoot() != null && a.dailyRoot().matches("[0-9a-f]{64}")
        && parseAnchorTimestampMs(a.timestamp()) != null && a.issuer() != null
        && ANCHOR_ALGORITHMS.contains(a.algorithm())
        && a.seqStart() != null && a.seqStart().matches("[0-9]{1,20}")
        && a.seqEnd() != null && a.seqEnd().matches("[0-9]{1,20}")
        && a.chainHash() != null && a.chainHash().matches("[0-9a-f]{64}");
  }

  /**
   * The DEWP §5.2 anchor algorithm registry. {@code ML-DSA-65} (ADR 032) is pure ML-DSA-65 with an
   * empty context over the raw 32-byte digest, under a 1974-byte SPKI, with a 3309-byte signature.
   */
  public static final List<String> ANCHOR_ALGORITHMS = List.of("ES256", "Ed25519", "RSA-PSS", MlDsa.ML_DSA_65);

  /**
   * The RAW 32-byte anchor digest, sha256(0x03 || UTF8(anchorPreimage)). These bytes — never their
   * hex text — are the message an anchor issuer signs (DEWP §5.2).
   */
  private static byte[] anchorDigest(AnchorInput a) {
    byte[] preimage = anchorPreimage(a).getBytes(StandardCharsets.UTF_8);
    byte[] buf = new byte[1 + preimage.length];
    buf[0] = 0x03;
    System.arraycopy(preimage, 0, buf, 1, preimage.length);
    return WebAuthnSupport.sha256(buf);
  }

  /** sha256(0x03 || UTF8(anchorPreimage)) as lowercase hex. */
  public static String anchorDigestHex(AnchorInput a) {
    return HEX.formatHex(anchorDigest(a));
  }

  /** An anchor plus its issuer's base64 ECDSA signature over the raw anchor digest (DEWP §5.2). */
  public record SignedAnchor(
      String dailyRoot,
      String timestamp,
      String issuer,
      String algorithm,
      String keyId,
      String signature,
      String kind,
      String evidence,
      String seqStart,
      String seqEnd,
      String chainHash) {

    /** Without the position fields: such an anchor is not well-formed and never verifies. */
    public SignedAnchor(String dailyRoot, String timestamp, String issuer, String algorithm,
        String keyId, String signature, String kind, String evidence) {
      this(dailyRoot, timestamp, issuer, algorithm, keyId, signature, kind, evidence, null, null, null);
    }

    /** Without the position fields: such an anchor is not well-formed and never verifies. */
    public SignedAnchor(String dailyRoot, String timestamp, String issuer, String algorithm,
        String keyId, String signature) {
      this(dailyRoot, timestamp, issuer, algorithm, keyId, signature, null, null, null, null, null);
    }

    public AnchorInput anchorInput() {
      return new AnchorInput(dailyRoot, timestamp, issuer, algorithm, seqStart, seqEnd, chainHash);
    }
  }

  /** DEWP §5.3 default bound on an external witness's lag behind the checkpoint's claimed time. */
  public static final long DEFAULT_MAX_ANCHOR_LAG_SECONDS = 86_400;
  /** Tolerated witness time BEFORE the checkpoint's claimed time (producer clock ahead). */
  public static final long ANCHOR_CLOCK_SKEW_SECONDS = 300;

  /**
   * {@code maxAnchorLagSeconds} null ⇒ {@link #DEFAULT_MAX_ANCHOR_LAG_SECONDS}.
   *
   * <p>{@code requiredAlgorithms} (ADR 032 / DEWP §5.3): for each listed algorithm at least one anchor
   * that COUNTS toward the quorum must carry it, and only DEWP-signed (SELF) anchors satisfy it — their
   * signature is checked under the labelled algorithm, whereas an external witness's label is the
   * producer's claim. An algorithm this verifier does not support refuses the whole quorum. A
   * {@code null} entry (which is also how a non-string JSON entry binds) is refused as malformed.
   */
  public record AnchorPolicy(int requiredAnchors, List<String> trustedIssuers, String quorum,
      Long maxAnchorLagSeconds,
      @com.fasterxml.jackson.databind.annotation.JsonDeserialize(using = StrictStringList.class)
      List<String> requiredAlgorithms) {
    public AnchorPolicy(int requiredAnchors, List<String> trustedIssuers, String quorum) {
      this(requiredAnchors, trustedIssuers, quorum, null, null);
    }

    /** Source-compatible constructor for callers predating {@code requiredAlgorithms}. */
    public AnchorPolicy(int requiredAnchors, List<String> trustedIssuers, String quorum,
        Long maxAnchorLagSeconds) {
      this(requiredAnchors, trustedIssuers, quorum, maxAnchorLagSeconds, null);
    }
  }

  /**
   * Binds a JSON array of strings; a non-array, or any non-string element, binds as a list holding
   * {@code null} so the verifier refuses it as malformed instead of coercing it (Jackson would read
   * {@code 5} as {@code "5"}).
   */
  static final class StrictStringList extends com.fasterxml.jackson.databind.JsonDeserializer<List<String>> {
    @Override
    public List<String> deserialize(com.fasterxml.jackson.core.JsonParser p,
        com.fasterxml.jackson.databind.DeserializationContext ctxt) throws java.io.IOException {
      com.fasterxml.jackson.databind.JsonNode node = p.readValueAsTree();
      List<String> out = new ArrayList<>();
      if (node == null || !node.isArray()) {
        out.add(null);
        return out;
      }
      for (com.fasterxml.jackson.databind.JsonNode n : node) out.add(n.isTextual() ? n.textValue() : null);
      return out;
    }

    @Override
    public List<String> getNullValue(com.fasterxml.jackson.databind.DeserializationContext ctxt) {
      List<String> out = new ArrayList<>();
      out.add(null);
      return out;
    }

    @Override
    public Object getAbsentValue(com.fasterxml.jackson.databind.DeserializationContext ctxt) {
      return null;
    }
  }
  /** {@code witnessTimes}: authenticated external witness time per issuer (Unix seconds, earliest). */
  public record AnchorQuorumResult(boolean ok, List<String> verifiedIssuers, boolean divergence,
      String reason, String note, Map<String, Long> witnessTimes) {}
  /**
   * The checkpoint anchors are counted FOR; every non-null field must equal the anchor's. One with a
   * null {@code anchoredAt} counts no EXTERNAL witness: its time bound has nothing trusted to use.
   */
  public record ExpectedCheckpoint(String seqStart, String seqEnd, String chainHash, String anchoredAt) {}

  /**
   * A checkpoint record the CALLER holds — normally a chain-verified line of the published roots file
   * (DEWP §5.4.1). Every field but {@code root} may be null; a present field is binding.
   */
  public record TrustedCheckpoint(String root, String seqStart, String seqEnd, Integer entryCount,
      String anchoredAt, String chainHash) {}

  /**
   * Why a proof's prover-supplied leaf counts cannot belong to a checkpoint committing
   * {@code entryCount} events (the sum of its blocks' leaf counts), or null (DEWP §17.3).
   */
  public static String leafCountMismatch(InclusionProof p, Integer entryCount) {
    if (entryCount == null || entryCount < 0) return null;
    long n = entryCount, block = p.blockLeafCount(), cps = p.checkpointLeafCount();
    if (cps > n || block + cps - 1 > n || (cps == 1 && block != n))
      return "proof claims " + block + " leaves in its block and " + cps
          + " block(s) under the checkpoint, which cannot sum to the checkpoint's " + n + " committed events";
    return null;
  }

  /** Full §5.2 verifier for ES256, Ed25519, RSA-PSS and ML-DSA-65. Unknown algorithms fail closed. */
  public static boolean verifyAnchorSignature(SignedAnchor anchor, PublicKey key) {
    try {
      if (anchor == null || !isWellFormedAnchor(anchor.anchorInput())) return false;
      byte[] sig = Base64.getDecoder().decode(anchor.signature());
      Signature verifier;
      switch (anchor.algorithm()) {
        case "ES256" -> {
          ECPublicKey ec = Ecdsa.parseSpkiP256(key.getEncoded());
          return Ecdsa.verifySignature(ec, anchorDigest(anchor.anchorInput()), sig);
        }
        case "ML-DSA-65" -> {
          // Pure ML-DSA-65, empty context, over the raw digest (ADR 032); the key is pinned to an exact
          // ML-DSA-65 SPKI, so another parameter set (or key type) never verifies under this label.
          return MlDsa.isMlDsa65(key) && sig.length == MlDsa.SIGNATURE_LENGTH
              && MlDsa.verify(key, anchorDigest(anchor.anchorInput()), sig);
        }
        case "Ed25519" -> verifier = Signature.getInstance("Ed25519");
        case "RSA-PSS" -> {
          // DEWP §5.2 RSA-PSS profile: a modulus of at least 2048 bits, SHA-256 with MGF1-SHA-256
          // and a salt exactly the hash length. The salt used to be recovered from the signature
          // and accepted at any length.
          if (!(key instanceof java.security.interfaces.RSAPublicKey rsa)
              || rsa.getModulus().bitLength() < 2048) return false;
          verifier = Signature.getInstance("RSASSA-PSS");
          verifier.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
        }
        default -> { return false; }
      }
      verifier.initVerify(key); verifier.update(anchorDigest(anchor.anchorInput())); return verifier.verify(sig);
    } catch (Exception e) { return false; }
  }

  /** Parses a PEM or base64 SPKI public key for the declared anchor algorithm. */
  public static PublicKey parseAnchorPublicKey(String encoded, String algorithm) {
    try {
      String clean = encoded.replaceAll("-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----|\\s", "");
      byte[] der = Base64.getDecoder().decode(clean);
      if (MlDsa.ML_DSA_65.equals(algorithm)) return MlDsa.publicKey(der);
      String kf = switch (algorithm) { case "ES256" -> "EC"; case "Ed25519" -> "Ed25519"; case "RSA-PSS" -> "RSA"; default -> throw new IllegalArgumentException(); };
      return "ES256".equals(algorithm) ? Ecdsa.parseSpkiP256(der)
          : KeyFactory.getInstance(kf).generatePublic(new X509EncodedKeySpec(der));
    } catch (Exception e) { return null; }
  }

  /** Evaluate distinct trusted issuers over one root, including independently pinned Rekor evidence. */
  public static AnchorQuorumResult verifyAnchorQuorum(
      List<SignedAnchor> anchors, String dailyRoot, AnchorPolicy policy,
      Function<SignedAnchor, PublicKey> resolver, List<SignedAnchor> divergenceAnchors,
      String rekorPublicKey) {
    return verifyAnchorQuorum(anchors, dailyRoot, policy, resolver, divergenceAnchors, rekorPublicKey, null, null);
  }

  public static AnchorQuorumResult verifyAnchorQuorum(
      List<SignedAnchor> anchors, String dailyRoot, AnchorPolicy policy,
      Function<SignedAnchor, PublicKey> resolver, List<SignedAnchor> divergenceAnchors,
      String rekorPublicKey, Map<String,Rfc3161.Trust> rfc3161Trust) {
    return verifyAnchorQuorum(anchors, dailyRoot, policy, resolver, divergenceAnchors, rekorPublicKey, rfc3161Trust, null);
  }

  public static AnchorQuorumResult verifyAnchorQuorum(
      List<SignedAnchor> anchors, String dailyRoot, AnchorPolicy policy,
      Function<SignedAnchor, PublicKey> resolver, List<SignedAnchor> divergenceAnchors,
      String rekorPublicKey, Map<String,Rfc3161.Trust> rfc3161Trust, String rekorIssuer) {
    return verifyAnchorQuorum(anchors, dailyRoot, policy, resolver, divergenceAnchors, rekorPublicKey,
        rfc3161Trust, rekorIssuer, null, null);
  }

  /**
   * Counts an anchor only when its evidence verifies under caller trust, its signed position matches
   * {@code expected} where known, and an external witness time lies within
   * [-ANCHOR_CLOCK_SKEW_SECONDS, maxAnchorLagSeconds] of the checkpoint's claimed time (DEWP §5.3).
   * {@code rekorSubmitterKeys} pins the producer's Rekor submission key(s).
   */
  public static AnchorQuorumResult verifyAnchorQuorum(
      List<SignedAnchor> anchors, String dailyRoot, AnchorPolicy policy,
      Function<SignedAnchor, PublicKey> resolver, List<SignedAnchor> divergenceAnchors,
      String rekorPublicKey, Map<String,Rfc3161.Trust> rfc3161Trust, String rekorIssuer,
      List<String> rekorSubmitterKeys, ExpectedCheckpoint expected) {
    try {
      return verifyAnchorQuorumChecked(anchors, dailyRoot, policy, resolver, divergenceAnchors, rekorPublicKey,
          rfc3161Trust, rekorIssuer, rekorSubmitterKeys, expected);
    } catch (RuntimeException e) {
      return new AnchorQuorumResult(false, List.of(), false, "malformed anchor quorum input", null, Map.of());
    }
  }

  private static String positionMismatch(SignedAnchor a, ExpectedCheckpoint e) {
    if (e == null) return null;
    if (e.seqStart() != null && !e.seqStart().equals(a.seqStart())) return "seqStart";
    if (e.seqEnd() != null && !e.seqEnd().equals(a.seqEnd())) return "seqEnd";
    if (e.chainHash() != null && !e.chainHash().equals(a.chainHash())) return "chainHash";
    if (e.anchoredAt() != null && !e.anchoredAt().equals(a.timestamp())) return "timestamp";
    return null;
  }

  /** The §5.3 lag window around the anchor's own signed checkpoint time. */
  private static boolean withinWitnessBound(SignedAnchor a, long witnessSeconds, long maxLagSeconds) {
    long lag = witnessSeconds * 1000 - parseAnchorTimestampMs(a.timestamp());
    return lag >= -ANCHOR_CLOCK_SKEW_SECONDS * 1000 && lag <= maxLagSeconds * 1000;
  }

  /** Verified, with the external witness time in Unix seconds (null for SELF). */
  private record Witnessed(boolean ok, Long time) {}

  private static AnchorQuorumResult verifyAnchorQuorumChecked(
      List<SignedAnchor> anchors, String dailyRoot, AnchorPolicy policy,
      Function<SignedAnchor, PublicKey> resolver, List<SignedAnchor> divergenceAnchors,
      String rekorPublicKey, Map<String,Rfc3161.Trust> rfc3161Trust, String rekorIssuer,
      List<String> rekorSubmitterKeys, ExpectedCheckpoint expected) {
    if (policy == null || policy.requiredAnchors() < 1 || policy.trustedIssuers() == null
        || !("ALL_MUST_AGREE".equals(policy.quorum()) || "N_OF_M".equals(policy.quorum())))
      return new AnchorQuorumResult(false, List.of(), false, "requiredAnchors must be at least 1", null, Map.of());
    // Validate the caller's algorithm requirement first: a malformed or unknown entry must refuse,
    // never be read as "no requirement".
    List<String> required = policy.requiredAlgorithms();
    if (required != null) {
      if (required.stream().anyMatch(java.util.Objects::isNull))
        return new AnchorQuorumResult(false, List.of(), false,
            "anchor policy requiredAlgorithms must be an array of algorithm names", null, Map.of());
      for (String alg : required) {
        if (!ANCHOR_ALGORITHMS.contains(alg) || (MlDsa.ML_DSA_65.equals(alg) && !MlDsa.supported()))
          return new AnchorQuorumResult(false, List.of(), false, "anchor policy requires algorithm "
              + Canonical.stableStringify(alg) + ", which this verifier does not support", null, Map.of());
      }
    }
    Set<String> trusted = Set.copyOf(policy.trustedIssuers());
    boolean scopedRekor = rekorIssuer != null || trusted.size() == 1;
    Function<SignedAnchor, Witnessed> verify = a -> {
      if (!isWellFormedAnchor(a.anchorInput())) return new Witnessed(false, null);
      String kind = a.kind() == null ? "SELF" : a.kind();
      if ("REKOR".equals(kind)) {
        if (!scopedRekor || (rekorIssuer != null && !rekorIssuer.equals(a.issuer())) || rekorPublicKey == null)
          return new Witnessed(false, null);
        Rekor.Verification v = Rekor.verifyAnchor(a, rekorPublicKey, rekorSubmitterKeys);
        return new Witnessed(v.ok() && v.integratedTime() != null, v.integratedTime());
      }
      if ("RFC3161".equals(kind)) {
        if (rfc3161Trust == null || !rfc3161Trust.containsKey(a.issuer())) return new Witnessed(false, null);
        Rfc3161.Verification v = Rfc3161.verifyAnchor(a, rfc3161Trust.get(a.issuer()));
        return new Witnessed(v.ok() && v.genTime() != null, v.genTime());
      }
      if ("SELF".equals(kind)) {
        PublicKey k = resolver == null ? null : resolver.apply(a);
        return new Witnessed(k != null && verifyAnchorSignature(a, k), null);
      }
      return new Witnessed(false, null);
    };
    long maxLag = policy.maxAnchorLagSeconds() == null ? DEFAULT_MAX_ANCHOR_LAG_SECONDS : policy.maxAnchorLagSeconds();
    // Divergence is fatal, so its evidence meets the quorum rules (DEWP §5.3): this checkpoint's seq
    // range, an external witness inside the time bound of the anchor's signed time, and — for Rekor,
    // which logs any digest anyone submits — a pinned producer submission key. Chain hash and claimed
    // time are not compared: both commit to the root, so a rewritten checkpoint differs in them.
    if (divergenceAnchors != null) for (SignedAnchor a : divergenceAnchors) {
      if (!trusted.contains(a.issuer()) || dailyRoot.equals(a.dailyRoot())) continue;
      // An anchor whose own signed range names another checkpoint is not divergence evidence.
      if (expected != null && ((expected.seqStart() != null && !expected.seqStart().equals(a.seqStart()))
          || (expected.seqEnd() != null && !expected.seqEnd().equals(a.seqEnd())))) continue;
      if ("REKOR".equals(a.kind()) && (rekorSubmitterKeys == null || rekorSubmitterKeys.isEmpty())) continue;
      Witnessed w = verify.apply(a);
      if (w.ok() && w.time() != null && !withinWitnessBound(a, w.time(), maxLag)) continue;
      if (w.ok()) return new AnchorQuorumResult(false, List.of(), true,
          "anchor divergence: issuer " + a.issuer() + " signed a different root for this checkpoint", null, Map.of());
    }
    Set<String> verified = new LinkedHashSet<>(); boolean tsaUnverified = false;
    /* Algorithms of counted SELF anchors, for requiredAlgorithms. */
    Set<String> countedAlgorithms = new LinkedHashSet<>();
    Map<String, Long> witnessTimes = new java.util.TreeMap<>();
    List<String> notes = new ArrayList<>();
    for (SignedAnchor a : anchors == null ? List.<SignedAnchor>of() : anchors) {
      if (!dailyRoot.equals(a.dailyRoot()) || !trusted.contains(a.issuer())) continue;
      String mismatch = positionMismatch(a, expected);
      if (mismatch != null) {
        notes.add("anchor from " + a.issuer() + " binds a different checkpoint " + mismatch + "; it does not count");
        continue;
      }
      Witnessed w = verify.apply(a);
      if ("RFC3161".equals(a.kind()) && !w.ok()) tsaUnverified = true;
      if (!w.ok()) continue;
      if (w.time() != null) {
        witnessTimes.merge(a.issuer(), w.time(), Math::min);
        // A checkpoint named without its time leaves only the anchor's producer-chosen timestamp to
        // bound the witness against, which bounds nothing (DEWP §5.3).
        if (expected != null && expected.anchoredAt() == null) {
          notes.add("anchor from " + a.issuer() + " has an external witness time but no trusted checkpoint time to hold it to (DEWP §5.3); it does not count");
          continue;
        }
        long lag = w.time() * 1000 - parseAnchorTimestampMs(a.timestamp());
        if (!withinWitnessBound(a, w.time(), maxLag)) {
          notes.add("anchor from " + a.issuer() + " was witnessed " + (lag / 1000) + "s from its checkpoint time; it does not count");
          continue;
        }
      }
      verified.add(a.issuer());
      if (a.kind() == null || "SELF".equals(a.kind())) countedAlgorithms.add(a.algorithm());
    }
    List<String> issuers = new ArrayList<>(verified); issuers.sort(String::compareTo);
    long present = (anchors == null ? List.<SignedAnchor>of() : anchors).stream()
        .filter(a -> dailyRoot.equals(a.dailyRoot()) && trusted.contains(a.issuer()))
        .map(SignedAnchor::issuer).distinct().count();
    long need = "ALL_MUST_AGREE".equals(policy.quorum())
        ? Math.max(policy.requiredAnchors(), present) : policy.requiredAnchors();
    boolean quorumMet = issuers.size() >= need && issuers.size() >= 1;
    List<String> missing = required == null ? List.of()
        : required.stream().distinct().filter(alg -> !countedAlgorithms.contains(alg)).toList();
    boolean ok = quorumMet && missing.isEmpty();
    if (tsaUnverified) notes.add("RFC 3161 evidence not verified; configure RFC3161 trust/OpenSSL or inspect evidence");
    String reason = issuers.size() < need ? "anchor quorum not met (" + issuers.size() + "/" + need + ")"
        : quorumMet && !missing.isEmpty()
            ? "no counted anchor carries required algorithm(s) " + String.join(", ", missing) : null;
    return new AnchorQuorumResult(ok, issuers, false, reason,
        notes.isEmpty() ? null : String.join("; ", notes), witnessTimes);
  }

  public static final int CHAIN_TAG = 0x04;
  public record RootsChainEntry(String seqStart, String seqEnd, int entryCount, String root,
      String anchoredAt, String prevChainHash, String chainHash) {}
  public record ChainVerification(boolean ok, int verifiedCount, int brokenAt, String reason,
      boolean unchained) {}

  public static String chainPreimage(String prevChainHash, String root, String seqStart,
      String seqEnd, int entryCount, String anchoredAt) {
    return Canonical.stableStringify(Arrays.asList(prevChainHash, root, seqStart, seqEnd,
        String.valueOf(entryCount), anchoredAt));
  }

  public static String chainHash(String prevChainHash, String root, String seqStart,
      String seqEnd, int entryCount, String anchoredAt) {
    byte[] p = chainPreimage(prevChainHash, root, seqStart, seqEnd, entryCount, anchoredAt).getBytes(StandardCharsets.UTF_8);
    byte[] b = new byte[p.length + 1]; b[0] = (byte) CHAIN_TAG; System.arraycopy(p, 0, b, 1, p.length);
    return sha256Hex(b);
  }

  public static ChainVerification verifyRootsChain(List<RootsChainEntry> entries) {
    if (entries == null || entries.isEmpty()) return new ChainVerification(true, 0, -1, null, false);
    boolean allMissing = entries.stream().allMatch(e -> e.chainHash() == null);
    if (allMissing) return new ChainVerification(false, 0, -1, "roots file carries no chain hashes (pre-DEWP-5.4 v1 file); continuity cannot be checked", true);
    // A partially chained file means old and new lines were spliced together; refuse to guess which
    // half is authentic. Decided BEFORE the loop, reporting the first unchained index and a count of
    // zero, because nothing in a spliced file has been established — the other four ports all do
    // this, while Java used to fall into the loop and credit the entries preceding the splice.
    for (int i = 0; i < entries.size(); i++) {
      if (entries.get(i).chainHash() == null) {
        return new ChainVerification(false, 0, i, "roots file mixes chained and unchained entries", false);
      }
    }
    String prev = "";
    java.math.BigInteger prevEnd = null;
    for (int i = 0; i < entries.size(); i++) {
      RootsChainEntry e = entries.get(i);
      if (!nz(e.prevChainHash()).equals(prev)) return new ChainVerification(false, i, i, "prevChainHash does not match preceding entry", false);
      String expected = chainHash(nz(e.prevChainHash()), e.root(), e.seqStart(), e.seqEnd(), e.entryCount(), e.anchoredAt());
      if (!expected.equals(e.chainHash())) return new ChainVerification(false, i, i, "chainHash does not match entry content", false);
      // The entry's OWN range is checked unconditionally: a non-integer or self-inverted range is
      // malformed wherever it sits, and gating it on i > 0 left the FIRST entry unchecked, so a
      // single-entry roots file was never range-checked. Only the overlap check is relational.
      java.math.BigInteger start;
      java.math.BigInteger end;
      try {
        start = new java.math.BigInteger(e.seqStart());
        end = new java.math.BigInteger(e.seqEnd());
      } catch (NumberFormatException ex) { return new ChainVerification(false, i, i, "non-integer seq range", false); }
      if (end.compareTo(start) < 0) return new ChainVerification(false, i, i, "seq range inverted", false);
      if (prevEnd != null && start.compareTo(prevEnd) <= 0) return new ChainVerification(false, i, i, "seq ranges overlap or regress", false);
      prev = e.chainHash();
      prevEnd = end;
    }
    return new ChainVerification(true, entries.size(), -1, null, false);
  }

  /** Verify one anchor under a caller-pinned PEM or base64 SPKI public key. */
  public static boolean verifyAnchorSignature(SignedAnchor anchor, String spkiB64) {
    if (anchor == null) return false;
    PublicKey key = parseAnchorPublicKey(spkiB64, anchor.algorithm());
    return key != null && verifyAnchorSignature(anchor, key);
  }

  private static String nz(String s) {
    return s == null ? "" : s;
  }

  private Ledger() {}
}
