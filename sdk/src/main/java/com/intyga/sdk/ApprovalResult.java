package com.intyga.sdk;

import com.fasterxml.jackson.databind.JsonNode;

/**
 * Current state of a challenge.
 *
 * @param status the lifecycle state; only {@link ApprovalStatus#APPROVED} permits execution
 * @param signatureHash hash of the approver's signature, when resolved; null otherwise
 * @param receipt the signed approval receipt as raw JSON, when resolved; null otherwise. Verify it
 *     offline with {@code com.intyga.verify.ApprovalReceipt.parse(receipt)} followed by
 *     {@code com.intyga.verify.Verify.verifyApprovalReceipt(...)}. It stays raw here so the exact
 *     bytes the gateway sent reach the verifier without a re-serialization step in between.
 * @param nonce the challenge this result belongs to. Set by {@link IntygaClient#requireApproval} so
 *     callers can pass it as the expected nonce to an offline verifier and record it as redeemed
 *     for their own single-use check; null on a bare {@link IntygaClient#status} call.
 * @param execution DEWP §4.7 execution evidence for a CONSUMED approval whose dispatch was reported
 *     ({@code status, dispatchedAt, evidenceDeadline, evidence[]}); null otherwise. Confirmed or
 *     contradicted come only from statements a registered evidence source signed — what it
 *     observed, not proof of what physically happened.
 * @param expiresAt the signed expiry (RFC 3339, UTC), exactly as the approver signs it. It bounds
 *     signing, {@link IntygaClient#consume} and offline verification alike, so act before it. Null
 *     from a gateway that predates the field, for a nonce the gateway does not know as yours, and on
 *     an {@link ApprovalStatus#OFFLINE_APPROVED} result.
 */
public record ApprovalResult(
    ApprovalStatus status,
    String signatureHash,
    JsonNode receipt,
    String nonce,
    JsonNode agentContext,
    JsonNode execution,
    String expiresAt) {

  public ApprovalResult(
      ApprovalStatus status,
      String signatureHash,
      JsonNode receipt,
      String nonce,
      JsonNode agentContext,
      JsonNode execution) {
    this(status, signatureHash, receipt, nonce, agentContext, execution, null);
  }

  public ApprovalResult(
      ApprovalStatus status, String signatureHash, JsonNode receipt, String nonce, JsonNode agentContext) {
    this(status, signatureHash, receipt, nonce, agentContext, null, null);
  }

  public ApprovalResult(ApprovalStatus status, String signatureHash, JsonNode receipt, String nonce) {
    this(status, signatureHash, receipt, nonce, null, null, null);
  }

  /** This result, bound to the challenge it belongs to: what it was created with wins over a poll. */
  ApprovalResult withChallenge(AuthorizeResponse created) {
    return new ApprovalResult(
        status,
        signatureHash,
        receipt,
        created.nonce(),
        created.agentContext(),
        execution,
        created.expiresAt() != null ? created.expiresAt() : expiresAt);
  }

  ApprovalResult withNonce(String nonce) {
    return new ApprovalResult(
        status, signatureHash, receipt, nonce, agentContext, execution, expiresAt);
  }
}
