package com.intyga.sdk;

import com.fasterxml.jackson.databind.JsonNode;

/**
 * Returned by {@link IntygaClient#authorize}: the challenge to poll and its initial status.
 *
 * @param nonce the challenge's nonce
 * @param status its initial status
 * @param agentContext the issuer-completed context of an AI_AGENT request; null otherwise
 * @param expiresAt the signed expiry (RFC 3339, UTC), exactly as the approver signs it. It bounds
 *     signing, {@link IntygaClient#consume} and offline verification alike, so act before it. Null
 *     from a gateway that predates the field.
 */
public record AuthorizeResponse(
    String nonce, ApprovalStatus status, JsonNode agentContext, String expiresAt) {

  public AuthorizeResponse(String nonce, ApprovalStatus status, JsonNode agentContext) {
    this(nonce, status, agentContext, null);
  }

  public AuthorizeResponse(String nonce, ApprovalStatus status) {
    this(nonce, status, null, null);
  }
}
