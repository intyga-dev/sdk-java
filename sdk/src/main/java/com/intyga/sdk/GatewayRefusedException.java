package com.intyga.sdk;

/**
 * The gateway answered, and the answer was a refusal (any non-2xx status).
 *
 * <p>Distinct from {@link GatewayUnreachableException} on purpose, and the split is load-bearing:
 * DIV &#167;5a's offline path exists only for "could not ask". A policy refusal handled as an outage
 * is a policy bypass.
 */
public final class GatewayRefusedException extends IntygaException {
  private final int status;
  private final String refusal;

  public GatewayRefusedException(int status, String message) {
    this(status, message, null);
  }

  /**
   * @param refusal the {@code x-intyga-refusal} response header as received, or null when the
   *     gateway sent none. Kept only when it is exactly one of {@link
   *     IntygaClient#AUTHORIZATION_REFUSALS}; anything else reads as absent.
   */
  public GatewayRefusedException(int status, String message, String refusal) {
    super(message);
    this.status = status;
    // The null check is not decoration: an immutable List.contains(null) throws.
    this.refusal =
        refusal != null && IntygaClient.AUTHORIZATION_REFUSALS.contains(refusal) ? refusal : null;
  }

  /** The HTTP status the gateway answered with. */
  public int status() {
    return status;
  }

  /**
   * Why the gateway refused a {@link IntygaClient#consume} or a {@link IntygaClient#withdraw}: the
   * closed code it named in the {@code x-intyga-refusal} response header of its 409, one of {@link
   * IntygaClient#AUTHORIZATION_REFUSALS} (case-sensitive). Null when the header is absent or holds
   * anything outside that list — a code this client does not know is still a refusal, with no
   * reason — and on every other refusal, which carries no such header.
   *
   * <p>Act on it rather than on the message: retry nothing on {@code already_used}, raise a new
   * challenge on {@code expired}, fix your own parameters on {@code action_mismatch}. {@code
   * unknown_nonce} deliberately covers both a nonce that does not exist and one another principal
   * requested.
   */
  public String refusal() {
    return refusal;
  }
}
