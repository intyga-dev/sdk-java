package com.intyga.sdk;

/**
 * Returned by {@link IntygaClient#consume}. Only {@code ok == true} permits execution.
 *
 * <p>{@code reason} is not where a refusal's cause lives: the gateway answers a refused redemption
 * with HTTP 409, which {@link IntygaClient#consume} throws as {@link GatewayRefusedException}, and
 * the cause is that exception's {@link GatewayRefusedException#refusal() refusal()} — a closed code
 * from the {@code x-intyga-refusal} response header ({@link IntygaClient#AUTHORIZATION_REFUSALS}).
 * So {@code reason} is null on every result the gateway produces today; the component is kept for
 * source compatibility. The code is deliberately uninformative on requester mismatch ({@code
 * unknown_nonce}) — the real reason is audited server-side.
 */
public record ConsumeResult(boolean ok, String reason) {}
