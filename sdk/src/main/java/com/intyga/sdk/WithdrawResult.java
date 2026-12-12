package com.intyga.sdk;

/**
 * Returned by {@link IntygaClient#withdraw}: the gateway's acknowledgement, {@code ok == true} with
 * status {@link ApprovalStatus#WITHDRAWN}. A refused withdrawal never reaches this type — it is an
 * HTTP 409, thrown as {@link GatewayRefusedException} whose {@link
 * GatewayRefusedException#refusal() refusal()} names the cause.
 */
public record WithdrawResult(boolean ok, ApprovalStatus status) {}
