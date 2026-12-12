package com.intyga.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.intyga.verify.ApproverTrustAnchor;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The Java SDK against the shared refusal contract
 * ({@code packages/mcp-schemas/vectors/authorization-refusal-vectors.json}): the closed code a
 * refused redemption or withdrawal carries in {@code x-intyga-refusal}, the closed withdraw reasons,
 * the {@code withdraw} request, and the terminal {@code WITHDRAWN} status. All five SDKs run the
 * same file.
 *
 * <p>The vectors are read from the monorepo here and from the repository root in the published tree,
 * which the public-tree build rewrites ({@code vectors/} → {@code vectors/}); Maven
 * runs tests from the module dir. The server is the in-process one {@link IntygaClientTest} uses,
 * with the same rule: a handler cannot fail a test, so it records into {@link #violations}.
 */
class AuthorizationRefusalTest {

  private static final ObjectMapper JSON = new ObjectMapper();
  private static final JsonNode V = load("authorization-refusal-vectors.json");

  // What the gateway's onSend hook leaves of any failure body: no reason, by design.
  private static final String ENVELOPE =
      "{\"error\":{\"code\":\"CONFLICT\",\"message\":\"The request conflicts with the current"
          + " state.\",\"requestId\":\"req-1\"}}";

  private HttpServer server;
  private ConcurrentLinkedQueue<String> violations;

  private static JsonNode load(String name) {
    try {
      return JSON.readTree(Files.readString(Path.of("vectors/" + name)));
    } catch (IOException e) {
      throw new UncheckedIOException("cannot read " + name, e);
    }
  }

  @BeforeEach
  void setUp() throws IOException {
    violations = new ConcurrentLinkedQueue<>();
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.start();
  }

  @AfterEach
  void tearDown() {
    server.stop(0);
  }

  private String baseUrl() {
    return "http://127.0.0.1:" + server.getAddress().getPort();
  }

  private IntygaClient client() {
    return IntygaClient.builder().gatewayUrl(baseUrl()).token("t").build();
  }

  private void expect(boolean condition, String description) {
    if (!condition) {
      violations.add(description);
    }
  }

  private void assertNoViolations() {
    assertEquals(List.of(), List.copyOf(violations));
  }

  private static String readBody(HttpExchange exchange) throws IOException {
    return new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
  }

  private static void respond(HttpExchange exchange, int status, String json) throws IOException {
    byte[] out = json.getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().set("content-type", "application/json");
    exchange.sendResponseHeaders(status, out.length);
    exchange.getResponseBody().write(out);
    exchange.close();
  }

  private static List<String> strings(JsonNode array) {
    List<String> out = new ArrayList<>();
    array.forEach(n -> out.add(n.asText()));
    return out;
  }

  private static String header() {
    return V.path("header").asText();
  }

  @Test
  void exportedListsAreTheVectorsLists() {
    assertEquals(strings(V.path("refusals")), IntygaClient.AUTHORIZATION_REFUSALS);
    assertEquals(strings(V.path("withdrawReasons")), IntygaClient.WITHDRAW_REASONS);
    assertFalse(IntygaClient.AUTHORIZATION_REFUSALS.isEmpty());
    assertFalse(IntygaClient.WITHDRAW_REASONS.isEmpty());
    assertThrows(
        UnsupportedOperationException.class, () -> IntygaClient.AUTHORIZATION_REFUSALS.add("x"));
    assertThrows(UnsupportedOperationException.class, () -> IntygaClient.WITHDRAW_REASONS.add("x"));
  }

  @Test
  void refusedConsumeCarriesTheVectorsRefusal() {
    AtomicReference<JsonNode> current = new AtomicReference<>();
    server.createContext(
        "/authorize/verify",
        exchange -> {
          JsonNode c = current.get();
          if (!c.path("header").isNull()) {
            exchange.getResponseHeaders().set(header(), c.path("header").asText());
          }
          respond(exchange, c.path("status").asInt(), ENVELOPE);
        });
    IntygaClient client = client();

    int named = 0;
    int absent = 0;
    for (JsonNode c : V.path("cases")) {
      String name = c.path("name").asText();
      current.set(c);
      GatewayRefusedException e =
          assertThrows(
              GatewayRefusedException.class,
              () -> client.consume("n_1", "prod-db-cluster-01", "wipe_production", Map.of()),
              name);
      assertEquals(c.path("status").asInt(), e.status(), name);
      if (c.path("refusal").isNull()) {
        assertNull(e.refusal(), name);
        absent++;
      } else {
        assertEquals(c.path("refusal").asText(), e.refusal(), name);
        named++;
      }
    }
    // A vector file that lost its cases must not read as a pass.
    assertTrue(named > 0 && absent > 0, "the vector must carry both named and absent refusals");
  }

  // Outside the vector: the header holds ONE code, so a response that repeats it names no cause.
  @Test
  void aRepeatedRefusalHeaderReadsAsAbsent() {
    server.createContext(
        "/authorize/verify",
        exchange -> {
          exchange.getResponseHeaders().add(header(), "already_used");
          exchange.getResponseHeaders().add(header(), "withdrawn");
          respond(exchange, 409, ENVELOPE);
        });
    GatewayRefusedException e =
        assertThrows(
            GatewayRefusedException.class,
            () -> client().consume("n_1", "prod-db-cluster-01", "wipe_production", Map.of()));
    assertEquals(409, e.status());
    assertNull(e.refusal());
  }

  // The closed-list check is the exception's own, so a caller constructing one cannot skip it.
  @Test
  void theExceptionKeepsOnlyAListedCode() {
    for (String code : IntygaClient.AUTHORIZATION_REFUSALS) {
      assertEquals(code, new GatewayRefusedException(409, "m", code).refusal());
    }
    assertNull(new GatewayRefusedException(409, "m", "something_new").refusal());
    assertNull(new GatewayRefusedException(409, "m", "ALREADY_USED").refusal());
    assertNull(new GatewayRefusedException(409, "m", " already_used").refusal());
    assertNull(new GatewayRefusedException(409, "m", "").refusal());
    assertNull(new GatewayRefusedException(409, "m", null).refusal());
    assertNull(new GatewayRefusedException(409, "m").refusal());
  }

  @Test
  void withdrawSendsTheVectorsRequestAndReturnsItsResponse() {
    JsonNode w = V.path("withdraw");
    String nonce = "0b9d0a5e-6f0c-4d7e-9b53-2f1c1f4f7a10";
    String path = w.path("path").asText().replace("{nonce}", nonce);
    AtomicInteger calls = new AtomicInteger();
    server.createContext(
        "/",
        exchange -> {
          calls.incrementAndGet();
          expect(w.path("method").asText().equals(exchange.getRequestMethod()), "method");
          expect(path.equals(exchange.getRequestURI().getRawPath()), "path");
          expect(
              "Bearer t".equals(exchange.getRequestHeaders().getFirst("authorization")), "bearer");
          expect(
              "application/json".equals(exchange.getRequestHeaders().getFirst("content-type")),
              "content-type");
          expect(w.path("body").equals(JSON.readTree(readBody(exchange))), "body");
          respond(exchange, 200, JSON.writeValueAsString(w.path("response")));
        });

    WithdrawResult r = client().withdraw(nonce, w.path("body").path("reason").asText());

    assertEquals(w.path("response").path("ok").asBoolean(), r.ok());
    assertTrue(r.ok());
    assertEquals(w.path("response").path("status").asText(), r.status().name());
    assertEquals(ApprovalStatus.WITHDRAWN, r.status());
    assertEquals(1, calls.get());
    assertNoViolations();
  }

  @Test
  void everyWithdrawReasonInTheVectorIsSentAsWritten() {
    List<String> sent = new CopyOnWriteArrayList<>();
    server.createContext(
        "/",
        exchange -> {
          sent.add(JSON.readTree(readBody(exchange)).path("reason").asText());
          respond(exchange, 200, "{\"ok\":true,\"status\":\"WITHDRAWN\"}");
        });
    IntygaClient client = client();
    for (String reason : strings(V.path("withdrawReasons"))) {
      assertTrue(client.withdraw("n_1", reason).ok(), reason);
    }
    assertEquals(strings(V.path("withdrawReasons")), List.copyOf(sent));
  }

  @Test
  void withdrawEscapesTheNonceAsOnePathSegment() {
    List<String> paths = new CopyOnWriteArrayList<>();
    server.createContext(
        "/",
        exchange -> {
          paths.add(exchange.getRequestURI().getRawPath());
          respond(exchange, 200, "{\"ok\":true,\"status\":\"WITHDRAWN\"}");
        });
    client().withdraw("a b/c?d", "not_needed");
    assertEquals(List.of("/authorize/a%20b%2Fc%3Fd/withdraw"), List.copyOf(paths));
  }

  @Test
  void withdrawRefusesAnUnknownReasonBeforeAnyRequest() {
    // Client credentials, not a token: a token exchange would be a request too, and is counted.
    AtomicInteger calls = new AtomicInteger();
    server.createContext(
        "/",
        exchange -> {
          calls.incrementAndGet();
          respond(exchange, 200, "{\"ok\":true,\"status\":\"WITHDRAWN\",\"access_token\":\"x\"}");
        });
    IntygaClient client =
        IntygaClient.builder().gatewayUrl(baseUrl()).clientId("id").clientSecret("secret").build();

    List<String> unknown = new ArrayList<>(List.of("changed_my_mind", "NOT_NEEDED", " not_needed", ""));
    unknown.add(null);
    // A refusal code is not a withdraw reason.
    unknown.add("withdrawn");
    for (String reason : unknown) {
      IllegalArgumentException e =
          assertThrows(
              IllegalArgumentException.class, () -> client.withdraw("n_1", reason), "" + reason);
      for (String allowed : strings(V.path("withdrawReasons"))) {
        assertTrue(e.getMessage().contains(allowed), e.getMessage());
      }
    }
    assertEquals(0, calls.get());
  }

  @Test
  void refusedWithdrawCarriesItsRefusal() {
    server.createContext(
        "/",
        exchange -> {
          exchange.getResponseHeaders().set(header(), "already_used");
          respond(exchange, 409, ENVELOPE);
        });
    GatewayRefusedException e =
        assertThrows(
            GatewayRefusedException.class, () -> client().withdraw("n_1", "execution_refused"));
    assertEquals(409, e.status());
    assertEquals("already_used", e.refusal());
  }

  @Test
  void withdrawnEndsPollingAndIsNotApproved() {
    String withdrawn = V.path("statusWithdrawn").asText();
    AtomicInteger polls = new AtomicInteger();
    server.createContext(
        "/authorize",
        exchange -> respond(exchange, 200, "{\"nonce\":\"n_w\",\"status\":\"PENDING\"}"));
    server.createContext(
        "/authorize/n_w",
        exchange -> {
          polls.incrementAndGet();
          respond(exchange, 200, "{\"status\":\"" + withdrawn + "\"}");
        });
    IntygaClient client = client();
    RequireApprovalOptions options =
        RequireApprovalOptions.builder()
            .authorize(
                AuthorizeOptions.builder()
                    .target("prod-db-cluster-01")
                    .actionType("wipe_production")
                    .params(Map.of("database", "prod-db-1"))
                    .build())
            .timeout(Duration.ofSeconds(5))
            .interval(Duration.ofMillis(10))
            .build();

    assertEquals(ApprovalStatus.WITHDRAWN, client.status("n_w").status());
    polls.set(0);

    ApprovalResult r = client.requireApproval("Delete production database", options);
    assertEquals(withdrawn, r.status().name());
    assertEquals(ApprovalStatus.WITHDRAWN, r.status());
    assertEquals("n_w", r.nonce());
    // One poll: the wait ended on the status itself, not on the timeout or an error streak.
    assertEquals(1, polls.get());

    ApprovalRefusedException refused =
        assertThrows(
            ApprovalRefusedException.class,
            () -> client.requireApprovalOrThrow("Delete production database", options));
    assertEquals(ApprovalStatus.WITHDRAWN, refused.status());
  }

  /**
   * The guard, given WITHDRAWN together with a receipt that verifies (the shared WebAuthn vector: a
   * receipt fetched before the withdrawal still does). The status alone refuses it: no redemption is
   * attempted and the tool never runs.
   */
  @Test
  void guardRefusesAWithdrawnChallengeEvenWithAVerifiableReceipt() {
    JsonNode vector = load("webauthn-vector.json");
    JsonNode expected = vector.path("expected");
    Map<String, Object> params = JSON.convertValue(expected.path("params"), new TypeReference<>() {});
    List<String> events = new CopyOnWriteArrayList<>();
    server.createContext(
        "/authorize",
        exchange -> {
          String path = exchange.getRequestURI().getPath();
          ObjectNode response = JSON.createObjectNode();
          if (path.equals("/authorize")) {
            events.add("authorize");
            response.put("status", "PENDING").put("nonce", expected.path("nonce").asText());
          } else if (path.equals("/authorize/verify")) {
            events.add("consume");
            response.put("ok", true);
          } else {
            events.add("status");
            response.put("status", V.path("statusWithdrawn").asText()).set("receipt", vector.get("receipt"));
          }
          respond(exchange, 200, JSON.writeValueAsString(response));
        });
    var guarded =
        ApprovalGuard.builder(
                client(),
                ApproverTrustAnchor.ofPublicKeys(
                    List.of(vector.path("receipt").path("signerPublicKey").asText())))
            .target(expected.path("target").asText())
            .actionType(expected.path("actionType").asText())
            .expectedOrigin(vector.path("origin").asText())
            .expectedRpId(vector.path("rpId").asText())
            .timeout(Duration.ofSeconds(5))
            .interval(Duration.ofMillis(1))
            .reportDispatch(60)
            .build()
            .wrap(
                args -> {
                  fail("a withdrawn challenge ran the tool");
                  return "sent";
                });

    ApprovalRefusedException refused =
        assertThrows(ApprovalRefusedException.class, () -> guarded.call(params));
    assertEquals(ApprovalStatus.WITHDRAWN, refused.status());
    assertEquals(List.of("authorize", "status"), List.copyOf(events));
  }
}
