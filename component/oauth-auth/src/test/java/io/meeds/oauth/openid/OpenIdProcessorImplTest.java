/**
 * This file is part of the Meeds project (https://meeds.io/).
 *
 * Copyright (C) 2020 - 2026 Meeds Association contact@meeds.io
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 3 of the License, or (at your option) any later version.
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program; if not, write to the Free Software Foundation,
 * Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA.
 */
package io.meeds.oauth.openid;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import org.exoplatform.container.ExoContainerContext;
import org.exoplatform.container.xml.InitParams;
import org.exoplatform.container.xml.ValueParam;
import org.exoplatform.web.security.security.SecureRandomService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.junit.jupiter.MockitoExtension;

import com.github.scribejava.core.model.OAuth2AccessToken;
import com.sun.net.httpserver.HttpServer;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.SignatureException;
import io.meeds.oauth.common.OAuthConstants;
import io.meeds.oauth.exception.OAuthException;
import io.meeds.oauth.exception.OAuthExceptionCode;
import io.meeds.oauth.spi.InteractionState;
import org.json.JSONObject;

@ExtendWith(MockitoExtension.class)
public class OpenIdProcessorImplTest {

  private OpenIdProcessorImpl newProcessor() {
    return new OpenIdProcessorImpl(mock(ExoContainerContext.class), newParams(), mock(SecureRandomService.class));
  }

  private OpenIdProcessorImpl newProcessor(URL userInfoUrl) {
    return new OpenIdProcessorImpl(mock(ExoContainerContext.class), newParams(), mock(SecureRandomService.class)) {
      @Override
      protected URL getUserInfoURL() {
        return userInfoUrl;
      }
    };
  }

  private InitParams newParams() {
    InitParams params = mock(InitParams.class);
    stubParam(params, "clientId", "test-client");
    stubParam(params, "clientSecret", "test-secret");
    stubParam(params, "oidcCookieLifetime", "86400");
    stubParam(params, "redirectURL", "http://localhost:8080/portal/openidAuth");
    stubParam(params, "wellKnownConfigurationUrl", "https://issuer.example.invalid/.well-known/openid-configuration");
    stubParam(params, "scope", "openid email profile");
    stubParam(params, "accessType", "offline");
    stubParam(params, "customClaims", "");
    stubParam(params, "customClaimsMultiValueSeparator", ";");
    stubParam(params, "propagateLogoutToIDP", "false");
    // both optional, deliberately absent from configuration.xml in most deployments
    when(params.getValueParam("applicationName")).thenReturn(null);
    when(params.getValueParam("chunkLength")).thenReturn(null);
    return params;
  }

  private void stubParam(InitParams params, String name, String value) {
    ValueParam valueParam = mock(ValueParam.class);
    when(valueParam.getValue()).thenReturn(value);
    when(params.getValueParam(name)).thenReturn(valueParam);
  }

  @AfterEach
  public void clearSignatureAlgorithmsOverride() {
    System.clearProperty(RemoteJwkSigningKeyResolver.SIGNATURE_ALGORITHMS_PROPERTY);
  }

  // A session attribute map backed by a real Map instead of individually
  // stubbed getAttribute()/setAttribute() answers, so a full request -> redirect
  // -> callback round trip can read back exactly what an earlier step stored.
  private HttpSession newStatefulSession(Map<String, Object> backingStore) {
    HttpSession session = mock(HttpSession.class);
    // lenient: shared helper used by tests that only exercise a subset of these
    // (e.g. a pre-populated session that's only ever read from and cleared)
    org.mockito.Mockito.lenient()
                       .doAnswer(invocation -> backingStore.put(invocation.getArgument(0), invocation.getArgument(1)))
                       .when(session)
                       .setAttribute(any(), any());
    org.mockito.Mockito.lenient()
                       .when(session.getAttribute(any()))
                       .thenAnswer(invocation -> backingStore.get(invocation.getArgument(0)));
    org.mockito.Mockito.lenient()
                       .doAnswer(invocation -> backingStore.remove(invocation.getArgument(0)))
                       .when(session)
                       .removeAttribute(any());
    return session;
  }

  // Parses a application/x-www-form-urlencoded POST body the way the processor sends it
  private static Map<String, String> readFormBody(com.sun.net.httpserver.HttpExchange exchange) throws IOException {
    Map<String, String> result = new HashMap<>();
    try (BufferedReader reader = new BufferedReader(new InputStreamReader(exchange.getRequestBody(), StandardCharsets.UTF_8))) {
      String body = reader.readLine();
      if (body == null) {
        return result;
      }
      for (String pair : body.split("&")) {
        String[] parts = pair.split("=", 2);
        result.put(URLDecoder.decode(parts[0], StandardCharsets.UTF_8),
                   parts.length > 1 ? URLDecoder.decode(parts[1], StandardCharsets.UTF_8) : "");
      }
    }
    return result;
  }

  private static void respondJson(com.sun.net.httpserver.HttpExchange exchange, int statusCode, String json) throws IOException {
    byte[] body = json.getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().add("Content-Type", "application/json");
    exchange.sendResponseHeaders(statusCode, body.length);
    try (OutputStream output = exchange.getResponseBody()) {
      output.write(body);
    }
  }

  @Test
  public void testObtainAccessTokenRejectsStateMismatch() {
    OpenIdProcessorImpl processor = newProcessor();

    HttpServletRequest request = mock(HttpServletRequest.class);
    HttpSession session = mock(HttpSession.class);
    when(request.getSession()).thenReturn(session);
    when(session.getAttribute(OAuthConstants.ATTRIBUTE_VERIFICATION_STATE)).thenReturn("expected-state");
    when(request.getParameter(OAuthConstants.STATE_PARAMETER)).thenReturn("forged-state");

    OAuthException exception = assertThrows(OAuthException.class, () -> processor.obtainAccessToken(request));

    assertEquals(OAuthExceptionCode.INVALID_STATE, exception.getExceptionCode());
  }

  @Test
  public void testObtainAccessTokenRejectsMissingStateParameter() {
    OpenIdProcessorImpl processor = newProcessor();

    HttpServletRequest request = mock(HttpServletRequest.class);
    HttpSession session = mock(HttpSession.class);
    when(request.getSession()).thenReturn(session);
    when(session.getAttribute(OAuthConstants.ATTRIBUTE_VERIFICATION_STATE)).thenReturn("expected-state");
    when(request.getParameter(OAuthConstants.STATE_PARAMETER)).thenReturn(null);

    OAuthException exception = assertThrows(OAuthException.class, () -> processor.obtainAccessToken(request));

    assertEquals(OAuthExceptionCode.INVALID_STATE, exception.getExceptionCode());
  }

  @Test
  public void testValidateTokenAndUpdateScopesClearsSessionOnUnverifiableSignature() {
    OpenIdProcessorImpl processor = newProcessor();
    // no exo.oauth.openid.signature.algorithms set: the resolver's fallback allow-list is RS256 only
    processor.setWellKnownConfigurationForTest("https://issuer.example.invalid",
                                               new RemoteJwkSigningKeyResolver(
                                                                               "https://issuer.example.invalid/.well-known/openid-configuration",
                                                                               "test-secret"));
    // resolveSigningKey() rejects the HS256 header before ever checking the signature,
    // so the signing key used here doesn't need to be genuine
    String forgedIdToken = Jwts.builder()
                                .setSubject("attacker")
                                .signWith(SignatureAlgorithm.HS256, "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8))
                                .compact();
    OAuth2AccessToken tokenData = new OAuth2AccessToken("access-token",
                                                        "Bearer",
                                                        3600,
                                                        null,
                                                        "openid",
                                                        "{\"id_token\":\"" + forgedIdToken + "\"}");
    OpenIdAccessTokenContext accessTokenContext = new OpenIdAccessTokenContext(tokenData, "openid");

    HttpServletRequest request = mock(HttpServletRequest.class);
    HttpSession session = mock(HttpSession.class);
    when(request.getSession()).thenReturn(session);

    OAuthException exception = assertThrows(OAuthException.class,
                                            () -> processor.validateTokenAndUpdateScopes(accessTokenContext, request));

    assertEquals(OAuthExceptionCode.TOKEN_VALIDATION_ERROR, exception.getExceptionCode());
    verify(session).removeAttribute(OAuthConstants.ATTRIBUTE_AUTH_STATE);
    verify(session).removeAttribute(OAuthConstants.ATTRIBUTE_VERIFICATION_STATE);
    verify(session).removeAttribute(OAuthConstants.ATTRIBUTE_VERIFICATION_NONCE);
  }

  @Test
  public void testObtainUserInfoRejectsAnUnacceptedSignedResponseAsTokenValidationError() throws Exception {
    // the UserInfo endpoint answers with an HS256-signed JWT; no
    // exo.oauth.openid.signature.algorithms set: the resolver's fallback allow-list is RS256 only
    String forgedUserInfo = Jwts.builder()
                                .setSubject("attacker")
                                .signWith(SignatureAlgorithm.HS256, "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8))
                                .compact();
    HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/userinfo", exchange -> {
      byte[] body = forgedUserInfo.getBytes(StandardCharsets.UTF_8);
      exchange.getResponseHeaders().add("Content-Type", "application/jwt");
      exchange.sendResponseHeaders(200, body.length);
      try (OutputStream output = exchange.getResponseBody()) {
        output.write(body);
      }
    });
    server.start();
    try {
      OpenIdProcessorImpl processor = newProcessor(new URL("http://" + server.getAddress().getHostString() + ":"
          + server.getAddress().getPort() + "/userinfo"));
      processor.setWellKnownConfigurationForTest("https://issuer.example.invalid",
                                                 new RemoteJwkSigningKeyResolver(
                                                                                 "https://issuer.example.invalid/.well-known/openid-configuration",
                                                                                 "test-secret"));
      OpenIdAccessTokenContext accessTokenContext = new OpenIdAccessTokenContext(new OAuth2AccessToken("access-token"), "openid");

      OAuthException exception = assertThrows(OAuthException.class, () -> processor.obtainUserInfo(accessTokenContext));

      assertEquals(OAuthExceptionCode.TOKEN_VALIDATION_ERROR, exception.getExceptionCode());
      assertInstanceOf(SignatureException.class, exception.getCause());
    } finally {
      server.stop(0);
    }
  }

  @Test
  public void testInitialInteractionSendsPkceCodeChallengeAndStoresVerifier() throws Exception {
    SecureRandomService secureRandomService = mock(SecureRandomService.class);
    when(secureRandomService.getSecureRandom()).thenReturn(new java.security.SecureRandom());
    OpenIdProcessorImpl processor = new OpenIdProcessorImpl(mock(ExoContainerContext.class), newParams(), secureRandomService);
    processor.setWellKnownConfigurationForTest("https://issuer.example.invalid",
                                               new RemoteJwkSigningKeyResolver(
                                                                               "https://issuer.example.invalid/.well-known/openid-configuration",
                                                                               "test-secret"));
    // simulate an already-loaded well-known document (authenticationURL set directly via reflection-free path):
    // initialInteraction() calls readWellKnownConfiguration() only when !wellKnownConfigurationLoaded, which
    // setWellKnownConfigurationForTest() already marks as loaded, so authenticationURL stays whatever the
    // field default is (null) -- acceptable here since we only assert on the redirected URL's query string shape.

    HttpServletRequest request = mock(HttpServletRequest.class);
    HttpServletResponse response = mock(HttpServletResponse.class);
    HttpSession session = mock(HttpSession.class);
    when(request.getSession()).thenReturn(session);

    processor.initialInteraction(request, response);

    ArgumentCaptor<String> urlCaptor = ArgumentCaptor.forClass(String.class);
    verify(response).sendRedirect(urlCaptor.capture());
    String authorizeUrl = urlCaptor.getValue();
    assertTrue(authorizeUrl.contains("code_challenge_method=S256"), "missing code_challenge_method=S256: " + authorizeUrl);
    assertTrue(authorizeUrl.contains("code_challenge="), "missing code_challenge: " + authorizeUrl);

    ArgumentCaptor<String> verifierCaptor = ArgumentCaptor.forClass(String.class);
    verify(session).setAttribute(org.mockito.ArgumentMatchers.eq("openid.pkce.codeVerifier"), verifierCaptor.capture());
    String codeVerifier = verifierCaptor.getValue();

    // the code_challenge in the URL must be BASE64URL(SHA256(codeVerifier)), proving it's derived correctly
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    String expectedChallenge = Base64.getUrlEncoder()
                                      .withoutPadding()
                                      .encodeToString(digest.digest(codeVerifier.getBytes(StandardCharsets.US_ASCII)));
    assertTrue(authorizeUrl.contains("code_challenge=" + expectedChallenge),
               "code_challenge doesn't match SHA256(code_verifier): " + authorizeUrl);
  }

  @Test
  public void testFullAuthorizationCodeFlowSendsMatchingCodeVerifierAndClearsSession() throws Exception {
    // HS256 with the shared client_secret stands in for a real provider signature here --
    // resolveSigningKey() takes that path without needing a JWKS endpoint; only a
    // deployment that explicitly opts in via this property ever accepts it in production.
    System.setProperty(RemoteJwkSigningKeyResolver.SIGNATURE_ALGORITHMS_PROPERTY, "HS256");
    // HS256 requires a key >= 256 bits (RFC 7518 3.2); "test-secret" alone is only 88 bits
    String clientSecret = "test-secret".repeat(3);
    AtomicReference<String> codeVerifierReceivedByProvider = new AtomicReference<>();
    AtomicReference<String> nonceSeenByCallback = new AtomicReference<>();

    HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/token", exchange -> {
      try {
        Map<String, String> form = readFormBody(exchange);
        codeVerifierReceivedByProvider.set(form.get("code_verifier"));
        String idToken = Jwts.builder()
                              .claim(Claims.ISSUER, "https://issuer.example.invalid")
                              .claim(Claims.AUDIENCE, "test-client")
                              .claim("nonce", nonceSeenByCallback.get())
                              .signWith(SignatureAlgorithm.HS256, clientSecret.getBytes(StandardCharsets.UTF_8))
                              .compact();
        String json = new JSONObject().put("access_token", "real-access-token")
                                       .put("token_type", "Bearer")
                                       .put("expires_in", 3600)
                                       .put("scope", "openid")
                                       .put("id_token", idToken)
                                       .toString();
        respondJson(exchange, 200, json);
      } catch (RuntimeException e) {
        e.printStackTrace();
        respondJson(exchange, 500, "{\"error\":\"" + e + "\"}");
      }
    });
    server.start();
    try {
      SecureRandomService secureRandomService = mock(SecureRandomService.class);
      when(secureRandomService.getSecureRandom()).thenReturn(new java.security.SecureRandom());
      URL tokenUrl = new URL("http://" + server.getAddress().getHostString() + ":" + server.getAddress().getPort() + "/token");
      OpenIdProcessorImpl processor = new OpenIdProcessorImpl(mock(ExoContainerContext.class), newParams(), secureRandomService) {
        @Override
        protected URL sendAccessTokenRequest() {
          return tokenUrl;
        }
      };
      processor.setWellKnownConfigurationForTest("https://issuer.example.invalid",
                                                 new RemoteJwkSigningKeyResolver(
                                                                                 "https://issuer.example.invalid/.well-known/openid-configuration",
                                                                                 clientSecret));

      Map<String, Object> sessionStore = new HashMap<>();
      HttpSession session = newStatefulSession(sessionStore);

      HttpServletRequest initialRequest = mock(HttpServletRequest.class);
      HttpServletResponse initialResponse = mock(HttpServletResponse.class);
      when(initialRequest.getSession()).thenReturn(session);

      processor.initialInteraction(initialRequest, initialResponse);
      String state = (String) sessionStore.get(OAuthConstants.ATTRIBUTE_VERIFICATION_STATE);
      String codeVerifier = (String) sessionStore.get("openid.pkce.codeVerifier");
      nonceSeenByCallback.set((String) sessionStore.get(OAuthConstants.ATTRIBUTE_VERIFICATION_NONCE));
      assertNotNull(state);
      assertNotNull(codeVerifier);

      HttpServletRequest callbackRequest = mock(HttpServletRequest.class);
      HttpServletResponse callbackResponse = mock(HttpServletResponse.class);
      when(callbackRequest.getSession()).thenReturn(session);
      when(callbackRequest.getParameter(OAuthConstants.STATE_PARAMETER)).thenReturn(state);
      when(callbackRequest.getParameter(OAuthConstants.CODE_PARAMETER)).thenReturn("auth-code-123");
      when(callbackRequest.getParameter(OAuthConstants.ERROR_PARAMETER)).thenReturn(null);

      InteractionState<OpenIdAccessTokenContext> result = processor.processOAuthInteractionImpl(callbackRequest,
                                                                                                 callbackResponse,
                                                                                                 Set.of("openid"));

      assertEquals(InteractionState.State.FINISH, result.getState());
      assertEquals(codeVerifier, codeVerifierReceivedByProvider.get(),
                   "the code_verifier the provider received must be exactly the one stored at authorization time");

      // single-use per attempt: nothing is left behind for a second, unrelated request to reuse
      assertNull(sessionStore.get(OAuthConstants.ATTRIBUTE_AUTH_STATE));
      assertNull(sessionStore.get(OAuthConstants.ATTRIBUTE_VERIFICATION_STATE));
      assertNull(sessionStore.get(OAuthConstants.ATTRIBUTE_VERIFICATION_NONCE));
      assertNull(sessionStore.get("openid.pkce.codeVerifier"));
    } finally {
      server.stop(0);
    }
  }

  @Test
  public void testFullFlowClearsPkceAndStateWhenProviderRejectsTheTokenRequest() throws Exception {
    // The provider answers 400 whether the rejection is a bad client credential or an
    // incorrect/missing code_verifier -- RFC 7636 deliberately gives the client no way to
    // tell those apart. Either way, nothing from the attempt may be left reusable afterwards.
    HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/token", exchange -> respondJson(exchange, 400, "{\"error\":\"invalid_grant\"}"));
    server.start();
    try {
      // this test never calls initialInteraction(), so generateSecureToken() (the only
      // caller of getSecureRandom()) never runs -- an unstubbed mock is enough here
      SecureRandomService secureRandomService = mock(SecureRandomService.class);
      URL tokenUrl = new URL("http://" + server.getAddress().getHostString() + ":" + server.getAddress().getPort() + "/token");
      OpenIdProcessorImpl processor = new OpenIdProcessorImpl(mock(ExoContainerContext.class), newParams(), secureRandomService) {
        @Override
        protected URL sendAccessTokenRequest() {
          return tokenUrl;
        }
      };
      processor.setWellKnownConfigurationForTest("https://issuer.example.invalid",
                                                 new RemoteJwkSigningKeyResolver(
                                                                                 "https://issuer.example.invalid/.well-known/openid-configuration",
                                                                                 "test-secret"));

      Map<String, Object> sessionStore = new HashMap<>();
      HttpSession session = newStatefulSession(sessionStore);
      sessionStore.put(OAuthConstants.ATTRIBUTE_AUTH_STATE, InteractionState.State.AUTH.name());
      sessionStore.put(OAuthConstants.ATTRIBUTE_VERIFICATION_STATE, "expected-state");
      sessionStore.put(OAuthConstants.ATTRIBUTE_VERIFICATION_NONCE, "expected-nonce");
      sessionStore.put("openid.pkce.codeVerifier", "some-code-verifier");

      HttpServletRequest callbackRequest = mock(HttpServletRequest.class);
      HttpServletResponse callbackResponse = mock(HttpServletResponse.class);
      when(callbackRequest.getSession()).thenReturn(session);
      when(callbackRequest.getParameter(OAuthConstants.STATE_PARAMETER)).thenReturn("expected-state");
      when(callbackRequest.getParameter(OAuthConstants.CODE_PARAMETER)).thenReturn("auth-code-123");
      when(callbackRequest.getParameter(OAuthConstants.ERROR_PARAMETER)).thenReturn(null);

      OAuthException exception = assertThrows(OAuthException.class,
                                              () -> processor.processOAuthInteractionImpl(callbackRequest,
                                                                                           callbackResponse,
                                                                                           Set.of("openid")));

      assertEquals(OAuthExceptionCode.ACCESS_TOKEN_ERROR, exception.getExceptionCode());
      assertNull(sessionStore.get(OAuthConstants.ATTRIBUTE_AUTH_STATE));
      assertNull(sessionStore.get(OAuthConstants.ATTRIBUTE_VERIFICATION_STATE));
      assertNull(sessionStore.get(OAuthConstants.ATTRIBUTE_VERIFICATION_NONCE));
      assertNull(sessionStore.get("openid.pkce.codeVerifier"));
    } finally {
      server.stop(0);
    }
  }

  @Test
  public void testFullFlowClearsPkceAndNonceWhenStateIsInvalid() {
    OpenIdProcessorImpl processor = newProcessor();

    Map<String, Object> sessionStore = new HashMap<>();
    HttpSession session = newStatefulSession(sessionStore);
    sessionStore.put(OAuthConstants.ATTRIBUTE_AUTH_STATE, InteractionState.State.AUTH.name());
    sessionStore.put(OAuthConstants.ATTRIBUTE_VERIFICATION_STATE, "expected-state");
    sessionStore.put(OAuthConstants.ATTRIBUTE_VERIFICATION_NONCE, "expected-nonce");
    sessionStore.put("openid.pkce.codeVerifier", "some-code-verifier");

    HttpServletRequest callbackRequest = mock(HttpServletRequest.class);
    HttpServletResponse callbackResponse = mock(HttpServletResponse.class);
    when(callbackRequest.getSession()).thenReturn(session);
    when(callbackRequest.getParameter(OAuthConstants.STATE_PARAMETER)).thenReturn("forged-state");

    OAuthException exception = assertThrows(OAuthException.class,
                                            () -> processor.processOAuthInteractionImpl(callbackRequest,
                                                                                         callbackResponse,
                                                                                         new HashSet<>()));

    assertEquals(OAuthExceptionCode.INVALID_STATE, exception.getExceptionCode());
    assertNull(sessionStore.get(OAuthConstants.ATTRIBUTE_AUTH_STATE));
    assertNull(sessionStore.get(OAuthConstants.ATTRIBUTE_VERIFICATION_STATE));
    assertNull(sessionStore.get(OAuthConstants.ATTRIBUTE_VERIFICATION_NONCE));
    assertNull(sessionStore.get("openid.pkce.codeVerifier"));
  }
}
