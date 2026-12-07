/**
 * This file is part of the Meeds project (https://meeds.io/).
 *
 * Copyright (C) 2020 - 2025 Meeds Association contact@meeds.io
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
package io.meeds.oauth.data;

import java.lang.reflect.Method;

import org.exoplatform.commons.utils.ListAccess;
import org.exoplatform.container.PortalContainer;
import org.exoplatform.container.component.RequestLifeCycle;
import org.exoplatform.services.log.ExoLogger;
import org.exoplatform.services.log.Log;
import org.exoplatform.services.organization.OrganizationService;
import org.exoplatform.services.organization.Query;
import org.exoplatform.services.organization.User;
import org.exoplatform.services.organization.UserHandler;
import org.exoplatform.services.organization.UserProfile;
import org.exoplatform.services.organization.UserProfileHandler;
import org.exoplatform.services.organization.UserStatus;
import org.exoplatform.web.security.codec.AbstractCodec;
import org.exoplatform.web.security.codec.CodecInitializer;
import org.exoplatform.web.security.security.TokenServiceInitializationException;

import io.meeds.oauth.exception.OAuthException;
import io.meeds.oauth.exception.OAuthExceptionCode;
import io.meeds.oauth.spi.AccessTokenContext;
import io.meeds.oauth.spi.OAuthCodec;
import io.meeds.oauth.spi.OAuthProviderProcessor;
import io.meeds.oauth.spi.OAuthProviderType;
import io.meeds.oauth.spi.SocialNetworkService;

/**
 * {@inheritDoc}
 *
 */
public class SocialNetworkServiceImpl implements SocialNetworkService, OAuthCodec {

  private static Log          log = ExoLogger.getLogger(SocialNetworkServiceImpl.class);

  private PortalContainer     container;

  private OrganizationService organizationService;

  private AbstractCodec       codec;

  public SocialNetworkServiceImpl(PortalContainer container,
                                  OrganizationService organizationService,
                                  CodecInitializer codecInitializer)
      throws TokenServiceInitializationException {
    this.container = container;
    this.organizationService = organizationService;
    this.codec = codecInitializer.getCodec();
  }

  @Override
  public User findUserByOAuthProviderUsername(OAuthProviderType oauthProviderType, String oauthProviderUsername) {
    try {
      begin();

      UserHandler userHandler = organizationService.getUserHandler();
      try {
        // TODO: Ugly, but it's used due to OrganizationService API limitations
        // because it doesn't allow to find user by unique userProfile attribute
        Method m = userHandler.getClass().getMethod("findUserByUniqueAttribute", String.class, String.class, UserStatus.class);
        return (User) m.invoke(userHandler, oauthProviderType.getUserNameAttrName(), oauthProviderUsername, UserStatus.ANY);
      } catch (NoSuchMethodException e) {
        String error = "Method findUserByUniqueAttribute(String, String, boolean) is not available on userHandler object "
            + userHandler +
            "of class " + userHandler.getClass();
        log.error(error);
        throw new OAuthException(OAuthExceptionCode.PERSISTENCE_ERROR, error, e);
      } catch (Exception e) {
        throw new OAuthException(OAuthExceptionCode.PERSISTENCE_ERROR, e);
      }

    } finally {
      end();
    }
  }

  // Turi: um login SSO real em producao disparou um deadlock transitorio do
  // MySQL (InnoDB) exatamente nesta gravacao -- jbid_io_attr recebe varios
  // INSERTs/UPDATEs de uma vez (o id_token/access_token sao fragmentados em
  // varios atributos "chunk" por OAuthPersistenceUtils.saveLongAttribute).
  // O proprio MySQL recomenda "try restarting transaction" para esse tipo de
  // erro -- retry limitado e seguro aqui porque a operacao inteira (ler o
  // perfil, aplicar os atributos, salvar) e idempotente: cada chunk e
  // sobrescrito pelo nome, e os chunks sobressalentes de uma gravacao
  // anterior mais longa sao explicitamente limpos (ver
  // OAuthPersistenceUtils.saveLongAttribute) -- repetir a operacao do zero
  // nao duplica nada e nao cria usuario novo.
  private static final int MAX_DEADLOCK_RETRY_ATTEMPTS = 3;

  @Override
  public <T extends AccessTokenContext> void updateOAuthAccessToken(OAuthProviderType<T> oauthProviderType, String username,
                                                                    T accessToken) {
    for (int attempt = 1; attempt <= MAX_DEADLOCK_RETRY_ATTEMPTS; attempt++) {
      begin();
      try {
        UserProfileHandler userProfileHandler = organizationService.getUserProfileHandler();
        UserProfile userProfile = userProfileHandler.findUserProfileByName(username);
        if (userProfile == null) {
          userProfile = userProfileHandler.createUserProfileInstance(username);
        }

        OAuthProviderProcessor<T> oauthProviderProcessor = oauthProviderType.getOauthProviderProcessor();
        oauthProviderProcessor.saveAccessTokenAttributesToUserProfile(userProfile, this, accessToken);

        userProfileHandler.saveUserProfile(userProfile, true);
        return;
      } catch (OAuthException oauthEx) {
        throw oauthEx;
      } catch (Exception e) {
        if (attempt < MAX_DEADLOCK_RETRY_ATTEMPTS && isTransientLockContention(e)) {
          log.warn("Transient DB lock contention while saving OAuth access token for '" + username
              + "', retrying (attempt " + attempt + "/" + MAX_DEADLOCK_RETRY_ATTEMPTS + ")");
          sleepBeforeRetry(attempt);
          continue;
        }
        throw new OAuthException(OAuthExceptionCode.PERSISTENCE_ERROR, e);
      } finally {
        end();
      }
    }
  }

  // Walks the cause chain for "deadlock"/"lock wait timeout" wording instead of
  // catching a specific Hibernate/JDBC exception class: this module doesn't
  // declare those as compile dependencies, and pinning to the wrong version of
  // a vendor-provided library already broke this SSO flow twice (bytecode
  // target, then jjwt) -- matching on the driver-agnostic error message is
  // deliberately the more conservative choice here.
  // Visibilidade de pacote (nao private) de proposito: permite um teste JUnit
  // direto e minimo (TestIsTransientLockContention, mesmo pacote) sem precisar
  // de reflection nem subir o container completo so para exercitar esta logica
  // pura de decisao.
  static boolean isTransientLockContention(Throwable t) {
    for (Throwable cause = t; cause != null; cause = cause.getCause()) {
      String message = cause.getMessage();
      if (message != null) {
        String lower = message.toLowerCase(java.util.Locale.ROOT);
        if (lower.contains("deadlock") || lower.contains("lock wait timeout")) {
          return true;
        }
      }
    }
    return false;
  }

  private static void sleepBeforeRetry(int attempt) {
    try {
      Thread.sleep(50L * attempt);
    } catch (InterruptedException ie) {
      Thread.currentThread().interrupt();
    }
  }

  @Override
  public <T extends AccessTokenContext> T getOAuthAccessToken(OAuthProviderType<T> oauthProviderType, String username) {
    try {
      begin();
      UserProfileHandler userProfileHandler = organizationService.getUserProfileHandler();
      UserProfile userProfile = userProfileHandler.findUserProfileByName(username);
      if (userProfile == null) {
        // If use have not profile, he also have not OauthAccessToken
        return null;
      }

      OAuthProviderProcessor<T> oauthProviderProcessor = oauthProviderType.getOauthProviderProcessor();
      return oauthProviderProcessor.getAccessTokenFromUserProfile(userProfile, this);
    } catch (Exception e) {
      throw new OAuthException(OAuthExceptionCode.PERSISTENCE_ERROR, e);
    } finally {
      end();
    }
  }

  @Override
  public <T extends AccessTokenContext> void removeOAuthAccessToken(OAuthProviderType<T> oauthProviderType, String username) {
    try {
      begin();
      UserProfileHandler userProfileHandler = organizationService.getUserProfileHandler();
      UserProfile userProfile = userProfileHandler.findUserProfileByName(username);
      if (userProfile == null) {
        // Don't need to remove OauthAccessToken if user-profile does not exists
        return;
      }

      OAuthProviderProcessor<T> oauthProviderProcessor = oauthProviderType.getOauthProviderProcessor();
      oauthProviderProcessor.removeAccessTokenFromUserProfile(userProfile);

      userProfileHandler.saveUserProfile(userProfile, true);
    } catch (Exception e) {
      throw new OAuthException(OAuthExceptionCode.PERSISTENCE_ERROR, e);
    } finally {
      end();
    }
  }

  @Override
  public User findUserByEmail(String email) {
    try {
      begin();
      UserHandler userHandler = organizationService.getUserHandler();
      Query queryByEmail = new Query();
      queryByEmail.setEmail(email);
      ListAccess<User> users = userHandler.findUsersByQuery(queryByEmail,UserStatus.ANY);
      if (users == null || users.getSize() == 0 || users.getSize() > 1) {
        return null;
      } else if (users.getSize() == 1) {
        return users.load(0, 1)[0];
      }
    } catch (OAuthException oauthEx) {
      throw oauthEx;
    } catch (Exception e) {
      throw new OAuthException(OAuthExceptionCode.PERSISTENCE_ERROR, e);
    } finally {
      end();
    }
    return null;
  }

  @Override
  public <T extends AccessTokenContext> void updateOAuthInfo(OAuthProviderType<T> oauthProviderType, String username,
                                                             String oauthUsername, T accessToken) {
    try {
      begin();
      UserProfileHandler userProfileHandler = organizationService.getUserProfileHandler();
      UserProfile userProfile = userProfileHandler.findUserProfileByName(username);
      if (userProfile == null) {
        userProfile = userProfileHandler.createUserProfileInstance(username);
      }

      userProfile.setAttribute(oauthProviderType.getUserNameAttrName(), oauthUsername);

      OAuthProviderProcessor<T> oauthProviderProcessor = oauthProviderType.getOauthProviderProcessor();
      oauthProviderProcessor.saveAccessTokenAttributesToUserProfile(userProfile, this, accessToken);
      userProfileHandler.saveUserProfile(userProfile, true);
    } catch (OAuthException oauthEx) {
      throw oauthEx;
    } catch (Exception e) {
      throw new OAuthException(OAuthExceptionCode.PERSISTENCE_ERROR, e);
    } finally {
      end();
    }
  }

  @Override
  public String encodeString(String input) {
    if (input == null) {
      return null;
    } else {
      return codec.encode(input);
    }
  }

  @Override
  public String decodeString(String input) {
    if (input == null) {
      return null;
    } else {
      return codec.decode(input);
    }
  }

  void begin() {
    RequestLifeCycle.begin(container);
  }

  void end() {
    RequestLifeCycle.end();
  }

}
