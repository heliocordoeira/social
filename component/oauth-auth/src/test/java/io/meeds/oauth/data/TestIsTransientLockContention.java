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
package io.meeds.oauth.data;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * Minimal unit test for the deadlock-detection logic used by
 * {@link SocialNetworkServiceImpl#updateOAuthAccessToken} to decide whether a
 * persistence failure is a transient DB lock contention worth retrying.
 */
public class TestIsTransientLockContention {

  @Test
  public void testDetectsDeadlockMessage() {
    Exception deadlock = new RuntimeException("Deadlock found when trying to get lock; try restarting transaction");
    assertTrue(SocialNetworkServiceImpl.isTransientLockContention(deadlock));
  }

  @Test
  public void testDetectsLockWaitTimeoutMessage() {
    Exception lockWait = new RuntimeException("Lock wait timeout exceeded; try restarting transaction");
    assertTrue(SocialNetworkServiceImpl.isTransientLockContention(lockWait));
  }

  @Test
  public void testDetectsMessageNestedInCauseChain() {
    Exception root = new RuntimeException("Deadlock found when trying to get lock");
    Exception wrapper = new RuntimeException("persistence failure", root);
    assertTrue(SocialNetworkServiceImpl.isTransientLockContention(wrapper));
  }

  @Test
  public void testIgnoresUnrelatedException() {
    Exception unrelated = new IllegalStateException("profile attribute too long");
    assertFalse(SocialNetworkServiceImpl.isTransientLockContention(unrelated));
  }

  @Test
  public void testIgnoresExceptionWithNullMessage() {
    Exception noMessage = new RuntimeException((String) null);
    assertFalse(SocialNetworkServiceImpl.isTransientLockContention(noMessage));
  }

}
