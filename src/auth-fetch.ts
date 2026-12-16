import type { Authrim, AuthError, WebSdkProfile } from '@authrim/web';
import {
  createClientNotReadyError,
  createOperationCancelledError,
  isNoTokensError,
} from './errors.js';
import type { AuthrimReactFetch, AuthrimReactFetchOptions, AuthrimStatus } from './types.js';

export interface AuthFetchDependencies {
  /** Returns `true` once the owning `<AuthrimProvider>` / tenant boundary has been unmounted (U-01). */
  isDisposed: () => boolean;
  /** Returns the active ready client, or `null` if unconfigured, degraded, or initializing. */
  getReadyClient: () => Authrim | null;
  getProfile: () => WebSdkProfile | undefined;
  getStatus: () => AuthrimStatus;
  getLastError: () => AuthError | null;
}

function createDisposedProviderException(): Error & { code: string } {
  const cancelled = createOperationCancelledError();
  return Object.assign(
    new Error('authFetch() cannot be used after its AuthrimProvider boundary has unmounted.'),
    { code: cancelled.code }
  );
}

function createNoTokensException(): Error & { code: string } {
  return Object.assign(
    new Error(
      'authFetch() with requireAuth=true requires an authenticated session or explicit accessToken'
    ),
    { code: 'no_tokens' }
  );
}

function createCookieAccessTokenConfigurationException(): Error & { code: string } {
  return Object.assign(
    new Error(
      "authFetch() with profile='cookie' does not accept an explicit accessToken; cookie sessions use HttpOnly cookies"
    ),
    { code: 'configuration_error' }
  );
}

/**
 * Create a stable, standard-`fetch`-compatible `authFetch` function.
 *
 * - Rejects ALL requests (regardless of `requireAuth`) once the owning boundary unmounts (U-01)
 *   so stale closures never fall back to `globalThis.fetch` with ambient same-origin cookies.
 * - Rejects `requireAuth: true` requests during initialization or unconfigured mode (`getReadyClient() === null`).
 * - Enforces `requireAuth: true` consistently in BOTH `'token'` and `'cookie'` profiles.
 * - Rejects explicit `accessToken` overrides in `'cookie'` mode where browser tokens are disallowed (R-05).
 * - Passes through cleanly to `globalThis.fetch` without contacting the IdP when anonymous on an active Provider.
 */
export function createAuthFetch(deps: AuthFetchDependencies): AuthrimReactFetch {
  return async (input: RequestInfo | URL, init?: AuthrimReactFetchOptions): Promise<Response> => {
    if (deps.isDisposed()) {
      throw createDisposedProviderException();
    }

    const { requireAuth = false, ...webFetchInit } = init ?? {};
    const {
      profile: _profile,
      accessToken: _accessToken,
      csrfToken: _csrfToken,
      ...plainInit
    } = webFetchInit;

    const effectiveProfile = webFetchInit.profile ?? deps.getProfile();
    if (effectiveProfile === 'cookie' && webFetchInit.accessToken !== undefined) {
      throw createCookieAccessTokenConfigurationException();
    }

    const activeClient = deps.getReadyClient();
    if (!activeClient) {
      if (deps.isDisposed()) {
        throw createDisposedProviderException();
      }
      if (requireAuth) {
        const notReady = createClientNotReadyError(deps.getLastError());
        throw Object.assign(new Error(notReady.message), { code: notReady.code });
      }
      return globalThis.fetch(input, plainInit);
    }

    if (effectiveProfile === 'cookie') {
      if (requireAuth) {
        const currentStatus = deps.getStatus();
        if (currentStatus !== 'authenticated') {
          const authCheck = await activeClient.session.isAuthenticated();
          if (deps.isDisposed()) {
            throw createDisposedProviderException();
          }
          if (deps.getReadyClient() !== activeClient) {
            const notReady = createClientNotReadyError(deps.getLastError());
            throw Object.assign(new Error(notReady.message), { code: notReady.code });
          }
          if (authCheck.error || authCheck.data !== true) {
            throw createNoTokensException();
          }
        }
      }
    } else if (!webFetchInit.accessToken) {
      const authCheck = await activeClient.session.isAuthenticated();
      if (deps.isDisposed()) {
        throw createDisposedProviderException();
      }
      if (deps.getReadyClient() !== activeClient) {
        if (requireAuth) {
          const notReady = createClientNotReadyError(deps.getLastError());
          throw Object.assign(new Error(notReady.message), { code: notReady.code });
        }
        return globalThis.fetch(input, plainInit);
      }
      if (!authCheck.error && authCheck.data === false) {
        if (requireAuth) {
          throw createNoTokensException();
        }
        return globalThis.fetch(input, plainInit);
      }
    }

    if (deps.isDisposed()) {
      throw createDisposedProviderException();
    }

    try {
      return await activeClient.fetch(input, webFetchInit);
    } catch (err) {
      if (deps.isDisposed()) {
        throw createDisposedProviderException();
      }
      if (!requireAuth && isNoTokensError(err)) {
        return globalThis.fetch(input, plainInit);
      }
      throw err;
    }
  };
}
