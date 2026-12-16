import {
  cleanCallbackUrl,
  detectCallback,
  type Authrim,
  type AuthError,
  type AuthSessionData,
  type OAuthTokenSet,
} from '@authrim/web';
import type { AuthrimSignInMethod } from './types.js';
import {
  AUTHRIM_REACT_ERROR_CODES,
  createOperationCancelledError,
  normalizeUnknownError,
} from './errors.js';
import { sha256Hex } from './sha256.js';

export interface ProcessedCallbackOutcome {
  detected: boolean;
  method: AuthrimSignInMethod | null;
  sessionData: AuthSessionData | null;
  tokens: OAuthTokenSet | null;
  error: AuthError | null;
  /** Non-reversible SHA-256 digest identifier (`sha256:<hex>`). Contains zero raw credentials. */
  callbackKey: string | null;
}

const EXTRA_CALLBACK_PARAMS = ['handoff_token'] as const;
const NOTIFICATION_DEDUPE_TTL_MS = 30_000;

interface ClientCallbackRegistry {
  epoch: number;
  inFlightTasks: Map<string, Promise<ProcessedCallbackOutcome>>;
  notifiedCallbacks: Map<string, ReturnType<typeof setTimeout>>;
}

/**
 * Per-client callback state isolated via `WeakMap<Authrim, ...>`.
 *
 * - Different `Authrim` client instances NEVER share callback promises or results.
 * - Only currently executing (`inFlightTasks`) promises are shared (for React StrictMode),
 *   and they are evicted immediately once settled so `OAuthTokenSet` never lingers in memory.
 * - Keys in `inFlightTasks` and `notifiedCallbacks` are SHA-256 digests (`sha256:<hex>`),
 *   never raw authorization codes, handoff tokens, states, or access tokens (R-06).
 */
let clientRegistries = new WeakMap<Authrim, ClientCallbackRegistry>();

function getClientRegistry(client: Authrim): ClientCallbackRegistry {
  let registry = clientRegistries.get(client);
  if (!registry) {
    registry = {
      epoch: 0,
      inFlightTasks: new Map(),
      notifiedCallbacks: new Map(),
    };
    clientRegistries.set(client, registry);
  }
  return registry;
}

/**
 * Immediately invalidate in-flight callback tracking and clear active notification
 * deduplication timers for a client (invoked on sign-out, expiry, and tenant switches).
 */
export function invalidateClientCallbacks(client: Authrim | null | undefined): void {
  if (!client) return;
  const registry = clientRegistries.get(client);
  if (!registry) return;
  registry.epoch += 1;
  registry.inFlightTasks.clear();
  for (const timer of registry.notifiedCallbacks.values()) {
    clearTimeout(timer);
  }
  registry.notifiedCallbacks.clear();
}

/**
 * Detect whether a URL carries OAuth, Social Redirect, or Smart Handoff callback parameters.
 *
 * The returned `fingerprint` is a SHA-256 digest (`sha256:<hex>`) so callers never retain
 * raw authorization codes, handoff tokens, states, or implicit tokens as map keys.
 */
export function inspectCallbackUrl(
  url: string,
  options: {
    issuer?: string;
    clientId?: string;
    tenantId?: string;
    storagePrefix?: string;
  } = {}
): {
  isCallback: boolean;
  isSocialRedirect: boolean;
  isError: boolean;
  fingerprint: string | null;
  errorCode?: string;
  errorDescription?: string;
} {
  const scopePrefix = `${(options.issuer ?? '').replace(/\/+$/, '')}|${options.clientId ?? ''}|${options.tenantId ?? ''}`;

  try {
    const parsed = new URL(url);
    const searchParams = parsed.searchParams;
    const handoffToken = searchParams.get('handoff_token');
    const state = searchParams.get('state');
    const code = searchParams.get('code');
    const error = searchParams.get('error');

    const storedSocialState =
      options.issuer && options.clientId
        ? readStoredSocialState(options.issuer, options.clientId, options.storagePrefix)
        : null;
    const matchesSocialTransaction =
      Boolean(storedSocialState) && Boolean(state) && storedSocialState === state;

    if (handoffToken && state) {
      return {
        isCallback: true,
        isSocialRedirect: true,
        isError: false,
        fingerprint: `sha256:${sha256Hex(`${scopePrefix}|social_handoff|${state}|${handoffToken}`)}`,
      };
    }

    if (matchesSocialTransaction && (code || error)) {
      return {
        isCallback: true,
        isSocialRedirect: true,
        isError: Boolean(error),
        fingerprint: `sha256:${sha256Hex(`${scopePrefix}|social|${state}|${code ?? error ?? ''}`)}`,
        errorCode: error ?? undefined,
        errorDescription: searchParams.get('error_description') ?? undefined,
      };
    }
  } catch {
    // Fall through to detectCallback
  }

  const detected = detectCallback({ url });
  if (!detected.isCallback) {
    return {
      isCallback: false,
      isSocialRedirect: false,
      isError: false,
      fingerprint: null,
    };
  }

  const rawIdentity = detected.isError
    ? `${scopePrefix}|oauth_error|${detected.state ?? ''}|${detected.error ?? ''}`
    : `${scopePrefix}|oauth|${detected.state ?? ''}|${detected.code ?? detected.params?.get('access_token') ?? ''}`;

  return {
    isCallback: true,
    isSocialRedirect: false,
    isError: detected.isError,
    fingerprint: `sha256:${sha256Hex(rawIdentity)}`,
    errorCode: detected.error,
    errorDescription: detected.errorDescription,
  };
}

/**
 * Clean all OAuth & Social/Handoff callback parameters from a URL while
 * preserving unrelated application query parameters and hash routes.
 */
export function cleanAllCallbackParams(url?: string): string {
  const baseCleaned = cleanCallbackUrl(url);
  try {
    const parsed = new URL(baseCleaned);
    for (const param of EXTRA_CALLBACK_PARAMS) {
      parsed.searchParams.delete(param);
    }
    return parsed.toString();
  } catch {
    return baseCleaned;
  }
}

/**
 * Replace `window.location` with a clean URL via `history.replaceState`
 * without triggering navigation or page reload.
 */
export function replaceCurrentUrlWithoutCallbackParams(): void {
  if (typeof window === 'undefined' || typeof history === 'undefined') {
    return;
  }
  const cleaned = cleanAllCallbackParams(window.location.href);
  if (cleaned !== window.location.href) {
    try {
      history.replaceState(history.state, '', cleaned);
    } catch {
      // Ignore restricted history contexts
    }
  }
}

function isCurrentBrowserLocation(targetUrl: string): boolean {
  if (typeof window === 'undefined' || !window.location) {
    return false;
  }
  try {
    return new URL(targetUrl, window.location.href).href === window.location.href;
  } catch {
    return targetUrl === window.location.href;
  }
}

export function resolveCallbackMethod(
  rawUrl: string,
  options: Parameters<typeof inspectCallbackUrl>[1] = {}
): 'social' | 'oauth' {
  const inspection = inspectCallbackUrl(rawUrl, options);
  return inspection.isSocialRedirect ? 'social' : 'oauth';
}

/**
 * Execute callback exchange for a specific `Authrim` client instance.
 *
 * Shares ONLY the in-flight promise on the same `client` (so React `<StrictMode>`
 * double-mounted effects do not redeem a single-use authorization code twice),
 * and evicts the promise immediately upon completion so token sets are never retained.
 */
export function executeCallbackOnce(params: {
  client: Authrim;
  url: string;
  issuer?: string;
  clientId?: string;
  tenantId?: string;
  storagePrefix?: string;
  cleanUrl?: boolean;
  operationId?: string;
}): Promise<ProcessedCallbackOutcome> {
  const {
    client,
    url,
    issuer = '',
    clientId = '',
    tenantId = '',
    storagePrefix,
    cleanUrl = true,
    operationId,
  } = params;
  const normalizedIssuer = issuer.replace(/\/+$/, '');
  const inspection = inspectCallbackUrl(url, {
    issuer: normalizedIssuer,
    clientId,
    tenantId,
    storagePrefix,
  });

  if (!inspection.isCallback || !inspection.fingerprint) {
    return Promise.resolve({
      detected: false,
      method: null,
      sessionData: null,
      tokens: null,
      error: null,
      callbackKey: null,
    });
  }

  const registry = getClientRegistry(client);
  const callbackKey = inspection.fingerprint;
  const existingInFlight = registry.inFlightTasks.get(callbackKey);
  if (existingInFlight) {
    return existingInFlight;
  }

  const startEpoch = registry.epoch;
  const shouldCleanBrowserUrl = cleanUrl && isCurrentBrowserLocation(url);

  const task = (async (): Promise<ProcessedCallbackOutcome> => {
    try {
      const supportsOpId = typeof client.getAuthGeneration === 'function' && Boolean(operationId);
      if (inspection.isSocialRedirect) {
        const socialRes = supportsOpId
          ? await client.social.handleCallback(url, { operationId })
          : await client.social.handleCallback(url);
        if (registry.epoch !== startEpoch) {
          return {
            detected: true,
            method: 'social',
            sessionData: null,
            tokens: null,
            error: createOperationCancelledError(),
            callbackKey,
          };
        }
        if (socialRes.error) {
          return {
            detected: true,
            method: 'social',
            sessionData: null,
            tokens: null,
            error: socialRes.error,
            callbackKey,
          };
        }
        return {
          detected: true,
          method: 'social',
          sessionData: socialRes.data,
          tokens: null,
          error: null,
          callbackKey,
        };
      }

      if (inspection.isError) {
        return {
          detected: true,
          method: 'oauth',
          sessionData: null,
          tokens: null,
          error: {
            code: AUTHRIM_REACT_ERROR_CODES.CALLBACK_FAILED,
            error: inspection.errorCode ?? 'oauth_callback_error',
            message:
              inspection.errorDescription ??
              inspection.errorCode ??
              'Authentication was cancelled or returned an error.',
            retryable: true,
            severity: 'error',
          },
          callbackKey,
        };
      }

      const oauthRes = supportsOpId
        ? await client.handleCallback(url, { operationId })
        : await client.handleCallback(url);
      if (registry.epoch !== startEpoch) {
        return {
          detected: true,
          method: 'oauth',
          sessionData: null,
          tokens: null,
          error: createOperationCancelledError(),
          callbackKey,
        };
      }
      if (oauthRes.error) {
        return {
          detected: true,
          method: 'oauth',
          sessionData: null,
          tokens: null,
          error: oauthRes.error,
          callbackKey,
        };
      }

      return {
        detected: true,
        method: 'oauth',
        sessionData: null,
        tokens: oauthRes.data,
        error: null,
        callbackKey,
      };
    } catch (err) {
      return {
        detected: true,
        method: inspection.isSocialRedirect ? 'social' : 'oauth',
        sessionData: null,
        tokens: null,
        error: normalizeUnknownError(err, {
          code: AUTHRIM_REACT_ERROR_CODES.CALLBACK_FAILED,
          error: 'callback_exchange_failed',
          message: 'Failed to complete authentication callback.',
        }),
        callbackKey,
      };
    } finally {
      registry.inFlightTasks.delete(callbackKey);
      if (shouldCleanBrowserUrl) {
        replaceCurrentUrlWithoutCallbackParams();
      }
    }
  })();

  registry.inFlightTasks.set(callbackKey, task);
  return task;
}

/**
 * Ensure `onSignIn` is invoked at most once for a given client's callback redemption
 * within the StrictMode deduplication window.
 *
 * Stores ONLY the SHA-256 digest key and actively evicts it via an unref'd timer
 * when `NOTIFICATION_DEDUPE_TTL_MS` elapses (R-06).
 */
export function claimCallbackSignInNotification(
  client: Authrim,
  callbackKey: string | null
): boolean {
  if (!callbackKey) return true;
  const registry = getClientRegistry(client);

  if (registry.notifiedCallbacks.has(callbackKey)) {
    return false;
  }

  const timer = setTimeout(() => {
    registry.notifiedCallbacks.delete(callbackKey);
  }, NOTIFICATION_DEDUPE_TTL_MS);
  (timer as { unref?: () => void }).unref?.();

  registry.notifiedCallbacks.set(callbackKey, timer);
  return true;
}

/**
 * Test-only inspection helper to verify stored notification keys contain only digests.
 */
export function __getNotifiedCallbackKeysForTests(client: Authrim): string[] {
  const registry = clientRegistries.get(client);
  return registry ? Array.from(registry.notifiedCallbacks.keys()) : [];
}

function readStoredSocialState(
  issuer: string,
  clientId: string,
  storagePrefix = 'authrim'
): string | null {
  if (typeof sessionStorage === 'undefined') {
    return null;
  }
  try {
    const normalizedIssuer = issuer.replace(/\/+$/, '');
    const key = `${storagePrefix}:transactions:${encodeURIComponent(normalizedIssuer)}:${encodeURIComponent(clientId)}:authrim:direct:social:state`;
    return sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

/**
 * Test-only reset helper for clearing callback registries.
 */
export function __resetCallbackManagerForTests(): void {
  clientRegistries = new WeakMap<Authrim, ClientCallbackRegistry>();
}
