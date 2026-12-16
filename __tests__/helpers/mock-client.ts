import { vi } from 'vitest';
import type {
  Authrim,
  AuthrimConfig,
  AuthEventHandler,
  AuthEventName,
  AuthEventPayloads,
  AuthResponse,
  AuthSessionData,
  OAuthTokenSet,
  Session,
  User,
} from '@authrim/web';

export interface MockAuthrimController {
  client: Authrim;
  emit: <E extends AuthEventName>(event: E, payload: AuthEventPayloads[E]) => void;
  setActiveUser: (user: User | null, session?: Session | null, token?: string | null) => void;
  getConfig: () => AuthrimConfig | undefined;
}

export const TEST_USER: User = {
  id: 'usr_lexicon_01',
  email: 'learner@sgrastar.com',
  name: 'Yuta Learner',
  emailVerified: true,
};

export const TEST_SESSION: Session = {
  id: 'ses_01',
  userId: 'usr_lexicon_01',
  createdAt: '2026-12-16T00:00:00.000Z',
  expiresAt: '2026-12-17T00:00:00.000Z',
};

export function createMockAuthrimController(options?: {
  initialUser?: User | null;
  initialSession?: Session | null;
  initialToken?: string | null;
  config?: AuthrimConfig;
}): MockAuthrimController {
  let activeUser: User | null = options?.initialUser ?? null;
  let activeSession: Session | null = options?.initialSession ?? (activeUser ? TEST_SESSION : null);
  let activeToken: string | null =
    options?.initialToken ?? (activeUser ? 'dpop_access_token_123' : null);
  const capturedConfig = options?.config;

  const listeners = new Map<AuthEventName, Set<AuthEventHandler<AuthEventName>>>();

  const emit = <E extends AuthEventName>(event: E, payload: AuthEventPayloads[E]) => {
    const handlers = listeners.get(event);
    if (!handlers) return;
    for (const handler of handlers) {
      (handler as AuthEventHandler<E>)(payload);
    }
  };

  const getTrustedOrigins = (): Set<string> => {
    const origins = new Set<string>();
    const cfg = capturedConfig;
    if (!cfg) {
      origins.add(window.location.origin);
      return origins;
    }
    const candidates = [
      cfg.issuer,
      ...(cfg.resource ? [cfg.resource].flat() : []),
      ...(cfg.allowedOrigins ?? []),
    ];
    for (const item of candidates) {
      try {
        origins.add(new URL(item).origin);
      } catch {
        // ignore invalid URL
      }
    }
    return origins;
  };

  const tokenSet: OAuthTokenSet = {
    accessToken: 'dpop_access_token_123',
    tokenType: 'DPoP',
    expiresAt: Date.now() + 3600_000,
  };

  const client = {
    handleCallback: vi.fn(async (_url?: string): Promise<AuthResponse<OAuthTokenSet>> => {
      activeUser = TEST_USER;
      activeSession = TEST_SESSION;
      activeToken = tokenSet.accessToken;
      emit('auth:login', { method: 'oauth' });
      return { data: tokenSet, error: null };
    }),

    session: {
      get: vi.fn(async (): Promise<AuthResponse<AuthSessionData | null>> => {
        if (!activeUser) return { data: null, error: null };
        return {
          data: {
            user: activeUser,
            session: activeSession ?? undefined,
          },
          error: null,
        };
      }),
      getUser: vi.fn(async (): Promise<AuthResponse<User | null>> => ({
        data: activeUser,
        error: null,
      })),
      validate: vi.fn(async () => ({ data: Boolean(activeUser), error: null })),
      refresh: vi.fn(async (): Promise<AuthResponse<AuthSessionData | null>> => {
        if (!activeUser) return { data: null, error: null };
        return {
          data: { user: activeUser, session: activeSession ?? undefined },
          error: null,
        };
      }),
      isAuthenticated: vi.fn(async () => ({ data: Boolean(activeUser), error: null })),
      clearCache: vi.fn(),
      getStorageKey: vi.fn(() => 'authrim_session_mock'),
    },

    signIn: vi.fn(async (opts?: { mode?: 'redirect' | 'popup' }) => {
      if (opts?.mode === 'popup') {
        activeUser = TEST_USER;
        activeSession = TEST_SESSION;
        activeToken = tokenSet.accessToken;
        emit('auth:login', { method: 'oauth' });
        return { data: tokenSet, error: null };
      }
      return { data: null, error: null };
    }),

    passkey: {
      login: vi.fn(async (): Promise<AuthResponse<AuthSessionData>> => {
        activeUser = TEST_USER;
        activeSession = TEST_SESSION;
        activeToken = 'passkey_dpop_token';
        emit('auth:login', {
          user: activeUser,
          session: activeSession,
          method: 'passkey',
        });
        return {
          data: { user: activeUser, session: activeSession },
          error: null,
        };
      }),
      signUp: vi.fn(async (): Promise<AuthResponse<AuthSessionData>> => {
        activeUser = TEST_USER;
        activeSession = TEST_SESSION;
        activeToken = 'signup_passkey_token';
        emit('auth:login', {
          user: activeUser,
          session: activeSession,
          method: 'passkey',
        });
        return {
          data: { user: activeUser, session: activeSession },
          error: null,
        };
      }),
      register: vi.fn(async () => ({
        data: { credentialId: 'cred_1' },
        error: null,
      })),
      isSupported: vi.fn(() => true),
      isConditionalUIAvailable: vi.fn(async () => true),
      cancelConditionalUI: vi.fn(),
    },

    oauth: {
      buildAuthorizationUrl: vi.fn(async () => ({
        url: 'https://auth.sgrastar.com/authorize?client_id=lexicon-web',
        state: 'st_1',
      })),
      handleCallback: vi.fn(async () => ({ data: tokenSet, error: null })),
      popup: {
        login: vi.fn(async (): Promise<AuthResponse<OAuthTokenSet>> => {
          activeUser = TEST_USER;
          activeSession = TEST_SESSION;
          activeToken = tokenSet.accessToken;
          emit('auth:login', { method: 'oauth' });
          return { data: tokenSet, error: null };
        }),
      },
      silentAuth: {
        check: vi.fn(async () => ({ data: tokenSet, error: null })),
      },
      trySilentLogin: vi.fn(),
      handleSilentCallback: vi.fn(async () => ({ status: 'success' as const })),
    },

    social: {
      login: vi.fn(async (_provider, opts?: { mode?: 'popup' | 'redirect' }) => {
        if (opts?.mode === 'redirect') {
          return { data: null, error: null };
        }
        activeUser = TEST_USER;
        activeSession = TEST_SESSION;
        activeToken = 'social_dpop_token';
        emit('auth:login', {
          user: activeUser,
          session: activeSession,
          method: 'social',
        });
        return {
          data: { user: activeUser, session: activeSession },
          error: null,
        };
      }),
      loginWithPopup: vi.fn(async () => {
        activeUser = TEST_USER;
        activeSession = TEST_SESSION;
        activeToken = 'social_dpop_token';
        emit('auth:login', {
          user: activeUser,
          session: activeSession,
          method: 'social',
        });
        return {
          data: { user: activeUser, session: activeSession },
          error: null,
        };
      }),
      loginWithRedirect: vi.fn(async () => undefined),
      handleCallback: vi.fn(async (): Promise<AuthResponse<AuthSessionData>> => {
        activeUser = TEST_USER;
        activeSession = TEST_SESSION;
        activeToken = 'social_handoff_token';
        return {
          data: { user: activeUser, session: activeSession },
          error: null,
        };
      }),
      hasCallbackParams: vi.fn(() => false),
      getSupportedProviders: vi.fn(() => ['google', 'github'] as const),
    },

    emailCode: {
      send: vi.fn(async () => ({
        data: { attemptId: 'att_1', expiresIn: 300 },
        error: null,
      })),
      verify: vi.fn(async (): Promise<AuthResponse<AuthSessionData>> => {
        activeUser = TEST_USER;
        activeSession = TEST_SESSION;
        activeToken = 'email_otp_token';
        emit('auth:login', {
          user: activeUser,
          session: activeSession,
          method: 'emailCode',
        });
        return {
          data: { user: activeUser, session: activeSession },
          error: null,
        };
      }),
      getPendingVerification: vi.fn(() => null),
      hasPendingVerification: vi.fn(() => false),
      getRemainingTime: vi.fn(() => 0),
      clearPendingVerification: vi.fn(async () => undefined),
    },

    authorization: {
      get: vi.fn(async () => ({ data: null, error: null })),
      check: vi.fn(async (perm) => {
        const key = typeof perm === 'string' ? perm : `${perm.resource}:${perm.action}`;
        return {
          data: {
            allowed: key === 'decks:write' || key === 'pro:access',
          },
          error: null,
        };
      }),
      checkBatch: vi.fn(async (perms) => ({
        data: {
          results: perms.map((perm) => {
            const key = typeof perm === 'string' ? perm : `${perm.resource}:${perm.action}`;
            return {
              allowed: key !== 'admin:delete',
            };
          }),
        },
        error: null,
      })),
    },

    fetch: vi.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const targetUrl = new URL(
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url,
        window.location.href
      );

      if (!getTrustedOrigins().has(targetUrl.origin)) {
        const originErr = Object.assign(
          new Error('Configure resource or allowedOrigins before sending credentials'),
          { code: 'origin_not_allowed' }
        );
        throw originErr;
      }

      if (!activeToken) {
        const noTokensErr = Object.assign(
          new Error("authrim.fetch() with profile='token' requires an authenticated session"),
          { code: 'no_tokens' }
        );
        throw noTokensErr;
      }

      const headers = new Headers(init?.headers);
      headers.set('Authorization', `DPoP ${activeToken}`);
      headers.set('DPoP', 'mock_dpop_proof_jwt');
      return globalThis.fetch(input, { ...init, headers });
    }),

    signOut: vi.fn(async () => {
      activeUser = null;
      activeSession = null;
      activeToken = null;
      emit('auth:logout', {});
      return { data: null, error: null };
    }),
    signOutApplicationGroup: vi.fn(async () => ({ data: null, error: null })),
    signOutAll: vi.fn(async () => ({ data: null, error: null })),

    on: vi.fn(<E extends AuthEventName>(event: E, handler: AuthEventHandler<E>) => {
      if (!listeners.has(event)) {
        listeners.set(event, new Set());
      }
      listeners.get(event)!.add(handler as AuthEventHandler<AuthEventName>);
      return () => {
        listeners.get(event)?.delete(handler as AuthEventHandler<AuthEventName>);
      };
    }),
  } as unknown as Authrim;

  return {
    client,
    emit,
    setActiveUser(user, session = null, token = user ? 'dpop_access_token_123' : null) {
      activeUser = user;
      activeSession = session;
      activeToken = token;
    },
    getConfig: () => capturedConfig,
  };
}
