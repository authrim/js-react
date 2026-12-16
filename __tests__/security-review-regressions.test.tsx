import { StrictMode, Suspense, startTransition, useLayoutEffect, useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import type {
  Authrim,
  AuthrimConfig,
  AuthResponse,
  AuthSessionData,
  OAuthTokenSet,
  PermissionInput,
  Session,
  User,
} from '@authrim/web';
import {
  AuthrimCallback,
  AuthrimProvider,
  AUTHRIM_REACT_ERROR_CODES,
  inspectCallbackUrl,
  Protect,
  useAuth,
  usePermissions,
} from '../src/index.js';
import { __getNotifiedCallbackKeysForTests } from '../src/callback-manager.js';
import { sha256Hex } from '../src/sha256.js';
import { createMockAuthrimController, TEST_SESSION, TEST_USER } from './helpers/mock-client.js';

function createDeferred<T>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe('Security & concurrency review regressions (H-01..H-03, M-01..M-05, L-01..L-03)', () => {
  it('H-01: isolates callback tasks per Authrim client instance, evicts tokens after completion, and invalidates on signOut', async () => {
    const userA: User = { id: 'user_a', email: 'a@univ-a.edu', name: 'Alice A' };
    const userB: User = { id: 'user_b', email: 'b@univ-b.edu', name: 'Bob B' };

    const controllerA = createMockAuthrimController();
    vi.mocked(controllerA.client.handleCallback).mockImplementation(async () => {
      controllerA.setActiveUser(userA, TEST_SESSION, 'token_client_A');
      return {
        data: {
          accessToken: 'token_client_A',
          tokenType: 'DPoP',
          expiresAt: Date.now() + 3600_000,
        },
        error: null,
      };
    });

    const controllerB = createMockAuthrimController();
    vi.mocked(controllerB.client.handleCallback).mockImplementation(async () => {
      controllerB.setActiveUser(userB, TEST_SESSION, 'token_client_B');
      return {
        data: {
          accessToken: 'token_client_B',
          tokenType: 'DPoP',
          expiresAt: Date.now() + 3600_000,
        },
        error: null,
      };
    });

    let authApi!: ReturnType<typeof useAuth>;
    function Probe({ activeClient }: { activeClient: Authrim }) {
      return (
        <StrictMode>
          <AuthrimProvider client={activeClient}>
            <Inner />
          </AuthrimProvider>
        </StrictMode>
      );
    }
    function Inner() {
      authApi = useAuth();
      return <div data-testid="uid">{authApi.user?.id ?? 'anon'}</div>;
    }

    const callbackUrl = 'http://localhost:5173/callback?code=same_code&state=same_state';
    const { rerender } = render(<Probe activeClient={controllerA.client} />);

    await waitFor(() => expect(screen.getByTestId('uid').textContent).toBe('anon'));

    // 1. Client A processes callbackUrl -> gets Client A's token
    let resA!: AuthResponse<AuthSessionData | OAuthTokenSet>;
    await act(async () => {
      resA = await authApi.handleCallback(callbackUrl);
    });
    expect(controllerA.client.handleCallback).toHaveBeenCalledTimes(1);
    expect((resA.data as OAuthTokenSet).accessToken).toBe('token_client_A');
    expect(screen.getByTestId('uid').textContent).toBe('user_a');

    // 2. Client A logs out
    await act(async () => {
      await authApi.signOut();
    });
    expect(screen.getByTestId('uid').textContent).toBe('anon');

    // 3. Switch to Client B (both external clients with no issuer/clientId props!)
    rerender(<Probe activeClient={controllerB.client} />);
    await waitFor(() => expect(authApi.client).toBe(controllerB.client));

    // 4. Client B processes the exact same callbackUrl -> MUST execute Client B's handleCallback, never return Client A's token!
    let resB!: AuthResponse<AuthSessionData | OAuthTokenSet>;
    await act(async () => {
      resB = await authApi.handleCallback(callbackUrl);
    });
    expect(controllerB.client.handleCallback).toHaveBeenCalledTimes(1);
    expect((resB.data as OAuthTokenSet).accessToken).toBe('token_client_B');
    expect(screen.getByTestId('uid').textContent).toBe('user_b');
  });

  it('H-02: immediately disconnects previous tenant client on config switch and blocks authFetch during transition', async () => {
    const controllerA = createMockAuthrimController({
      initialUser: { id: 'u_univ_a', email: 'student@univ-a.jp' },
    });
    const controllerB = createMockAuthrimController();
    const deferredClientB = createDeferred<Authrim>();

    const createClient = vi.fn((cfg: AuthrimConfig) => {
      if (cfg.clientId === 'univ-a') return Promise.resolve(controllerA.client);
      return deferredClientB.promise;
    });

    let authApi!: ReturnType<typeof useAuth>;
    function Inner() {
      authApi = useAuth();
      return (
        <div>
          <span data-testid="status">{authApi.status}</span>
          <span data-testid="user">{authApi.user?.id ?? 'none'}</span>
        </div>
      );
    }

    const { rerender } = render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="univ-a"
        createClient={createClient}
      >
        <Inner />
      </AuthrimProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('authenticated');
      expect(screen.getByTestId('user').textContent).toBe('u_univ_a');
    });

    // Switch tenant/client from univ-a to univ-b (univ-b initialization stays pending)
    rerender(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="univ-b"
        createClient={createClient}
      >
        <Inner />
      </AuthrimProvider>
    );

    // State and clientRef are cleared synchronously on boundary change
    expect(screen.getByTestId('status').textContent).toBe('loading');
    expect(screen.getByTestId('user').textContent).toBe('none');
    expect(authApi.client).toBeNull();

    // Authenticated request during transition MUST reject and NEVER execute on Client A!
    await expect(
      authApi.authFetch('/api/univ-b-enrollment', { requireAuth: true })
    ).rejects.toMatchObject({
      code: AUTHRIM_REACT_ERROR_CODES.CLIENT_NOT_READY,
    });
    expect(controllerA.client.fetch).not.toHaveBeenCalled();

    // Finish initializing Client B
    await act(async () => {
      deferredClientB.resolve(controllerB.client);
    });
    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('anonymous');
      expect(authApi.client).toBe(controllerB.client);
    });
  });

  it('H-03: prevents stale refreshSession or Direct Auth login from resurrecting authenticated state after signOut', async () => {
    const controller = createMockAuthrimController({
      initialUser: TEST_USER,
      initialSession: TEST_SESSION,
    });

    const deferredRefresh = createDeferred<AuthResponse<AuthSessionData | null>>();
    vi.mocked(controller.client.session.refresh).mockImplementation(() => deferredRefresh.promise);

    let authApi!: ReturnType<typeof useAuth>;
    function Inner() {
      authApi = useAuth();
      return (
        <div>
          <span data-testid="status">{authApi.status}</span>
          <span data-testid="user">{authApi.user?.id ?? 'none'}</span>
        </div>
      );
    }

    render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        createClient={async () => controller.client}
      >
        <Inner />
      </AuthrimProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('authenticated');
    });

    // 1. Start slow refreshSession while authenticated
    let refreshPromise!: Promise<AuthResponse<AuthSessionData | null>>;
    act(() => {
      refreshPromise = authApi.refreshSession();
    });

    // 2. User signs out BEFORE refreshSession finishes
    await act(async () => {
      await authApi.signOut();
    });
    expect(screen.getByTestId('status').textContent).toBe('anonymous');
    expect(screen.getByTestId('user').textContent).toBe('none');

    // 3. Stale refreshSession resolves with old user data -> MUST NOT resurrect auth or leak data!
    let refreshResult!: AuthResponse<AuthSessionData | null>;
    await act(async () => {
      deferredRefresh.resolve({
        data: { user: TEST_USER, session: TEST_SESSION },
        error: null,
      });
      refreshResult = await refreshPromise;
    });

    expect(screen.getByTestId('status').textContent).toBe('anonymous');
    expect(screen.getByTestId('user').textContent).toBe('none');
    expect(refreshResult.data).toBeNull();
    expect(refreshResult.error?.code).toBe(AUTHRIM_REACT_ERROR_CODES.OPERATION_CANCELLED);
  });

  it('M-01: synchronously invalidates previous allowed=true decision when permission prop changes (zero stale render frames)', async () => {
    const controller = createMockAuthrimController({ initialUser: TEST_USER });
    const deferredAdminCheck = createDeferred<AuthResponse<{ allowed: boolean }>>();

    vi.mocked(controller.client.authorization.check).mockImplementation(async (perm) => {
      const key = typeof perm === 'string' ? perm : `${perm.resource}:${perm.action}`;
      if (key === 'decks:write') {
        return { data: { allowed: true }, error: null };
      }
      return deferredAdminCheck.promise;
    });

    let adminPanelRenderCount = 0;
    function AdminPanel() {
      adminPanelRenderCount += 1;
      return <div data-testid="admin-panel">Secret Admin Panel</div>;
    }

    function DynamicGuardApp() {
      const [perm, setPerm] = useState<PermissionInput>({
        resource: 'decks',
        action: 'write',
      });
      return (
        <div>
          <button type="button" onClick={() => setPerm({ resource: 'admin', action: 'delete' })}>
            Switch to Admin
          </button>
          <Protect
            permission={perm}
            loadingFallback={<span data-testid="checking">Checking...</span>}
            fallback={<span data-testid="denied">Denied</span>}
          >
            {typeof perm === 'object' && perm.resource === 'admin' ? (
              <AdminPanel />
            ) : (
              <span data-testid="deck-editor">Deck Editor</span>
            )}
          </Protect>
        </div>
      );
    }

    render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        createClient={async () => controller.client}
      >
        <DynamicGuardApp />
      </AuthrimProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId('deck-editor')).toBeDefined();
    });

    // Switch permission to admin:delete -> AdminPanel must NEVER render even for 1 frame before useEffect runs!
    fireEvent.click(screen.getByText('Switch to Admin'));
    expect(adminPanelRenderCount).toBe(0);
    expect(screen.getByTestId('checking')).toBeDefined();

    await act(async () => {
      deferredAdminCheck.resolve({ data: { allowed: false }, error: null });
    });

    await waitFor(() => {
      expect(screen.getByTestId('denied')).toBeDefined();
    });
    expect(adminPanelRenderCount).toBe(0);
  });

  it('M-02: enforces requireAuth=true in cookie profile with real @authrim/web when unauthenticated', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/authrim/session')) {
        return new Response(JSON.stringify({ user: null }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ account: 'secret' }), { status: 200 });
    });

    let authApi!: ReturnType<typeof useAuth>;
    function CookieProbe() {
      authApi = useAuth();
      return <div data-testid="status">{authApi.status}</div>;
    }

    render(
      <AuthrimProvider issuer="https://auth.sgrastar.com" clientId="lexicon-web" profile="cookie">
        <CookieProbe />
      </AuthrimProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('anonymous');
    });

    const callsBeforeProtectedFetch = fetchSpy.mock.calls.filter(([u]) =>
      String(u).includes('/api/account')
    ).length;
    expect(callsBeforeProtectedFetch).toBe(0);

    await expect(authApi.authFetch('/api/account', { requireAuth: true })).rejects.toMatchObject({
      code: 'no_tokens',
    });

    const callsAfterProtectedFetch = fetchSpy.mock.calls.filter(([u]) =>
      String(u).includes('/api/account')
    ).length;
    expect(callsAfterProtectedFetch).toBe(0);
  });

  it('M-03 & M-04: rejects AuthrimCallback when URL has no callback params, and fires onSuccess strictly ONCE with stable handleCallback ref when valid', async () => {
    const controller = createMockAuthrimController();
    const onSuccessMissing = vi.fn();
    const onErrorMissing = vi.fn();

    // 1. M-03: URL has NO callback parameters -> must fail, NOT call onSuccess
    window.history.replaceState(null, '', 'http://localhost:5173/auth/callback');
    const { unmount } = render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        createClient={async () => controller.client}
      >
        <AuthrimCallback onSuccess={onSuccessMissing} onError={onErrorMissing} />
      </AuthrimProvider>
    );

    await waitFor(() => {
      expect(onErrorMissing).toHaveBeenCalledTimes(1);
    });
    expect(onErrorMissing.mock.calls[0]?.[0]?.code).toBe(
      AUTHRIM_REACT_ERROR_CODES.CALLBACK_NOT_DETECTED
    );
    expect(onSuccessMissing).not.toHaveBeenCalled();
    unmount();

    // 2. M-04: Valid callback URL -> handleCallback reference stays stable and onSuccess fires strictly ONCE
    window.history.replaceState(
      null,
      '',
      'http://localhost:5173/auth/callback?code=valid_code_1&state=valid_state_1'
    );
    const controller2 = createMockAuthrimController();
    const onSuccessValid = vi.fn();
    const handleCallbackRefs = new Set<unknown>();

    function RefObserver() {
      const { handleCallback } = useAuth();
      handleCallbackRefs.add(handleCallback);
      return null;
    }

    render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        createClient={async () => controller2.client}
      >
        <RefObserver />
        <AuthrimCallback onSuccess={onSuccessValid} />
      </AuthrimProvider>
    );

    await waitFor(() => {
      expect(onSuccessValid).toHaveBeenCalledTimes(1);
    });

    // Wait an extra tick to ensure post-login user/session state updates never re-fire onSuccess
    await act(async () => {
      await Promise.resolve();
    });
    expect(onSuccessValid).toHaveBeenCalledTimes(1);
    expect(controller2.client.handleCallback).toHaveBeenCalledTimes(1);
    expect(handleCallbackRefs.size).toBe(1);
  });

  it('M-05: ignores initialUser when unconfigured, revalidates expired SSR initialUser to anonymous, and drops initialUser on tenant switch', async () => {
    // 1. Unconfigured + initialUser -> must be anonymous & degraded, NOT authenticated
    const { unmount } = render(
      <AuthrimProvider issuer="" clientId="" initialUser={TEST_USER}>
        <StatusDisplay />
      </AuthrimProvider>
    );
    expect(screen.getByTestId('st').textContent).toBe('anonymous');
    expect(screen.getByTestId('usr').textContent).toBe('none');
    unmount();

    // 2. Valid config + stale SSR initialUser where backend session has expired -> background revalidation clears to anonymous
    const expiredBackendController = createMockAuthrimController({ initialUser: null });
    const deferredSessionGet = createDeferred<AuthResponse<AuthSessionData | null>>();
    vi.mocked(expiredBackendController.client.session.get).mockImplementationOnce(
      () => deferredSessionGet.promise
    );

    render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        initialUser={TEST_USER}
        createClient={async () => expiredBackendController.client}
      >
        <StatusDisplay />
      </AuthrimProvider>
    );

    // Optimistically renders SSR user during initial hydration
    expect(screen.getByTestId('st').textContent).toBe('authenticated');
    expect(screen.getByTestId('usr').textContent).toBe(TEST_USER.id);

    // Background session revalidation returns null (expired) -> transitions to anonymous!
    await act(async () => {
      deferredSessionGet.resolve({ data: null, error: null });
    });
    await waitFor(() => {
      expect(screen.getByTestId('st').textContent).toBe('anonymous');
      expect(screen.getByTestId('usr').textContent).toBe('none');
    });
  });

  it('L-01, L-02, L-03: catches synchronous throw in onSignIn without breaking event subscriptions, forwards explicit URL to social.handleCallback, and avoids pipe collisions in usePermissions', async () => {
    // L-01: Synchronous throw in onSignIn during boot callback
    window.history.replaceState(
      null,
      '',
      'http://localhost:5173/?code=sync_throw_code&state=sync_throw_state'
    );
    const controller = createMockAuthrimController();
    const onError = vi.fn();

    let authApi!: ReturnType<typeof useAuth>;
    function Probe({ perms }: { perms: PermissionInput[] }) {
      authApi = useAuth();
      const batch = usePermissions(perms);
      return (
        <div>
          <span data-testid="status">{authApi.status}</span>
          <span data-testid="batch-count">{batch.results?.results.length ?? 0}</span>
        </div>
      );
    }

    const { rerender } = render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        autoHandleCallback
        createClient={async () => controller.client}
        onSignIn={() => {
          throw new Error('synchronous onSignIn crash');
        }}
        onError={onError}
      >
        <Probe perms={['scope:a|scope:b']} />
      </AuthrimProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('authenticated');
      expect(onError).toHaveBeenCalledTimes(1);
    });
    expect(onError.mock.calls[0]?.[0]?.message).toBe('synchronous onSignIn crash');

    // L-03: Changing ['scope:a|scope:b'] -> ['scope:a', 'scope:b'] MUST trigger a new checkBatch call!
    await waitFor(() => {
      expect(screen.getByTestId('batch-count').textContent).toBe('1');
    });
    rerender(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        autoHandleCallback
        createClient={async () => controller.client}
        onError={onError}
      >
        <Probe perms={['scope:a', 'scope:b']} />
      </AuthrimProvider>
    );
    await waitFor(() => {
      expect(screen.getByTestId('batch-count').textContent).toBe('2');
    });

    // L-01 continued: Live event subscriptions MUST still be attached despite sync throw in onSignIn!
    act(() => {
      controller.emit('session:expired', { reason: 'revoked' });
    });
    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('anonymous');
    });

    // L-02: Explicit URL passed to handleCallback for Social Handoff is forwarded directly without clobbering window.location
    window.history.replaceState(null, '', 'http://localhost:5173/current-page');
    const explicitSocialUrl =
      'http://localhost:5173/custom-cb?handoff_token=ht_explicit_9&state=st_explicit_9';
    await act(async () => {
      await authApi.handleCallback(explicitSocialUrl);
    });
    expect(controller.client.social.handleCallback).toHaveBeenCalledWith(explicitSocialUrl);
    expect(window.location.href).toBe('http://localhost:5173/current-page');
  });

  it('R-01: drops delayed auth:login event emitted by a pre-logout passkey login so authenticated state cannot revive', async () => {
    const controller = createMockAuthrimController();
    const deferredPasskey = createDeferred<AuthResponse<AuthSessionData>>();

    vi.mocked(controller.client.passkey.login).mockImplementation(async () => {
      const result = await deferredPasskey.promise;
      // Simulate delayed login emitting auth:login event AFTER signOut already completed
      if (result.data?.user && result.data?.session) {
        controller.setActiveUser(result.data.user, result.data.session, 'late_token');
        controller.emit('auth:login', {
          user: result.data.user,
          session: result.data.session,
          method: 'passkey',
        });
      }
      return result;
    });

    const onSignIn = vi.fn();
    let authApi!: ReturnType<typeof useAuth>;
    function Inner() {
      authApi = useAuth();
      return (
        <div>
          <span data-testid="status">{authApi.status}</span>
          <span data-testid="user">{authApi.user?.id ?? 'none'}</span>
        </div>
      );
    }

    render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        createClient={async () => controller.client}
        onSignIn={onSignIn}
      >
        <Inner />
      </AuthrimProvider>
    );

    await waitFor(() => expect(screen.getByTestId('status').textContent).toBe('anonymous'));

    // 1. Start Passkey login
    let loginPromise!: Promise<AuthResponse<AuthSessionData>>;
    act(() => {
      loginPromise = authApi.passkey.login();
    });

    // 2. Sign out completes BEFORE Passkey login finishes
    await act(async () => {
      await authApi.signOut();
    });
    expect(screen.getByTestId('status').textContent).toBe('anonymous');

    // 3. Delayed Passkey login finishes & emits auth:login -> MUST return AR_REACT_005 AND stay anonymous!
    let loginResult!: AuthResponse<AuthSessionData>;
    await act(async () => {
      deferredPasskey.resolve({
        data: { user: TEST_USER, session: TEST_SESSION },
        error: null,
      });
      loginResult = await loginPromise;
    });

    expect(loginResult.error?.code).toBe(AUTHRIM_REACT_ERROR_CODES.OPERATION_CANCELLED);
    expect(screen.getByTestId('status').textContent).toBe('anonymous');
    expect(screen.getByTestId('user').textContent).toBe('none');
    expect(onSignIn).not.toHaveBeenCalled();
  });

  it('R-02: preserves live event subscriptions when signOut occurs during initial session restoration', async () => {
    const controller = createMockAuthrimController();
    const deferredInitialRestore = createDeferred<AuthResponse<AuthSessionData | null>>();

    vi.mocked(controller.client.session.get).mockImplementationOnce(
      () => deferredInitialRestore.promise
    );

    let authApi!: ReturnType<typeof useAuth>;
    function Inner() {
      authApi = useAuth();
      return <span data-testid="status">{authApi.status}</span>;
    }

    render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        createClient={async () => controller.client}
      >
        <Inner />
      </AuthrimProvider>
    );

    // Wait until client is attached while session restore is still pending
    await waitFor(() => expect(authApi.client).toBe(controller.client));
    expect(screen.getByTestId('status').textContent).toBe('loading');

    // 1. Sign out DURING initial session restoration
    await act(async () => {
      await authApi.signOut();
    });
    expect(screen.getByTestId('status').textContent).toBe('anonymous');

    // 2. Stale session restoration finishes -> discarded, stays anonymous
    await act(async () => {
      deferredInitialRestore.resolve({
        data: { user: TEST_USER, session: TEST_SESSION },
        error: null,
      });
    });
    expect(screen.getByTestId('status').textContent).toBe('anonymous');

    // 3. Re-login via Passkey -> authenticated
    await act(async () => {
      await authApi.passkey.login();
    });
    expect(screen.getByTestId('status').textContent).toBe('authenticated');

    // 4. Emit session:expired -> event subscription MUST still be active and transition to anonymous!
    act(() => {
      controller.emit('session:expired', { reason: 'timeout' });
    });
    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('anonymous');
    });
  });

  it('R-03 & R-04: AuthrimCallback completes under StrictMode with external client and does NOT re-execute on signOut', async () => {
    window.history.replaceState(
      null,
      '',
      'http://localhost:5173/auth/callback?code=strict_ext_code&state=strict_ext_state'
    );
    const controller = createMockAuthrimController();
    const onSuccess = vi.fn();

    let authApi!: ReturnType<typeof useAuth>;
    function StatusAndLogout() {
      authApi = useAuth();
      return <span data-testid="status">{authApi.status}</span>;
    }

    render(
      <StrictMode>
        <AuthrimProvider client={controller.client}>
          <StatusAndLogout />
          <AuthrimCallback
            onSuccess={onSuccess}
            loadingFallback={<span data-testid="cb-loading">Loading...</span>}
          />
        </AuthrimProvider>
      </StrictMode>
    );

    // R-03: StrictMode completes callback once, removes Loading fallback, and fires onSuccess once
    await waitFor(() => {
      expect(onSuccess).toHaveBeenCalledTimes(1);
    });
    expect(screen.queryByTestId('cb-loading')).toBeNull();
    expect(controller.client.handleCallback).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId('status').textContent).toBe('authenticated');

    // R-04: Signing out while AuthrimCallback stays mounted MUST NOT re-execute handleCallback!
    await act(async () => {
      await authApi.signOut();
    });
    expect(screen.getByTestId('status').textContent).toBe('anonymous');
    expect(controller.client.handleCallback).toHaveBeenCalledTimes(1);
    expect(onSuccess).toHaveBeenCalledTimes(1);
  });

  it('R-05: rejects explicit accessToken in cookie profile so requireAuth=true cannot be bypassed', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/authrim/session')) {
        return new Response(JSON.stringify({ user: null }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ secret: true }), { status: 200 });
    });

    let authApi!: ReturnType<typeof useAuth>;
    function CookieProbe() {
      authApi = useAuth();
      return <span data-testid="status">{authApi.status}</span>;
    }

    render(
      <AuthrimProvider issuer="https://auth.sgrastar.com" clientId="lexicon-web" profile="cookie">
        <CookieProbe />
      </AuthrimProvider>
    );

    await waitFor(() => expect(screen.getByTestId('status').textContent).toBe('anonymous'));

    await expect(
      authApi.authFetch('/api/account', {
        requireAuth: true,
        accessToken: 'forged-browser-token',
      })
    ).rejects.toMatchObject({ code: 'configuration_error' });

    const accountCalls = fetchSpy.mock.calls.filter(([u]) =>
      String(u).includes('/api/account')
    ).length;
    expect(accountCalls).toBe(0);
  });

  it('R-06: stores only SHA-256 digests (matching WebCrypto) in callback notification cache and actively evicts on TTL', async () => {
    // 1. Verify sha256Hex matches WebCrypto SHA-256 byte-for-byte
    const sample = 'https://auth.sgrastar.com|lexicon-web||oauth|state_secret_1|code_secret_2';
    const subtleBuf = await globalThis.crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(sample)
    );
    const subtleHex = Array.from(new Uint8Array(subtleBuf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    expect(sha256Hex(sample)).toBe(subtleHex);

    // 2. Verify callback inspection & notification cache never contain raw code/state/handoff_token
    vi.useFakeTimers();
    try {
      const secretCode = 'RAW_SECRET_AUTH_CODE_777';
      const secretState = 'RAW_SECRET_STATE_888';
      const url = `http://localhost:5173/?code=${secretCode}&state=${secretState}`;

      const inspected = inspectCallbackUrl(url, {
        issuer: 'https://auth.sgrastar.com',
        clientId: 'lexicon-web',
      });
      expect(inspected.fingerprint).toMatch(/^sha256:[0-9a-f]{64}$/);
      expect(inspected.fingerprint).not.toContain(secretCode);
      expect(inspected.fingerprint).not.toContain(secretState);

      const controller = createMockAuthrimController();
      let authApi!: ReturnType<typeof useAuth>;
      function Inner() {
        authApi = useAuth();
        return null;
      }

      render(
        <AuthrimProvider client={controller.client}>
          <Inner />
        </AuthrimProvider>
      );

      await act(async () => {
        await Promise.resolve();
      });

      await act(async () => {
        await authApi.handleCallback(url);
      });

      const keys = __getNotifiedCallbackKeysForTests(controller.client);
      expect(keys).toHaveLength(1);
      expect(keys[0]).toMatch(/^sha256:[0-9a-f]{64}$/);
      expect(keys[0]).not.toContain(secretCode);
      expect(keys[0]).not.toContain(secretState);

      // Active setTimeout eviction clears key automatically once TTL elapses without needing another login
      act(() => {
        vi.advanceTimersByTime(31_000);
      });
      expect(__getNotifiedCallbackKeysForTests(controller.client)).toHaveLength(0);
    } finally {
      vi.useRealTimers();
    }
  });

  // =========================================================================
  // Round 3 Review Regressions & Core SDK Invariants (S-01 .. S-05)
  // =========================================================================

  it('S-01: prevents an older in-flight session restoration (User A) from overwriting a completed login (User B)', async () => {
    const controller = createMockAuthrimController();
    const deferredInitialRestore = createDeferred<AuthResponse<AuthSessionData | null>>();

    const userA: User = { id: 'user_A', email: 'a@example.com', name: 'User A' };
    const sessionA: Session = {
      id: 'sess_A',
      userId: 'user_A',
      createdAt: '2026-12-16T00:00:00Z',
      expiresAt: '2026-12-17T00:00:00Z',
    };
    const userB: User = { id: 'user_B', email: 'b@example.com', name: 'User B' };
    const sessionB: Session = {
      id: 'sess_B',
      userId: 'user_B',
      createdAt: '2026-12-16T01:00:00Z',
      expiresAt: '2026-12-17T01:00:00Z',
    };

    vi.mocked(controller.client.session.get).mockImplementationOnce(
      () => deferredInitialRestore.promise
    );
    vi.mocked(controller.client.passkey.login).mockImplementationOnce(async () => ({
      data: { user: userB, session: sessionB },
      error: null,
    }));

    const onSessionRestore = vi.fn();
    let authApi!: ReturnType<typeof useAuth>;
    function Probe() {
      authApi = useAuth();
      return (
        <div>
          <span data-testid="status">{authApi.status}</span>
          <span data-testid="user">{authApi.user?.id ?? 'none'}</span>
        </div>
      );
    }

    render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        createClient={async () => controller.client}
        onSessionRestore={onSessionRestore}
      >
        <Probe />
      </AuthrimProvider>
    );

    await waitFor(() => expect(authApi.client).toBe(controller.client));
    expect(screen.getByTestId('status').textContent).toBe('loading');

    // 1. User B logs in via Passkey while initial session restore (User A) is still pending
    await act(async () => {
      const loginRes = await authApi.passkey.login();
      expect(loginRes.error).toBeNull();
    });
    expect(screen.getByTestId('status').textContent).toBe('authenticated');
    expect(screen.getByTestId('user').textContent).toBe('user_B');

    // 2. Stale session restoration for User A resolves late -> MUST be discarded!
    await act(async () => {
      deferredInitialRestore.resolve({
        data: { user: userA, session: sessionA },
        error: null,
      });
    });

    expect(screen.getByTestId('status').textContent).toBe('authenticated');
    expect(screen.getByTestId('user').textContent).toBe('user_B');
    expect(onSessionRestore).not.toHaveBeenCalled();
  });

  it('S-02: prevents an older refreshSession (User A) from overwriting an account switch (User B), while keeping authGeneration stable on same-user refresh', async () => {
    const userA: User = { id: 'user_A', email: 'a@example.com', name: 'User A' };
    const sessionA: Session = {
      id: 'sess_A',
      userId: 'user_A',
      createdAt: '2026-12-16T00:00:00Z',
      expiresAt: '2026-12-17T00:00:00Z',
    };
    const userB: User = { id: 'user_B', email: 'b@example.com', name: 'User B' };
    const sessionB: Session = {
      id: 'sess_B',
      userId: 'user_B',
      createdAt: '2026-12-16T01:00:00Z',
      expiresAt: '2026-12-17T01:00:00Z',
    };

    const controller = createMockAuthrimController({
      initialUser: userA,
      initialSession: sessionA,
    });
    vi.mocked(controller.client.authorization.check).mockResolvedValueOnce({
      data: { allowed: true },
      error: null,
    });

    let authApi!: ReturnType<typeof useAuth>;
    function Probe() {
      authApi = useAuth();
      return (
        <div>
          <span data-testid="user">{authApi.user?.id ?? 'none'}</span>
          <span data-testid="gen">{String(authApi.authGeneration)}</span>
          <Protect permission="admin:manage" fallback={<span data-testid="denied">Denied</span>}>
            <span data-testid="admin">AdminAllowed</span>
          </Protect>
        </div>
      );
    }

    render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        createClient={async () => controller.client}
      >
        <Probe />
      </AuthrimProvider>
    );

    await waitFor(() => expect(screen.getByTestId('user').textContent).toBe('user_A'));
    await waitFor(() => expect(screen.getByTestId('admin').textContent).toBe('AdminAllowed'));

    // Routine same-user refresh does NOT advance authGeneration
    const genBeforeRoutineRefresh = authApi.authGeneration;
    vi.mocked(controller.client.session.refresh).mockResolvedValueOnce({
      data: { user: userA, session: sessionA },
      error: null,
    });
    await act(async () => {
      const okRefresh = await authApi.refreshSession();
      expect(okRefresh.error).toBeNull();
    });
    expect(authApi.authGeneration).toBe(genBeforeRoutineRefresh);

    // Now start an in-flight refresh for User A, then log in as User B (who does NOT have admin:manage)
    const deferredStaleRefresh = createDeferred<AuthResponse<AuthSessionData | null>>();
    vi.mocked(controller.client.session.refresh).mockImplementationOnce(
      () => deferredStaleRefresh.promise
    );

    let staleRefreshTask!: Promise<AuthResponse<AuthSessionData | null>>;
    act(() => {
      staleRefreshTask = authApi.refreshSession();
    });

    const deferredUserBPermCheck = createDeferred<AuthResponse<{ allowed: boolean }>>();
    vi.mocked(controller.client.authorization.check).mockImplementationOnce(
      () => deferredUserBPermCheck.promise
    );
    vi.mocked(controller.client.passkey.login).mockImplementationOnce(async () => ({
      data: { user: userB, session: sessionB },
      error: null,
    }));

    await act(async () => {
      await authApi.passkey.login();
    });

    // User B is immediately active and User A's old admin permission is synchronously invalidated!
    expect(screen.getByTestId('user').textContent).toBe('user_B');
    expect(screen.queryByTestId('admin')).toBeNull();
    expect(authApi.authGeneration).toBeGreaterThan(genBeforeRoutineRefresh);

    // Stale refresh for User A resolves late -> MUST return AR_REACT_005 and keep User B!
    let staleRefreshResult!: AuthResponse<AuthSessionData | null>;
    await act(async () => {
      deferredStaleRefresh.resolve({
        data: { user: userA, session: sessionA },
        error: null,
      });
      staleRefreshResult = await staleRefreshTask;
    });

    expect(staleRefreshResult.error?.code).toBe(AUTHRIM_REACT_ERROR_CODES.OPERATION_CANCELLED);
    expect(screen.getByTestId('user').textContent).toBe('user_B');

    await act(async () => {
      deferredUserBPermCheck.resolve({ data: { allowed: false }, error: null });
    });
    await waitFor(() => expect(screen.getByTestId('denied').textContent).toBe('Denied'));
  });

  it('S-04: drops a late auth:login event arriving AFTER the cancelled login Promise settled and disposed its ticket', async () => {
    const controller = createMockAuthrimController();
    const deferredPasskey = createDeferred<AuthResponse<AuthSessionData>>();

    // Mock client resolves passkey.login WITHOUT emitting auth:login synchronously;
    // the stale auth:login event arrives later on a separate tick AFTER ticket disposal!
    vi.mocked(controller.client.passkey.login).mockImplementationOnce(
      () => deferredPasskey.promise
    );

    const onSignIn = vi.fn();
    let authApi!: ReturnType<typeof useAuth>;
    function Probe() {
      authApi = useAuth();
      return (
        <div>
          <span data-testid="status">{authApi.status}</span>
          <span data-testid="user">{authApi.user?.id ?? 'none'}</span>
        </div>
      );
    }

    render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        createClient={async () => controller.client}
        onSignIn={onSignIn}
      >
        <Probe />
      </AuthrimProvider>
    );

    await waitFor(() => expect(screen.getByTestId('status').textContent).toBe('anonymous'));

    // 1. Start Passkey login
    let loginPromise!: Promise<AuthResponse<AuthSessionData>>;
    act(() => {
      loginPromise = authApi.passkey.login();
    });

    // 2. Sign out while Passkey login is in flight
    await act(async () => {
      await authApi.signOut();
    });
    expect(screen.getByTestId('status').textContent).toBe('anonymous');

    // 3 & 4 & 5. Old login Promise settles -> returns AR_REACT_005 and disposes in-flight ticket
    let cancelledResult!: AuthResponse<AuthSessionData>;
    await act(async () => {
      deferredPasskey.resolve({
        data: { user: TEST_USER, session: TEST_SESSION },
        error: null,
      });
      cancelledResult = await loginPromise;
    });
    expect(cancelledResult.error?.code).toBe(AUTHRIM_REACT_ERROR_CODES.OPERATION_CANCELLED);

    // 6 & 7. Late auth:login event arrives AFTER ticket disposal -> MUST be dropped, staying anonymous!
    act(() => {
      controller.emit('auth:login', {
        user: TEST_USER,
        session: TEST_SESSION,
        method: 'passkey',
      });
    });

    await act(async () => {
      await Promise.resolve();
    });
    expect(screen.getByTestId('status').textContent).toBe('anonymous');
    expect(screen.getByTestId('user').textContent).toBe('none');
    expect(onSignIn).not.toHaveBeenCalled();

    // Subsequent fresh login still works normally
    await act(async () => {
      const freshLogin = await authApi.passkey.login();
      expect(freshLogin.error).toBeNull();
    });
    expect(screen.getByTestId('status').textContent).toBe('authenticated');
    expect(screen.getByTestId('user').textContent).toBe(TEST_USER.id);
    expect(onSignIn).toHaveBeenCalledTimes(1);
  });

  it('S-05: scrubs raw callback URL and releases resolved OAuthTokenSet Promise from AuthrimCallback refs after completion', async () => {
    const secretCode = 'SENSITIVE_AUTH_CODE_999';
    const secretAccessToken = 'SENSITIVE_ACCESS_TOKEN_999';
    window.history.replaceState(
      null,
      '',
      `http://localhost:5173/auth/callback?code=${secretCode}&state=cb_state_999`
    );

    const controller = createMockAuthrimController();
    vi.mocked(controller.client.handleCallback).mockResolvedValueOnce({
      data: {
        accessToken: secretAccessToken,
        tokenType: 'DPoP',
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
      },
      error: null,
    });
    vi.mocked(controller.client.session.get).mockResolvedValueOnce({
      data: { user: TEST_USER, session: TEST_SESSION },
      error: null,
    });

    const onSuccess = vi.fn();
    const { container } = render(
      <AuthrimProvider client={controller.client}>
        <div data-testid="cb-host">
          <AuthrimCallback onSuccess={onSuccess} />
        </div>
      </AuthrimProvider>
    );

    await waitFor(() => expect(onSuccess).toHaveBeenCalledTimes(1));
    expect(window.location.href).toBe('http://localhost:5173/auth/callback');

    // Walk React Fiber memoizedState chain of AuthrimCallback to ensure no ref retains secretCode or resolved Promise
    const hostEl = container.querySelector('[data-testid="cb-host"]') as Record<string, unknown>;
    const fiberKey = Object.keys(hostEl).find((k) => k.startsWith('__reactFiber$'));
    expect(fiberKey).toBeTruthy();
    const hostFiber = hostEl[fiberKey!] as { child?: { memoizedState?: unknown } };
    const callbackFiber = hostFiber.child;
    expect(callbackFiber).toBeTruthy();

    const retainedStrings: string[] = [];
    let retainedPromises = 0;
    let hookNode = callbackFiber?.memoizedState as
      { memoizedState?: unknown; next?: unknown } | null | undefined;
    while (hookNode) {
      const val = hookNode.memoizedState;
      if (val && typeof val === 'object' && 'current' in (val as Record<string, unknown>)) {
        const current = (val as { current: unknown }).current;
        if (typeof current === 'string') {
          retainedStrings.push(current);
        } else if (current && typeof current === 'object') {
          for (const v of Object.values(current as Record<string, unknown>)) {
            if (typeof v === 'string') retainedStrings.push(v);
            if (v && typeof (v as PromiseLike<unknown>).then === 'function') retainedPromises += 1;
          }
        }
      }
      hookNode = hookNode.next as typeof hookNode;
    }

    expect(retainedPromises).toBe(0);
    for (const str of retainedStrings) {
      expect(str).not.toContain(secretCode);
      expect(str).not.toContain(secretAccessToken);
      expect(str).not.toContain('http://localhost:5173/auth/callback?');
    }
  });

  // =========================================================================
  // Round 4 Review Regressions (T-01 .. T-04) — React Concurrent Rendering & Correlation
  // =========================================================================

  it('T-01: isolates tenant client boundaries during Suspense + startTransition so visible Tenant A never executes authFetch on uncommitted Tenant B', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(
      async () => new Response(JSON.stringify({ ok: true }), { status: 200 })
    );
    const userA: User = { id: 'tenant_a_user', email: 'a@tenant-a.example' };
    const userB: User = { id: 'tenant_b_user', email: 'b@tenant-b.example' };
    const controllerA = createMockAuthrimController({ initialUser: userA });
    const controllerB = createMockAuthrimController({ initialUser: userB });

    let tenantBReady = false;
    const tenantBSuspense = createDeferred<void>();

    let visibleTenantAAuthFetch!: ReturnType<typeof useAuth>['authFetch'];
    let visibleTenantBAuthFetch!: ReturnType<typeof useAuth>['authFetch'];

    function TenantAScreen() {
      const { authFetch, user } = useAuth();
      visibleTenantAAuthFetch = authFetch;
      return (
        <div data-testid="tenant-a-screen">
          <span data-testid="active-user">{user?.id ?? 'none'}</span>
          <button
            data-testid="tenant-a-action"
            onClick={() => {
              void authFetch('/api/tenant-a/records', { requireAuth: true });
            }}
          >
            Fetch A
          </button>
        </div>
      );
    }

    function SuspendedTenantBScreen() {
      if (!tenantBReady) {
        throw tenantBSuspense.promise;
      }
      const { authFetch, user } = useAuth();
      visibleTenantBAuthFetch = authFetch;
      return (
        <div data-testid="tenant-b-screen">
          <span data-testid="active-user">{user?.id ?? 'none'}</span>
        </div>
      );
    }

    let triggerTransitionToB!: () => void;
    function MultiTenantApp() {
      const [tenant, setTenant] = useState<'A' | 'B'>('A');
      triggerTransitionToB = () => {
        startTransition(() => {
          setTenant('B');
        });
      };
      const activeClient = tenant === 'A' ? controllerA.client : controllerB.client;

      return (
        <Suspense fallback={<div data-testid="global-fallback">Loading...</div>}>
          <AuthrimProvider client={activeClient}>
            {tenant === 'A' ? <TenantAScreen /> : <SuspendedTenantBScreen />}
          </AuthrimProvider>
        </Suspense>
      );
    }

    render(<MultiTenantApp />);

    // 1. Client A is logged in and rendered
    await waitFor(() => {
      expect(screen.getByTestId('active-user').textContent).toBe('tenant_a_user');
    });
    const staleAuthFetchFromA = visibleTenantAAuthFetch;

    // 2 & 3. Start transition to Tenant B -> Tenant B suspends, keeping Tenant A's screen visible!
    act(() => {
      triggerTransitionToB();
    });
    expect(screen.getByTestId('tenant-a-screen')).toBeTruthy();
    expect(screen.getByTestId('active-user').textContent).toBe('tenant_a_user');

    // 4, 5, 6. Execute authFetch from Tenant A's still-visible screen -> MUST use Client A (1), NEVER Client B (0)!
    await act(async () => {
      fireEvent.click(screen.getByTestId('tenant-a-action'));
    });
    expect(controllerA.client.fetch).toHaveBeenCalledTimes(1);
    expect(controllerB.client.fetch).toHaveBeenCalledTimes(0);

    // Resolve Suspense so React commits Tenant B and unmounts Tenant A's boundary
    await act(async () => {
      tenantBReady = true;
      tenantBSuspense.resolve();
      await tenantBSuspense.promise;
    });

    await waitFor(() => {
      expect(screen.getByTestId('tenant-b-screen')).toBeTruthy();
      expect(screen.getByTestId('active-user').textContent).toBe('tenant_b_user');
    });

    // Any stale closure holding unmounted Tenant A's authFetch MUST reject with OPERATION_CANCELLED
    await expect(
      staleAuthFetchFromA('/api/tenant-a/after-unmount', { requireAuth: true })
    ).rejects.toMatchObject({
      code: AUTHRIM_REACT_ERROR_CODES.OPERATION_CANCELLED,
    });
    expect(controllerA.client.fetch).toHaveBeenCalledTimes(1);

    // Tenant B's committed authFetch executes on Client B
    await act(async () => {
      await visibleTenantBAuthFetch('/api/tenant-b/records', { requireAuth: true });
    });
    expect(controllerB.client.fetch).toHaveBeenCalledTimes(1);
  });

  it('T-02: accepts external login of another method (or distinct operationId) while Passkey Conditional UI is pending, and stays authenticated on Passkey cancel', async () => {
    const controller = createMockAuthrimController();
    const deferredConditionalPasskey = createDeferred<AuthResponse<AuthSessionData>>();
    vi.mocked(controller.client.passkey.login).mockImplementationOnce(
      () => deferredConditionalPasskey.promise
    );

    const emailUser: User = { id: 'email_otp_user', email: 'otp@example.com', name: 'OTP User' };
    const emailSession: Session = {
      id: 'sess_otp_1',
      userId: 'email_otp_user',
      createdAt: '2026-12-16T00:00:00Z',
      expiresAt: '2026-12-17T00:00:00Z',
    };

    const onSignIn = vi.fn();
    let authApi!: ReturnType<typeof useAuth>;
    function Probe() {
      authApi = useAuth();
      return (
        <div>
          <span data-testid="status">{authApi.status}</span>
          <span data-testid="user">{authApi.user?.id ?? 'none'}</span>
        </div>
      );
    }

    render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        createClient={async () => controller.client}
        onSignIn={onSignIn}
      >
        <Probe />
      </AuthrimProvider>
    );

    await waitFor(() => expect(screen.getByTestId('status').textContent).toBe('anonymous'));

    // 1. Start Passkey Conditional UI (stays pending)
    let passkeyPromise!: Promise<AuthResponse<AuthSessionData>>;
    act(() => {
      passkeyPromise = authApi.passkey.login({ conditional: true });
    });

    // 2. External Email OTP login succeeds while Passkey Conditional UI is still waiting
    await act(async () => {
      controller.setActiveUser(emailUser, emailSession);
      controller.emit('auth:login', {
        user: emailUser,
        session: emailSession,
        method: 'emailCode',
      });
    });

    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('authenticated');
      expect(screen.getByTestId('user').textContent).toBe('email_otp_user');
    });
    expect(onSignIn).toHaveBeenCalledTimes(1);
    expect(onSignIn.mock.calls[0]?.[0]?.method).toBe('emailCode');

    // 3. Pending Passkey Conditional UI is cancelled -> MUST NOT revert authenticated state to anonymous!
    let cancelledPasskeyRes!: AuthResponse<AuthSessionData>;
    await act(async () => {
      deferredConditionalPasskey.resolve({
        data: null,
        error: {
          code: 'AR003004',
          error: 'passkey_user_canceled',
          message: 'Passkey request cancelled',
          retryable: false,
          severity: 'warn',
        },
      });
      cancelledPasskeyRes = await passkeyPromise;
    });

    // Because Email OTP login advanced authGeneration, the older Passkey attempt resolves as cancelled
    expect(cancelledPasskeyRes.error?.code).toBe(AUTHRIM_REACT_ERROR_CODES.OPERATION_CANCELLED);
    expect(screen.getByTestId('status').textContent).toBe('authenticated');
    expect(screen.getByTestId('user').textContent).toBe('email_otp_user');
  });

  it('T-03: never revives authenticated state on a generation-less external client even when late auth:login arrives after 10+ seconds', async () => {
    vi.useFakeTimers();
    try {
      const controller = createMockAuthrimController();
      const deferredPasskey = createDeferred<AuthResponse<AuthSessionData>>();
      vi.mocked(controller.client.passkey.login).mockImplementationOnce(
        () => deferredPasskey.promise
      );

      const onSignIn = vi.fn();
      let authApi!: ReturnType<typeof useAuth>;
      function Probe() {
        authApi = useAuth();
        return (
          <div>
            <span data-testid="status">{authApi.status}</span>
            <span data-testid="user">{authApi.user?.id ?? 'none'}</span>
          </div>
        );
      }

      render(
        <AuthrimProvider client={controller.client} onSignIn={onSignIn}>
          <Probe />
        </AuthrimProvider>
      );

      // Flush initial session restore under fake timers
      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(screen.getByTestId('status').textContent).toBe('anonymous');

      // 1. Start Passkey login, then sign out
      let loginTask!: Promise<AuthResponse<AuthSessionData>>;
      act(() => {
        loginTask = authApi.passkey.login();
      });
      await act(async () => {
        await authApi.signOut();
      });

      // 2. Old login Promise settles and disposes its in-flight ticket
      await act(async () => {
        deferredPasskey.resolve({
          data: { user: TEST_USER, session: TEST_SESSION },
          error: null,
        });
        const res = await loginTask;
        expect(res.error?.code).toBe(AUTHRIM_REACT_ERROR_CODES.OPERATION_CANCELLED);
      });

      // 3. Advance clock by 10 seconds (well past the former 5,000ms TTL)
      act(() => {
        vi.advanceTimersByTime(10_000);
      });

      // 4. Emit delayed pre-logout auth:login (and even a second duplicate) -> both MUST fail to revive auth!
      await act(async () => {
        controller.emit('auth:login', {
          user: TEST_USER,
          session: TEST_SESSION,
          method: 'passkey',
        });
        controller.emit('auth:login', {
          user: TEST_USER,
          session: TEST_SESSION,
          method: 'passkey',
        });
        await Promise.resolve();
        await Promise.resolve();
      });

      expect(screen.getByTestId('status').textContent).toBe('anonymous');
      expect(screen.getByTestId('user').textContent).toBe('none');
      expect(onSignIn).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it('T-04: does not retain raw initial callback URL in AuthrimProvider refs', async () => {
    const providerSecretCode = 'PROVIDER_RAW_CODE_SECRET_42';
    window.history.replaceState(
      null,
      '',
      `http://localhost:5173/?code=${providerSecretCode}&state=provider_state_42`
    );

    const controller = createMockAuthrimController();
    const { container } = render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        autoHandleCallback
        createClient={async () => controller.client}
      >
        <div data-testid="provider-child">
          <StatusDisplay />
        </div>
      </AuthrimProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId('st').textContent).toBe('authenticated');
    });
    expect(window.location.href).toBe('http://localhost:5173/');

    // Walk up the React Fiber return chain from child through AuthrimBoundaryProvider and AuthrimProvider
    const childEl = container.querySelector('[data-testid="provider-child"]') as Record<
      string,
      unknown
    >;
    const fiberKey = Object.keys(childEl).find((k) => k.startsWith('__reactFiber$'));
    expect(fiberKey).toBeTruthy();

    let fiber = childEl[fiberKey!] as {
      memoizedState?: unknown;
      return?: unknown;
    } | null;
    const retainedStrings: string[] = [];
    while (fiber) {
      let hookNode = fiber.memoizedState as
        { memoizedState?: unknown; next?: unknown } | null | undefined;
      while (hookNode && typeof hookNode === 'object' && 'next' in hookNode) {
        const val = hookNode.memoizedState;
        if (val && typeof val === 'object' && 'current' in (val as Record<string, unknown>)) {
          const current = (val as { current: unknown }).current;
          if (typeof current === 'string') {
            retainedStrings.push(current);
          }
        }
        hookNode = hookNode.next as typeof hookNode;
      }
      fiber = (fiber.return as typeof fiber) ?? null;
    }

    for (const str of retainedStrings) {
      expect(str).not.toContain(providerSecretCode);
    }
  });

  // =========================================================================
  // Round 5 Review Regressions (U-01) — Disposed Provider authFetch Isolation
  // =========================================================================

  it('U-01: rejects ALL authFetch calls (including default requireAuth=false POSTs and mid-flight unmounts) from an unmounted Provider while preserving Guest-first on mounted Providers', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () => new Response(JSON.stringify({ ok: true }), { status: 200 }));

    const controllerA = createMockAuthrimController({
      initialUser: { id: 'tenant_a_user', email: 'a@example.com' },
    });
    const controllerB = createMockAuthrimController({
      initialUser: { id: 'tenant_b_user', email: 'b@example.com' },
    });

    let currentAuthFetch!: ReturnType<typeof useAuth>['authFetch'];
    function CaptureFetch() {
      const { authFetch, status } = useAuth();
      currentAuthFetch = authFetch;
      return <span data-testid="status">{status}</span>;
    }

    const { rerender, unmount } = render(
      <AuthrimProvider client={controllerA.client} profile="cookie">
        <CaptureFetch />
      </AuthrimProvider>
    );

    await waitFor(() => expect(screen.getByTestId('status').textContent).toBe('authenticated'));
    const oldTenantAAuthFetch = currentAuthFetch;

    // Switch from Tenant A to Tenant B (unmounting Tenant A's boundary)
    rerender(
      <AuthrimProvider client={controllerB.client} profile="cookie">
        <CaptureFetch />
      </AuthrimProvider>
    );
    await waitFor(() => expect(currentAuthFetch).not.toBe(oldTenantAAuthFetch));

    const fetchCallsBefore = fetchSpy.mock.calls.length;

    // 1. requireAuth: true on disposed Tenant A authFetch -> rejected
    await expect(
      oldTenantAAuthFetch('/api/save', { method: 'POST', body: 'from A', requireAuth: true })
    ).rejects.toMatchObject({
      code: AUTHRIM_REACT_ERROR_CODES.OPERATION_CANCELLED,
    });

    // 2. Default requireAuth (false / omitted) POST on disposed Tenant A authFetch -> MUST ALSO reject and NEVER fall back to globalThis.fetch!
    await expect(
      oldTenantAAuthFetch('/api/save', { method: 'POST', body: 'from A' })
    ).rejects.toMatchObject({
      code: AUTHRIM_REACT_ERROR_CODES.OPERATION_CANCELLED,
    });

    expect(fetchSpy.mock.calls.length).toBe(fetchCallsBefore);
    expect(controllerA.client.fetch).not.toHaveBeenCalled();
    expect(controllerB.client.fetch).not.toHaveBeenCalled();

    // 3. Mid-flight unmount while awaiting session.isAuthenticated() in token mode MUST also reject instead of falling back to plain fetch
    const deferredAuthCheck = createDeferred<AuthResponse<boolean>>();
    const controllerC = createMockAuthrimController({ initialUser: null });
    vi.mocked(controllerC.client.session.isAuthenticated).mockImplementationOnce(
      () => deferredAuthCheck.promise
    );

    rerender(
      <AuthrimProvider client={controllerC.client} profile="token">
        <CaptureFetch />
      </AuthrimProvider>
    );
    await waitFor(() => expect(screen.getByTestId('status').textContent).toBe('anonymous'));
    const midFlightFetch = currentAuthFetch('/api/guest-or-disposed', { method: 'POST' });

    unmount();
    deferredAuthCheck.resolve({ data: false, error: null });

    await expect(midFlightFetch).rejects.toMatchObject({
      code: AUTHRIM_REACT_ERROR_CODES.OPERATION_CANCELLED,
    });
    expect(fetchSpy.mock.calls.length).toBe(fetchCallsBefore);

    // 4. Mounted anonymous / unconfigured Provider STILL preserves Guest-first pass-through!
    render(
      <AuthrimProvider issuer="" clientId="">
        <CaptureFetch />
      </AuthrimProvider>
    );
    const guestRes = await currentAuthFetch('/api/local-guest');
    expect(guestRes.status).toBe(200);
    expect(fetchSpy.mock.calls.length).toBe(fetchCallsBefore + 1);
  });

  // =========================================================================
  // Round 6 Review Regressions (V-01, V-03) — Layout Effect Boundary Disposal & Legacy Re-Login
  // =========================================================================

  it('V-01: disposes previous tenant authFetch synchronously in useLayoutEffect cleanup before new tenant useLayoutEffect runs, while preserving StrictMode remounts', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () => new Response(JSON.stringify({ ok: true }), { status: 200 }));

    const controllerA = createMockAuthrimController({
      initialUser: { id: 'tenant_a_user', email: 'a@univ-a.jp' },
    });
    const controllerB = createMockAuthrimController({
      initialUser: { id: 'tenant_b_user', email: 'b@univ-b.jp' },
    });

    let tenantAAuthFetch!: ReturnType<typeof useAuth>['authFetch'];
    const layoutOldDefaultErrors: unknown[] = [];
    const layoutOldRequireAuthErrors: unknown[] = [];
    const layoutNewTenantBStatuses: number[] = [];
    const pendingLayoutPromises: Promise<unknown>[] = [];

    function TenantAView() {
      const { authFetch, status } = useAuth();
      tenantAAuthFetch = authFetch;

      // Also verify StrictMode mount/remount allows child useLayoutEffect authFetch on current tenant!
      useLayoutEffect(() => {
        pendingLayoutPromises.push(authFetch('/api/tenant-a/layout-boot', { requireAuth: true }));
      }, [authFetch]);

      return <span data-testid="tenant-a-status">{status}</span>;
    }

    function TenantBView({
      staleFetchFromA,
    }: {
      staleFetchFromA: ReturnType<typeof useAuth>['authFetch'];
    }) {
      const { authFetch, status } = useAuth();

      useLayoutEffect(() => {
        // Attempt to fire old Tenant A's authFetch inside Tenant B's useLayoutEffect!
        pendingLayoutPromises.push(
          staleFetchFromA('/api/save', {
            method: 'POST',
            body: 'from A during Tenant B useLayoutEffect',
          }).catch((err: unknown) => {
            layoutOldDefaultErrors.push(err);
          })
        );
        pendingLayoutPromises.push(
          staleFetchFromA('/api/save-strict', {
            method: 'POST',
            body: 'from A strict during Tenant B useLayoutEffect',
            requireAuth: true,
          }).catch((err: unknown) => {
            layoutOldRequireAuthErrors.push(err);
          })
        );
        // Meanwhile Tenant B's own authFetch MUST already be active in useLayoutEffect!
        pendingLayoutPromises.push(
          authFetch('/api/tenant-b/layout-init', {
            method: 'POST',
            body: 'from B',
            requireAuth: true,
          }).then((res) => {
            layoutNewTenantBStatuses.push(res.status);
          })
        );
      }, [authFetch, staleFetchFromA]);

      return <span data-testid="tenant-b-status">{status}</span>;
    }

    const { rerender } = render(
      <StrictMode>
        <AuthrimProvider client={controllerA.client} profile="cookie">
          <TenantAView />
        </AuthrimProvider>
      </StrictMode>
    );

    await waitFor(() =>
      expect(screen.getByTestId('tenant-a-status').textContent).toBe('authenticated')
    );
    await act(async () => {
      await Promise.all(pendingLayoutPromises.splice(0));
    });
    // StrictMode ran TenantAView's useLayoutEffect cleanly without disposing active Tenant A
    const tenantACallsBeforeSwitch = vi.mocked(controllerA.client.fetch).mock.calls.length;
    expect(tenantACallsBeforeSwitch).toBeGreaterThanOrEqual(1);

    const capturedOldAuthFetch = tenantAAuthFetch;

    // Switch boundary from Tenant A -> Tenant B
    rerender(
      <StrictMode>
        <AuthrimProvider client={controllerB.client} profile="cookie">
          <TenantBView staleFetchFromA={capturedOldAuthFetch} />
        </AuthrimProvider>
      </StrictMode>
    );

    await waitFor(() =>
      expect(screen.getByTestId('tenant-b-status').textContent).toBe('authenticated')
    );
    await act(async () => {
      await Promise.all(pendingLayoutPromises.splice(0));
    });

    // Old Tenant A authFetch invoked inside Tenant B's useLayoutEffect MUST reject with AR_REACT_005 on every pass!
    expect(layoutOldDefaultErrors.length).toBeGreaterThanOrEqual(1);
    for (const err of layoutOldDefaultErrors) {
      expect(err).toMatchObject({ code: AUTHRIM_REACT_ERROR_CODES.OPERATION_CANCELLED });
    }
    expect(layoutOldRequireAuthErrors.length).toBeGreaterThanOrEqual(1);
    for (const err of layoutOldRequireAuthErrors) {
      expect(err).toMatchObject({ code: AUTHRIM_REACT_ERROR_CODES.OPERATION_CANCELLED });
    }

    // Zero POSTs to /api/save or /api/save-strict leaked onto Client A, Client B, or globalThis.fetch!
    expect(vi.mocked(controllerA.client.fetch).mock.calls.length).toBe(tenantACallsBeforeSwitch);
    const leakedSaveCalls = fetchSpy.mock.calls.filter(([u]) =>
      String(u).includes('/api/save')
    ).length;
    expect(leakedSaveCalls).toBe(0);

    // Tenant B's own authFetch inside useLayoutEffect succeeded on Client B
    expect(layoutNewTenantBStatuses).toContain(200);
    expect(vi.mocked(controllerB.client.fetch)).toHaveBeenCalledWith(
      '/api/tenant-b/layout-init',
      expect.objectContaining({ method: 'POST', body: 'from B' })
    );
  });

  it('V-03: accepts a genuine external re-login of the same method after a pre-logout login was cancelled on a legacy generation-less external client', async () => {
    const controller = createMockAuthrimController();
    const deferredCancelledPasskey = createDeferred<AuthResponse<AuthSessionData>>();
    vi.mocked(controller.client.passkey.login).mockImplementationOnce(
      () => deferredCancelledPasskey.promise
    );

    const externalReloginUser: User = {
      id: 'ext_relogin_user',
      email: 'relogin@example.com',
      name: 'External Relogin User',
    };
    const externalReloginSession: Session = {
      id: 'sess_ext_relogin',
      userId: 'ext_relogin_user',
      createdAt: '2026-12-16T02:00:00Z',
      expiresAt: '2026-12-17T02:00:00Z',
    };

    const onSignIn = vi.fn();
    let authApi!: ReturnType<typeof useAuth>;
    function Probe() {
      authApi = useAuth();
      return (
        <div>
          <span data-testid="status">{authApi.status}</span>
          <span data-testid="user">{authApi.user?.id ?? 'none'}</span>
        </div>
      );
    }

    render(
      <AuthrimProvider client={controller.client} onSignIn={onSignIn}>
        <Probe />
      </AuthrimProvider>
    );

    await waitFor(() => expect(screen.getByTestId('status').textContent).toBe('anonymous'));

    // 1. Start Passkey login via React
    let cancelledPasskeyTask!: Promise<AuthResponse<AuthSessionData>>;
    act(() => {
      cancelledPasskeyTask = authApi.passkey.login();
    });

    // 2. User signs out before Passkey completes
    await act(async () => {
      await authApi.signOut();
    });
    expect(screen.getByTestId('status').textContent).toBe('anonymous');

    // 3. Previous Passkey operation finishes cancelled (no auth:login emitted, client still signed out)
    await act(async () => {
      deferredCancelledPasskey.resolve({
        data: null,
        error: {
          code: 'AR003004',
          error: 'passkey_user_canceled',
          message: 'Passkey cancelled',
          retryable: false,
          severity: 'warn',
        },
      });
      const res = await cancelledPasskeyTask;
      expect(res.error?.code).toBe(AUTHRIM_REACT_ERROR_CODES.OPERATION_CANCELLED);
    });

    // 4 & 5. Genuine external Passkey login succeeds on the legacy client (isAuthenticated === true) and emits auth:login
    await act(async () => {
      controller.setActiveUser(externalReloginUser, externalReloginSession);
      controller.emit('auth:login', {
        user: externalReloginUser,
        session: externalReloginSession,
        method: 'passkey',
      });
    });

    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('authenticated');
      expect(screen.getByTestId('user').textContent).toBe('ext_relogin_user');
    });
    expect(onSignIn).toHaveBeenCalledTimes(1);
    expect(onSignIn.mock.calls[0]?.[0]?.user.id).toBe('ext_relogin_user');
  });

  // =========================================================================
  // Round 7 Review Regressions (W-01) — Outer Suspense Hide/Reveal Client Retention & Revalidation
  // =========================================================================

  it.each([false, true])(
    'W-01: retains managed internal client across outer Suspense hide/reveal (strictMode=%s) so authFetch and real client.signOut execute after resume and expired sessions revalidate',
    async (useStrictWrapper) => {
      vi.spyOn(globalThis, 'fetch').mockImplementation(
        async () => new Response(JSON.stringify({ ok: true }), { status: 200 })
      );

      const controller = createMockAuthrimController({
        initialUser: TEST_USER,
        initialSession: TEST_SESSION,
      });

      let suspendInner = false;
      let innerSuspenseDeferred = createDeferred<void>();
      let authApi!: ReturnType<typeof useAuth>;
      let triggerRerender!: () => void;

      function SuspendableChild() {
        const [, setTick] = useState(0);
        triggerRerender = () => setTick((n) => n + 1);
        authApi = useAuth();
        if (suspendInner) {
          throw innerSuspenseDeferred.promise;
        }
        return (
          <div data-testid="app-ready">
            <span data-testid="status">{authApi.status}</span>
            <span data-testid="user">{authApi.user?.id ?? 'none'}</span>
          </div>
        );
      }

      const tree = (
        <Suspense fallback={<div data-testid="outer-loading">Loading...</div>}>
          <AuthrimProvider
            issuer="https://auth.sgrastar.com"
            clientId="lexicon-web"
            createClient={async () => controller.client}
          >
            <SuspendableChild />
          </AuthrimProvider>
        </Suspense>
      );

      const { unmount } = render(useStrictWrapper ? <StrictMode>{tree}</StrictMode> : tree);

      // 1. Initial login & authenticated API call succeed on managed internal client
      await waitFor(() => expect(screen.getByTestId('status').textContent).toBe('authenticated'));
      expect(authApi.client).toBe(controller.client);

      await act(async () => {
        const res1 = await authApi.authFetch('/api/before-suspend', { requireAuth: true });
        expect(res1.status).toBe(200);
      });
      expect(controller.client.fetch).toHaveBeenCalledTimes(1);

      // 2. Inner component suspends -> outer Suspense hides AuthrimProvider (running useLayoutEffect cleanups!)
      const hiddenCapture = authApi;
      act(() => {
        suspendInner = true;
        innerSuspenseDeferred = createDeferred<void>();
        triggerRerender();
      });
      expect(screen.getByTestId('outer-loading').textContent).toBe('Loading...');

      // While hidden by outer Suspense, operations are rejected cleanly without losing client ownership
      await expect(
        hiddenCapture.authFetch('/api/while-hidden', { requireAuth: true })
      ).rejects.toMatchObject({
        code: AUTHRIM_REACT_ERROR_CODES.OPERATION_CANCELLED,
      });
      const hiddenSignOutRes = await hiddenCapture.signOut();
      expect(hiddenSignOutRes.error?.code).toBe(AUTHRIM_REACT_ERROR_CODES.OPERATION_CANCELLED);
      expect(controller.client.signOut).toHaveBeenCalledTimes(0);

      // 3. Outer Suspense reveals AuthrimProvider again
      await act(async () => {
        suspendInner = false;
        innerSuspenseDeferred.resolve();
        await innerSuspenseDeferred.promise;
      });
      await waitFor(() => expect(screen.getByTestId('status').textContent).toBe('authenticated'));
      expect(authApi.client).toBe(controller.client);

      // 4. authFetch(requireAuth: true) MUST succeed (never AR_REACT_004) and signOut() MUST call real client.signOut!
      await act(async () => {
        const res2 = await authApi.authFetch('/api/after-resume', { requireAuth: true });
        expect(res2.status).toBe(200);
      });
      expect(controller.client.fetch).toHaveBeenCalledTimes(2);

      await act(async () => {
        const signOutRes = await authApi.signOut();
        expect(signOutRes.error).toBeNull();
      });
      expect(controller.client.signOut).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId('status').textContent).toBe('anonymous');

      // 5. Log back in, suspend again, silently expire session while hidden -> reveal revalidates to anonymous!
      await act(async () => {
        const reloginRes = await authApi.passkey.login();
        expect(reloginRes.error).toBeNull();
      });
      expect(screen.getByTestId('status').textContent).toBe('authenticated');

      act(() => {
        suspendInner = true;
        innerSuspenseDeferred = createDeferred<void>();
        triggerRerender();
      });
      expect(screen.getByTestId('outer-loading').textContent).toBe('Loading...');

      // Session expires silently while hidden
      controller.setActiveUser(null);

      await act(async () => {
        suspendInner = false;
        innerSuspenseDeferred.resolve();
        await innerSuspenseDeferred.promise;
      });

      await waitFor(() => expect(screen.getByTestId('status').textContent).toBe('anonymous'));
      expect(screen.getByTestId('user').textContent).toBe('none');

      unmount();
    }
  );

  // =========================================================================
  // Round 8 Review Regressions (X-01) — Suspense Revalidation Ordering
  // =========================================================================

  it.each([false, true])(
    'X-01: discards stale earlier Suspense revalidation when consecutive Suspense reveals finish out of order (strictMode=%s)',
    async (useStrictWrapper) => {
      const initialUser: User = { id: 'user_same', email: 'v0@example.com', name: 'Name v0' };
      const staleUserV1: User = { id: 'user_same', email: 'v1@example.com', name: 'Stale Name v1' };
      const latestUserV2: User = {
        id: 'user_same',
        email: 'v2@example.com',
        name: 'Latest Name v2',
      };

      const controller = createMockAuthrimController({
        initialUser,
        initialSession: TEST_SESSION,
      });

      let suspendInner = false;
      let innerSuspenseDeferred = createDeferred<void>();
      let triggerRerender!: () => void;

      function SuspendableProfileView() {
        const [, setTick] = useState(0);
        triggerRerender = () => setTick((n) => n + 1);
        const { status, user } = useAuth();
        if (suspendInner) {
          throw innerSuspenseDeferred.promise;
        }
        return (
          <div>
            <span data-testid="status">{status}</span>
            <span data-testid="user-name">{user?.name ?? 'none'}</span>
          </div>
        );
      }

      const tree = (
        <Suspense fallback={<div data-testid="outer-loading">Loading...</div>}>
          <AuthrimProvider
            issuer="https://auth.sgrastar.com"
            clientId="lexicon-web"
            createClient={async () => controller.client}
          >
            <SuspendableProfileView />
          </AuthrimProvider>
        </Suspense>
      );

      const { unmount } = render(useStrictWrapper ? <StrictMode>{tree}</StrictMode> : tree);

      await waitFor(() => expect(screen.getByTestId('user-name').textContent).toBe('Name v0'));

      const deferredReval1 = createDeferred<AuthResponse<AuthSessionData | null>>();
      const deferredReval2 = createDeferred<AuthResponse<AuthSessionData | null>>();

      // 1. First Suspense hide -> reveal triggers Revalidation #1 (slow)
      act(() => {
        suspendInner = true;
        innerSuspenseDeferred = createDeferred<void>();
        triggerRerender();
      });
      expect(screen.getByTestId('outer-loading').textContent).toBe('Loading...');

      vi.mocked(controller.client.session.get).mockImplementationOnce(() => deferredReval1.promise);

      await act(async () => {
        suspendInner = false;
        innerSuspenseDeferred.resolve();
        await innerSuspenseDeferred.promise;
      });
      expect(screen.getByTestId('status').textContent).toBe('authenticated');

      // 2. Second Suspense hide -> reveal occurs BEFORE Revalidation #1 resolves, triggering Revalidation #2 (fast)
      act(() => {
        suspendInner = true;
        innerSuspenseDeferred = createDeferred<void>();
        triggerRerender();
      });
      expect(screen.getByTestId('outer-loading').textContent).toBe('Loading...');

      vi.mocked(controller.client.session.get).mockImplementationOnce(() => deferredReval2.promise);

      await act(async () => {
        suspendInner = false;
        innerSuspenseDeferred.resolve();
        await innerSuspenseDeferred.promise;
      });

      // 3. Newer Revalidation #2 finishes FIRST -> updates user name to Latest Name v2
      await act(async () => {
        deferredReval2.resolve({
          data: { user: latestUserV2, session: TEST_SESSION },
          error: null,
        });
      });
      await waitFor(() =>
        expect(screen.getByTestId('user-name').textContent).toBe('Latest Name v2')
      );

      // 4. Older Revalidation #1 finishes LATER -> MUST NOT overwrite Latest Name v2 with Stale Name v1!
      await act(async () => {
        deferredReval1.resolve({
          data: { user: staleUserV1, session: TEST_SESSION },
          error: null,
        });
      });

      expect(screen.getByTestId('status').textContent).toBe('authenticated');
      expect(screen.getByTestId('user-name').textContent).toBe('Latest Name v2');

      unmount();
    }
  );

  // =========================================================================
  // Round 9 Review Regressions (Y-01) — Unified Session Snapshot Commit Ordering
  // =========================================================================

  it.each([false, true])(
    'Y-01: shares a single monotonic sessionSnapshotSeq across refreshSession, Suspense revalidation, and session:changed so an earlier refreshSession never overwrites newer state (strictMode=%s)',
    async (useStrictWrapper) => {
      const initialUser: User = { id: 'user_y01', email: 'u@example.com', name: 'Initial v0' };
      const staleRefreshUser: User = {
        id: 'user_y01',
        email: 'u@example.com',
        name: 'Stale Refresh v1',
      };
      const suspenseLatestUser: User = {
        id: 'user_y01',
        email: 'u@example.com',
        name: 'Suspense Latest v2',
      };
      const liveEventUser: User = {
        id: 'user_y01',
        email: 'u@example.com',
        name: 'Live Event v3',
      };

      const controller = createMockAuthrimController({
        initialUser,
        initialSession: TEST_SESSION,
      });

      let suspendInner = false;
      let innerSuspenseDeferred = createDeferred<void>();
      let triggerRerender!: () => void;
      let authApi!: ReturnType<typeof useAuth>;

      function SuspendableView() {
        const [, setTick] = useState(0);
        triggerRerender = () => setTick((n) => n + 1);
        authApi = useAuth();
        if (suspendInner) {
          throw innerSuspenseDeferred.promise;
        }
        return (
          <div>
            <span data-testid="status">{authApi.status}</span>
            <span data-testid="user-name">{authApi.user?.name ?? 'none'}</span>
          </div>
        );
      }

      const tree = (
        <Suspense fallback={<div data-testid="outer-loading">Loading...</div>}>
          <AuthrimProvider
            issuer="https://auth.sgrastar.com"
            clientId="lexicon-web"
            createClient={async () => controller.client}
          >
            <SuspendableView />
          </AuthrimProvider>
        </Suspense>
      );

      const { unmount } = render(useStrictWrapper ? <StrictMode>{tree}</StrictMode> : tree);

      await waitFor(() => expect(screen.getByTestId('user-name').textContent).toBe('Initial v0'));

      // 1. Start refreshSession() #1 (slow)
      const deferredRefresh1 = createDeferred<AuthResponse<AuthSessionData | null>>();
      vi.mocked(controller.client.session.refresh).mockImplementationOnce(
        () => deferredRefresh1.promise
      );
      let refreshTask1!: Promise<AuthResponse<AuthSessionData | null>>;
      act(() => {
        refreshTask1 = authApi.refreshSession();
      });

      // 2. Suspense hides and reveals while refreshSession() #1 is still pending
      act(() => {
        suspendInner = true;
        innerSuspenseDeferred = createDeferred<void>();
        triggerRerender();
      });
      expect(screen.getByTestId('outer-loading').textContent).toBe('Loading...');

      vi.mocked(controller.client.session.get).mockResolvedValueOnce({
        data: { user: suspenseLatestUser, session: TEST_SESSION },
        error: null,
      });

      // 3. Suspense reveals and completes revalidation -> commits Suspense Latest v2
      await act(async () => {
        suspendInner = false;
        innerSuspenseDeferred.resolve();
        await innerSuspenseDeferred.promise;
      });
      await waitFor(() =>
        expect(screen.getByTestId('user-name').textContent).toBe('Suspense Latest v2')
      );

      // 4. Earlier refreshSession() #1 finishes late -> MUST cancel and NEVER overwrite Suspense Latest v2!
      let refreshRes1!: AuthResponse<AuthSessionData | null>;
      await act(async () => {
        deferredRefresh1.resolve({
          data: { user: staleRefreshUser, session: TEST_SESSION },
          error: null,
        });
        refreshRes1 = await refreshTask1;
      });
      expect(refreshRes1.error?.code).toBe(AUTHRIM_REACT_ERROR_CODES.OPERATION_CANCELLED);
      expect(screen.getByTestId('user-name').textContent).toBe('Suspense Latest v2');

      // 5. Verify session:changed also supersedes an earlier in-flight refreshSession() #2
      const deferredRefresh2 = createDeferred<AuthResponse<AuthSessionData | null>>();
      vi.mocked(controller.client.session.refresh).mockImplementationOnce(
        () => deferredRefresh2.promise
      );
      let refreshTask2!: Promise<AuthResponse<AuthSessionData | null>>;
      act(() => {
        refreshTask2 = authApi.refreshSession();
      });

      act(() => {
        controller.emit('session:changed', { user: liveEventUser, session: TEST_SESSION });
      });
      expect(screen.getByTestId('user-name').textContent).toBe('Live Event v3');

      let refreshRes2!: AuthResponse<AuthSessionData | null>;
      await act(async () => {
        deferredRefresh2.resolve({
          data: { user: staleRefreshUser, session: TEST_SESSION },
          error: null,
        });
        refreshRes2 = await refreshTask2;
      });
      expect(refreshRes2.error?.code).toBe(AUTHRIM_REACT_ERROR_CODES.OPERATION_CANCELLED);
      expect(screen.getByTestId('user-name').textContent).toBe('Live Event v3');

      unmount();
    }
  );

  // =========================================================================
  // Round 10 Review Regressions (Z-01, Z-02) — Interrupted Boot Restore & Stale Boot Error Guard
  // =========================================================================

  it.each([false, true])(
    'Z-01: resumes initial session restoration after outer Suspense hides mid-boot so status transitions from loading to authenticated (strictMode=%s)',
    async (useStrictWrapper) => {
      const controller = createMockAuthrimController({
        initialUser: TEST_USER,
        initialSession: TEST_SESSION,
      });

      const deferredInitialGet = createDeferred<AuthResponse<AuthSessionData | null>>();
      vi.mocked(controller.client.session.get).mockImplementationOnce(
        () => deferredInitialGet.promise
      );

      let suspendInner = false;
      let innerSuspenseDeferred = createDeferred<void>();
      let triggerRerender!: () => void;
      const onSessionRestore = vi.fn();

      function BootSuspendableView() {
        const [, setTick] = useState(0);
        triggerRerender = () => setTick((n) => n + 1);
        const { status, user } = useAuth();
        if (suspendInner) {
          throw innerSuspenseDeferred.promise;
        }
        return (
          <div>
            <span data-testid="status">{status}</span>
            <span data-testid="user">{user?.id ?? 'none'}</span>
          </div>
        );
      }

      const tree = (
        <Suspense fallback={<div data-testid="outer-loading">Loading...</div>}>
          <AuthrimProvider
            issuer="https://auth.sgrastar.com"
            clientId="lexicon-web"
            createClient={async () => controller.client}
            onSessionRestore={onSessionRestore}
          >
            <BootSuspendableView />
          </AuthrimProvider>
        </Suspense>
      );

      const { unmount } = render(useStrictWrapper ? <StrictMode>{tree}</StrictMode> : tree);

      // 1. Provider starts initial session restoration (status === 'loading')
      await waitFor(() => expect(controller.client.session.get).toHaveBeenCalled());
      expect(screen.getByTestId('status').textContent).toBe('loading');

      // 2. Outer Suspense hides Provider BEFORE initial restoration finishes
      act(() => {
        suspendInner = true;
        innerSuspenseDeferred = createDeferred<void>();
        triggerRerender();
      });
      expect(screen.getByTestId('outer-loading').textContent).toBe('Loading...');

      // 3. Initial restoration completes while hidden (discarded by snapshot sequence guard)
      await act(async () => {
        deferredInitialGet.resolve({
          data: { user: TEST_USER, session: TEST_SESSION },
          error: null,
        });
      });

      // 4 & 5. Suspense reveals Provider -> resumes restoration and transitions to authenticated!
      await act(async () => {
        suspendInner = false;
        innerSuspenseDeferred.resolve();
        await innerSuspenseDeferred.promise;
      });

      await waitFor(() => expect(screen.getByTestId('status').textContent).toBe('authenticated'));
      expect(screen.getByTestId('user').textContent).toBe(TEST_USER.id);
      expect(onSessionRestore).toHaveBeenCalledTimes(1);
      expect(controller.client.handleCallback).not.toHaveBeenCalled();

      unmount();
    }
  );

  it.each([false, true])(
    'Z-02: ignores a late-throwing initial boot session restoration after a newer refreshSession has already succeeded (strictMode=%s)',
    async (useStrictWrapper) => {
      const ssrUser: User = { id: 'user_z02', email: 'z@example.com', name: 'SSR Initial' };
      const refreshedUser: User = {
        id: 'user_z02',
        email: 'z@example.com',
        name: 'Refreshed Latest',
      };

      const controller = createMockAuthrimController({
        initialUser: ssrUser,
        initialSession: TEST_SESSION,
      });

      const deferredBootGet = createDeferred<AuthResponse<AuthSessionData | null>>();
      // In StrictMode, both passive mount passes may reuse or invoke session.get once boot runs;
      // bind any boot-time session.get call before refreshSession to deferredBootGet.
      let useDeferredForBoot = true;
      vi.mocked(controller.client.session.get).mockImplementation(() => {
        if (useDeferredForBoot) {
          return deferredBootGet.promise;
        }
        return Promise.resolve({
          data: { user: refreshedUser, session: TEST_SESSION },
          error: null,
        });
      });

      const onError = vi.fn();
      let authApi!: ReturnType<typeof useAuth>;

      function Probe() {
        authApi = useAuth();
        return (
          <div>
            <span data-testid="status">{authApi.status}</span>
            <span data-testid="user-name">{authApi.user?.name ?? 'none'}</span>
            <span data-testid="degraded">{String(authApi.isDegraded)}</span>
          </div>
        );
      }

      const tree = (
        <AuthrimProvider
          issuer="https://auth.sgrastar.com"
          clientId="lexicon-web"
          initialUser={ssrUser}
          initialSession={TEST_SESSION}
          createClient={async () => controller.client}
          onError={onError}
        >
          <Probe />
        </AuthrimProvider>
      );

      const { unmount } = render(useStrictWrapper ? <StrictMode>{tree}</StrictMode> : tree);

      // 1 & 2. SSR initial data renders authenticated while background boot restoration starts
      await waitFor(() => expect(authApi.client).toBe(controller.client));
      await waitFor(() => expect(controller.client.session.get).toHaveBeenCalled());
      expect(screen.getByTestId('status').textContent).toBe('authenticated');
      expect(screen.getByTestId('user-name').textContent).toBe('SSR Initial');

      // 3. Explicit refreshSession() runs and succeeds with Refreshed Latest
      useDeferredForBoot = false;
      vi.mocked(controller.client.session.refresh).mockResolvedValueOnce({
        data: { user: refreshedUser, session: TEST_SESSION },
        error: null,
      });

      await act(async () => {
        const refreshRes = await authApi.refreshSession();
        expect(refreshRes.error).toBeNull();
      });
      expect(screen.getByTestId('status').textContent).toBe('authenticated');
      expect(screen.getByTestId('user-name').textContent).toBe('Refreshed Latest');

      // 4. Stale initial boot restoration throws a network exception -> MUST NOT wipe out authenticated state!
      await act(async () => {
        deferredBootGet.reject(new Error('Transient boot network timeout'));
        await Promise.resolve();
      });

      expect(screen.getByTestId('status').textContent).toBe('authenticated');
      expect(screen.getByTestId('user-name').textContent).toBe('Refreshed Latest');
      expect(screen.getByTestId('degraded').textContent).toBe('false');
      expect(authApi.error).toBeNull();
      expect(onError).not.toHaveBeenCalled();

      unmount();
    }
  );

  it.each([false, true])(
    'AB-01: settles pending popup login Promise with AR_REACT_005 and destroys owned client on tenant switch (StrictMode=%s)',
    async (useStrictWrapper) => {
      const userB: User = { ...TEST_USER, id: 'user-b', name: 'Tenant B User' };
      const sessionB: Session = { ...TEST_SESSION, id: 'sess-b', userId: 'user-b' };

      const controllerA = createMockAuthrimController();
      const destroySpyA = vi.fn();
      controllerA.client.destroy = destroySpyA;

      const controllerB = createMockAuthrimController({
        initialUser: userB,
        initialSession: sessionB,
      });
      const destroySpyB = vi.fn();
      controllerB.client.destroy = destroySpyB;

      // Simulate a popup login on Tenant A that never resolves on its own unless destroyed/aborted
      vi.mocked(controllerA.client.social.login).mockImplementation(
        () => new Promise(() => {}) as never
      );

      let latestAuth!: ReturnType<typeof useAuth>;
      function Probe() {
        latestAuth = useAuth();
        return <span data-testid="user-name">{latestAuth.user?.name ?? 'none'}</span>;
      }

      function TenantApp({ tenant }: { tenant: 'a' | 'b' }) {
        return (
          <AuthrimProvider
            issuer="https://auth.sgrastar.com"
            clientId={tenant === 'a' ? 'client-a' : 'client-b'}
            tenantId={tenant}
            createClient={async (cfg) =>
              cfg.clientId === 'client-a' ? controllerA.client : controllerB.client
            }
          >
            <Probe />
          </AuthrimProvider>
        );
      }

      const wrap = (el: React.ReactElement) =>
        useStrictWrapper ? <StrictMode>{el}</StrictMode> : el;

      const { rerender, unmount } = render(wrap(<TenantApp tenant="a" />));
      await waitFor(() => expect(latestAuth.client).toBe(controllerA.client));
      // StrictMode mount MUST NOT prematurely destroy the active owned client!
      expect(destroySpyA).toHaveBeenCalledTimes(0);

      let pendingSocialPromise!: ReturnType<typeof latestAuth.social.login>;
      act(() => {
        pendingSocialPromise = latestAuth.social.login('google');
      });
      expect(controllerA.client.social.login).toHaveBeenCalledTimes(1);

      // Switch to Tenant B while Tenant A's popup login is still pending
      rerender(wrap(<TenantApp tenant="b" />));
      await waitFor(() => expect(screen.getByTestId('user-name').textContent).toBe(userB.name));

      const settled = await pendingSocialPromise;
      expect(settled.data).toBeNull();
      expect(settled.error?.code).toBe(AUTHRIM_REACT_ERROR_CODES.OPERATION_CANCELLED);
      expect(destroySpyA).toHaveBeenCalledTimes(1);
      expect(destroySpyB).toHaveBeenCalledTimes(0);

      unmount();
      await Promise.resolve();
      expect(destroySpyB).toHaveBeenCalledTimes(1);
    }
  );
});

function StatusDisplay() {
  const { status, user } = useAuth();
  return (
    <div>
      <span data-testid="st">{status}</span>
      <span data-testid="usr">{user?.id ?? 'none'}</span>
    </div>
  );
}
