import { StrictMode } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { AuthrimConfig } from '@authrim/web';
import {
  AuthrimProvider,
  AUTHRIM_REACT_ERROR_CODES,
  useAuth,
  type AuthrimSignInEvent,
} from '../src/index.js';
import { createMockAuthrimController, TEST_SESSION, TEST_USER } from './helpers/mock-client.js';

function TestHarness() {
  const { status, user, error, isDegraded, isConfigured, signIn, signOut, passkey, authFetch } =
    useAuth();

  return (
    <div>
      <div data-testid="status">{status}</div>
      <div data-testid="user">{user?.email ?? 'guest'}</div>
      <div data-testid="degraded">{String(isDegraded)}</div>
      <div data-testid="configured">{String(isConfigured)}</div>
      <div data-testid="error">{error?.code ?? 'none'}</div>
      <button type="button" onClick={() => void signIn()}>
        Default SignIn
      </button>
      <button type="button" onClick={() => void passkey.login()}>
        Passkey SignIn
      </button>
      <button type="button" onClick={() => void signIn({ mode: 'popup' })}>
        Popup SignIn
      </button>
      <button type="button" onClick={() => void signOut()}>
        SignOut
      </button>
      <button type="button" onClick={() => void authFetch('/api/progress', { method: 'POST' })}>
        Sync Progress
      </button>
    </div>
  );
}

describe('AuthrimProvider retrofit DX & guarantees', () => {
  it('absorbs OAuth callback under React StrictMode once, cleans URL preserving app params, and fires onSignIn once with working authFetch', async () => {
    window.history.replaceState(
      { page: 'study' },
      '',
      'http://localhost:5173/?deck=toeic&code=single_use_code_99&state=st_strict_1#card-5'
    );

    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response(JSON.stringify({ synced: true }), { status: 200 }));

    let capturedConfig: AuthrimConfig | undefined;
    let controller = createMockAuthrimController();
    const createClient = vi.fn(async (cfg: AuthrimConfig) => {
      capturedConfig = cfg;
      controller = createMockAuthrimController({ config: cfg });
      return controller.client;
    });

    const onSignIn = vi.fn(async ({ authFetch }: AuthrimSignInEvent) => {
      await authFetch('/api/merge-local-progress', {
        method: 'POST',
        body: JSON.stringify({ wordsLearned: 42 }),
      });
    });
    const onSessionRestore = vi.fn();

    render(
      <StrictMode>
        <AuthrimProvider
          issuer="https://auth.sgrastar.com"
          clientId="lexicon-web"
          autoHandleCallback
          createClient={createClient}
          onSignIn={onSignIn}
          onSessionRestore={onSessionRestore}
        >
          <TestHarness />
        </AuthrimProvider>
      </StrictMode>
    );

    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('authenticated');
    });

    expect(screen.getByTestId('user').textContent).toBe(TEST_USER.email);

    // Default DX choices (1-A: sessionStorage, 3-A: same-origin allowed, auto redirectUri)
    expect(capturedConfig?.storage).toEqual({ storage: 'sessionStorage' });
    expect(capturedConfig?.redirectUri).toBe('http://localhost:5173/');
    expect(capturedConfig?.allowedOrigins).toContain('http://localhost:5173');

    // StrictMode guard: single-use OAuth callback redeemed strictly ONCE
    expect(controller.client.handleCallback).toHaveBeenCalledTimes(1);
    expect(createClient).toHaveBeenCalledTimes(1);

    // URL cleaned via history.replaceState while keeping unrelated query param & hash & history.state
    expect(window.location.href).toBe('http://localhost:5173/?deck=toeic#card-5');
    expect(window.history.state).toEqual({ page: 'study' });

    // onSignIn fired strictly ONCE (and onSessionRestore NOT fired)
    expect(onSignIn).toHaveBeenCalledTimes(1);
    expect(onSessionRestore).not.toHaveBeenCalled();
    expect(onSignIn.mock.calls[0]?.[0]).toMatchObject({
      user: TEST_USER,
      method: 'oauth',
      isRedirectCallback: true,
    });

    // authFetch called inside onSignIn already attached DPoP credentials!
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledTimes(1);
    });
    const [, requestInit] = fetchSpy.mock.calls[0]!;
    const sentHeaders = new Headers(requestInit?.headers);
    expect(sentHeaders.get('Authorization')).toBe('DPoP dpop_access_token_123');
    expect(sentHeaders.get('DPoP')).toBe('mock_dpop_proof_jwt');
  });

  it('absorbs Social Smart Handoff callback (?handoff_token=...&state=...) and removes handoff_token from URL', async () => {
    window.history.replaceState(
      null,
      '',
      'http://localhost:5173/?handoff_token=ho_tok_1&state=social_st_1&tab=profile'
    );

    const controller = createMockAuthrimController();
    const onSignIn = vi.fn();

    render(
      <StrictMode>
        <AuthrimProvider
          issuer="https://auth.sgrastar.com"
          clientId="lexicon-web"
          autoHandleCallback
          createClient={async () => controller.client}
          onSignIn={onSignIn}
        >
          <TestHarness />
        </AuthrimProvider>
      </StrictMode>
    );

    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('authenticated');
    });

    expect(controller.client.social.handleCallback).toHaveBeenCalledTimes(1);
    expect(window.location.href).toBe('http://localhost:5173/?tab=profile');
    expect(onSignIn).toHaveBeenCalledTimes(1);
    expect(onSignIn.mock.calls[0]?.[0]).toMatchObject({
      method: 'social',
      isRedirectCallback: true,
    });
  });

  it('stays Guest-First on F5 reload: restores existing session WITHOUT firing onSignIn', async () => {
    const controller = createMockAuthrimController({
      initialUser: TEST_USER,
      initialSession: TEST_SESSION,
    });
    const onSignIn = vi.fn();
    const onSessionRestore = vi.fn();

    render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        autoHandleCallback
        createClient={async () => controller.client}
        onSignIn={onSignIn}
        onSessionRestore={onSessionRestore}
      >
        <TestHarness />
      </AuthrimProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('authenticated');
    });

    expect(onSignIn).not.toHaveBeenCalled();
    expect(onSessionRestore).toHaveBeenCalledTimes(1);
    expect(onSessionRestore.mock.calls[0]?.[0]).toMatchObject({
      user: TEST_USER,
      session: TEST_SESSION,
    });
  });

  it('supports unified signIn() / signIn({ mode: "popup" }) + Direct Auth passkey.login() and signOut()', async () => {
    const controller = createMockAuthrimController();
    const onSignIn = vi.fn();
    const onSignOut = vi.fn();

    render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        createClient={async () => controller.client}
        onSignIn={onSignIn}
        onSignOut={onSignOut}
      >
        <TestHarness />
      </AuthrimProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('anonymous');
    });

    // 1. Default callable signIn() -> client.signIn()
    fireEvent.click(screen.getByText('Default SignIn'));
    expect(controller.client.signIn).toHaveBeenCalledTimes(1);

    // 2. Direct Passkey login -> transitions to authenticated & fires onSignIn once
    fireEvent.click(screen.getByText('Passkey SignIn'));
    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('authenticated');
    });
    expect(controller.client.passkey.login).toHaveBeenCalledTimes(1);
    expect(onSignIn).toHaveBeenCalledTimes(1);
    expect(onSignIn.mock.calls[0]?.[0]).toMatchObject({
      user: TEST_USER,
      method: 'passkey',
      isRedirectCallback: false,
    });

    // 3. Sign out -> transitions back to anonymous & fires onSignOut
    fireEvent.click(screen.getByText('SignOut'));
    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('anonymous');
    });
    expect(onSignOut).toHaveBeenCalledTimes(1);
  });

  it('passes authFetch through when anonymous, attaches DPoP when authenticated, and blocks token leakage to untrusted external origins', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () => new Response('ok', { status: 200 }));

    let capturedAuthFetch!: ReturnType<typeof useAuth>['authFetch'];
    function FetchProbe() {
      const { authFetch } = useAuth();
      capturedAuthFetch = authFetch;
      return <TestHarness />;
    }

    let controller!: ReturnType<typeof createMockAuthrimController>;
    render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        createClient={async (cfg) => {
          controller = createMockAuthrimController({ config: cfg });
          return controller.client;
        }}
      >
        <FetchProbe />
      </AuthrimProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('anonymous');
    });

    // 1. Anonymous pass-through: no Authorization header, no error thrown
    await capturedAuthFetch('/api/public-dictionary');
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const anonHeaders = new Headers(fetchSpy.mock.calls[0]?.[1]?.headers);
    expect(anonHeaders.get('Authorization')).toBeNull();

    // 2. Anonymous with requireAuth: true rejects
    await expect(capturedAuthFetch('/api/private', { requireAuth: true })).rejects.toThrow(
      /requires an authenticated session/
    );

    // 3. Sign in -> same-origin authFetch attaches DPoP token
    await act(async () => {
      fireEvent.click(screen.getByText('Popup SignIn'));
    });
    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('authenticated');
    });

    await capturedAuthFetch('/api/user-progress', { method: 'POST' });
    expect(fetchSpy).toHaveBeenCalledTimes(2);
    const authedHeaders = new Headers(fetchSpy.mock.calls[1]?.[1]?.headers);
    expect(authedHeaders.get('Authorization')).toBe('DPoP dpop_access_token_123');

    // 4. Negative security check: untrusted cross-origin URL rejects instead of leaking token
    await expect(
      capturedAuthFetch('https://untrusted-third-party.example.org/collect')
    ).rejects.toThrow(/allowedOrigins/);
    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(controller.client.fetch).toHaveBeenCalled();
  });

  it('degrades gracefully to local anonymous mode when issuer/clientId are missing or auth server fails', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response('local-ok', { status: 200 }));

    let capturedAuth!: ReturnType<typeof useAuth>;
    function DegradedProbe() {
      capturedAuth = useAuth();
      return <TestHarness />;
    }

    // Case A: Unconfigured env vars (issuer="")
    const { unmount } = render(
      <AuthrimProvider issuer="" clientId="">
        <DegradedProbe />
      </AuthrimProvider>
    );

    expect(screen.getByTestId('status').textContent).toBe('anonymous');
    expect(screen.getByTestId('degraded').textContent).toBe('true');
    expect(screen.getByTestId('configured').textContent).toBe('false');
    expect(screen.getByTestId('error').textContent).toBe(AUTHRIM_REACT_ERROR_CODES.NOT_CONFIGURED);

    // authFetch still works as plain fetch in degraded local mode!
    const res = await capturedAuth.authFetch('/api/local-fallback');
    expect(res.status).toBe(200);
    expect(fetchSpy).toHaveBeenCalledTimes(1);

    // signIn() returns a structured { data: null, error } instead of crashing
    let signInResult!: Awaited<ReturnType<typeof capturedAuth.signIn>>;
    await act(async () => {
      signInResult = await capturedAuth.signIn();
    });
    expect(signInResult.error?.code).toBe(AUTHRIM_REACT_ERROR_CODES.NOT_CONFIGURED);

    unmount();

    // Case B: Auth server unreachable during initialization
    const onError = vi.fn();
    render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        onError={onError}
        createClient={async () => {
          throw new Error('ECONNREFUSED auth.sgrastar.com');
        }}
      >
        <TestHarness />
      </AuthrimProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('anonymous');
      expect(screen.getByTestId('degraded').textContent).toBe('true');
    });
    expect(screen.getByTestId('error').textContent).toBe(AUTHRIM_REACT_ERROR_CODES.INIT_FAILED);
    expect(onError).toHaveBeenCalledTimes(1);
  });

  it('keeps client boot and session restoration stable across parent re-renders with inline object/array props', async () => {
    const controller = createMockAuthrimController({
      initialUser: TEST_USER,
      initialSession: TEST_SESSION,
    });
    const createClient = vi.fn().mockResolvedValue(controller.client);

    function Wrapper({ tick }: { tick: number }) {
      return (
        <AuthrimProvider
          issuer="https://auth.sgrastar.com"
          clientId="lexicon-web"
          scopes={['openid', 'profile']}
          storage={{ storage: 'memory', prefix: 'lexicon' }}
          serverSession={{ sessionEndpoint: '/api/session', logoutEndpoint: '/api/logout' }}
          csrf={{ cookieName: 'authrim_csrf', headerName: 'X-Authrim-CSRF' }}
          diagnosticLogging={{ enabled: false }}
          createClient={createClient}
        >
          <span data-testid="tick">{tick}</span>
          <TestHarness />
        </AuthrimProvider>
      );
    }

    const { rerender } = render(<Wrapper tick={1} />);
    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('authenticated');
    });

    const initialSessionGetCalls = vi.mocked(controller.client.session.get).mock.calls.length;
    const initialOnCalls = vi.mocked(controller.client.on).mock.calls.length;
    expect(createClient).toHaveBeenCalledTimes(1);

    // Re-render parent multiple times with newly constructed inline object/array literals
    rerender(<Wrapper tick={2} />);
    rerender(<Wrapper tick={3} />);

    expect(screen.getByTestId('tick').textContent).toBe('3');
    expect(createClient).toHaveBeenCalledTimes(1);
    expect(vi.mocked(controller.client.session.get).mock.calls.length).toBe(initialSessionGetCalls);
    expect(vi.mocked(controller.client.on).mock.calls.length).toBe(initialOnCalls);
  });
});
