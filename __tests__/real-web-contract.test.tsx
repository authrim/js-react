import { StrictMode } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { AuthrimProvider, useAuth } from '../src/index.js';

describe('Real @authrim/web + @authrim/core contract integration', () => {
  it('initializes real createAuthrim, runs anonymous authFetch pass-through, and enforces requireAuth', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response(JSON.stringify({ words: ['ubiquitous'] }), { status: 200 }));

    let captured!: ReturnType<typeof useAuth>;
    function RealProbe() {
      captured = useAuth();
      return (
        <div>
          <span data-testid="status">{captured.status}</span>
          <span data-testid="has-client">{String(Boolean(captured.client))}</span>
        </div>
      );
    }

    render(
      <StrictMode>
        <AuthrimProvider
          issuer="https://auth.sgrastar.com"
          clientId="lexicon-web"
          autoHandleCallback
        >
          <RealProbe />
        </AuthrimProvider>
      </StrictMode>
    );

    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('anonymous');
      expect(screen.getByTestId('has-client').textContent).toBe('true');
    });

    // Real @authrim/web client throws AuthrimError('no_tokens', ...),
    // which @authrim/react catches and passes through to globalThis.fetch!
    const res = await captured.authFetch('/api/words');
    expect(res.status).toBe(200);
    expect(fetchSpy).toHaveBeenCalledTimes(1);

    // With requireAuth: true, the real AuthrimError('no_tokens') is propagated
    await expect(captured.authFetch('/api/sync', { requireAuth: true })).rejects.toThrow(
      /authenticated session/
    );
  });

  it('absorbs OAuth error callback with real @authrim/web without crashing and cleans URL', async () => {
    window.history.replaceState(
      null,
      '',
      'http://localhost:5173/?mode=quiz&error=access_denied&error_description=User+cancelled+login'
    );

    function ErrorProbe() {
      const { status, error } = useAuth();
      return (
        <div>
          <span data-testid="status">{status}</span>
          <span data-testid="err-msg">{error?.message ?? 'none'}</span>
        </div>
      );
    }

    render(
      <StrictMode>
        <AuthrimProvider
          issuer="https://auth.sgrastar.com"
          clientId="lexicon-web"
          autoHandleCallback
        >
          <ErrorProbe />
        </AuthrimProvider>
      </StrictMode>
    );

    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('anonymous');
      expect(screen.getByTestId('err-msg').textContent).toBe('User cancelled login');
    });

    expect(window.location.href).toBe('http://localhost:5173/?mode=quiz');
  });

  it('S-03: resolves implicit cookie profile from browserPublicClientMode="cookie_fallback" identically to @authrim/web', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/authrim/session')) {
        return new Response(JSON.stringify({ user: null }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ leaked: true }), { status: 200 });
    });

    let captured!: ReturnType<typeof useAuth>;
    function ImplicitCookieProbe() {
      captured = useAuth();
      return (
        <div>
          <span data-testid="status">{captured.status}</span>
          <span data-testid="client-profile">{captured.client?.profile ?? 'none'}</span>
        </div>
      );
    }

    render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        browserPublicClientMode="cookie_fallback"
      >
        <ImplicitCookieProbe />
      </AuthrimProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId('status').textContent).toBe('anonymous');
      expect(screen.getByTestId('client-profile').textContent).toBe('cookie');
    });

    const protectedCallsBefore = fetchSpy.mock.calls.filter(([u]) =>
      String(u).includes('/api/account')
    ).length;

    // 1. requireAuth: true while anonymous MUST reject before sending request
    await expect(captured.authFetch('/api/account', { requireAuth: true })).rejects.toMatchObject({
      code: 'no_tokens',
    });

    // 2. requireAuth: true + explicit accessToken in implicit cookie mode MUST also reject before sending
    await expect(
      captured.authFetch('/api/account', {
        requireAuth: true,
        accessToken: 'explicit-token-attempt',
      })
    ).rejects.toMatchObject({
      code: 'configuration_error',
    });

    const protectedCallsAfter = fetchSpy.mock.calls.filter(([u]) =>
      String(u).includes('/api/account')
    ).length;
    expect(protectedCallsAfter).toBe(protectedCallsBefore);
  });
});
