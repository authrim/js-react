import { useState } from 'react';
import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import {
  AuthDegraded,
  AuthLoading,
  AuthrimCallback,
  AuthrimProvider,
  Protect,
  SignedIn,
  SignedOut,
  usePermission,
  usePermissions,
} from '../src/index.js';
import { createMockAuthrimController, TEST_USER } from './helpers/mock-client.js';

describe('Headless components & permission hooks', () => {
  it('renders SignedOut when anonymous and SignedIn (including render prop) when authenticated', async () => {
    const controller = createMockAuthrimController({ initialUser: TEST_USER });

    render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        createClient={async () => controller.client}
      >
        <AuthLoading>
          <span data-testid="loading">Loading...</span>
        </AuthLoading>
        <SignedOut>
          <span data-testid="signed-out">Guest Banner</span>
        </SignedOut>
        <SignedIn>{({ user }) => <span data-testid="signed-in">Hello {user.name}</span>}</SignedIn>
      </AuthrimProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId('signed-in').textContent).toBe('Hello Yuta Learner');
    });
    expect(screen.queryByTestId('signed-out')).toBeNull();
    expect(screen.queryByTestId('loading')).toBeNull();
  });

  it('renders AuthDegraded notice without blocking app content when unconfigured', () => {
    render(
      <AuthrimProvider issuer="" clientId="">
        <div data-testid="main-app">Local Flashcards Ready</div>
        <AuthDegraded>
          {({ error }) => <div data-testid="degraded-banner">Local Mode ({error?.code})</div>}
        </AuthDegraded>
      </AuthrimProvider>
    );

    expect(screen.getByTestId('main-app').textContent).toBe('Local Flashcards Ready');
    expect(screen.getByTestId('degraded-banner').textContent).toContain('AR_REACT_001');
  });

  it('evaluates usePermission, usePermissions, and <Protect> without infinite loops on inline objects', async () => {
    const controller = createMockAuthrimController({ initialUser: TEST_USER });

    function PermissionView() {
      const [count, setCount] = useState(0);
      // Intentionally pass inline object & array literals on every render
      const writeDeck = usePermission({ resource: 'decks', action: 'write' });
      const batch = usePermissions([
        { resource: 'decks', action: 'write' },
        { resource: 'admin', action: 'delete' },
      ]);

      return (
        <div>
          <button type="button" onClick={() => setCount((c) => c + 1)}>
            Rerender ({count})
          </button>
          <div data-testid="write-allowed">{String(writeDeck.allowed)}</div>
          <div data-testid="batch-any">{String(batch.allowedAny)}</div>
          <div data-testid="batch-all">{String(batch.allowedAll)}</div>
          <Protect
            permission={{ resource: 'decks', action: 'write' }}
            fallback={<span data-testid="write-denied">Denied</span>}
          >
            <span data-testid="write-granted">Editor Controls</span>
          </Protect>
          <Protect
            permission={{ resource: 'admin', action: 'delete' }}
            fallback={<span data-testid="admin-denied">No Admin</span>}
          >
            <span data-testid="admin-granted">Danger Zone</span>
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
        <PermissionView />
      </AuthrimProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId('write-allowed').textContent).toBe('true');
      expect(screen.getByTestId('write-granted').textContent).toBe('Editor Controls');
      expect(screen.getByTestId('admin-denied').textContent).toBe('No Admin');
    });

    expect(screen.getByTestId('batch-any').textContent).toBe('true');
    expect(screen.getByTestId('batch-all').textContent).toBe('false');

    const checkCallsBeforeRerender = (
      controller.client.authorization.check as ReturnType<typeof import('vitest').vi.fn>
    ).mock.calls.length;

    // Unrelated parent re-render with fresh inline object literal should NOT refetch Check API
    fireEvent.click(screen.getByText(/Rerender/));
    expect(
      (controller.client.authorization.check as ReturnType<typeof import('vitest').vi.fn>).mock
        .calls.length
    ).toBe(checkCallsBeforeRerender);
  });

  it('supports dedicated <AuthrimCallback /> route component', async () => {
    window.history.replaceState(
      null,
      '',
      'http://localhost:5173/auth/callback?code=route_code_1&state=route_st_1'
    );
    const controller = createMockAuthrimController();
    let callbackCompleted = false;

    render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        createClient={async () => controller.client}
      >
        <AuthrimCallback
          loadingFallback={<div data-testid="cb-loading">Completing sign-in...</div>}
          onSuccess={() => {
            callbackCompleted = true;
          }}
        />
      </AuthrimProvider>
    );

    await waitFor(() => {
      expect(callbackCompleted).toBe(true);
    });
    expect(window.location.href).toBe('http://localhost:5173/auth/callback');
  });
});
