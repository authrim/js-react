import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { AuthrimProvider } from '../src/index.js';
import { SignInButton, SignOutButton, UserMenu } from '../src/ui/index.js';
import { createMockAuthrimController, TEST_USER } from './helpers/mock-client.js';

describe('@authrim/react/ui optional components', () => {
  it('UserMenu with fallback="signInButton" provides a complete 1-line header auth flow', async () => {
    const controller = createMockAuthrimController();
    const syncManual = vi.fn();

    render(
      <AuthrimProvider
        issuer="https://auth.sgrastar.com"
        clientId="lexicon-web"
        createClient={async () => controller.client}
      >
        <UserMenu
          fallback="signInButton"
          signInButtonProps={{
            method: 'passkey',
            children: 'クラウド同期ログイン',
          }}
          showName
          signOutLabel="ログアウト"
          menuItems={({ closeMenu }) => (
            <button
              type="button"
              role="menuitem"
              onClick={() => {
                syncManual();
                closeMenu();
              }}
            >
              今すぐ同期
            </button>
          )}
        />
      </AuthrimProvider>
    );

    // 1. Initially anonymous -> renders SignInButton
    const loginBtn = await screen.findByRole('button', { name: 'クラウド同期ログイン' });
    fireEvent.click(loginBtn);

    // 2. Signed in -> switches automatically to UserMenu trigger showing user name & initials
    const menuTrigger = await screen.findByRole('button', { name: TEST_USER.name! });
    expect(menuTrigger.textContent).toContain('YL');

    // 3. Open dropdown menu -> click custom retrofit sync item
    fireEvent.click(menuTrigger);
    const syncItem = screen.getByRole('menuitem', { name: '今すぐ同期' });
    fireEvent.click(syncItem);
    expect(syncManual).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('menu')).toBeNull();

    // 4. Re-open dropdown -> press Escape closes menu
    fireEvent.click(menuTrigger);
    expect(screen.getByRole('menu')).toBeDefined();
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('menu')).toBeNull();

    // 5. Re-open dropdown -> click Sign out -> switches back to SignInButton
    fireEvent.click(menuTrigger);
    fireEvent.click(screen.getByRole('menuitem', { name: 'ログアウト' }));

    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'クラウド同期ログイン' })).toBeDefined();
    });
  });

  it('supports unstyled SignInButton & SignOutButton and disables SignInButton when degraded', () => {
    render(
      <AuthrimProvider issuer="" clientId="">
        <SignInButton unstyled className="lexicon-gold-btn">
          Login
        </SignInButton>
        <SignOutButton unstyled className="lexicon-logout-btn">
          Logout
        </SignOutButton>
      </AuthrimProvider>
    );

    const btn = screen.getByRole('button', { name: 'Login' }) as HTMLButtonElement;
    expect(btn.disabled).toBe(true);
    expect(btn.className).toBe('lexicon-gold-btn');
    expect(btn.getAttribute('style')).toBeNull();
    // SignOutButton hides automatically when signed out
    expect(screen.queryByRole('button', { name: 'Logout' })).toBeNull();
  });
});
