# @authrim/react

Retrofit-friendly, headless-first React SDK for [Authrim](https://authrim.com) authentication, built on top of `@authrim/web` (PKCE, DPoP, Passkey, Email OTP, Social Login, and RBAC/ABAC/ReBAC Check API).

## Why `@authrim/react`?

1. **Router-free callback absorption (`autoHandleCallback`)** — Drop `<AuthrimProvider autoHandleCallback>` into any existing React SPA (even without React Router). It automatically detects `?code=...&state=...` or `?handoff_token=...`, guards against React `<StrictMode>` double-execution, and cleans the URL via `history.replaceState` while preserving your app's own query parameters and hash.
2. **Guest-First + `onSignIn` migration hook** — Never forces a login redirect. Returns `status: 'loading' | 'anonymous' | 'authenticated'`, and fires `onSignIn` **only** when a user actively signs in (not on F5 reload) so you can merge `localStorage` data to the cloud in one clean place.
3. **Standard `fetch`-compatible `authFetch`** — Same signature as `fetch(input, init)`. Automatically attaches DPoP / Bearer / Cookie+CSRF credentials when signed in (with same-origin `/api/*` allowed out of the box), and passes straight through to standard `fetch` when anonymous without contacting the auth server.
4. **Headless core + optional `@authrim/react/ui`** — Core hooks and logical components carry zero styles. Optional pre-built UI components (`<SignInButton>`, `<SignOutButton>`, `<UserMenu>`) live in `@authrim/react/ui` and adapt to dark or light themes via CSS custom properties (`--authrim-*`) with zero Tailwind/CSS build setup.
5. **Graceful degradation** — If `issuer` / `clientId` are not configured yet or the auth server is temporarily unreachable, `<AuthrimProvider>` never white-screens your app: it falls back to `status: 'anonymous'` + `isDegraded: true` + `error` so local-first features keep working.

---

## Installation

```bash
pnpm add @authrim/react
# or
npm install @authrim/react
```

---

## 3-Line Retrofit Quick Start

```tsx
// main.tsx
import { AuthrimProvider } from '@authrim/react';

createRoot(document.getElementById('root')!).render(
  <AuthrimProvider
    issuer={import.meta.env.VITE_AUTHRIM_ISSUER}
    clientId="lexicon-web"
    autoHandleCallback
    onSignIn={({ user, authFetch }) => syncLocalProgressToCloud(user, authFetch)}
  >
    <App />
  </AuthrimProvider>
);
```

```tsx
// App.tsx
import { useAuth, SignedIn, SignedOut } from '@authrim/react';

export function Header() {
  const { status, user, signIn, signOut, authFetch } = useAuth();

  return (
    <header>
      <SignedOut>
        <button onClick={() => signIn()}>Sign in to sync</button>
      </SignedOut>

      <SignedIn>
        <span>{user?.name ?? user?.email}</span>
        <button onClick={() => authFetch('/api/progress', { method: 'POST' })}>
          Sync
        </button>
        <button onClick={() => signOut()}>Sign out</button>
      </SignedIn>
    </header>
  );
}
```

---

## Unified Authentication API (1:1 with `@authrim/web`)

`useAuth()` mirrors `@authrim/web` directly — `signIn()` and `signOut()` handle standard Hosted Login, while Direct Auth methods live in `passkey`, `emailCode`, and `social`:

```tsx
const { signIn, signOut, passkey, emailCode, social } = useAuth();

// 1. Standard Hosted Login / Service Flow (symmetrical with signOut)
await signIn();
await signIn({ mode: 'popup' });
await signOut();

// 2. Passkey (WebAuthn)
if (passkey.isSupported()) {
  await passkey.login();
  await passkey.signUp({ email: 'alice@example.com', name: 'Alice' });
  await passkey.register(); // Add passkey to existing signed-in user
}

// 3. Social Login (popup by default, or redirect)
await social.login('google');
await social.login('github', { mode: 'redirect' });

// 4. Email Verification Code (OTP)
await emailCode.send('alice@example.com');
await emailCode.verify('alice@example.com', '123456');
```

---

## `authFetch` & Cross-Origin APIs

By default (`allowSameOriginAuthFetch={true}`), same-origin requests such as `authFetch('/api/sync')` automatically receive DPoP-bound tokens when authenticated and pass through as plain `fetch` when anonymous.

To send tokens to an external API origin, declare `resource` (RFC 8707) or `allowedOrigins` on `<AuthrimProvider>`:

```tsx
<AuthrimProvider
  issuer="https://auth.sgrastar.com"
  clientId="lexicon-web"
  resource="https://api.sgrastar.com"
  allowedOrigins={['https://api.sgrastar.com']}
  autoHandleCallback
>
  <App />
</AuthrimProvider>
```

To require authentication for a specific call (rejecting immediately when anonymous), pass `{ requireAuth: true }`:

```ts
const res = await authFetch('/api/account', { requireAuth: true });
```

---

## Permissions (`usePermission`, `usePermissions`, `<Protect>`)

Evaluate RBAC, ABAC, and ReBAC rules against Authrim's unified Check API.

> **Security Note:** `<Protect>` and permission hooks control client-side UI presentation only. Always enforce authentication and authorization on your backend / Resource Server APIs.

```tsx
import { usePermission, Protect } from '@authrim/react';

function DeckToolbar({ deckId }: { deckId: string }) {
  const { allowed, isLoading } = usePermission({
    resource: 'decks',
    id: deckId,
    action: 'write',
  });

  return (
    <Protect
      permission={{ resource: 'decks', id: deckId, action: 'delete' }}
      fallback={<span>Read-only</span>}
    >
      <button disabled={!allowed || isLoading}>Delete Deck</button>
    </Protect>
  );
}
```

---

## Optional Pre-built UI (`@authrim/react/ui`)

Import lightweight UI components only when you want them. They inherit your app's typography and colors automatically and can be themed with CSS custom properties (e.g., Navy & Gold):

```css
:root {
  --authrim-accent: #d4af37;
  --authrim-accent-fg: #0b132b;
  --authrim-fg: #f8fafc;
  --authrim-border: rgba(212, 175, 55, 0.35);
  --authrim-surface-bg: #0f172a;
  --authrim-surface-fg: #f8fafc;
  --authrim-radius: 8px;
}
```

```tsx
import { UserMenu } from '@authrim/react/ui';

// Single-line header integration: renders SignInButton when anonymous, UserMenu when signed in
<UserMenu
  fallback="signInButton"
  showName
  signInButtonProps={{ children: 'Sign in' }}
  menuItems={({ closeMenu }) => (
    <button
      type="button"
      role="menuitem"
      onClick={() => {
        triggerManualSync();
        closeMenu();
      }}
    >
      Sync now
    </button>
  )}
/>
```

Pass `unstyled` to `<SignInButton>`, `<SignOutButton>`, or `<UserMenu>` to strip all inline styles and use your own CSS / Tailwind classes exclusively.

---

## Session Persistence Options

`@authrim/react` defaults `storage` to `'sessionStorage'` so page reloads preserve login state while closing the tab clears tokens:

- `storage="sessionStorage"` (default) — Survives F5 reload, cleared when tab closes.
- `storage="memory"` — Highest XSS isolation; resets on page reload.
- `storage="localStorage"` — Persists across browser restarts (requires Web Locks for refresh tokens and strict XSS hygiene).
- `profile="cookie"` — BFF / server-mediated HttpOnly cookie session mode (pair with `initialUser` / `initialSession` for SSR frameworks).

## License

Apache-2.0
