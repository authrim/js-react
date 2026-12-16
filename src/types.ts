import type { ReactNode } from 'react';
import type {
  Authrim,
  AuthrimConfig,
  AuthrimFetchOptions,
  AuthError,
  AuthResponse,
  AuthSessionData,
  AuthorizationBatchResult,
  AuthorizationDecision,
  DiagnosticLoggingOptions,
  EmailCodeNamespace,
  OAuthTokenSet,
  PasskeyNamespace,
  SecurityProfile,
  Session,
  SignInFunction,
  SignOutOptions,
  SocialNamespace,
  User,
  WebSdkProfile,
} from '@authrim/web';

/**
 * Storage persistence mode for browser sessions.
 */
export type AuthrimStorageType = 'memory' | 'sessionStorage' | 'localStorage';

/**
 * Storage options accepted by `<AuthrimProvider>`.
 */
export interface AuthrimStorageOptions {
  /** Storage key prefix (default: 'authrim') */
  prefix?: string;
  /**
   * Storage type.
   *
   * `@authrim/react` defaults to `'sessionStorage'` so page reloads preserve
   * login state in retrofit SPAs while clearing credentials on tab close.
   */
  storage?: AuthrimStorageType;
}

/**
 * Guest-first authentication status.
 *
 * - `'loading'`: Initial session check or redirect callback exchange in progress
 * - `'anonymous'`: Not signed in (or gracefully degraded local-only mode)
 * - `'authenticated'`: Active authenticated user session
 */
export type AuthrimStatus = 'loading' | 'anonymous' | 'authenticated';

/**
 * Authentication method that established the session.
 */
export type AuthrimSignInMethod = 'oauth' | 'passkey' | 'emailCode' | 'social' | 'handoff';

/**
 * Options for `authFetch(input, init)`.
 *
 * Extends standard `RequestInit` and `@authrim/web`'s `AuthrimFetchOptions`.
 */
export interface AuthrimReactFetchOptions extends AuthrimFetchOptions {
  /**
   * When `false` (default), unauthenticated callers pass through to standard
   * `fetch(input, init)` without throwing, ideal for Guest-First / retrofit apps.
   *
   * Set `true` to reject immediately with an `AuthrimError('no_tokens', ...)`
   * when no authenticated session is active.
   */
  requireAuth?: boolean;
}

/**
 * Drop-in `fetch`-compatible wrapper that attaches DPoP / Bearer / Cookie+CSRF
 * credentials when signed in and passes through to standard `fetch` when signed out.
 */
export type AuthrimReactFetch = (
  input: RequestInfo | URL,
  init?: AuthrimReactFetchOptions
) => Promise<Response>;

/**
 * Payload delivered to `<AuthrimProvider onSignIn={...}>` when a user signs in.
 *
 * Fired ONLY on active sign-in completion (including redirect callback completion),
 * never on ordinary page-reload session restoration.
 */
export interface AuthrimSignInEvent {
  user: User;
  session: Session | null;
  authFetch: AuthrimReactFetch;
  client: Authrim;
  method: AuthrimSignInMethod;
  isRedirectCallback: boolean;
}

/**
 * Payload delivered to `<AuthrimProvider onSessionRestore={...}>` when an
 * existing session is restored on page reload / mount.
 */
export interface AuthrimSessionRestoreEvent {
  user: User;
  session: Session | null;
  authFetch: AuthrimReactFetch;
  client: Authrim;
}

/**
 * Props for `<AuthrimProvider>`.
 */
export interface AuthrimProviderProps {
  children: ReactNode;

  /**
   * Authrim Issuer URL (e.g. `"https://auth.example.com"`).
   *
   * Optional for graceful degradation: when omitted, empty, or unreachable,
   * the provider falls back to `status: 'anonymous'` + `isDegraded: true` + `error`
   * so local-first apps continue running without crashing.
   */
  issuer?: string;

  /**
   * OAuth 2.0 / OIDC Client ID.
   *
   * Optional for graceful degradation when local `.env` is not configured yet.
   */
  clientId?: string;

  /** Optional pre-initialized `@authrim/web` client instance. */
  client?: Authrim;

  /** Optional tenant ID used to scope browser DPoP key material. */
  tenantId?: string;

  /**
   * OAuth redirect URI.
   *
   * Defaults to `${window.location.origin}${window.location.pathname}` in browser
   * environments so router-free SPAs work with `autoHandleCallback` out of the box.
   */
  redirectUri?: string;

  /** Requested OAuth scopes (defaults to `['openid', 'profile']` in `@authrim/web`). */
  scopes?: string[];

  /** RFC 8707 resource indicator(s) for your API(s). */
  resource?: string | string[];

  /** Target API audience. */
  audience?: string;

  /**
   * Explicit external origins allowed to receive credentials via `authFetch`.
   */
  allowedOrigins?: string[];

  /**
   * Automatically allow `window.location.origin` in `authFetch` when using
   * the `'token'` profile so same-origin `/api/*` calls work with zero extra config.
   *
   * External origins remain strictly protected by `resource` / `allowedOrigins`.
   *
   * @default true
   */
  allowSameOriginAuthFetch?: boolean;

  /**
   * Session persistence mode or options.
   *
   * Defaults to `'sessionStorage'` in `@authrim/react` so page reloads preserve
   * login state while tab close clears tokens.
   *
   * @default 'sessionStorage'
   */
  storage?: AuthrimStorageType | AuthrimStorageOptions;

  /**
   * Browser SDK session profile (`'token'` for DPoP browser tokens, `'cookie'` for BFF).
   */
  profile?: WebSdkProfile;

  /** Browser public client mode (`'strict'` or `'cookie_fallback'`). */
  browserPublicClientMode?: AuthrimConfig['browserPublicClientMode'];

  /** Browser refresh token policy (`'disabled'` or `'dpop_bound'`). */
  browserRefreshTokenPolicy?: AuthrimConfig['browserRefreshTokenPolicy'];

  /** Security profile (`'standard'`, `'fapi2'`, `'fapi2-message-signing'`). */
  security?: SecurityProfile;

  /** Same-origin BFF endpoints when `profile="cookie"`. */
  serverSession?: AuthrimConfig['serverSession'];

  /** Cookie profile CSRF configuration. */
  csrf?: AuthrimConfig['csrf'];

  /** Check API resource override when `check.audience` differs from `issuer`. */
  checkResource?: string;

  /** Redirect URI for cross-domain silent login (`trySilentLogin`). */
  silentLoginRedirectUri?: string;

  /** Diagnostic logging configuration for OIDF conformance testing. */
  diagnosticLogging?: DiagnosticLoggingOptions;

  /**
   * Automatically detect OAuth / Social / Handoff callback parameters in the URL,
   * exchange them exactly once (guarded against React StrictMode double-effects),
   * and clean the URL via `history.replaceState` without needing a router.
   *
   * @default false
   */
  autoHandleCallback?: boolean;

  /**
   * Remove callback parameters (`code`, `state`, `handoff_token`, `error`, etc.)
   * from the URL via `history.replaceState` after handling a callback.
   *
   * @default true
   */
  cleanCallbackParams?: boolean;

  /** Initial user for SSR / BFF hydration. */
  initialUser?: User | null;

  /** Initial session for SSR / BFF hydration. */
  initialSession?: Session | null;

  /**
   * Fired once when a user actively completes sign-in (redirect callback,
   * Passkey, Email OTP, Social, or Popup). Does NOT fire on F5 session restore.
   *
   * Ideal for retrofitting local-to-cloud data migration (e.g. syncing `localStorage`).
   */
  onSignIn?: (event: AuthrimSignInEvent) => void | Promise<void>;

  /**
   * Fired when an already-authenticated session is restored on page load.
   */
  onSessionRestore?: (event: AuthrimSessionRestoreEvent) => void | Promise<void>;

  /**
   * Fired after sign-out completes or when the session expires.
   */
  onSignOut?: () => void | Promise<void>;

  /**
   * Fired when initialization, callback handling, or auth operations encounter an error.
   */
  onError?: (error: AuthError) => void;

  /**
   * Custom client factory (primarily for testing or advanced instrumentation).
   */
  createClient?: (config: AuthrimConfig) => Promise<Authrim>;
}

/**
 * Full authentication state and helpers returned by `useAuth()`.
 *
 * Matches `@authrim/web`'s top-level structure 1:1 (`signIn`, `signOut`,
 * `passkey`, `emailCode`, `social`, `authFetch`).
 */
export interface AuthrimContextValue {
  /** Guest-first lifecycle status: `'loading' | 'anonymous' | 'authenticated'`. */
  status: AuthrimStatus;
  /** Authenticated user profile, or `null` when anonymous / loading. */
  user: User | null;
  /** Current session metadata, or `null` when anonymous / loading. */
  session: Session | null;
  /** Most recent authentication or configuration error, if any. */
  error: AuthError | null;

  /** Shorthand for `status === 'loading'`. */
  isLoading: boolean;
  /** Shorthand for `status === 'authenticated'`. */
  isAuthenticated: boolean;
  /** Shorthand for `status === 'anonymous'`. */
  isAnonymous: boolean;
  /** Whether valid `issuer` and `clientId` (or `client`) were provided. */
  isConfigured: boolean;
  /**
   * `true` when auth is unavailable (unconfigured `issuer`/`clientId` or auth server
   * initialization error) and the app is running in local/degraded anonymous mode.
   */
  isDegraded: boolean;

  /**
   * Standard Hosted Login entry point (symmetrical with `signOut()`).
   * - `await signIn()` — Hosted Login redirect
   * - `await signIn({ mode: 'popup' })` — Hosted Login popup
   */
  signIn: SignInFunction;
  /** Sign out of the current session. */
  signOut: (options?: SignOutOptions) => Promise<AuthResponse<null>>;

  /** Direct Auth Passkey namespace (`login`, `signUp`, `register`, `isSupported`, etc.). */
  passkey: PasskeyNamespace;
  /** Direct Auth Email OTP namespace (`send`, `verify`, etc.). */
  emailCode: EmailCodeNamespace;
  /** Direct Auth Social namespace (`login`, `loginWithPopup`, `loginWithRedirect`, etc.). */
  social: SocialNamespace;

  /**
   * Standard `fetch`-compatible wrapper.
   * Attaches auth token + DPoP (or cookie + CSRF) when authenticated; passes through
   * untouched when anonymous.
   */
  authFetch: AuthrimReactFetch;
  /** Manually process an OAuth / Social callback URL (for custom callback routes). */
  handleCallback: (url?: string) => Promise<AuthResponse<AuthSessionData | OAuthTokenSet>>;
  /** Re-validate / refresh session state from the underlying SDK. */
  refreshSession: () => Promise<AuthResponse<AuthSessionData | null>>;
  /** Clear the current `error` state. */
  clearError: () => void;

  /**
   * Monotonic authentication boundary counter.
   * Increments on sign-out, session expiry, and configuration/tenant switches.
   */
  authGeneration: number;

  /** Underlying `@authrim/web` client instance, or `null` while initializing / degraded. */
  client: Authrim | null;
}

/**
 * Return value of `usePermission(permission)`.
 */
export interface UsePermissionResult {
  allowed: boolean;
  isLoading: boolean;
  decision: AuthorizationDecision | null;
  error: AuthError | null;
  refetch: () => Promise<void>;
}

/**
 * Return value of `usePermissions(permissions)`.
 */
export interface UsePermissionsResult {
  allowedAll: boolean;
  allowedAny: boolean;
  results: AuthorizationBatchResult | null;
  isLoading: boolean;
  error: AuthError | null;
  refetch: () => Promise<void>;
}
