import { useEffect, useRef, useState, type ReactNode } from 'react';
import type {
  AuthError,
  AuthResponse,
  AuthSessionData,
  OAuthTokenSet,
  PermissionInput,
  Session,
  User,
} from '@authrim/web';
import { getClientIdentityTag, useAuth, usePermission } from './hooks.js';
import { sha256Hex } from './sha256.js';
import { useIsomorphicLayoutEffect } from './use-isomorphic-layout-effect.js';

export interface SignedInProps {
  children: ReactNode | ((context: { user: User; session: Session | null }) => ReactNode);
}

/**
 * Renders its children only when the user is signed in (`status === 'authenticated'`).
 * Supports either standard JSX children or a type-safe render prop receiving `{ user, session }`.
 */
export function SignedIn({ children }: SignedInProps) {
  const { status, user, session } = useAuth();
  if (status !== 'authenticated' || !user) {
    return null;
  }
  if (typeof children === 'function') {
    return <>{children({ user, session })}</>;
  }
  return <>{children}</>;
}

export interface SignedOutProps {
  children: ReactNode;
  /**
   * Also render children while initial auth status is `'loading'`.
   * Useful for guest-first toolbars where the sign-in button can show immediately.
   *
   * @default false
   */
  includeLoading?: boolean;
}

/**
 * Renders its children only when the user is not signed in (`status === 'anonymous'`).
 */
export function SignedOut({ children, includeLoading = false }: SignedOutProps) {
  const { status } = useAuth();
  if (status === 'anonymous' || (includeLoading && status === 'loading')) {
    return <>{children}</>;
  }
  return null;
}

export interface AuthLoadingProps {
  children: ReactNode;
}

/**
 * Renders its children only while authentication status is `'loading'`.
 */
export function AuthLoading({ children }: AuthLoadingProps) {
  const { status } = useAuth();
  if (status !== 'loading') {
    return null;
  }
  return <>{children}</>;
}

export interface AuthDegradedProps {
  children:
    ReactNode | ((context: { error: AuthError | null; isConfigured: boolean }) => ReactNode);
}

/**
 * Renders its children only when Authrim is running in degraded/local-only mode
 * (e.g. `issuer` not configured or authentication server unreachable).
 */
export function AuthDegraded({ children }: AuthDegradedProps) {
  const { isDegraded, error, isConfigured } = useAuth();
  if (!isDegraded) {
    return null;
  }
  if (typeof children === 'function') {
    return <>{children({ error, isConfigured })}</>;
  }
  return <>{children}</>;
}

export interface ProtectProps {
  children: ReactNode;
  /** Optional RBAC / ABAC / ReBAC permission required in addition to being signed in. */
  permission?: PermissionInput;
  /** Rendered when anonymous or when `permission` is denied. */
  fallback?: ReactNode;
  /** Rendered while auth or permission check is loading. */
  loadingFallback?: ReactNode;
}

/**
 * Declarative UI guard component for authenticated and permission-gated sections.
 * Never forces a page redirect — renders `fallback` when unauthorized.
 *
 * Security note: `<Protect>` controls client-side UI presentation only.
 * Always enforce authentication and authorization on your backend / Resource Server APIs.
 */
export function Protect({
  children,
  permission,
  fallback = null,
  loadingFallback = null,
}: ProtectProps) {
  const { status } = useAuth();
  const permCheck = usePermission(permission, {
    enabled: Boolean(permission) && status === 'authenticated',
  });

  if (status === 'loading' || (permission && permCheck.isLoading)) {
    return <>{loadingFallback}</>;
  }

  if (status !== 'authenticated') {
    return <>{fallback}</>;
  }

  if (permission && !permCheck.allowed) {
    return <>{fallback}</>;
  }

  return <>{children}</>;
}

export interface AuthrimCallbackProps {
  /** Explicit URL to process (defaults to `window.location.href` at mount time). */
  url?: string;
  /** Rendered while exchanging the callback code. */
  loadingFallback?: ReactNode;
  /** Rendered when callback exchange fails or no callback parameters exist. */
  errorFallback?: ReactNode | ((error: AuthError) => ReactNode);
  /** Invoked at most once after callback exchange succeeds. */
  onSuccess?: (result: AuthSessionData | OAuthTokenSet) => void;
  /** Invoked at most once if callback exchange fails or callback parameters are missing. */
  onError?: (error: AuthError) => void;
}

/**
 * Optional dedicated callback route component for apps that use a router
 * (e.g. `<Route path="/auth/callback" element={<AuthrimCallback onSuccess={() => navigate('/')} />} />`).
 *
 * - Shares an in-flight callback Promise across React `<StrictMode>` double-effects and delivers `onSuccess` once (R-03)
 * - Does NOT re-execute a consumed callback URL when logging out while mounted (R-04)
 * - Releases raw callback URLs and resolved `OAuthTokenSet` Promises immediately on completion,
 *   retaining only an opaque SHA-256 execution digest (S-05)
 */
export function AuthrimCallback({
  url,
  loadingFallback = null,
  errorFallback = null,
  onSuccess,
  onError,
}: AuthrimCallbackProps) {
  const { client, handleCallback } = useAuth();
  const [callbackError, setCallbackError] = useState<AuthError | null>(null);
  const [completed, setCompleted] = useState(false);

  const initialLocationRef = useRef<string>(
    typeof window !== 'undefined' ? window.location.href : ''
  );
  const consumedInitialClientTagRef = useRef<number | null>(null);
  const completedDigestRef = useRef<string | null>(null);
  const inFlightTaskRef = useRef<{
    digest: string;
    promise: Promise<AuthResponse<AuthSessionData | OAuthTokenSet>>;
  } | null>(null);

  const onSuccessRef = useRef(onSuccess);
  const onErrorRef = useRef(onError);
  useIsomorphicLayoutEffect(() => {
    onSuccessRef.current = onSuccess;
    onErrorRef.current = onError;
  }, [onError, onSuccess]);

  useEffect(() => {
    if (!client) return;
    const clientTag = getClientIdentityTag(client);

    if (url === undefined && consumedInitialClientTagRef.current === clientTag) {
      return;
    }

    const targetUrl = url ?? initialLocationRef.current;
    const executionDigest = sha256Hex(`${clientTag}:${targetUrl}`);

    if (completedDigestRef.current === executionDigest) {
      return;
    }

    let task = inFlightTaskRef.current;
    if (!task || task.digest !== executionDigest) {
      setCompleted(false);
      setCallbackError(null);
      task = {
        digest: executionDigest,
        promise: handleCallback(targetUrl),
      };
      inFlightTaskRef.current = task;
    }

    let active = true;
    const currentTask = task;

    void currentTask.promise.then((res) => {
      if (!active || completedDigestRef.current === executionDigest) {
        return;
      }
      completedDigestRef.current = executionDigest;
      if (inFlightTaskRef.current === currentTask) {
        inFlightTaskRef.current = null;
      }
      if (url === undefined) {
        consumedInitialClientTagRef.current = clientTag;
        initialLocationRef.current = '';
      }
      setCompleted(true);
      if (res.error) {
        setCallbackError(res.error);
        onErrorRef.current?.(res.error);
      } else {
        onSuccessRef.current?.(res.data);
      }
    });

    return () => {
      active = false;
    };
  }, [client, handleCallback, url]);

  if (callbackError) {
    if (typeof errorFallback === 'function') {
      return <>{errorFallback(callbackError)}</>;
    }
    return <>{errorFallback}</>;
  }

  if (!completed) {
    return <>{loadingFallback}</>;
  }

  return null;
}
