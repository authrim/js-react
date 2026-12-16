import { useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import type {
  Authrim,
  AuthError,
  AuthorizationBatchResult,
  AuthorizationDecision,
  PermissionInput,
  Session,
  User,
} from '@authrim/web';
import { AuthrimContext } from './context.js';
import { normalizeUnknownError } from './errors.js';
import { useIsomorphicLayoutEffect } from './use-isomorphic-layout-effect.js';
import type {
  AuthrimContextValue,
  AuthrimReactFetch,
  AuthrimStatus,
  UsePermissionResult,
  UsePermissionsResult,
} from './types.js';

let nextClientTag = 1;
const clientTags = new WeakMap<Authrim, number>();

export function getClientIdentityTag(client: Authrim): number {
  let tag = clientTags.get(client);
  if (!tag) {
    tag = nextClientTag++;
    clientTags.set(client, tag);
  }
  return tag;
}

/**
 * Access the full Authrim authentication state and actions.
 *
 * Must be called inside `<AuthrimProvider>`.
 */
export function useAuth(): AuthrimContextValue {
  const ctx = useContext(AuthrimContext);
  if (!ctx) {
    throw new Error(
      'useAuth() must be used within an <AuthrimProvider>. Wrap your root <App /> with <AuthrimProvider>.'
    );
  }
  return ctx;
}

/**
 * Access the Authrim context if present, returning `null` outside `<AuthrimProvider>`.
 *
 * Useful for shared components that may render in isolated tests or stories without a provider.
 */
export function useOptionalAuth(): AuthrimContextValue | null {
  return useContext(AuthrimContext);
}

/**
 * Access the underlying `@authrim/web` client instance (`null` while initializing or degraded).
 */
export function useAuthrimClient(): Authrim | null {
  return useAuth().client;
}

/**
 * Convenience hook for reading the current user profile.
 */
export function useUser(): {
  user: User | null;
  isLoading: boolean;
  isAuthenticated: boolean;
  isAnonymous: boolean;
} {
  const { user, isLoading, isAuthenticated, isAnonymous } = useAuth();
  return { user, isLoading, isAuthenticated, isAnonymous };
}

/**
 * Convenience hook for reading and refreshing the current session.
 */
export function useSession(): {
  session: Session | null;
  user: User | null;
  status: AuthrimStatus;
  refreshSession: AuthrimContextValue['refreshSession'];
} {
  const { session, user, status, refreshSession } = useAuth();
  return { session, user, status, refreshSession };
}

/**
 * Convenience hook returning the stable `fetch`-compatible `authFetch` function.
 */
export function useAuthFetch(): AuthrimReactFetch {
  return useAuth().authFetch;
}

function serializePermissionInput(permission: PermissionInput | null | undefined): string {
  if (!permission) return '';
  return JSON.stringify(permission);
}

interface TaggedSinglePermissionState {
  targetKey: string;
  decision: AuthorizationDecision | null;
  error: AuthError | null;
  settled: boolean;
}

/**
 * Check a single RBAC / ABAC / ReBAC permission against Authrim's unified Check API.
 *
 * - Safe to pass inline objects (e.g. `{ resource: 'decks', id: '1', action: 'edit' }`).
 * - Synchronously invalidates previous `allowed: true` decisions on the exact render
 *   where `permission`, `user`, `session`, `client`, or `authGeneration` changes.
 */
export function usePermission(
  permission: PermissionInput | null | undefined,
  options?: { enabled?: boolean }
): UsePermissionResult {
  const { client, status, user, session, authGeneration } = useAuth();
  const enabled = options?.enabled ?? true;
  const serialized = serializePermissionInput(permission);
  const permissionRef = useRef(permission);
  useIsomorphicLayoutEffect(() => {
    permissionRef.current = permission;
  }, [permission]);

  const canEvaluate =
    enabled && Boolean(permission) && status === 'authenticated' && Boolean(client);
  const currentTargetKey = canEvaluate
    ? `${authGeneration}|${getClientIdentityTag(client!)}|${user?.id ?? ''}|${session?.id ?? ''}|${serialized}`
    : '';

  const [taggedState, setTaggedState] = useState<TaggedSinglePermissionState | null>(null);
  const requestIdRef = useRef(0);

  const executeCheck = useCallback(async () => {
    const targetPermission = permissionRef.current;
    if (!currentTargetKey || !targetPermission || !client) {
      setTaggedState(null);
      return;
    }

    const reqId = ++requestIdRef.current;
    setTaggedState((prev) =>
      prev?.targetKey === currentTargetKey
        ? { ...prev, settled: false }
        : { targetKey: currentTargetKey, decision: null, error: null, settled: false }
    );

    try {
      const res = await client.authorization.check(targetPermission);
      if (reqId !== requestIdRef.current) return;

      if (res.error) {
        setTaggedState({
          targetKey: currentTargetKey,
          decision: null,
          error: res.error,
          settled: true,
        });
      } else {
        setTaggedState({
          targetKey: currentTargetKey,
          decision: res.data,
          error: null,
          settled: true,
        });
      }
    } catch (err) {
      if (reqId !== requestIdRef.current) return;
      setTaggedState({
        targetKey: currentTargetKey,
        decision: null,
        error: normalizeUnknownError(err, {
          error: 'permission_check_failed',
          message: 'Failed to evaluate permission.',
        }),
        settled: true,
      });
    }
  }, [client, currentTargetKey]);

  useEffect(() => {
    void executeCheck();
    return () => {
      requestIdRef.current += 1;
    };
  }, [executeCheck]);

  const matchesTarget = Boolean(currentTargetKey) && taggedState?.targetKey === currentTargetKey;
  const effectiveDecision = matchesTarget ? taggedState!.decision : null;
  const effectiveError = matchesTarget ? taggedState!.error : null;
  const isLoading =
    status === 'loading' || (canEvaluate && (!matchesTarget || !taggedState!.settled));
  const allowed = canEvaluate && matchesTarget && Boolean(effectiveDecision?.allowed);

  return useMemo(
    () => ({
      allowed,
      isLoading,
      decision: effectiveDecision,
      error: effectiveError,
      refetch: executeCheck,
    }),
    [allowed, effectiveDecision, effectiveError, executeCheck, isLoading]
  );
}

interface TaggedBatchPermissionState {
  targetKey: string;
  results: AuthorizationBatchResult | null;
  error: AuthError | null;
  settled: boolean;
}

/**
 * Batch-check multiple RBAC / ABAC / ReBAC permissions via `authorization.checkBatch()`.
 *
 * Uses full JSON serialization of the permission array to avoid delimiter collisions
 * and synchronously invalidates stale decisions when inputs or auth boundaries change.
 */
export function usePermissions(
  permissions: readonly PermissionInput[],
  options?: { stopOnDeny?: boolean; enabled?: boolean }
): UsePermissionsResult {
  const { client, status, user, session, authGeneration } = useAuth();
  const enabled = options?.enabled ?? true;
  const stopOnDeny = options?.stopOnDeny;
  const serializedBatch = JSON.stringify(permissions);
  const permissionsRef = useRef(permissions);
  useIsomorphicLayoutEffect(() => {
    permissionsRef.current = permissions;
  }, [permissions]);

  const canEvaluate =
    enabled && permissions.length > 0 && status === 'authenticated' && Boolean(client);
  const currentTargetKey = canEvaluate
    ? `${authGeneration}|${getClientIdentityTag(client!)}|${user?.id ?? ''}|${session?.id ?? ''}|${String(stopOnDeny ?? '')}|${serializedBatch}`
    : '';

  const [taggedState, setTaggedState] = useState<TaggedBatchPermissionState | null>(null);
  const requestIdRef = useRef(0);

  const executeBatch = useCallback(async () => {
    const list = permissionsRef.current;
    if (!currentTargetKey || list.length === 0 || !client) {
      setTaggedState(null);
      return;
    }

    const reqId = ++requestIdRef.current;
    setTaggedState((prev) =>
      prev?.targetKey === currentTargetKey
        ? { ...prev, settled: false }
        : { targetKey: currentTargetKey, results: null, error: null, settled: false }
    );

    try {
      const res = await client.authorization.checkBatch(
        list,
        stopOnDeny !== undefined ? { stopOnDeny } : undefined
      );
      if (reqId !== requestIdRef.current) return;

      if (res.error) {
        setTaggedState({
          targetKey: currentTargetKey,
          results: null,
          error: res.error,
          settled: true,
        });
      } else {
        setTaggedState({
          targetKey: currentTargetKey,
          results: res.data,
          error: null,
          settled: true,
        });
      }
    } catch (err) {
      if (reqId !== requestIdRef.current) return;
      setTaggedState({
        targetKey: currentTargetKey,
        results: null,
        error: normalizeUnknownError(err, {
          error: 'permission_batch_check_failed',
          message: 'Failed to evaluate permissions.',
        }),
        settled: true,
      });
    }
  }, [client, currentTargetKey, stopOnDeny]);

  useEffect(() => {
    void executeBatch();
    return () => {
      requestIdRef.current += 1;
    };
  }, [executeBatch]);

  const matchesTarget = Boolean(currentTargetKey) && taggedState?.targetKey === currentTargetKey;
  const effectiveResults = matchesTarget ? taggedState!.results : null;
  const effectiveError = matchesTarget ? taggedState!.error : null;
  const isLoading =
    status === 'loading' || (canEvaluate && (!matchesTarget || !taggedState!.settled));

  const decisionList = effectiveResults?.results ?? [];
  const allowedAll =
    canEvaluate &&
    matchesTarget &&
    decisionList.length === permissions.length &&
    decisionList.every((d) => d.allowed);
  const allowedAny = canEvaluate && matchesTarget && decisionList.some((d) => d.allowed);

  return useMemo(
    () => ({
      allowedAll,
      allowedAny,
      results: effectiveResults,
      isLoading,
      error: effectiveError,
      refetch: executeBatch,
    }),
    [allowedAll, allowedAny, effectiveError, effectiveResults, executeBatch, isLoading]
  );
}
