import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  createAuthrim,
  failure,
  type Authrim,
  type AuthError,
  type AuthEventPayloads,
  type AuthResponse,
  type AuthSessionData,
  type OAuthTokenSet,
  type Session,
  type SignOutOptions,
  type User,
} from '@authrim/web';
import { createAuthFetch } from './auth-fetch.js';
import { hydrateUserAndSession, invokeSafeHook } from './auth-state.js';
import {
  claimCallbackSignInNotification,
  executeCallbackOnce,
  invalidateClientCallbacks,
  resolveCallbackMethod,
} from './callback-manager.js';
import {
  buildAuthrimClientConfig,
  isValidHttpUrl,
  resolveBoundaryDescriptor,
  resolveEffectiveProfile,
  stableSerializeConfig,
  type ResolvedBoundaryDescriptor,
} from './client-lifecycle.js';
import { AuthrimContext } from './context.js';
import {
  AUTHRIM_REACT_ERROR_CODES,
  createCallbackNotDetectedError,
  createClientNotReadyError,
  createNotConfiguredError,
  createOperationCancelledError,
  normalizeUnknownError,
} from './errors.js';
import { subscribeToClientEvents } from './event-subscriptions.js';
import { LoginOperationTracker } from './login-operations.js';
import { createBoundAuthNamespaces } from './provider-namespaces.js';
import type {
  AuthrimContextValue,
  AuthrimProviderProps,
  AuthrimReactFetch,
  AuthrimSignInMethod,
  AuthrimStatus,
} from './types.js';
import { useIsomorphicLayoutEffect } from './use-isomorphic-layout-effect.js';

interface BoundaryLayoutLifecycleProps {
  onMount: () => void;
  onUnmount: () => void;
}

/**
 * First-child sentinel inside `<AuthrimContext.Provider>` separating layout visibility from
 * permanent client ownership (V-01, W-01):
 * 1. On boundary unmount (tenant switch) OR temporary `<Suspense>` hide, `useLayoutEffect`
 *    cleanup immediately disables operations (`layoutActiveRef.current = false`) BEFORE any
 *    new boundary's `useLayoutEffect` setup runs, WITHOUT discarding `clientRef.current`.
 * 2. On `<StrictMode>` remount OR `<Suspense>` reveal, its `useLayoutEffect` setup runs BEFORE
 *    sibling `{children}` layout effects, re-enabling operations with the retained client and
 *    triggering background session revalidation after a `<Suspense>` hide.
 */
function BoundaryLayoutLifecycle({ onMount, onUnmount }: BoundaryLayoutLifecycleProps): null {
  useIsomorphicLayoutEffect(() => {
    onMount();
    return () => {
      onUnmount();
    };
  }, [onMount, onUnmount]);
  return null;
}

function getPrincipalKey(candidate: User | null | undefined): string | null {
  if (!candidate) return null;
  if (typeof candidate.id === 'string' && candidate.id.length > 0) {
    return candidate.id;
  }
  const sub = (candidate as Record<string, unknown>).sub;
  if (typeof sub === 'string' && sub.length > 0) {
    return sub;
  }
  return null;
}

/**
 * Root authentication provider for `@authrim/react`.
 *
 * Isolates each tenant/client boundary inside a dedicated `<AuthrimBoundaryProvider key={boundaryKey}>`
 * instance with zero render-phase ref mutations so React Concurrent Rendering (`startTransition` +
 * `<Suspense>`) never leaks or swaps credentials across tenants while a transition is suspended (T-01).
 */
export function AuthrimProvider(props: AuthrimProviderProps) {
  const scopesKey = stableSerializeConfig(props.scopes);
  const resourceKey = stableSerializeConfig(props.resource);
  const allowedOriginsKey = stableSerializeConfig(props.allowedOrigins);
  const storageKey = stableSerializeConfig(props.storage);
  const securityKey = stableSerializeConfig(props.security);
  const serverSessionKey = stableSerializeConfig(props.serverSession);
  const csrfKey = stableSerializeConfig(props.csrf);
  const diagnosticLoggingKey = stableSerializeConfig(props.diagnosticLogging);

  const descriptor = useMemo(
    () =>
      resolveBoundaryDescriptor({
        issuer: props.issuer,
        clientId: props.clientId,
        client: props.client,
        tenantId: props.tenantId,
        redirectUri: props.redirectUri,
        scopes: props.scopes,
        resource: props.resource,
        audience: props.audience,
        allowedOrigins: props.allowedOrigins,
        allowSameOriginAuthFetch: props.allowSameOriginAuthFetch,
        storage: props.storage,
        profile: props.profile,
        browserPublicClientMode: props.browserPublicClientMode,
        browserRefreshTokenPolicy: props.browserRefreshTokenPolicy,
        security: props.security,
        serverSession: props.serverSession,
        csrf: props.csrf,
        checkResource: props.checkResource,
        silentLoginRedirectUri: props.silentLoginRedirectUri,
        diagnosticLogging: props.diagnosticLogging,
      }),
    [
      props.client,
      props.issuer,
      props.clientId,
      props.tenantId,
      props.redirectUri,
      scopesKey,
      resourceKey,
      props.audience,
      allowedOriginsKey,
      props.allowSameOriginAuthFetch,
      storageKey,
      props.profile,
      props.browserPublicClientMode,
      props.browserRefreshTokenPolicy,
      securityKey,
      serverSessionKey,
      csrfKey,
      props.checkResource,
      props.silentLoginRedirectUri,
      diagnosticLoggingKey,
    ]
  );

  const [firstBoundaryKey] = useState<string>(descriptor.boundaryKey);
  const [hasCommittedBoundarySwitch, setHasCommittedBoundarySwitch] = useState<boolean>(false);

  useEffect(() => {
    if (descriptor.boundaryKey !== firstBoundaryKey) {
      setHasCommittedBoundarySwitch(true);
    }
  }, [descriptor.boundaryKey, firstBoundaryKey]);

  const allowInitialHydration =
    !hasCommittedBoundarySwitch && descriptor.boundaryKey === firstBoundaryKey;

  return (
    <AuthrimBoundaryProvider
      key={descriptor.boundaryKey}
      {...props}
      descriptor={descriptor}
      allowInitialHydration={allowInitialHydration}
    />
  );
}

interface AuthrimBoundaryProviderProps extends AuthrimProviderProps {
  descriptor: ResolvedBoundaryDescriptor;
  allowInitialHydration: boolean;
}

function AuthrimBoundaryProvider({
  children,
  client: externalClient,
  tenantId,
  redirectUri,
  scopes,
  resource,
  audience,
  profile,
  browserPublicClientMode,
  browserRefreshTokenPolicy,
  security,
  serverSession,
  csrf,
  checkResource,
  silentLoginRedirectUri,
  diagnosticLogging,
  autoHandleCallback = false,
  cleanCallbackParams = true,
  initialUser = null,
  initialSession = null,
  onSignIn,
  onSessionRestore,
  onSignOut,
  onError,
  createClient = createAuthrim,
  descriptor,
  allowInitialHydration,
}: AuthrimBoundaryProviderProps) {
  const {
    trimmedIssuer,
    trimmedClientId,
    hasValidConfig,
    normalizedStorage,
    resolvedAllowedOrigins,
  } = descriptor;

  const canUseInitialHydration = allowInitialHydration && hasValidConfig && Boolean(initialUser);

  const initialStatus: AuthrimStatus = canUseInitialHydration
    ? 'authenticated'
    : hasValidConfig
      ? 'loading'
      : 'anonymous';
  const initialError: AuthError | null = hasValidConfig
    ? null
    : createNotConfiguredError(
        trimmedIssuer.length > 0 && !isValidHttpUrl(trimmedIssuer)
          ? `Invalid Authrim issuer URL "${trimmedIssuer}". Running in anonymous local mode.`
          : undefined
      );

  const [authGeneration, setAuthGeneration] = useState<number>(0);
  const [client, setClient] = useState<Authrim | null>(() =>
    hasValidConfig ? (externalClient ?? null) : null
  );
  const [status, setStatus] = useState<AuthrimStatus>(initialStatus);
  const [user, setUser] = useState<User | null>(() =>
    canUseInitialHydration ? initialUser : null
  );
  const [session, setSession] = useState<Session | null>(() =>
    canUseInitialHydration ? initialSession : null
  );
  const [error, setError] = useState<AuthError | null>(initialError);
  const [isDegraded, setIsDegraded] = useState<boolean>(() => !hasValidConfig);
  const [operationTracker] = useState<LoginOperationTracker>(() => new LoginOperationTracker());

  // Refs owned exclusively by this boundary instance; NEVER mutated during render (T-01).
  // Separate permanent unmount ownership (`permanentlyUnmountedRef`) from layout visibility
  // (`layoutActiveRef`) so outer `<Suspense>` hide/reveal never loses managed `clientRef` (W-01).
  const permanentlyUnmountedRef = useRef<boolean>(false);
  const layoutActiveRef = useRef<boolean>(true);
  const hasCompletedInitialBootRef = useRef<boolean>(false);
  const wasHiddenWhileBootedRef = useRef<boolean>(false);
  const pendingInitialRestoreRef = useRef<boolean>(hasValidConfig && !canUseInitialHydration);
  const authGenerationRef = useRef<number>(0);
  // Single monotonic sequence governing ALL session read/refresh/revalidation commits
  // (boot restore, `<Suspense>` reveal revalidation, `refreshSession()`, and `session:changed`)
  // so no older read across ANY path can overwrite a newer snapshot (X-01, Y-01).
  const sessionSnapshotSeqRef = useRef<number>(0);
  const clientRef = useRef<Authrim | null>(hasValidConfig ? (externalClient ?? null) : null);
  const statusRef = useRef<AuthrimStatus>(initialStatus);
  const userRef = useRef<User | null>(canUseInitialHydration ? initialUser : null);
  const sessionRef = useRef<Session | null>(canUseInitialHydration ? initialSession : null);
  const errorRef = useRef<AuthError | null>(initialError);

  const latestPropsRef = useRef({
    onSignIn,
    onSessionRestore,
    onSignOut,
    onError,
    profile,
    browserPublicClientMode,
    cleanCallbackParams,
  });

  useIsomorphicLayoutEffect(() => {
    latestPropsRef.current = {
      onSignIn,
      onSessionRestore,
      onSignOut,
      onError,
      profile,
      browserPublicClientMode,
      cleanCallbackParams,
    };
  }, [
    onSignIn,
    onSessionRestore,
    onSignOut,
    onError,
    profile,
    browserPublicClientMode,
    cleanCallbackParams,
  ]);

  // Only capture initial location when autoHandleCallback is enabled, and scrub immediately once read (T-04).
  const initialHrefRef = useRef<string>(
    autoHandleCallback && typeof window !== 'undefined' ? window.location.href : ''
  );
  const initialUrlConsumedRef = useRef<boolean>(false);
  const clientBootPromiseRef = useRef<Promise<Authrim> | null>(null);
  const ownedInternalClientRef = useRef<Authrim | null>(null);
  const unmountAbortersRef = useRef<Set<() => void>>(new Set());

  const raceWithBoundaryDisposal = useCallback(
    <R,>(promise: Promise<R>, onDisposed: () => R): Promise<R> => {
      if (permanentlyUnmountedRef.current) {
        return Promise.resolve(onDisposed());
      }
      return new Promise<R>((resolve, reject) => {
        let settled = false;
        const handleAbort = () => {
          if (settled) return;
          settled = true;
          unmountAbortersRef.current.delete(handleAbort);
          resolve(onDisposed());
        };
        unmountAbortersRef.current.add(handleAbort);
        promise.then(
          (value) => {
            if (settled) return;
            settled = true;
            unmountAbortersRef.current.delete(handleAbort);
            resolve(value);
          },
          (error) => {
            if (settled) return;
            settled = true;
            unmountAbortersRef.current.delete(handleAbort);
            reject(error);
          }
        );
      });
    },
    []
  );

  const getReadyClient = useCallback((): Authrim | null => {
    if (permanentlyUnmountedRef.current || !layoutActiveRef.current) {
      return null;
    }
    return clientRef.current;
  }, []);

  const advanceAuthGeneration = useCallback((): number => {
    authGenerationRef.current += 1;
    const next = authGenerationRef.current;
    setAuthGeneration(next);
    return next;
  }, []);

  const isAuthGenerationCurrent = useCallback(
    (generation: number, targetClient: Authrim): boolean => {
      return (
        !permanentlyUnmountedRef.current &&
        authGenerationRef.current === generation &&
        clientRef.current === targetClient
      );
    },
    []
  );

  const classifyIncomingLoginEvent = useCallback(
    (payload: AuthEventPayloads['auth:login'], eventClient: Authrim) =>
      operationTracker.classifyIncomingEvent(payload, eventClient, authGenerationRef.current),
    [operationTracker]
  );

  const commitLoginState = useCallback(
    (nextUser: User, nextSession: Session | null) => {
      pendingInitialRestoreRef.current = false;
      sessionSnapshotSeqRef.current += 1;
      advanceAuthGeneration();
      userRef.current = nextUser;
      sessionRef.current = nextSession;
      statusRef.current = 'authenticated';
      errorRef.current = null;
      setUser(nextUser);
      setSession(nextSession);
      setError(null);
      setIsDegraded(false);
      setStatus('authenticated');
    },
    [advanceAuthGeneration]
  );

  const commitRefreshedState = useCallback(
    (nextUser: User, nextSession: Session | null) => {
      pendingInitialRestoreRef.current = false;
      const prevPrincipal = getPrincipalKey(userRef.current);
      const nextPrincipal = getPrincipalKey(nextUser);
      if (
        statusRef.current !== 'authenticated' ||
        (prevPrincipal !== null && prevPrincipal !== nextPrincipal)
      ) {
        advanceAuthGeneration();
      }
      userRef.current = nextUser;
      sessionRef.current = nextSession;
      statusRef.current = 'authenticated';
      errorRef.current = null;
      setUser(nextUser);
      setSession(nextSession);
      setError(null);
      setIsDegraded(false);
      setStatus('authenticated');
    },
    [advanceAuthGeneration]
  );

  const commitAnonymousState = useCallback(() => {
    pendingInitialRestoreRef.current = false;
    sessionSnapshotSeqRef.current += 1;
    userRef.current = null;
    sessionRef.current = null;
    statusRef.current = 'anonymous';
    setUser(null);
    setSession(null);
    setStatus('anonymous');
  }, []);

  const reportError = useCallback((authErr: AuthError) => {
    errorRef.current = authErr;
    setError(authErr);
    const hook = latestPropsRef.current.onError;
    invokeSafeHook(hook ? () => hook(authErr) : undefined, () => {}, {
      error: 'on_error_hook_error',
      message: 'Error thrown in onError callback',
    });
  }, []);

  const authFetch: AuthrimReactFetch = useMemo(
    () =>
      createAuthFetch({
        isDisposed: () => permanentlyUnmountedRef.current || !layoutActiveRef.current,
        getReadyClient,
        getProfile: () =>
          resolveEffectiveProfile(
            {
              profile: latestPropsRef.current.profile,
              browserPublicClientMode: latestPropsRef.current.browserPublicClientMode,
            },
            getReadyClient()
          ),
        getStatus: () => statusRef.current,
        getLastError: () => errorRef.current,
      }),
    [getReadyClient]
  );

  const revalidateAfterSuspenseReveal = useCallback(
    async (activeClient: Authrim) => {
      const generation = authGenerationRef.current;
      const snapshotSeq = ++sessionSnapshotSeqRef.current;
      const isResumingInitialRestore = pendingInitialRestoreRef.current;
      try {
        const hydrated = await hydrateUserAndSession(activeClient);
        if (
          !layoutActiveRef.current ||
          !isAuthGenerationCurrent(generation, activeClient) ||
          sessionSnapshotSeqRef.current !== snapshotSeq
        ) {
          return;
        }
        if (hydrated.user) {
          const shouldFireRestoreHook =
            isResumingInitialRestore && pendingInitialRestoreRef.current && !canUseInitialHydration;
          commitRefreshedState(hydrated.user, hydrated.session);
          if (shouldFireRestoreHook) {
            const hook = latestPropsRef.current.onSessionRestore;
            invokeSafeHook(
              hook
                ? () =>
                    hook({
                      user: hydrated.user!,
                      session: hydrated.session,
                      authFetch,
                      client: activeClient,
                    })
                : undefined,
              reportError,
              {
                error: 'on_session_restore_hook_error',
                message: 'Error thrown in onSessionRestore callback',
              }
            );
          }
        } else if (!hydrated.error) {
          if (statusRef.current === 'authenticated' || userRef.current !== null) {
            advanceAuthGeneration();
            invalidateClientCallbacks(activeClient);
          }
          commitAnonymousState();
        } else if (isResumingInitialRestore || statusRef.current === 'loading') {
          commitAnonymousState();
          setIsDegraded(true);
          reportError(hydrated.error);
        }
      } catch (revalErr) {
        if (
          !layoutActiveRef.current ||
          !isAuthGenerationCurrent(generation, activeClient) ||
          sessionSnapshotSeqRef.current !== snapshotSeq
        ) {
          return;
        }
        if (isResumingInitialRestore || statusRef.current === 'loading') {
          commitAnonymousState();
          setIsDegraded(true);
          reportError(
            normalizeUnknownError(revalErr, {
              code: AUTHRIM_REACT_ERROR_CODES.INIT_FAILED,
              error: 'session_restore_failed',
              message: 'Unable to reach authentication server. Running in anonymous local mode.',
            })
          );
        }
      }
    },
    [
      advanceAuthGeneration,
      authFetch,
      canUseInitialHydration,
      commitAnonymousState,
      commitRefreshedState,
      isAuthGenerationCurrent,
      reportError,
    ]
  );

  const revalidateAfterSuspenseRevealRef = useRef(revalidateAfterSuspenseReveal);
  revalidateAfterSuspenseRevealRef.current = revalidateAfterSuspenseReveal;

  const boundaryMountConfigRef = useRef({
    hasValidConfig,
    externalClient,
    autoHandleCallback,
  });
  boundaryMountConfigRef.current = {
    hasValidConfig,
    externalClient,
    autoHandleCallback,
  };

  const handleBoundaryLayoutMount = useCallback(() => {
    const shouldRevalidate = wasHiddenWhileBootedRef.current;
    // In React 18 `<StrictMode>`, `commitDoubleInvokeEffectsInDEV` runs passive cleanups BEFORE
    // re-running layout setups (`invokeLayoutEffectMountInDEV` -> `invokePassiveEffectMountInDEV`),
    // so reset `permanentlyUnmountedRef` and restore `externalClient` here before child layout effects run.
    permanentlyUnmountedRef.current = false;
    layoutActiveRef.current = true;
    wasHiddenWhileBootedRef.current = false;

    const {
      hasValidConfig: valid,
      externalClient: extClient,
      autoHandleCallback: autoCb,
    } = boundaryMountConfigRef.current;
    if (valid && extClient && !clientRef.current) {
      clientRef.current = extClient;
    }
    if (
      autoCb &&
      !initialUrlConsumedRef.current &&
      !initialHrefRef.current &&
      typeof window !== 'undefined'
    ) {
      initialHrefRef.current = window.location.href;
    }

    if (shouldRevalidate && clientRef.current) {
      void revalidateAfterSuspenseRevealRef.current(clientRef.current);
    }
  }, []);

  const handleBoundaryLayoutUnmount = useCallback(() => {
    // Mark for session revalidation/resumption whenever a client is already present OR initial
    // boot has completed, so `<Suspense>` hiding mid-restore always resumes on reveal (Z-01).
    if (hasCompletedInitialBootRef.current || clientRef.current !== null) {
      wasHiddenWhileBootedRef.current = true;
    }
    // Invalidate any in-flight session read/revalidation started before `<Suspense>` hid (X-01, Y-01)
    sessionSnapshotSeqRef.current += 1;
    layoutActiveRef.current = false;
  }, []);

  // Permanent boundary ownership cleanup (runs ONLY on actual unmount, NOT on `<Suspense>` hide)
  useEffect(() => {
    permanentlyUnmountedRef.current = false;
    return () => {
      permanentlyUnmountedRef.current = true;
      layoutActiveRef.current = false;
      hasCompletedInitialBootRef.current = false;
      wasHiddenWhileBootedRef.current = false;
      clientRef.current = null;
      initialHrefRef.current = '';
      operationTracker.clear();

      // Defer resource destruction to a microtask so React 18 `<StrictMode>` synchronous
      // DEV unmount+remount keeps the booted internal client alive, while real unmounts
      // immediately settle pending operations and dispose internally-owned Web SDK resources.
      queueMicrotask(() => {
        if (!permanentlyUnmountedRef.current) {
          return;
        }
        for (const abort of [...unmountAbortersRef.current]) {
          abort();
        }
        unmountAbortersRef.current.clear();
        const ownedClient = ownedInternalClientRef.current;
        ownedInternalClientRef.current = null;
        clientBootPromiseRef.current = null;
        ownedClient?.destroy?.();
      });
    };
  }, [operationTracker]);

  const bootClientConfigRef = useRef({
    issuer: trimmedIssuer,
    clientId: trimmedClientId,
    tenantId,
    redirectUri,
    scopes,
    resource,
    audience,
    allowedOrigins: resolvedAllowedOrigins,
    storage: normalizedStorage,
    profile,
    browserPublicClientMode,
    browserRefreshTokenPolicy,
    security,
    serverSession,
    csrf,
    checkResource,
    silentLoginRedirectUri,
    diagnosticLogging,
  });
  bootClientConfigRef.current = {
    issuer: trimmedIssuer,
    clientId: trimmedClientId,
    tenantId,
    redirectUri,
    scopes,
    resource,
    audience,
    allowedOrigins: resolvedAllowedOrigins,
    storage: normalizedStorage,
    profile,
    browserPublicClientMode,
    browserRefreshTokenPolicy,
    security,
    serverSession,
    csrf,
    checkResource,
    silentLoginRedirectUri,
    diagnosticLogging,
  };

  // Boundary client lifecycle effect
  useEffect(() => {
    let effectCancelled = false;
    let unsubscribeEvents: (() => void) | null = null;
    const bootAuthGeneration = authGenerationRef.current;

    if (!hasValidConfig) {
      const notConfiguredErr = createNotConfiguredError(
        trimmedIssuer.length > 0 && !isValidHttpUrl(trimmedIssuer)
          ? `Invalid Authrim issuer URL "${trimmedIssuer}". Running in anonymous local mode.`
          : undefined
      );
      clientRef.current = null;
      setClient(null);
      commitAnonymousState();
      setIsDegraded(true);
      reportError(notConfiguredErr);
      return;
    }

    const isClientLifecycleActive = (targetClient?: Authrim): boolean =>
      !effectCancelled &&
      !permanentlyUnmountedRef.current &&
      (targetClient === undefined || clientRef.current === targetClient);

    const boot = async () => {
      if (!canUseInitialHydration && authGenerationRef.current === bootAuthGeneration) {
        statusRef.current = 'loading';
        setStatus('loading');
      }

      // A. Initialize Client
      let activeClient: Authrim;
      try {
        if (externalClient) {
          activeClient = externalClient;
        } else {
          let promise = clientBootPromiseRef.current;
          if (!promise) {
            const clientConfig = buildAuthrimClientConfig(bootClientConfigRef.current);
            promise = createClient(clientConfig);
            clientBootPromiseRef.current = promise;
          }
          activeClient = await promise;
          ownedInternalClientRef.current = activeClient;
        }
      } catch (initErr) {
        clientBootPromiseRef.current = null;
        if (!isClientLifecycleActive()) return;
        const normalized = normalizeUnknownError(initErr, {
          code: AUTHRIM_REACT_ERROR_CODES.INIT_FAILED,
          error: 'initialization_failed',
          message: 'Failed to initialize Authrim client. Continuing in anonymous local mode.',
        });
        clientRef.current = null;
        setClient(null);
        commitAnonymousState();
        setIsDegraded(true);
        reportError(normalized);
        return;
      }

      if (!isClientLifecycleActive()) {
        if (!externalClient) {
          queueMicrotask(() => {
            if (
              permanentlyUnmountedRef.current &&
              ownedInternalClientRef.current === activeClient
            ) {
              ownedInternalClientRef.current = null;
              clientBootPromiseRef.current = null;
              activeClient.destroy?.();
            }
          });
        }
        return;
      }

      clientRef.current = activeClient;
      setClient(activeClient);
      setIsDegraded(false);

      // B. Subscribe to live client events immediately (R-02)
      unsubscribeEvents = subscribeToClientEvents({
        client: activeClient,
        captureAuthGeneration: () => authGenerationRef.current,
        isAuthGenerationCurrent: (gen, c) => !effectCancelled && isAuthGenerationCurrent(gen, c),
        isClientCurrent: (c) => isClientLifecycleActive(c),
        advanceAuthGeneration: () => {
          advanceAuthGeneration();
        },
        classifyIncomingLoginEvent,
        getAuthFetch: () => authFetch,
        onLoginState: commitLoginState,
        onAnonymousState: commitAnonymousState,
        onSessionChangedState: (nextUser, nextSession) => {
          sessionSnapshotSeqRef.current += 1;
          if (!nextUser) {
            if (statusRef.current === 'authenticated' || userRef.current !== null) {
              advanceAuthGeneration();
            }
            commitAnonymousState();
            return;
          }
          commitRefreshedState(nextUser, nextSession);
        },
        reportError,
        getOnSignIn: () => latestPropsRef.current.onSignIn,
        getOnSignOut: () => latestPropsRef.current.onSignOut,
      });

      if (authGenerationRef.current !== bootAuthGeneration) {
        if (statusRef.current === 'loading') {
          commitAnonymousState();
        }
        return;
      }

      // C. Optional router-free callback absorption
      let handledCallbackSignIn = false;
      if (autoHandleCallback && typeof window !== 'undefined') {
        const candidateUrl = initialUrlConsumedRef.current
          ? window.location.href
          : initialHrefRef.current || window.location.href;
        // Release raw initial callback URL immediately so credentials never stay in Provider refs (T-04)
        initialHrefRef.current = '';

        const cbMethod = resolveCallbackMethod(candidateUrl, {
          issuer: trimmedIssuer.replace(/\/+$/, ''),
          clientId: trimmedClientId,
          tenantId,
          storagePrefix: normalizedStorage?.prefix,
        });
        const cbGeneration = authGenerationRef.current;
        const ticket = operationTracker.begin(cbMethod, cbGeneration);
        let callbackDisposal: 'drop_stale' | 'handled_by_wrapper' | null = null;

        try {
          const outcome = await executeCallbackOnce({
            client: activeClient,
            url: candidateUrl,
            issuer: trimmedIssuer,
            clientId: trimmedClientId,
            tenantId,
            storagePrefix: normalizedStorage?.prefix,
            cleanUrl: latestPropsRef.current.cleanCallbackParams,
            operationId: ticket.operationId,
          });

          if (!isClientLifecycleActive(activeClient)) {
            callbackDisposal = 'drop_stale';
            return;
          }
          initialUrlConsumedRef.current = true;

          if (!isAuthGenerationCurrent(cbGeneration, activeClient)) {
            callbackDisposal = 'drop_stale';
            return;
          }

          if (outcome.detected) {
            if (outcome.error) {
              commitAnonymousState();
              reportError(outcome.error);
            } else {
              const hydrated = await hydrateUserAndSession(activeClient, {
                user: outcome.sessionData?.user ?? null,
                session: outcome.sessionData?.session ?? null,
              });
              if (
                !isClientLifecycleActive(activeClient) ||
                !isAuthGenerationCurrent(cbGeneration, activeClient)
              ) {
                callbackDisposal = 'drop_stale';
                return;
              }

              if (hydrated.user) {
                handledCallbackSignIn = true;
                callbackDisposal = 'handled_by_wrapper';
                commitLoginState(hydrated.user, hydrated.session);

                if (claimCallbackSignInNotification(activeClient, outcome.callbackKey)) {
                  const method: AuthrimSignInMethod = outcome.method ?? cbMethod;
                  const hook = latestPropsRef.current.onSignIn;
                  invokeSafeHook(
                    hook
                      ? () =>
                          hook({
                            user: hydrated.user!,
                            session: hydrated.session,
                            authFetch,
                            client: activeClient,
                            method,
                            isRedirectCallback: true,
                          })
                      : undefined,
                    reportError,
                    {
                      error: 'on_sign_in_hook_error',
                      message: 'Error thrown in onSignIn callback',
                    }
                  );
                }
              } else {
                commitAnonymousState();
                if (hydrated.error) {
                  setIsDegraded(true);
                  reportError(hydrated.error);
                }
              }
            }
          }
        } finally {
          operationTracker.finish(ticket, callbackDisposal);
        }
      }

      // D. Session restoration / background SSR revalidation
      if (!handledCallbackSignIn && authGenerationRef.current === bootAuthGeneration) {
        if (!layoutActiveRef.current) {
          // Currently hidden by outer `<Suspense>`: defer session fetch until reveal (Z-01).
          wasHiddenWhileBootedRef.current = true;
        } else {
          const restoreGeneration = authGenerationRef.current;
          const restoreSnapshotSeq = ++sessionSnapshotSeqRef.current;
          try {
            const restored = await hydrateUserAndSession(activeClient);
            if (
              isClientLifecycleActive(activeClient) &&
              layoutActiveRef.current &&
              isAuthGenerationCurrent(restoreGeneration, activeClient) &&
              sessionSnapshotSeqRef.current === restoreSnapshotSeq
            ) {
              pendingInitialRestoreRef.current = false;
              if (restored.user) {
                if (
                  canUseInitialHydration &&
                  getPrincipalKey(userRef.current) !== null &&
                  getPrincipalKey(userRef.current) !== getPrincipalKey(restored.user)
                ) {
                  advanceAuthGeneration();
                }
                userRef.current = restored.user;
                sessionRef.current = restored.session;
                statusRef.current = 'authenticated';
                setUser(restored.user);
                setSession(restored.session);
                setError((prev) =>
                  prev?.code === AUTHRIM_REACT_ERROR_CODES.CALLBACK_FAILED ? prev : null
                );
                setStatus('authenticated');

                if (!canUseInitialHydration) {
                  const hook = latestPropsRef.current.onSessionRestore;
                  invokeSafeHook(
                    hook
                      ? () =>
                          hook({
                            user: restored.user!,
                            session: restored.session,
                            authFetch,
                            client: activeClient,
                          })
                      : undefined,
                    reportError,
                    {
                      error: 'on_session_restore_hook_error',
                      message: 'Error thrown in onSessionRestore callback',
                    }
                  );
                }
              } else {
                if (canUseInitialHydration) {
                  advanceAuthGeneration();
                }
                commitAnonymousState();
                if (restored.error) {
                  setIsDegraded(true);
                  reportError(restored.error);
                }
              }
            }
          } catch (restoreErr) {
            // Apply the exact same snapshot & layout guards on the error path so a stale
            // failed boot restore can never wipe out a newer authenticated state (Z-02).
            if (
              isClientLifecycleActive(activeClient) &&
              layoutActiveRef.current &&
              isAuthGenerationCurrent(restoreGeneration, activeClient) &&
              sessionSnapshotSeqRef.current === restoreSnapshotSeq
            ) {
              if (canUseInitialHydration) {
                advanceAuthGeneration();
              }
              commitAnonymousState();
              setIsDegraded(true);
              reportError(
                normalizeUnknownError(restoreErr, {
                  code: AUTHRIM_REACT_ERROR_CODES.INIT_FAILED,
                  error: 'session_restore_failed',
                  message:
                    'Unable to reach authentication server. Running in anonymous local mode.',
                })
              );
            }
          }
        }
      }
      if (isClientLifecycleActive(activeClient)) {
        hasCompletedInitialBootRef.current = true;
        if (!layoutActiveRef.current) {
          wasHiddenWhileBootedRef.current = true;
        }
      }
    };

    void boot();

    return () => {
      effectCancelled = true;
      unsubscribeEvents?.();
    };
  }, [
    advanceAuthGeneration,
    authFetch,
    autoHandleCallback,
    canUseInitialHydration,
    classifyIncomingLoginEvent,
    commitAnonymousState,
    commitLoginState,
    commitRefreshedState,
    createClient,
    descriptor.boundaryKey,
    externalClient,
    hasValidConfig,
    isAuthGenerationCurrent,
    normalizedStorage?.prefix,
    operationTracker,
    reportError,
    tenantId,
    trimmedClientId,
    trimmedIssuer,
  ]);

  const failNotReady = useCallback(<T,>(): AuthResponse<T> => {
    if (permanentlyUnmountedRef.current || !layoutActiveRef.current) {
      return failure(createOperationCancelledError());
    }
    const err = createClientNotReadyError(errorRef.current);
    reportError(err);
    return failure(err);
  }, [reportError]);

  const executeGuardedLogin = useCallback(
    async <T,>(
      method: AuthrimSignInMethod,
      isRedirectCallback: boolean,
      operation: (activeClient: Authrim, operationId: string) => Promise<AuthResponse<T>>,
      extractSessionHint?: (data: T) => AuthSessionData | null
    ): Promise<AuthResponse<T>> => {
      const activeClient = getReadyClient();
      if (!activeClient) {
        return failNotReady<T>();
      }

      const startGeneration = authGenerationRef.current;
      const ticket = operationTracker.begin(method, startGeneration);
      let disposal: 'drop_stale' | 'handled_by_wrapper' | null = null;

      try {
        const res = await raceWithBoundaryDisposal(
          operation(activeClient, ticket.operationId),
          () => failure<T>(createOperationCancelledError())
        );

        if (!isAuthGenerationCurrent(startGeneration, activeClient)) {
          disposal = 'drop_stale';
          return failure(createOperationCancelledError());
        }

        if (res.error) {
          reportError(res.error);
          return res;
        }

        const hint = extractSessionHint ? extractSessionHint(res.data) : null;
        const hydrated = await raceWithBoundaryDisposal(
          hydrateUserAndSession(activeClient, {
            user: hint?.user ?? null,
            session: hint?.session ?? null,
          }),
          () => ({ user: null, session: null, error: createOperationCancelledError() })
        );

        if (!isAuthGenerationCurrent(startGeneration, activeClient)) {
          disposal = 'drop_stale';
          return failure(createOperationCancelledError());
        }

        if (hydrated.user) {
          disposal = 'handled_by_wrapper';
          commitLoginState(hydrated.user, hydrated.session);
          const hook = latestPropsRef.current.onSignIn;
          invokeSafeHook(
            hook
              ? () =>
                  hook({
                    user: hydrated.user!,
                    session: hydrated.session,
                    authFetch,
                    client: activeClient,
                    method,
                    isRedirectCallback,
                  })
              : undefined,
            reportError,
            {
              error: 'on_sign_in_hook_error',
              message: 'Error thrown in onSignIn callback',
            }
          );
        } else if (hydrated.error) {
          reportError(hydrated.error);
        }

        return res;
      } catch (err) {
        if (!isAuthGenerationCurrent(startGeneration, activeClient)) {
          disposal = 'drop_stale';
          return failure(createOperationCancelledError());
        }
        throw err;
      } finally {
        operationTracker.finish(ticket, disposal);
      }
    },
    [
      authFetch,
      commitLoginState,
      failNotReady,
      getReadyClient,
      isAuthGenerationCurrent,
      operationTracker,
      raceWithBoundaryDisposal,
      reportError,
    ]
  );

  const { signIn, passkey, emailCode, social } = useMemo(
    () =>
      createBoundAuthNamespaces({
        getReadyClient,
        getLastError: () => errorRef.current,
        captureGeneration: () => authGenerationRef.current,
        isGenerationCurrent: isAuthGenerationCurrent,
        executeGuardedLogin,
        failNotReady,
        reportError,
      }),
    [executeGuardedLogin, failNotReady, getReadyClient, isAuthGenerationCurrent, reportError]
  );

  const signOut = useCallback(
    async (options?: SignOutOptions): Promise<AuthResponse<null>> => {
      if (permanentlyUnmountedRef.current || !layoutActiveRef.current) {
        return failure(createOperationCancelledError());
      }
      const activeClient = getReadyClient();
      const signOutGen = advanceAuthGeneration();
      invalidateClientCallbacks(activeClient);
      commitAnonymousState();

      if (!activeClient) {
        return { data: null, error: null };
      }

      const res = await activeClient.signOut(options);
      if (res.error && isAuthGenerationCurrent(signOutGen, activeClient)) {
        reportError(res.error);
      }
      return res;
    },
    [
      advanceAuthGeneration,
      commitAnonymousState,
      getReadyClient,
      isAuthGenerationCurrent,
      reportError,
    ]
  );

  const handleCallback = useCallback(
    async (url?: string): Promise<AuthResponse<AuthSessionData | OAuthTokenSet>> => {
      const activeClient = getReadyClient();
      if (!activeClient) {
        return failNotReady();
      }
      const startGeneration = authGenerationRef.current;
      const targetUrl = url ?? (typeof window !== 'undefined' ? window.location.href : '');
      const cbMethod = resolveCallbackMethod(targetUrl, {
        issuer: trimmedIssuer.replace(/\/+$/, ''),
        clientId: trimmedClientId,
        tenantId,
        storagePrefix: normalizedStorage?.prefix,
      });
      const ticket = operationTracker.begin(cbMethod, startGeneration);
      let disposal: 'drop_stale' | 'handled_by_wrapper' | null = null;

      try {
        const outcome = await raceWithBoundaryDisposal(
          executeCallbackOnce({
            client: activeClient,
            url: targetUrl,
            issuer: trimmedIssuer,
            clientId: trimmedClientId,
            tenantId,
            storagePrefix: normalizedStorage?.prefix,
            cleanUrl: latestPropsRef.current.cleanCallbackParams,
            operationId: ticket.operationId,
          }),
          () => ({
            detected: true,
            method: null,
            callbackKey: '',
            sessionData: null,
            tokens: null,
            error: createOperationCancelledError(),
          })
        );

        if (!isAuthGenerationCurrent(startGeneration, activeClient)) {
          disposal = 'drop_stale';
          return failure(createOperationCancelledError());
        }

        if (!outcome.detected) {
          const missingErr = createCallbackNotDetectedError();
          reportError(missingErr);
          return failure(missingErr);
        }

        if (outcome.error) {
          reportError(outcome.error);
          return failure(outcome.error);
        }

        const hydrated = await raceWithBoundaryDisposal(
          hydrateUserAndSession(activeClient, {
            user: outcome.sessionData?.user ?? null,
            session: outcome.sessionData?.session ?? null,
          }),
          () => ({ user: null, session: null, error: createOperationCancelledError() })
        );

        if (!isAuthGenerationCurrent(startGeneration, activeClient)) {
          disposal = 'drop_stale';
          return failure(createOperationCancelledError());
        }

        if (hydrated.user) {
          disposal = 'handled_by_wrapper';
          commitLoginState(hydrated.user, hydrated.session);
          if (claimCallbackSignInNotification(activeClient, outcome.callbackKey)) {
            const method: AuthrimSignInMethod = outcome.method ?? cbMethod;
            const hook = latestPropsRef.current.onSignIn;
            invokeSafeHook(
              hook
                ? () =>
                    hook({
                      user: hydrated.user!,
                      session: hydrated.session,
                      authFetch,
                      client: activeClient,
                      method,
                      isRedirectCallback: true,
                    })
                : undefined,
              reportError,
              {
                error: 'on_sign_in_hook_error',
                message: 'Error thrown in onSignIn callback',
              }
            );
          }
        } else if (hydrated.error) {
          reportError(hydrated.error);
        }

        if (outcome.sessionData) {
          return { data: outcome.sessionData, error: null };
        }
        if (outcome.tokens) {
          return { data: outcome.tokens, error: null };
        }
        return {
          data: {
            session: sessionRef.current ?? undefined,
            user: userRef.current ?? undefined,
          },
          error: null,
        };
      } catch (err) {
        if (!isAuthGenerationCurrent(startGeneration, activeClient)) {
          disposal = 'drop_stale';
          return failure(createOperationCancelledError());
        }
        throw err;
      } finally {
        operationTracker.finish(ticket, disposal);
      }
    },
    [
      authFetch,
      commitLoginState,
      failNotReady,
      getReadyClient,
      isAuthGenerationCurrent,
      normalizedStorage?.prefix,
      operationTracker,
      raceWithBoundaryDisposal,
      reportError,
      tenantId,
      trimmedClientId,
      trimmedIssuer,
    ]
  );

  const refreshSession = useCallback(async (): Promise<AuthResponse<AuthSessionData | null>> => {
    if (permanentlyUnmountedRef.current || !layoutActiveRef.current) {
      return failure(createOperationCancelledError());
    }
    const activeClient = getReadyClient();
    if (!activeClient) {
      return { data: null, error: null };
    }
    const generation = authGenerationRef.current;
    const snapshotSeq = ++sessionSnapshotSeqRef.current;
    try {
      const res = await raceWithBoundaryDisposal(activeClient.session.refresh(), () =>
        failure<AuthSessionData | null>(createOperationCancelledError())
      );
      if (
        !isAuthGenerationCurrent(generation, activeClient) ||
        sessionSnapshotSeqRef.current !== snapshotSeq
      ) {
        return failure(createOperationCancelledError());
      }
      if (res.error) {
        reportError(res.error);
        return res;
      }
      const hydrated = await raceWithBoundaryDisposal(
        hydrateUserAndSession(activeClient, {
          user: res.data?.user ?? null,
          session: res.data?.session ?? null,
        }),
        () => ({ user: null, session: null, error: createOperationCancelledError() })
      );
      if (
        !isAuthGenerationCurrent(generation, activeClient) ||
        sessionSnapshotSeqRef.current !== snapshotSeq
      ) {
        return failure(createOperationCancelledError());
      }
      if (hydrated.user) {
        commitRefreshedState(hydrated.user, hydrated.session);
      } else {
        if (statusRef.current === 'authenticated' || userRef.current !== null) {
          advanceAuthGeneration();
        }
        invalidateClientCallbacks(activeClient);
        commitAnonymousState();
      }
      return res;
    } catch (refreshErr) {
      if (
        !isAuthGenerationCurrent(generation, activeClient) ||
        sessionSnapshotSeqRef.current !== snapshotSeq
      ) {
        return failure(createOperationCancelledError());
      }
      throw refreshErr;
    }
  }, [
    advanceAuthGeneration,
    commitAnonymousState,
    commitRefreshedState,
    getReadyClient,
    isAuthGenerationCurrent,
    raceWithBoundaryDisposal,
    reportError,
  ]);

  const clearError = useCallback(() => {
    if (permanentlyUnmountedRef.current || !layoutActiveRef.current) return;
    errorRef.current = null;
    setError(null);
  }, []);

  const contextValue = useMemo<AuthrimContextValue>(
    () => ({
      status,
      user,
      session,
      error,
      isLoading: status === 'loading',
      isAuthenticated: status === 'authenticated',
      isAnonymous: status === 'anonymous',
      isConfigured: hasValidConfig,
      isDegraded,
      signIn,
      signOut,
      passkey,
      emailCode,
      social,
      authFetch,
      handleCallback,
      refreshSession,
      clearError,
      client,
      authGeneration,
    }),
    [
      authFetch,
      authGeneration,
      clearError,
      client,
      emailCode,
      error,
      handleCallback,
      hasValidConfig,
      isDegraded,
      passkey,
      refreshSession,
      session,
      signIn,
      signOut,
      social,
      status,
      user,
    ]
  );

  return (
    <AuthrimContext.Provider value={contextValue}>
      <BoundaryLayoutLifecycle
        onMount={handleBoundaryLayoutMount}
        onUnmount={handleBoundaryLayoutUnmount}
      />
      {children}
    </AuthrimContext.Provider>
  );
}
