import type { Authrim, AuthError, AuthEventPayloads, Session, User } from '@authrim/web';
import { hydrateUserAndSession, invokeSafeHook } from './auth-state.js';
import { invalidateClientCallbacks } from './callback-manager.js';
import { normalizeUnknownError } from './errors.js';
import type { AuthrimReactFetch, AuthrimSignInEvent, AuthrimSignInMethod } from './types.js';

export interface ClientEventSubscriptionDeps {
  client: Authrim;
  captureAuthGeneration: () => number;
  isAuthGenerationCurrent: (generation: number, client: Authrim) => boolean;
  isClientCurrent: (client: Authrim) => boolean;
  advanceAuthGeneration: () => void;
  /**
   * Returns `'handled_by_wrapper'` when an `@authrim/react` login method is executing
   * in the current auth generation (and owns state commit + `startGeneration` validation),
   * `'drop_stale'` when a pre-logout or invalidated login operation emitted a late event
   * (including after its Promise ticket has already been disposed — R-01, S-04),
   * or `'accept_external'` when login came directly from an external `client.*` call.
   */
  classifyIncomingLoginEvent: (
    payload: AuthEventPayloads['auth:login'],
    client: Authrim
  ) => 'handled_by_wrapper' | 'drop_stale' | 'accept_external';
  getAuthFetch: () => AuthrimReactFetch;
  onLoginState: (user: User, session: Session | null) => void;
  onAnonymousState: () => void;
  onSessionChangedState: (user: User | null, session: Session | null) => void;
  reportError: (error: AuthError) => void;
  getOnSignIn: () => ((event: AuthrimSignInEvent) => void | Promise<void>) | undefined;
  getOnSignOut: () => (() => void | Promise<void>) | undefined;
}

/**
 * Subscribe to live `@authrim/web` lifecycle events for a specific client instance.
 *
 * Subscription lifecycle is bound strictly to the `Authrim` client instance (R-02),
 * while authentication state updates are guarded by `authGeneration` and operation
 * origin classification (R-01, S-01, S-04).
 */
export function subscribeToClientEvents(deps: ClientEventSubscriptionDeps): () => void {
  const { client } = deps;

  const unsubscribers = [
    client.on('auth:login', (payload) => {
      if (!deps.isClientCurrent(client)) return;

      const disposition = deps.classifyIncomingLoginEvent(payload, client);
      if (disposition !== 'accept_external') {
        return;
      }

      const generation = deps.captureAuthGeneration();
      const liveClientGenAtReceipt = client.getAuthGeneration?.();
      const hasVerifiedClientGen =
        payload.generation !== undefined &&
        liveClientGenAtReceipt !== undefined &&
        payload.generation === liveClientGenAtReceipt;

      void (async () => {
        try {
          // For external/custom clients without verified `generation` metadata (T-03),
          // never blindly trust `payload.user` from a potentially delayed pre-logout event;
          // verify against the client's live session first.
          if (!hasVerifiedClientGen) {
            const authCheck = await client.session.isAuthenticated();
            if (!deps.isAuthGenerationCurrent(generation, client)) {
              return;
            }
            if (authCheck.error || authCheck.data !== true) {
              return;
            }
          }

          const hydrated = await hydrateUserAndSession(
            client,
            hasVerifiedClientGen
              ? {
                  user: payload.user ?? null,
                  session: payload.session ?? null,
                }
              : undefined
          );
          if (!deps.isAuthGenerationCurrent(generation, client)) {
            return;
          }
          const liveClientGen = client.getAuthGeneration?.();
          if (
            payload.generation !== undefined &&
            liveClientGen !== undefined &&
            payload.generation !== liveClientGen
          ) {
            return;
          }
          if (hydrated.user) {
            deps.onLoginState(hydrated.user, hydrated.session);
            const onSignIn = deps.getOnSignIn();
            const method: AuthrimSignInMethod = payload.method;
            invokeSafeHook(
              onSignIn
                ? () =>
                    onSignIn({
                      user: hydrated.user!,
                      session: hydrated.session,
                      authFetch: deps.getAuthFetch(),
                      client,
                      method,
                      isRedirectCallback: false,
                    })
                : undefined,
              deps.reportError,
              {
                error: 'on_sign_in_hook_error',
                message: 'Error thrown in onSignIn callback',
              }
            );
          } else if (hydrated.error) {
            deps.reportError(hydrated.error);
          }
        } catch (err) {
          if (deps.isAuthGenerationCurrent(generation, client)) {
            deps.reportError(
              normalizeUnknownError(err, {
                error: 'login_event_hydration_failed',
                message: 'Failed to hydrate session after login event.',
              })
            );
          }
        }
      })();
    }),

    client.on('session:changed', (payload) => {
      if (!deps.isClientCurrent(client)) return;
      deps.onSessionChangedState(payload.user, payload.session);
    }),

    client.on('auth:logout', () => {
      if (!deps.isClientCurrent(client)) return;
      deps.advanceAuthGeneration();
      invalidateClientCallbacks(client);
      deps.onAnonymousState();
      invokeSafeHook(deps.getOnSignOut(), deps.reportError, {
        error: 'on_sign_out_hook_error',
        message: 'Error thrown in onSignOut callback',
      });
    }),

    client.on('session:expired', () => {
      if (!deps.isClientCurrent(client)) return;
      deps.advanceAuthGeneration();
      invalidateClientCallbacks(client);
      deps.onAnonymousState();
      invokeSafeHook(deps.getOnSignOut(), deps.reportError, {
        error: 'on_sign_out_hook_error',
        message: 'Error thrown in onSignOut callback',
      });
    }),

    client.on('auth:error', (payload) => {
      if (!deps.isClientCurrent(client)) return;
      deps.reportError(payload.error);
    }),
  ];

  return () => {
    for (const unsub of unsubscribers) {
      unsub();
    }
  };
}
