import type { Authrim, AuthError, Session, User } from '@authrim/web';
import { normalizeUnknownError } from './errors.js';

export interface HydratedAuthSnapshot {
  user: User | null;
  session: Session | null;
  error: AuthError | null;
}

/**
 * Hydrate user & session from the underlying `@authrim/web` client.
 *
 * When `hint.user` is supplied (e.g. from a Direct Auth response that already
 * includes the verified user), avoids an extra network round-trip.
 */
export async function hydrateUserAndSession(
  activeClient: Authrim,
  hint?: { user?: User | null; session?: Session | null }
): Promise<HydratedAuthSnapshot> {
  if (hint?.user) {
    return {
      user: hint.user,
      session: hint.session ?? null,
      error: null,
    };
  }

  const sessionRes = await activeClient.session.get();
  if (sessionRes.error) {
    return {
      user: null,
      session: null,
      error: sessionRes.error,
    };
  }

  if (sessionRes.data?.user) {
    return {
      user: sessionRes.data.user,
      session: sessionRes.data.session ?? hint?.session ?? null,
      error: null,
    };
  }

  const userRes = await activeClient.session.getUser();
  if (userRes.error) {
    return {
      user: null,
      session: sessionRes.data?.session ?? hint?.session ?? null,
      error: userRes.error,
    };
  }

  return {
    user: userRes.data ?? null,
    session: sessionRes.data?.session ?? hint?.session ?? null,
    error: null,
  };
}

/**
 * Invoke an application lifecycle callback (`onSignIn`, `onSessionRestore`, `onSignOut`)
 * inside a Promise turn so BOTH synchronous `throw` and async rejections are caught
 * and reported via `reportError` without interrupting SDK initialization.
 */
export function invokeSafeHook(
  fn: (() => void | Promise<void>) | undefined,
  reportError: (error: AuthError) => void,
  fallbackMeta: { error: string; message: string }
): void {
  if (!fn) return;
  void Promise.resolve()
    .then(() => fn())
    .catch((hookErr) => {
      reportError(normalizeUnknownError(hookErr, fallbackMeta));
    });
}
