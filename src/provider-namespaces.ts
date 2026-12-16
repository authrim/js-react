import {
  failure,
  type Authrim,
  type AuthError,
  type AuthResponse,
  type AuthSessionData,
  type EmailCodeNamespace,
  type PasskeyNamespace,
  type SignInFunction,
  type SignInOptions,
  type SocialLoginCallOptions,
  type SocialNamespace,
  type SocialProvider,
} from '@authrim/web';
import { createClientNotReadyError, createOperationCancelledError } from './errors.js';
import type { AuthrimSignInMethod } from './types.js';

export type ExecuteGuardedLoginFn = <T>(
  method: AuthrimSignInMethod,
  isRedirectCallback: boolean,
  operation: (activeClient: Authrim, operationId: string) => Promise<AuthResponse<T>>,
  extractSessionHint?: (data: T) => AuthSessionData | null
) => Promise<AuthResponse<T>>;

export interface NamespaceBuilderDeps {
  getReadyClient: () => Authrim | null;
  getLastError: () => AuthError | null;
  captureGeneration: () => number;
  isGenerationCurrent: (generation: number, client: Authrim) => boolean;
  executeGuardedLogin: ExecuteGuardedLoginFn;
  failNotReady: <T>() => AuthResponse<T>;
  reportError: (error: AuthError) => void;
}

function withOpIdIfSupported<T extends object>(
  client: Authrim,
  options: T | undefined,
  operationId: string
): (T & { operationId?: string }) | undefined {
  if (typeof client.getAuthGeneration !== 'function') {
    return options;
  }
  return { ...(options ?? ({} as T)), operationId };
}

export function createBoundAuthNamespaces(deps: NamespaceBuilderDeps): {
  signIn: SignInFunction;
  passkey: PasskeyNamespace;
  emailCode: EmailCodeNamespace;
  social: SocialNamespace;
} {
  const signIn = (async (options?: SignInOptions) => {
    if (options?.mode === 'popup') {
      return deps.executeGuardedLogin('oauth', false, (c, opId) =>
        c.signIn(withOpIdIfSupported(c, options, opId) ?? options)
      );
    }
    const activeClient = deps.getReadyClient();
    if (!activeClient) return deps.failNotReady<null>();
    const startGen = deps.captureGeneration();
    const res = await activeClient.signIn(options);
    if (!deps.isGenerationCurrent(startGen, activeClient)) {
      return failure(createOperationCancelledError());
    }
    if (res.error) deps.reportError(res.error);
    return res;
  }) as SignInFunction;

  const passkey: PasskeyNamespace = {
    login(options) {
      return deps.executeGuardedLogin(
        'passkey',
        false,
        (c, opId) => c.passkey.login(withOpIdIfSupported(c, options, opId)),
        (data) => data
      );
    },
    signUp(options) {
      return deps.executeGuardedLogin(
        'passkey',
        false,
        (c, opId) => c.passkey.signUp(withOpIdIfSupported(c, options, opId) ?? options),
        (data) => data
      );
    },
    async register(options) {
      const activeClient = deps.getReadyClient();
      if (!activeClient) return deps.failNotReady();
      const generation = deps.captureGeneration();
      const res = await activeClient.passkey.register(options);
      if (!deps.isGenerationCurrent(generation, activeClient)) {
        return failure(createOperationCancelledError());
      }
      if (res.error) deps.reportError(res.error);
      return res;
    },
    isSupported() {
      return deps.getReadyClient()?.passkey.isSupported() ?? false;
    },
    async isConditionalUIAvailable() {
      return (await deps.getReadyClient()?.passkey.isConditionalUIAvailable()) ?? false;
    },
    cancelConditionalUI() {
      deps.getReadyClient()?.passkey.cancelConditionalUI();
    },
  };

  const emailCode: EmailCodeNamespace = {
    async send(email, options) {
      const activeClient = deps.getReadyClient();
      if (!activeClient) return deps.failNotReady();
      const generation = deps.captureGeneration();
      const res = await activeClient.emailCode.send(email, options);
      if (!deps.isGenerationCurrent(generation, activeClient)) {
        return failure(createOperationCancelledError());
      }
      if (res.error) deps.reportError(res.error);
      return res;
    },
    verify(email, code, options) {
      return deps.executeGuardedLogin(
        'emailCode',
        false,
        (c, opId) => c.emailCode.verify(email, code, withOpIdIfSupported(c, options, opId)),
        (data) => data
      );
    },
    getPendingVerification(email) {
      return deps.getReadyClient()?.emailCode.getPendingVerification(email) ?? null;
    },
    hasPendingVerification(email) {
      return deps.getReadyClient()?.emailCode.hasPendingVerification(email) ?? false;
    },
    getRemainingTime(email) {
      return deps.getReadyClient()?.emailCode.getRemainingTime(email) ?? 0;
    },
    async clearPendingVerification(email) {
      await deps.getReadyClient()?.emailCode.clearPendingVerification(email);
    },
  };

  const social: SocialNamespace = {
    login: (async (provider: SocialProvider, options?: SocialLoginCallOptions) => {
      if (options?.mode === 'redirect') {
        const activeClient = deps.getReadyClient();
        if (!activeClient) return deps.failNotReady<null>();
        const startGen = deps.captureGeneration();
        const res = await activeClient.social.login(provider, options);
        if (!deps.isGenerationCurrent(startGen, activeClient)) {
          return failure(createOperationCancelledError());
        }
        if (res.error) deps.reportError(res.error);
        return res;
      }
      return deps.executeGuardedLogin(
        'social',
        false,
        (c, opId) => c.social.login(provider, withOpIdIfSupported(c, options, opId)),
        (data) => data
      );
    }) as SocialNamespace['login'],
    loginWithPopup(provider, options) {
      return deps.executeGuardedLogin(
        'social',
        false,
        (c, opId) => c.social.loginWithPopup(provider, withOpIdIfSupported(c, options, opId)),
        (data) => data
      );
    },
    async loginWithRedirect(provider, options) {
      const activeClient = deps.getReadyClient();
      if (!activeClient) {
        const err = createClientNotReadyError(deps.getLastError());
        deps.reportError(err);
        return;
      }
      await activeClient.social.loginWithRedirect(provider, options);
    },
    handleCallback(url?: string) {
      return deps.executeGuardedLogin(
        'social',
        true,
        (c, opId) =>
          typeof c.getAuthGeneration === 'function'
            ? c.social.handleCallback(url, { operationId: opId })
            : c.social.handleCallback(url),
        (data) => data
      );
    },
    hasCallbackParams() {
      return deps.getReadyClient()?.social.hasCallbackParams() ?? false;
    },
    getSupportedProviders() {
      return deps.getReadyClient()?.social.getSupportedProviders() ?? [];
    },
  };

  return { signIn, passkey, emailCode, social };
}
