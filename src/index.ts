/**
 * @authrim/react
 *
 * Retrofit-friendly, headless-first React SDK for Authrim authentication.
 *
 * Pre-built optional UI components live in `@authrim/react/ui`.
 */

// Provider & Context
export { AuthrimProvider } from './provider.js';
export { AuthrimContext } from './context.js';

// Hooks (Headless)
export {
  useAuth,
  useOptionalAuth,
  useAuthrimClient,
  useUser,
  useSession,
  useAuthFetch,
  usePermission,
  usePermissions,
} from './hooks.js';

// Logical Components (Headless)
export {
  SignedIn,
  SignedOut,
  AuthLoading,
  AuthDegraded,
  Protect,
  AuthrimCallback,
  type SignedInProps,
  type SignedOutProps,
  type AuthLoadingProps,
  type AuthDegradedProps,
  type ProtectProps,
  type AuthrimCallbackProps,
} from './components.js';

// URL Callback Utilities
export {
  cleanAllCallbackParams,
  replaceCurrentUrlWithoutCallbackParams,
  inspectCallbackUrl,
  invalidateClientCallbacks,
} from './callback-manager.js';

// Error Codes & Profile Utilities
export { AUTHRIM_REACT_ERROR_CODES } from './errors.js';
export { resolveWebSdkProfile, type ResolvedWebSdkProfile } from '@authrim/web';

// React SDK Types
export type {
  AuthrimStatus,
  AuthrimSignInMethod,
  AuthrimStorageType,
  AuthrimStorageOptions,
  AuthrimReactFetch,
  AuthrimReactFetchOptions,
  AuthrimSignInEvent,
  AuthrimSessionRestoreEvent,
  AuthrimProviderProps,
  AuthrimContextValue,
  UsePermissionResult,
  UsePermissionsResult,
} from './types.js';

// Re-export commonly used types from @authrim/web
export type {
  Authrim,
  AuthrimConfig,
  AuthrimFetchOptions,
  AuthResponse,
  AuthError,
  AuthSessionData,
  User,
  Session,
  SocialProvider,
  SignInFunction,
  SignInOptions,
  SignInRedirectOptions,
  SignInPopupOptions,
  SocialLoginCallOptions,
  SocialLoginPopupCallOptions,
  SocialLoginRedirectCallOptions,
  OAuthTokenSet,
  OAuthBuildAuthorizationUrlOptions,
  OAuthPopupLoginOptions,
  PasskeyNamespace,
  EmailCodeNamespace,
  SocialNamespace,
  PasskeyLoginOptions,
  PasskeySignUpOptions,
  PasskeyRegisterOptions,
  PasskeyCredential,
  EmailCodeSendOptions,
  EmailCodeSendResult,
  EmailCodeVerifyOptions,
  SocialLoginOptions,
  SignOutOptions,
  PermissionInput,
  AuthorizationDecision,
  AuthorizationBatchResult,
  AuthorizationSnapshot,
  SecurityProfile,
  WebSdkProfile,
} from '@authrim/web';
