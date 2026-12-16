import { useState, type ButtonHTMLAttributes, type ReactNode } from 'react';
import type {
  AuthError,
  PasskeyLoginOptions,
  SignInOptions,
  SocialLoginCallOptions,
  SocialProvider,
} from '@authrim/web';
import { useAuth } from '../hooks.js';
import { getButtonStyles, type AuthrimButtonVariant } from './theme.js';

export type SignInButtonMethod = 'hosted' | 'passkey' | 'social';

export interface SignInButtonProps extends Omit<
  ButtonHTMLAttributes<HTMLButtonElement>,
  'onError'
> {
  /**
   * Authentication method triggered on click.
   *
   * - `'hosted'` (default): calls `signIn(options)` (redirect by default, or popup with `mode="popup"`)
   * - `'passkey'`: calls `passkey.login(options)`
   * - `'social'`: calls `social.login(provider, { mode, ...options })`
   *
   * @default 'hosted'
   */
  method?: SignInButtonMethod;
  /** Navigation mode for `'hosted'` or `'social'` login (`'redirect'` or `'popup'`). */
  mode?: 'redirect' | 'popup';
  /** Social provider ID when `method` is `'social'`. */
  provider?: SocialProvider;
  /** Additional options forwarded to `signIn`, `passkey.login`, or `social.login`. */
  authOptions?: SignInOptions | PasskeyLoginOptions | SocialLoginCallOptions;
  /**
   * Automatically hide the button while the user is already authenticated.
   *
   * @default true
   */
  hideWhenSignedIn?: boolean;
  /**
   * Hide instead of disabling when Authrim is unconfigured / degraded.
   *
   * @default false
   */
  hideWhenDegraded?: boolean;
  /**
   * Visual variant (ignored when `unstyled={true}`).
   *
   * @default 'outline'
   */
  variant?: AuthrimButtonVariant;
  /** Strip all built-in inline styles so `className` controls 100% of styling. */
  unstyled?: boolean;
  /** Optional content displayed while sign-in is in progress. */
  loadingContent?: ReactNode;
  /** Callback invoked if the sign-in call returns an error. */
  onAuthError?: (error: AuthError) => void;
}

/**
 * Lightweight, theme-adaptive sign-in button.
 */
export function SignInButton({
  method = 'hosted',
  mode,
  provider,
  authOptions,
  hideWhenSignedIn = true,
  hideWhenDegraded = false,
  variant = 'outline',
  unstyled = false,
  loadingContent,
  onAuthError,
  children = 'Sign in',
  disabled,
  onClick,
  style,
  type = 'button',
  ...rest
}: SignInButtonProps) {
  const { status, isDegraded, signIn, passkey, social } = useAuth();
  const [pending, setPending] = useState(false);

  if (hideWhenSignedIn && status === 'authenticated') {
    return null;
  }

  if (hideWhenDegraded && isDegraded) {
    return null;
  }

  const isDisabled = Boolean(disabled) || pending || status === 'loading' || isDegraded;

  const handleClick: ButtonHTMLAttributes<HTMLButtonElement>['onClick'] = async (event) => {
    onClick?.(event);
    if (event.defaultPrevented || isDisabled) {
      return;
    }

    setPending(true);
    try {
      if (method === 'passkey') {
        const res = await passkey.login(authOptions as PasskeyLoginOptions | undefined);
        if (res.error) onAuthError?.(res.error);
        return;
      }

      if (method === 'social') {
        if (!provider) {
          throw new Error('SignInButton requires a `provider` prop when method="social".');
        }
        const socialOpts = {
          ...(authOptions as SocialLoginCallOptions | undefined),
          ...(mode ? { mode } : {}),
        } as SocialLoginCallOptions;
        const res = await social.login(provider, socialOpts);
        if (res.error) onAuthError?.(res.error);
        return;
      }

      const hostedOpts = {
        ...(authOptions as SignInOptions | undefined),
        ...(mode ? { mode } : {}),
      } as SignInOptions;
      const res = await signIn(hostedOpts);
      if (res.error) onAuthError?.(res.error);
    } finally {
      setPending(false);
    }
  };

  const mergedStyle = unstyled
    ? style
    : {
        ...getButtonStyles(variant, isDisabled),
        ...style,
      };

  return (
    <button
      {...rest}
      type={type}
      disabled={isDisabled}
      aria-busy={pending || undefined}
      onClick={handleClick}
      style={mergedStyle}
    >
      {pending && loadingContent !== undefined ? loadingContent : children}
    </button>
  );
}
