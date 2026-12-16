import { useState, type ButtonHTMLAttributes, type ReactNode } from 'react';
import type { AuthError, SignOutOptions } from '@authrim/web';
import { useAuth } from '../hooks.js';
import { getButtonStyles, type AuthrimButtonVariant } from './theme.js';

export interface SignOutButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  /** Options forwarded to `signOut()`. */
  signOutOptions?: SignOutOptions;
  /**
   * Automatically hide the button when the user is not authenticated.
   *
   * @default true
   */
  hideWhenSignedOut?: boolean;
  /**
   * Visual variant (ignored when `unstyled={true}`).
   *
   * @default 'outline'
   */
  variant?: AuthrimButtonVariant;
  /** Strip all built-in inline styles so `className` controls 100% of styling. */
  unstyled?: boolean;
  /** Optional content displayed while sign-out is in progress. */
  loadingContent?: ReactNode;
  /** Invoked after sign-out succeeds. */
  onSignedOut?: () => void;
  /** Invoked if sign-out returns an error. */
  onAuthError?: (error: AuthError) => void;
}

/**
 * Lightweight, theme-adaptive sign-out button.
 */
export function SignOutButton({
  signOutOptions,
  hideWhenSignedOut = true,
  variant = 'outline',
  unstyled = false,
  loadingContent,
  onSignedOut,
  onAuthError,
  children = 'Sign out',
  disabled,
  onClick,
  style,
  type = 'button',
  ...rest
}: SignOutButtonProps) {
  const { status, signOut } = useAuth();
  const [pending, setPending] = useState(false);

  if (hideWhenSignedOut && status !== 'authenticated') {
    return null;
  }

  const isDisabled = Boolean(disabled) || pending;

  const handleClick: ButtonHTMLAttributes<HTMLButtonElement>['onClick'] = async (event) => {
    onClick?.(event);
    if (event.defaultPrevented || isDisabled) {
      return;
    }

    setPending(true);
    try {
      const res = await signOut(signOutOptions);
      if (res.error) {
        onAuthError?.(res.error);
      } else {
        onSignedOut?.();
      }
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
