import {
  useEffect,
  useId,
  useRef,
  useState,
  type CSSProperties,
  type HTMLAttributes,
  type ReactNode,
} from 'react';
import type { SignOutOptions, User } from '@authrim/web';
import { useAuth } from '../hooks.js';
import { SignInButton, type SignInButtonProps } from './SignInButton.js';

export interface UserMenuProps extends HTMLAttributes<HTMLDivElement> {
  /**
   * What to render when the user is signed out (`status === 'anonymous'`).
   *
   * - `'signInButton'`: automatically renders `<SignInButton />` for a 1-line header integration
   * - Custom `ReactNode`: renders your custom fallback
   * - `null` (default): renders nothing when signed out
   *
   * @default null
   */
  fallback?: 'signInButton' | ReactNode;
  /** Props forwarded to `<SignInButton />` when `fallback="signInButton"`. */
  signInButtonProps?: SignInButtonProps;
  /** Show user display name next to the avatar on the trigger button. */
  showName?: boolean;
  /** Menu popover alignment relative to trigger. @default 'right' */
  align?: 'left' | 'right';
  /** Custom avatar URL override (defaults to `user.picture`). */
  avatarUrl?: string;
  /** Label for the sign-out menu action. @default 'Sign out' */
  signOutLabel?: ReactNode;
  /** Options passed to `signOut()`. */
  signOutOptions?: SignOutOptions;
  /**
   * Optional custom items rendered inside the dropdown menu above the sign-out action.
   * Useful for retrofit actions like "Sync progress now".
   */
  menuItems?: ReactNode | ((context: { user: User; closeMenu: () => void }) => ReactNode);
  /** Strip built-in inline styles so `className` controls all styling. */
  unstyled?: boolean;
}

function readDisplayNameField(user: User): string | undefined {
  const candidate = (user as Record<string, unknown>).displayName;
  return typeof candidate === 'string' && candidate.length > 0 ? candidate : undefined;
}

function getUserInitials(user: User): string {
  const source = (user.name || readDisplayNameField(user) || user.email || user.id || '?').trim();
  const parts = source.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0]![0] ?? ''}${parts[1]![0] ?? ''}`.toUpperCase();
  }
  return source.slice(0, 2).toUpperCase();
}

function getDisplayLabel(user: User): string {
  return user.name || readDisplayNameField(user) || user.email || user.id;
}

/**
 * Accessible, CSS-variable-themed user profile menu dropdown.
 */
export function UserMenu({
  fallback = null,
  signInButtonProps,
  showName = false,
  align = 'right',
  avatarUrl,
  signOutLabel = 'Sign out',
  signOutOptions,
  menuItems,
  unstyled = false,
  style,
  ...rest
}: UserMenuProps) {
  const { status, user, signOut } = useAuth();
  const [open, setOpen] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const menuId = useId();

  useEffect(() => {
    if (!open) return;

    const handlePointerDown = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setOpen(false);
      }
    };

    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [open]);

  if (status === 'loading') {
    return null;
  }

  if (status !== 'authenticated' || !user) {
    if (fallback === 'signInButton') {
      return <SignInButton {...signInButtonProps} />;
    }
    return <>{fallback}</>;
  }

  const picture = avatarUrl ?? user.picture;
  const displayName = getDisplayLabel(user);
  const initials = getUserInitials(user);

  const containerStyle: CSSProperties | undefined = unstyled
    ? style
    : {
        position: 'relative',
        display: 'inline-block',
        fontFamily: 'var(--authrim-font-family, inherit)',
        ...style,
      };

  const triggerStyle: CSSProperties | undefined = unstyled
    ? undefined
    : {
        display: 'inline-flex',
        alignItems: 'center',
        gap: '0.5rem',
        padding: showName ? '0.25rem 0.625rem 0.25rem 0.25rem' : '0.2rem',
        borderRadius: 'var(--authrim-avatar-radius, 9999px)',
        border: '1px solid var(--authrim-border, rgba(128, 128, 128, 0.35))',
        backgroundColor: 'var(--authrim-bg, transparent)',
        color: 'var(--authrim-fg, inherit)',
        cursor: 'pointer',
        fontFamily: 'inherit',
        fontSize: '0.875rem',
      };

  const avatarStyle: CSSProperties | undefined = unstyled
    ? undefined
    : {
        width: '1.875rem',
        height: '1.875rem',
        borderRadius: '9999px',
        display: 'inline-flex',
        alignItems: 'center',
        justifyContent: 'center',
        fontSize: '0.75rem',
        fontWeight: 600,
        overflow: 'hidden',
        backgroundColor: 'var(--authrim-avatar-bg, rgba(128, 128, 128, 0.2))',
        color: 'var(--authrim-fg, inherit)',
      };

  const dropdownStyle: CSSProperties | undefined = unstyled
    ? undefined
    : {
        position: 'absolute',
        top: 'calc(100% + 0.5rem)',
        [align === 'left' ? 'left' : 'right']: 0,
        minWidth: '13.5rem',
        zIndex: 50,
        padding: '0.5rem',
        borderRadius: 'var(--authrim-radius, 0.625rem)',
        backgroundColor: 'var(--authrim-surface-bg, #141923)',
        color: 'var(--authrim-surface-fg, #f8fafc)',
        border: '1px solid var(--authrim-border, rgba(128, 128, 128, 0.28))',
        boxShadow: '0 10px 25px -5px rgba(0, 0, 0, 0.35)',
      };

  const menuActionStyle: CSSProperties | undefined = unstyled
    ? undefined
    : {
        width: '100%',
        textAlign: 'left',
        padding: '0.5rem 0.625rem',
        borderRadius: '0.375rem',
        border: 'none',
        backgroundColor: 'transparent',
        color: 'inherit',
        fontFamily: 'inherit',
        fontSize: '0.875rem',
        cursor: signingOut ? 'not-allowed' : 'pointer',
      };

  const handleSignOut = async () => {
    setSigningOut(true);
    try {
      await signOut(signOutOptions);
      setOpen(false);
    } finally {
      setSigningOut(false);
    }
  };

  return (
    <div {...rest} ref={containerRef} style={containerStyle}>
      <button
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        aria-label={displayName}
        onClick={() => setOpen((prev) => !prev)}
        style={triggerStyle}
      >
        <span style={avatarStyle}>
          {picture ? (
            <img
              src={picture}
              alt={displayName}
              style={{ width: '100%', height: '100%', objectFit: 'cover' }}
            />
          ) : (
            initials
          )}
        </span>
        {showName && <span>{displayName}</span>}
      </button>

      {open && (
        <div id={menuId} role="menu" style={dropdownStyle}>
          <div
            style={
              unstyled
                ? undefined
                : {
                    padding: '0.375rem 0.625rem 0.5rem',
                    borderBottom: '1px solid var(--authrim-border, rgba(128, 128, 128, 0.22))',
                    marginBottom: '0.375rem',
                  }
            }
          >
            <div style={unstyled ? undefined : { fontWeight: 600, fontSize: '0.875rem' }}>
              {displayName}
            </div>
            {user.email && user.email !== displayName && (
              <div
                style={
                  unstyled
                    ? undefined
                    : { fontSize: '0.75rem', opacity: 0.72, marginTop: '0.125rem' }
                }
              >
                {user.email}
              </div>
            )}
          </div>

          {typeof menuItems === 'function'
            ? menuItems({ user, closeMenu: () => setOpen(false) })
            : menuItems}

          <button
            type="button"
            role="menuitem"
            disabled={signingOut}
            onClick={handleSignOut}
            style={menuActionStyle}
          >
            {signOutLabel}
          </button>
        </div>
      )}
    </div>
  );
}
