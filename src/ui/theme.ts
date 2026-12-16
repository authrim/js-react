import type { CSSProperties } from 'react';

export type AuthrimButtonVariant = 'outline' | 'solid' | 'ghost';

/**
 * CSS variable reference tokens supported by `@authrim/react/ui`.
 *
 * Host applications can theme every UI component without importing a stylesheet:
 * ```css
 * :root {
 *   --authrim-accent: #d4af37;
 *   --authrim-accent-fg: #0b132b;
 *   --authrim-fg: #f8fafc;
 *   --authrim-border: rgba(212, 175, 55, 0.35);
 *   --authrim-surface-bg: #111827;
 *   --authrim-surface-fg: #f8fafc;
 *   --authrim-radius: 8px;
 * }
 * ```
 */
export function getButtonStyles(
  variant: AuthrimButtonVariant = 'outline',
  disabled = false
): CSSProperties {
  const base: CSSProperties = {
    display: 'inline-flex',
    alignItems: 'center',
    justifyContent: 'center',
    gap: '0.5rem',
    fontFamily: 'var(--authrim-font-family, inherit)',
    fontSize: 'var(--authrim-font-size, 0.875rem)',
    fontWeight: 500,
    lineHeight: 1.25,
    padding: 'var(--authrim-btn-padding, 0.5rem 0.875rem)',
    borderRadius: 'var(--authrim-radius, 0.5rem)',
    cursor: disabled ? 'not-allowed' : 'pointer',
    opacity: disabled ? 0.55 : 1,
    transition: 'opacity 150ms ease, background-color 150ms ease, border-color 150ms ease',
    textDecoration: 'none',
    userSelect: 'none',
  };

  if (variant === 'solid') {
    return {
      ...base,
      backgroundColor: 'var(--authrim-accent, #111827)',
      color: 'var(--authrim-accent-fg, #ffffff)',
      border: '1px solid var(--authrim-accent, transparent)',
    };
  }

  if (variant === 'ghost') {
    return {
      ...base,
      backgroundColor: 'var(--authrim-ghost-bg, transparent)',
      color: 'var(--authrim-fg, inherit)',
      border: '1px solid transparent',
    };
  }

  // Default 'outline': inherits current text color so it blends into dark or light headers
  return {
    ...base,
    backgroundColor: 'var(--authrim-bg, transparent)',
    color: 'var(--authrim-fg, inherit)',
    border: '1px solid var(--authrim-border, rgba(128, 128, 128, 0.35))',
  };
}
