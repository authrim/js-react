import { useEffect, useLayoutEffect } from 'react';

/**
 * SSR-safe `useLayoutEffect` that falls back to `useEffect` in non-DOM environments
 * (e.g. Next.js / React SSR) to avoid React hydration warnings.
 */
export const useIsomorphicLayoutEffect =
  typeof window !== 'undefined' ? useLayoutEffect : useEffect;
