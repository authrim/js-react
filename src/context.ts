import { createContext } from 'react';
import type { AuthrimContextValue } from './types.js';

export const AuthrimContext = createContext<AuthrimContextValue | null>(null);
AuthrimContext.displayName = 'AuthrimContext';
