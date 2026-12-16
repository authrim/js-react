import { afterEach, beforeEach, vi } from 'vitest';
import { cleanup } from '@testing-library/react';
import { __resetCallbackManagerForTests } from '../src/callback-manager.js';

beforeEach(() => {
  __resetCallbackManagerForTests();
  sessionStorage.clear();
  localStorage.clear();
  window.history.replaceState(null, '', 'http://localhost:5173/');
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});
