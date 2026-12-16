import type { AuthError } from '@authrim/web';

export const AUTHRIM_REACT_ERROR_CODES = {
  NOT_CONFIGURED: 'AR_REACT_001',
  INIT_FAILED: 'AR_REACT_002',
  CALLBACK_FAILED: 'AR_REACT_003',
  CLIENT_NOT_READY: 'AR_REACT_004',
  OPERATION_CANCELLED: 'AR_REACT_005',
  CALLBACK_NOT_DETECTED: 'AR_REACT_006',
} as const;

export function createNotConfiguredError(detail?: string): AuthError {
  return {
    code: AUTHRIM_REACT_ERROR_CODES.NOT_CONFIGURED,
    error: 'configuration_missing',
    message:
      detail ??
      'Authrim is not configured (missing issuer or clientId). Running in anonymous local mode.',
    retryable: false,
    severity: 'warn',
  };
}

export function createClientNotReadyError(existingError?: AuthError | null): AuthError {
  if (existingError && existingError.code === AUTHRIM_REACT_ERROR_CODES.NOT_CONFIGURED) {
    return existingError;
  }
  return {
    code: AUTHRIM_REACT_ERROR_CODES.CLIENT_NOT_READY,
    error: 'client_not_ready',
    message: 'Authrim client is initializing or currently unavailable.',
    retryable: true,
    severity: 'warn',
  };
}

export function createOperationCancelledError(): AuthError {
  return {
    code: AUTHRIM_REACT_ERROR_CODES.OPERATION_CANCELLED,
    error: 'invalid_state',
    message: 'Authentication operation was invalidated by sign-out or configuration change.',
    retryable: true,
    severity: 'info',
  };
}

export function createCallbackNotDetectedError(): AuthError {
  return {
    code: AUTHRIM_REACT_ERROR_CODES.CALLBACK_NOT_DETECTED,
    error: 'invalid_callback',
    message: 'No authentication callback parameters were found in the URL.',
    retryable: false,
    severity: 'warn',
  };
}

export function normalizeUnknownError(
  err: unknown,
  fallback: {
    code?: string;
    error?: string;
    message?: string;
    severity?: AuthError['severity'];
    retryable?: boolean;
  } = {}
): AuthError {
  if (isAuthErrorLike(err)) {
    return err;
  }

  const errorCodeFromCause =
    typeof err === 'object' &&
    err !== null &&
    'code' in err &&
    typeof (err as { code?: unknown }).code === 'string'
      ? (err as { code: string }).code
      : undefined;

  const message =
    err instanceof Error
      ? err.message
      : typeof err === 'string'
        ? err
        : (fallback.message ?? 'Unexpected authentication error');

  return {
    code: fallback.code ?? AUTHRIM_REACT_ERROR_CODES.INIT_FAILED,
    error: errorCodeFromCause ?? fallback.error ?? 'authrim_error',
    message,
    retryable: fallback.retryable ?? true,
    severity: fallback.severity ?? 'error',
    cause: err,
  };
}

export function isAuthErrorLike(value: unknown): value is AuthError {
  if (typeof value !== 'object' || value === null) return false;
  const candidate = value as Record<string, unknown>;
  return (
    typeof candidate.code === 'string' &&
    typeof candidate.error === 'string' &&
    typeof candidate.message === 'string' &&
    typeof candidate.retryable === 'boolean' &&
    typeof candidate.severity === 'string'
  );
}

export function isNoTokensError(err: unknown): boolean {
  if (typeof err !== 'object' || err === null) return false;
  const code = (err as { code?: unknown }).code;
  const error = (err as { error?: unknown }).error;
  return code === 'no_tokens' || error === 'no_tokens';
}
