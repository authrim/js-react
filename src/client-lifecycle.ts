import {
  resolveWebSdkProfile,
  type Authrim,
  type AuthrimConfig,
  type ResolvedWebSdkProfile,
} from '@authrim/web';
import type { AuthrimProviderProps, AuthrimStorageOptions } from './types.js';

let nextExternalClientId = 1;
const externalClientIds = new WeakMap<Authrim, number>();

export function getExternalClientId(client: Authrim): number {
  let id = externalClientIds.get(client);
  if (!id) {
    id = nextExternalClientId++;
    externalClientIds.set(client, id);
  }
  return id;
}

export function stableSerializeConfig(value: unknown): string {
  if (value === undefined) return 'undefined';
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableSerializeConfig(item)).join(',')}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => a.localeCompare(b));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableSerializeConfig(v)}`).join(',')}}`;
}

export interface ResolvedBoundaryDescriptor {
  boundaryKey: string;
  trimmedIssuer: string;
  trimmedClientId: string;
  hasValidConfig: boolean;
  effectiveConfiguredProfile: ResolvedWebSdkProfile | undefined;
  normalizedStorage: AuthrimStorageOptions | undefined;
  resolvedAllowedOrigins: string[] | undefined;
}

export function resolveBoundaryDescriptor(
  props: Pick<
    AuthrimProviderProps,
    | 'issuer'
    | 'clientId'
    | 'client'
    | 'tenantId'
    | 'redirectUri'
    | 'scopes'
    | 'resource'
    | 'audience'
    | 'allowedOrigins'
    | 'allowSameOriginAuthFetch'
    | 'storage'
    | 'profile'
    | 'browserPublicClientMode'
    | 'browserRefreshTokenPolicy'
    | 'security'
    | 'serverSession'
    | 'csrf'
    | 'checkResource'
    | 'silentLoginRedirectUri'
    | 'diagnosticLogging'
  >
): ResolvedBoundaryDescriptor {
  const trimmedIssuer = props.issuer?.trim() ?? '';
  const trimmedClientId = props.clientId?.trim() ?? '';
  const hasValidConfig =
    Boolean(props.client) ||
    (trimmedIssuer.length > 0 && trimmedClientId.length > 0 && isValidHttpUrl(trimmedIssuer));

  const effectiveConfiguredProfile = resolveEffectiveProfile(
    {
      profile: props.profile,
      browserPublicClientMode: props.browserPublicClientMode,
    },
    props.client
  );
  const normalizedStorage = normalizeStorageConfig(props.storage, effectiveConfiguredProfile);
  const resolvedAllowedOrigins = resolveAllowedOrigins(
    props.allowedOrigins,
    props.allowSameOriginAuthFetch ?? true,
    effectiveConfiguredProfile
  );

  const configSignature = props.client
    ? `external:${getExternalClientId(props.client)}`
    : stableSerializeConfig({
        issuer: trimmedIssuer,
        clientId: trimmedClientId,
        tenantId: props.tenantId,
        redirectUri: props.redirectUri,
        scopes: props.scopes,
        resource: props.resource,
        audience: props.audience,
        allowedOrigins: resolvedAllowedOrigins,
        storage: normalizedStorage,
        profile: props.profile,
        browserPublicClientMode: props.browserPublicClientMode,
        browserRefreshTokenPolicy: props.browserRefreshTokenPolicy,
        security: props.security,
        serverSession: props.serverSession,
        csrf: props.csrf,
        checkResource: props.checkResource,
        silentLoginRedirectUri: props.silentLoginRedirectUri,
        diagnosticLogging: props.diagnosticLogging,
      });

  return {
    boundaryKey: `${hasValidConfig ? 'valid' : 'invalid'}:${configSignature}`,
    trimmedIssuer,
    trimmedClientId,
    hasValidConfig,
    effectiveConfiguredProfile,
    normalizedStorage,
    resolvedAllowedOrigins,
  };
}
/**
 * Resolve the effective session profile (`'token' | 'cookie'`) using `@authrim/web`'s
 * canonical `resolveWebSdkProfile` rules (including `browserPublicClientMode: 'cookie_fallback'`)
 * or the live `client.profile` property when an external `Authrim` instance is supplied (S-03).
 */
export function resolveEffectiveProfile(
  config: Pick<AuthrimProviderProps, 'profile' | 'browserPublicClientMode'>,
  client?: Authrim | null
): ResolvedWebSdkProfile | undefined {
  if (client?.profile === 'cookie' || client?.profile === 'token') {
    return client.profile;
  }
  if (config.profile === 'auto') {
    return undefined;
  }
  return resolveWebSdkProfile({
    profile: config.profile,
    browserPublicClientMode: config.browserPublicClientMode,
  });
}

export function normalizeStorageConfig(
  storage: AuthrimProviderProps['storage'],
  profile: AuthrimProviderProps['profile']
): AuthrimStorageOptions | undefined {
  if (profile === 'cookie') {
    return typeof storage === 'object' ? storage : undefined;
  }
  if (!storage) {
    return { storage: 'sessionStorage' };
  }
  if (typeof storage === 'string') {
    return { storage };
  }
  return {
    prefix: storage.prefix,
    storage: storage.storage ?? 'sessionStorage',
  };
}

export function isValidHttpUrl(candidate: string): boolean {
  try {
    const parsed = new URL(candidate);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function resolveDefaultRedirectUri(): string | undefined {
  if (typeof window === 'undefined' || !window.location) {
    return undefined;
  }
  try {
    return new URL(window.location.pathname, window.location.origin).toString();
  } catch {
    return window.location.href.split('?')[0]?.split('#')[0];
  }
}

export function resolveAllowedOrigins(
  explicitAllowedOrigins: string[] | undefined,
  allowSameOriginAuthFetch: boolean,
  profile: AuthrimProviderProps['profile']
): string[] | undefined {
  if (profile === 'cookie') {
    return explicitAllowedOrigins;
  }
  const set = new Set<string>(explicitAllowedOrigins ?? []);
  if (
    allowSameOriginAuthFetch &&
    typeof window !== 'undefined' &&
    window.location?.origin &&
    window.location.origin !== 'null'
  ) {
    set.add(window.location.origin);
  }
  return set.size > 0 ? Array.from(set) : undefined;
}

export interface NormalizedProviderConfigInput {
  issuer: string;
  clientId: string;
  tenantId?: string;
  redirectUri?: string;
  scopes?: string[];
  resource?: string | string[];
  audience?: string;
  allowedOrigins?: string[];
  storage?: AuthrimStorageOptions;
  profile?: AuthrimProviderProps['profile'];
  browserPublicClientMode?: AuthrimConfig['browserPublicClientMode'];
  browserRefreshTokenPolicy?: AuthrimConfig['browserRefreshTokenPolicy'];
  security?: AuthrimProviderProps['security'];
  serverSession?: AuthrimConfig['serverSession'];
  csrf?: AuthrimConfig['csrf'];
  checkResource?: string;
  silentLoginRedirectUri?: string;
  diagnosticLogging?: AuthrimProviderProps['diagnosticLogging'];
}

export function buildAuthrimClientConfig(input: NormalizedProviderConfigInput): AuthrimConfig {
  return {
    issuer: input.issuer,
    clientId: input.clientId,
    tenantId: input.tenantId,
    redirectUri: input.redirectUri ?? resolveDefaultRedirectUri(),
    scopes: input.scopes,
    resource: input.resource,
    audience: input.audience,
    allowedOrigins: input.allowedOrigins,
    storage: input.storage,
    profile: input.profile,
    browserPublicClientMode: input.browserPublicClientMode,
    browserRefreshTokenPolicy: input.browserRefreshTokenPolicy,
    security: input.security,
    serverSession: input.serverSession,
    csrf: input.csrf,
    checkResource: input.checkResource,
    silentLoginRedirectUri: input.silentLoginRedirectUri,
    diagnosticLogging: input.diagnosticLogging,
  };
}
