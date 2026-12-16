import type { Authrim, AuthEventPayloads } from '@authrim/web';
import type { AuthrimSignInMethod } from './types.js';

export type LoginEventDisposition = 'handled_by_wrapper' | 'drop_stale' | 'accept_external';

export interface InFlightLoginTicket {
  readonly operationId: string;
  readonly startGeneration: number;
  readonly method: AuthrimSignInMethod;
  eventSeen: boolean;
}

interface DisposedLoginTombstone {
  readonly operationId: string;
  readonly method: AuthrimSignInMethod;
  readonly disposition: 'handled_by_wrapper' | 'drop_stale';
  /**
   * Optional expiry ONLY for short-lived `'handled_by_wrapper'` deduplication tombstones.
   * `'drop_stale'` tombstones have `expiresAt = null` (capacity-bounded FIFO instead of wall-clock TTL)
   * so advancing timers never allows a pre-logout event to revive state (T-03).
   */
  readonly expiresAt: number | null;
}

const MAX_DISPOSED_TOMBSTONES = 32;
const COMPLETED_WRAPPER_DEDUP_TTL_MS = 50;

let nextOperationCounter = 1;

/**
 * Per-boundary tracker correlating individual React-initiated login operations (`operationId`)
 * with incoming `auth:login` events from `@authrim/web` or custom external `Authrim` clients.
 *
 * - Correlates by exact `operationId` when supported by the client (`@authrim/web`).
 * - Never assigns an incoming event to an in-flight ticket of a different `method` (T-02).
 * - Uses capacity-bounded FIFO tombstones (not wall-clock TTL) for exact `operationId`
 *   invalidation (T-03), while never poisoning future external re-logins on legacy clients
 *   without `operationId` (V-03; verified via live `session.isAuthenticated()` instead).
 */
export class LoginOperationTracker {
  private readonly inFlightTickets = new Set<InFlightLoginTicket>();
  private readonly disposedTombstones: DisposedLoginTombstone[] = [];

  begin(method: AuthrimSignInMethod, startGeneration: number): InFlightLoginTicket {
    const ticket: InFlightLoginTicket = {
      operationId: `react_login_op_${nextOperationCounter++}`,
      startGeneration,
      method,
      eventSeen: false,
    };
    this.inFlightTickets.add(ticket);
    return ticket;
  }

  finish(
    ticket: InFlightLoginTicket,
    dispositionIfEventUnseen: 'drop_stale' | 'handled_by_wrapper' | null
  ): void {
    this.inFlightTickets.delete(ticket);
    if (ticket.eventSeen || !dispositionIfEventUnseen) {
      return;
    }

    this.pruneExpiredWrapperTombstones(Date.now());
    if (this.disposedTombstones.length >= MAX_DISPOSED_TOMBSTONES) {
      this.disposedTombstones.shift();
    }

    this.disposedTombstones.push({
      operationId: ticket.operationId,
      method: ticket.method,
      disposition: dispositionIfEventUnseen,
      expiresAt:
        dispositionIfEventUnseen === 'handled_by_wrapper'
          ? Date.now() + COMPLETED_WRAPPER_DEDUP_TTL_MS
          : null,
    });
  }

  clear(): void {
    this.inFlightTickets.clear();
    this.disposedTombstones.length = 0;
  }

  classifyIncomingEvent(
    payload: AuthEventPayloads['auth:login'],
    eventClient: Authrim,
    currentAuthGeneration: number
  ): LoginEventDisposition {
    const liveClientGen = eventClient.getAuthGeneration?.();
    if (
      payload.generation !== undefined &&
      liveClientGen !== undefined &&
      payload.generation !== liveClientGen
    ) {
      return 'drop_stale';
    }

    this.pruneExpiredWrapperTombstones(Date.now());

    // 1. Exact operationId correlation (standard @authrim/web clients)
    if (payload.operationId !== undefined) {
      for (const ticket of this.inFlightTickets) {
        if (ticket.operationId === payload.operationId) {
          ticket.eventSeen = true;
          return ticket.startGeneration === currentAuthGeneration
            ? 'handled_by_wrapper'
            : 'drop_stale';
        }
      }

      const tombstoneIdx = this.disposedTombstones.findIndex(
        (t) => t.operationId === payload.operationId
      );
      if (tombstoneIdx !== -1) {
        const [matched] = this.disposedTombstones.splice(tombstoneIdx, 1);
        return matched!.disposition;
      }

      // Event carries a distinct operationId not initiated by React -> genuine external login!
      return 'accept_external';
    }

    // 2. Fallback for external/mock clients without operationId:
    // Strictly match ONLY tickets of the exact same authentication method (T-02).
    for (const ticket of this.inFlightTickets) {
      if (!ticket.eventSeen && ticket.method === payload.method) {
        ticket.eventSeen = true;
        return ticket.startGeneration === currentAuthGeneration
          ? 'handled_by_wrapper'
          : 'drop_stale';
      }
    }

    // For clients without `operationId`, only match short-lived `'handled_by_wrapper'`
    // deduplication tombstones. Never drop by `method` alone via `'drop_stale'` tombstones,
    // which would consume a subsequent genuine external re-login after a cancelled attempt (V-03);
    // `event-subscriptions.ts` verifies live `session.isAuthenticated()` + `session.get()` instead.
    const tombstoneIdx = this.disposedTombstones.findIndex(
      (t) => t.method === payload.method && t.disposition === 'handled_by_wrapper'
    );
    if (tombstoneIdx !== -1) {
      const [matched] = this.disposedTombstones.splice(tombstoneIdx, 1);
      return matched!.disposition;
    }

    return 'accept_external';
  }

  private pruneExpiredWrapperTombstones(now: number): void {
    for (let i = this.disposedTombstones.length - 1; i >= 0; i--) {
      const exp = this.disposedTombstones[i]!.expiresAt;
      if (exp !== null && now > exp) {
        this.disposedTombstones.splice(i, 1);
      }
    }
  }
}
