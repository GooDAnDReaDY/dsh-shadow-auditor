import { noteSuppressed } from '../best-effort.js';
/**
 * @file store.js
 * Storage adapter and registry for reversible placeholder tables (#132, #133, #134).
 * Integrates with DSH storageDomain service when available and degrades smoothly
 * to in-memory storage when absent, with race-condition-safe unloading.
 */

import { Stripper } from './engine.js';

export const SHADOW_AUDITOR_DOMAIN_SPEC = {
  name: 'dsh_shadow_auditor',
  version: 1,
  tables: {
    sessions: {
      valueSchema: {
        parse: (raw) => (typeof raw === 'object' && raw !== null ? raw : {})
      }
    }
  }
};

export class InMemoryStorageAdapter {
  constructor() {
    this.sessions = new Map();
  }

  async getSessionMap(sessionId) {
    return this.sessions.get(String(sessionId)) || {};
  }

  async saveSessionMap(sessionId, map) {
    this.sessions.set(String(sessionId), { ...(map || {}) });
  }

  async deleteSessionMap(sessionId) {
    this.sessions.delete(String(sessionId));
  }

  async close() {
    this.sessions.clear();
  }
}

export class DomainStorageAdapter {
  /**
   * @param {Promise<any>} domainPromise
   * @param {object} [logger]
   */
  constructor(domainPromise, logger = console) {
    this.domainPromise = domainPromise;
    this.logger = logger;
    this.closed = false;
    this.domain = null;

    // Attach catch to prevent unhandled rejections on startup failure (#134)
    this.domainPromise
      .then((domain) => {
        if (this.closed) {
          try { domain?.close?.(); } catch (err) { noteSuppressed('lib/mask/store.js', err); }
        } else {
          this.domain = domain;
        }
      })
      .catch((err) => {
        if (!this.closed) {
          this.logger.debug?.('[shadow-auditor] Storage domain initialization failed: ' + (err?.message || err));
        }
      });
  }

  async getSessionMap(sessionId) {
    if (this.closed) return {};
    try {
      const domain = this.domain || await this.domainPromise;
      if (!domain) return {};
      const key = `session_${sessionId}`;
      if (typeof domain.table === 'function') {
        const table = domain.table('sessions');
        if (table && typeof table.get === 'function') {
          const val = await table.get(key);
          return typeof val === 'object' && val !== null ? val : {};
        }
      }
      if (typeof domain.get === 'function') {
        const val = await domain.get(key);
        return typeof val === 'object' && val !== null ? val : {};
      }
      return {};
    } catch (_) {
      return {};
    }
  }

  async saveSessionMap(sessionId, map) {
    if (this.closed) return;
    try {
      const domain = this.domain || await this.domainPromise;
      if (!domain) return;
      const key = `session_${sessionId}`;
      if (typeof domain.table === 'function') {
        const table = domain.table('sessions');
        if (table) {
          if (typeof table.put === 'function') {
            await table.put(key, map);
            return;
          }
          if (typeof table.set === 'function') {
            await table.set(key, map);
            return;
          }
        }
      }
      if (typeof domain.set === 'function') {
        await domain.set(key, map);
      } else if (typeof domain.put === 'function') {
        await domain.put(key, map);
      }
    } catch (err) { noteSuppressed('lib/mask/store.js', err); }
  }

  async deleteSessionMap(sessionId) {
    if (this.closed) return;
    try {
      const domain = this.domain || await this.domainPromise;
      if (!domain) return;
      const key = `session_${sessionId}`;
      if (typeof domain.table === 'function') {
        const table = domain.table('sessions');
        if (table && typeof table.delete === 'function') {
          await table.delete(key);
          return;
        }
      }
      if (typeof domain.delete === 'function') {
        await domain.delete(key);
      }
    } catch (err) { noteSuppressed('lib/mask/store.js', err); }
  }

  async close() {
    this.closed = true;
    try {
      const domain = this.domain || await this.domainPromise;
      if (domain && typeof domain.close === 'function') {
        domain.close();
      }
    } catch (err) { noteSuppressed('lib/mask/store.js', err); }
    this.domain = null;
  }
}

/**
 * Creates storage adapter with automatic graceful fallback to memory (#132, #133, #134, #233).
 * @param {object} ctx Cordis context
 * @param {object} [logger]
 * @returns {InMemoryStorageAdapter | DomainStorageAdapter}
 */
export function createStorageAdapter(ctx, logger = console) {
  try {
    const sd = ctx?.storageDomain || (typeof ctx?.get === 'function' ? ctx.get('storageDomain') : null);
    if (sd && typeof sd.open === 'function') {
      let domainPromise;
      try {
        domainPromise = Promise.resolve(sd.open(SHADOW_AUDITOR_DOMAIN_SPEC));
      } catch {
        domainPromise = Promise.resolve(sd.open('dsh_shadow_auditor'));
      }
      return new DomainStorageAdapter(domainPromise, logger);
    }
  } catch (err) {
    logger.debug?.('[shadow-auditor] Failed to access storageDomain, falling back to memory: ' + (err?.message || err));
  }

  logger.debug?.('[shadow-auditor] storageDomain service not available, running in-memory session mode.');
  return new InMemoryStorageAdapter();
}

/**
 * StripperRegistry manages session-scoped Stripper instances.
 */
export class StripperRegistry {
  /**
   * @param {object} [options]
   * @param {object} [options.storageAdapter]
   * @param {Function} [options.detector]
   * @param {number} [options.maxSessions]
   * @param {number} [options.maxRestoreEntriesPerSession]
   */
  constructor(options = {}) {
    this.storageAdapter = options.storageAdapter || new InMemoryStorageAdapter();
    this.detector = typeof options.detector === 'function' ? options.detector : null;
    const maxSess = Number(options.maxSessions);
    this.maxSessions = (Number.isFinite(maxSess) && maxSess > 0) ? maxSess : 100;
    const maxEntries = Number(options.maxRestoreEntriesPerSession);
    this.maxRestoreEntriesPerSession = (Number.isFinite(maxEntries) && maxEntries > 0) ? maxEntries : 500;
    this.logger = options.logger || null;
    this.strippers = new Map();
    // sessionId -> promise of the first restore from persistent storage (#243)
    this.hydrations = new Map();
  }

  setDetector(detector) {
    this.detector = typeof detector === 'function' ? detector : null;
    for (const stripper of this.strippers.values()) {
      if (this.detector) stripper.detector = this.detector;
    }
  }

  /**
   * Dynamically upgrades or sets the storage adapter (#233).
   * Updates all active strippers and synchronizes session mappings.
   * @param {object} adapter
   */
  setStorageAdapter(adapter) {
    if (!adapter) return;
    this.storageAdapter = adapter;
    for (const [sid, stripper] of this.strippers.entries()) {
      stripper.storageAdapter = adapter;
      const currentMap = typeof stripper.exportTable === 'function' ? stripper.exportTable() : null;
      if (currentMap && Object.keys(currentMap).length > 0) {
        if (typeof adapter.saveSessionMap === 'function') {
          adapter.saveSessionMap(sid, currentMap).catch((err) => {
            this.logger?.warn?.('[shadow-auditor] Session mask map migration failed:', sid, err?.message || err);
          });
        }
      } else if (typeof adapter.getSessionMap === 'function') {
        adapter.getSessionMap(sid).then((table) => {
          if (table && Object.keys(table).length > 0) {
            stripper.loadMapping(table);
          }
        }).catch((err) => {
          this.logger?.warn?.('[shadow-auditor] Session mask map read failed:', sid, err?.message || err);
        });
      }
    }
  }

  /**
   * Starts (or reuses) the restore of a session map and records its outcome.
   * Never rejects: callers get { ok, error } and the failure is logged once.
   * @param {string} sessionId
   * @param {object} stripper
   * @returns {Promise<{ok: boolean, error?: string}>}
   */
  startHydration(sessionId, stripper) {
    const sid = String(sessionId || 'default');
    if (this.hydrations.has(sid)) return this.hydrations.get(sid);
    const adapter = this.storageAdapter;
    if (!adapter || typeof adapter.getSessionMap !== 'function') {
      return Promise.resolve({ ok: true, skipped: true });
    }
    stripper.hydrated = false;
    const pending = adapter.getSessionMap(sid)
      .then((table) => {
        if (table && Object.keys(table).length > 0) {
          stripper.loadMapping(table);
        }
        stripper.hydrated = true;
        stripper.hydrationError = null;
        return { ok: true };
      })
      .catch((err) => {
        const message = err?.message || String(err);
        stripper.hydrated = false;
        stripper.hydrationError = message;
        this.logger?.warn?.('[shadow-auditor] Session mask map restore failed:', sid, message);
        return { ok: false, error: message };
      });
    this.hydrations.set(sid, pending);
    return pending;
  }

  /**
   * Await the first restore for a session (#243). Safe for unknown sessions.
   * @param {string} sessionId
   * @returns {Promise<{ok: boolean, error?: string}>}
   */
  async ensureHydrated(sessionId) {
    const sid = String(sessionId || 'default');
    if (!this.strippers.has(sid)) return { ok: true, skipped: true };
    const pending = this.hydrations.get(sid);
    if (!pending) return { ok: true };
    return pending;
  }

  getStats() {
    return {
      activeSessions: this.strippers.size,
      maxSessions: this.maxSessions,
      maxRestoreEntriesPerSession: this.maxRestoreEntriesPerSession
    };
  }

  /**
   * Gets or initializes Stripper for a given session with LRU caching (#126, #127, #139).
   * @param {string} sessionId
   * @returns {Stripper}
   */
  getStripper(sessionId) {
    const sid = String(sessionId || 'default');
    if (this.strippers.has(sid)) {
      const existing = this.strippers.get(sid);
      // Move to most-recently-used position
      this.strippers.delete(sid);
      this.strippers.set(sid, existing);
      return existing;
    }

    // LRU eviction if cache exceeds maxSessions (#139)
    if (this.strippers.size >= this.maxSessions) {
      const lruSid = this.strippers.keys().next().value;
      if (lruSid !== undefined) {
        this.strippers.delete(lruSid);
      }
    }

    const stripper = new Stripper({
      sessionId: sid,
      storageAdapter: this.storageAdapter,
      detector: this.detector,
      maxRestoreEntriesPerSession: this.maxRestoreEntriesPerSession
    });
    this.strippers.set(sid, stripper);

    // Rehydrate from the persistent store. The promise is tracked so async guard
    // paths can await it before the first strip(); a placeholder created earlier
    // would collide with the stored map (#243).
    this.startHydration(sid, stripper);

    return stripper;
  }

  /**
   * Demasks text for a given session (#128, #136).
   * @param {string} sessionId
   * @param {string} text
   * @returns {string}
   */
  restore(sessionId, text) {
    const stripper = this.getStripper(sessionId);
    return stripper.restore(text);
  }

  /**
   * Reversibly strips text for a given session (#126, #135).
   * @param {string} sessionId
   * @param {string} text
   * @returns {{ text: string, strippedCount: number, placeholders: string[] }}
   */
  strip(sessionId, text) {
    const stripper = this.getStripper(sessionId);
    return stripper.strip(text);
  }

  /**
   * Closes storage adapter and clears cache.
   */
  async close() {
    this.strippers.clear();
    this.hydrations.clear();
    if (this.storageAdapter && typeof this.storageAdapter.close === 'function') {
      await this.storageAdapter.close();
    }
  }
}
