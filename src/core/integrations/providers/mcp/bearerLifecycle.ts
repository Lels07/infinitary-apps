import { randomUUID } from "node:crypto";
import * as m from "@shared/i18n/messages.generated";
import { isValidMcpBearerToken } from "@shared/integrations";
import type { IntegrationKeys } from "../../secrets";
import { mcpBearerFetch } from "./bearerFetch";
import { type McpBearerEntry, McpBearerStore } from "./bearerStore";
import type { McpFetch } from "./guardedFetch";

export type McpBearerLifecycle = {
  readonly unreadable: boolean;
  of(id: string): McpBearerEntry | undefined;
  fetchFor(id: string): McpFetch | undefined;
  drainRetired(id: string): Promise<void>;
  clearOrphan(id: string): Promise<void>;
  stageAdd(
    id: string,
    name: string,
    address: string,
    bearerToken: string,
  ): Promise<{ commit(saveServer: () => void): void; cleanup(): Promise<void> }>;
  stageCandidate(candidateId: string, entry: McpBearerEntry): () => void;
  setSecret(
    id: string,
    slot: string,
    value: string | null,
    commit: (save: () => void) => void,
    hooks: {
      stop(id: string): Promise<void>;
      setUnavailable(id: string): void;
      reconnect(id: string): Promise<void>;
    },
  ): Promise<void>;
  remove(id: string): Promise<void>;
  sweepOrphans(): Promise<void>;
};

export function createMcpBearerLifecycle(options: {
  root: string;
  keys?: IntegrationKeys | undefined;
  hasServer(id: string): boolean;
  nameOf(id: string): string;
  isAdding(id: string): boolean;
  editing: Map<string, string>;
  guarded(id: string): McpFetch | undefined;
  connectError(message: string): Error;
}): McpBearerLifecycle {
  const store = new McpBearerStore(options.root);
  const launched = store.read();
  let bearers = launched ?? [];
  const pending = new Map<string, McpBearerEntry>();

  const save = (next: McpBearerEntry[]) => {
    store.write(next);
    bearers = next;
  };

  const of = (id: string): McpBearerEntry | undefined =>
    pending.get(id) ??
    (options.hasServer(id) ? bearers.find((entry) => entry.id === id) : undefined);

  const fetchFactory = options.keys
    ? mcpBearerFetch({
        keys: options.keys,
        target: (id) => {
          const entry = of(id);
          return entry?.key ? { id, origin: entry.origin, key: entry.key } : undefined;
        },
        guarded: options.guarded,
      })
    : undefined;

  const drainRetired = async (id: string) => {
    const entry = bearers.find((item) => item.id === id);
    if (!entry) return;
    const prepared = options.editing.has(id) ? undefined : entry.prepared;
    if (!prepared && !entry.retired?.length) return;
    if (!options.keys?.shown()) throw options.connectError(m.integrationsMcpBearerRemoveFailed());
    for (const ref of [...(prepared ? [prepared] : []), ...(entry.retired ?? [])]) {
      if (!(await options.keys.forgetHidden(ref)))
        throw options.connectError(m.integrationsMcpBearerRemoveFailed());
    }
    if (bearers.find((item) => item.id === id) === entry) {
      const { retired: _retired, prepared: _prepared, ...current } = entry;
      const remaining =
        !prepared && entry.prepared ? { ...current, prepared: entry.prepared } : current;
      save(bearers.map((item) => (item === entry ? remaining : item)));
    }
  };

  return {
    get unreadable() {
      return launched === undefined;
    },
    of,
    fetchFor: (id) => fetchFactory?.(id),
    drainRetired,

    async clearOrphan(id) {
      const orphan = bearers.find((entry) => entry.id === id);
      if (!orphan) return;
      await drainRetired(id);
      if (orphan.key && (!options.keys || !(await options.keys.forgetHidden(orphan.key))))
        throw options.connectError(m.integrationsMcpBearerRemoveFailed());
      save(bearers.filter((entry) => entry.id !== id));
    },

    async stageAdd(id, name, address, bearerToken) {
      const keys = options.keys;
      if (!keys?.shown() || launched === undefined)
        throw options.connectError(m.integrationsMcpBearerUnavailable());
      const label = `${name}: ${m.integrationsMcpBearerToken()}`;
      const bearerKey = await keys.reference(label);
      if (!bearerKey) throw options.connectError(m.integrationsMcpBearerUnavailable());
      const entry: McpBearerEntry = { id, origin: new URL(address).origin, key: bearerKey };
      save([...bearers, entry]);
      pending.set(id, entry);
      let kept = false;
      let committed = false;
      const value = Buffer.from(bearerToken, "utf8");
      try {
        if ((await keys.keepHidden({ ref: bearerKey, label, value })) !== bearerKey)
          throw options.connectError(m.integrationsMcpBearerUnavailable());
        kept = true;
      } catch (error) {
        pending.delete(id);
        save(bearers.filter((item) => item.id !== id));
        throw error;
      } finally {
        value.fill(0);
      }
      return {
        commit(saveServer) {
          const previous = bearers;
          save([...bearers.filter((item) => item.id !== id), entry]);
          try {
            saveServer();
            committed = true;
          } catch (error) {
            save(previous);
            throw error;
          }
        },
        async cleanup() {
          pending.delete(id);
          if (committed) return;
          const cleared = !kept || (await keys.forgetHidden(bearerKey).catch(() => false));
          if (cleared && !options.hasServer(id)) save(bearers.filter((item) => item.id !== id));
        },
      };
    },

    stageCandidate(candidateId, entry) {
      pending.set(candidateId, { ...entry, id: candidateId });
      return () => {
        pending.delete(candidateId);
      };
    },

    async setSecret(id, slot, value, commit, hooks) {
      await drainRetired(id);
      let before = of(id);
      if (!before || slot !== "bearer")
        throw options.connectError(m.integrationsMcpBearerUnavailable());
      if (options.editing.has(id)) throw options.connectError(m.integrationsMcpEditChanged());
      if (value !== null && !isValidMcpBearerToken(value))
        throw options.connectError(m.integrationsMcpBearerInvalid());
      const keys = options.keys;
      if (!keys?.shown() || launched === undefined)
        throw options.connectError(m.integrationsMcpBearerUnavailable());
      const edit = randomUUID();
      options.editing.set(id, edit);
      let newKey: string | undefined;
      try {
        if (value !== null) {
          const label = `${options.nameOf(id)}: ${m.integrationsMcpBearerToken()}`;
          newKey = await keys.reference(label);
          if (!newKey) throw options.connectError(m.integrationsMcpBearerUnavailable());
          if (of(id) !== before || options.editing.get(id) !== edit)
            throw options.connectError(m.integrationsMcpEditChanged());
          const staged: McpBearerEntry = { ...before, prepared: newKey };
          save(bearers.map((entry) => (entry === before ? staged : entry)));
          before = staged;
          const bytes = Buffer.from(value, "utf8");
          try {
            if ((await keys.keepHidden({ ref: newKey, label, value: bytes })) !== newKey)
              throw options.connectError(m.integrationsMcpBearerUnavailable());
          } finally {
            bytes.fill(0);
          }
        }
        if (of(id) !== before || options.editing.get(id) !== edit)
          throw options.connectError(m.integrationsMcpEditChanged());
        const next: McpBearerEntry = {
          id,
          origin: before.origin,
          ...(newKey ? { key: newKey } : {}),
          ...(before.key ? { retired: [before.key] } : {}),
        };
        commit(() => save(bearers.map((entry) => (entry.id === id ? next : entry))));
        newKey = undefined;
        await hooks.stop(id);
        if (value === null) hooks.setUnavailable(id);
        await drainRetired(id);
        if (value !== null) await hooks.reconnect(id);
      } finally {
        if (options.editing.get(id) === edit) options.editing.delete(id);
        if (newKey && (await keys.forgetHidden(newKey))) {
          const staged = bearers.find((entry) => entry.id === id && entry.prepared === newKey);
          if (staged) {
            const { prepared: _prepared, ...current } = staged;
            save(bearers.map((entry) => (entry === staged ? current : entry)));
          }
        }
      }
    },

    async remove(id) {
      const bearer = bearers.find((entry) => entry.id === id);
      if (!bearer) return;
      const refs = [
        ...(bearer.key ? [bearer.key] : []),
        ...(bearer.prepared ? [bearer.prepared] : []),
        ...(bearer.retired ?? []),
      ];
      let allForgotten = true;
      for (const ref of refs) {
        if (!options.keys || !(await options.keys.forgetHidden(ref).catch(() => false)))
          allForgotten = false;
      }
      // Leave the orphan entry only when Secrets could not forget it now; startup sweepOrphans or re-adding clears it once unlocked.
      if (allForgotten) save(bearers.filter((entry) => entry.id !== id));
    },

    async sweepOrphans() {
      const keys = options.keys;
      if (!keys?.shown() || !launched) return;
      for (const entry of [...bearers]) {
        if (options.editing.has(entry.id) || options.isAdding(entry.id)) continue;
        try {
          await drainRetired(entry.id);
        } catch {
          continue;
        }
        const current = bearers.find((item) => item.id === entry.id);
        if (!current || options.hasServer(entry.id) || options.isAdding(entry.id)) continue;
        if (current.key && !(await keys.forgetHidden(current.key))) continue;
        if (bearers.find((item) => item.id === entry.id) === current && !options.isAdding(entry.id))
          save(bearers.filter((item) => item !== current));
      }
    },
  };
}
