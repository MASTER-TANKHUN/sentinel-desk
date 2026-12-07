import crypto from "node:crypto";
import type { Firestore } from "firebase-admin/firestore";

type DocData = Record<string, unknown>;

interface WhereFilter {
  field: string;
  op: "==" | "<" | "<=" | ">" | ">=" | "in";
  value: unknown;
}

function deepClone<T>(val: T): T {
  if (val === null || val === undefined || typeof val !== "object") {
    return val;
  }
  if (val instanceof Date) {
    return new Date(val.getTime()) as unknown as T;
  }
  if (Array.isArray(val)) {
    return val.map((item) => deepClone(item)) as unknown as T;
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
    if (v !== undefined) {
      out[k] = deepClone(v);
    }
  }
  return out as T;
}

function getNestedField(obj: DocData, fieldPath: string): unknown {
  const parts = fieldPath.split(".");
  let cur: unknown = obj;
  for (const part of parts) {
    if (cur === null || cur === undefined || typeof cur !== "object") {
      return undefined;
    }
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

function compareValues(a: unknown, b: unknown): number {
  const normA = a instanceof Date ? a.getTime() : a;
  const normB = b instanceof Date ? b.getTime() : b;
  if (normA === normB) return 0;
  if (normA === undefined || normA === null) return -1;
  if (normB === undefined || normB === null) return 1;
  return (normA as number | string) < (normB as number | string) ? -1 : 1;
}

function matchesFilter(doc: DocData, filter: WhereFilter): boolean {
  const actual = getNestedField(doc, filter.field);
  switch (filter.op) {
    case "==":
      return compareValues(actual, filter.value) === 0;
    case "<":
      return compareValues(actual, filter.value) < 0;
    case "<=":
      return compareValues(actual, filter.value) <= 0;
    case ">":
      return compareValues(actual, filter.value) > 0;
    case ">=":
      return compareValues(actual, filter.value) >= 0;
    case "in":
      return (
        Array.isArray(filter.value) &&
        filter.value.some((candidate) => compareValues(actual, candidate) === 0)
      );
  }
}

function makeFirestoreError(code: number, message: string): Error & { code: number } {
  const err = new Error(message) as Error & { code: number };
  err.code = code;
  return err;
}

export class FakeFirestore {
  readonly store = new Map<string, Map<string, DocData>>();
  private txChain: Promise<unknown> = Promise.resolve();

  private ensureCollection(name: string): Map<string, DocData> {
    let col = this.store.get(name);
    if (!col) {
      col = new Map<string, DocData>();
      this.store.set(name, col);
    }
    return col;
  }

  private makeDocSnap(collectionName: string, id: string, data: DocData | undefined) {
    return {
      id,
      exists: data !== undefined,
      ref: this.docRef(collectionName, id),
      data: () => (data === undefined ? undefined : deepClone(data)),
    };
  }

  private docRef(collectionName: string, id: string) {
    const self = this;
    return {
      id,
      path: `${collectionName}/${id}`,
      collectionName,
      async get() {
        const col = self.ensureCollection(collectionName);
        return self.makeDocSnap(collectionName, id, col.get(id));
      },
      async set(data: DocData, opts?: { merge?: boolean }) {
        const col = self.ensureCollection(collectionName);
        if (opts?.merge) {
          const prev = col.get(id) ?? {};
          col.set(id, { ...deepClone(prev), ...deepClone(data) });
        } else {
          col.set(id, deepClone(data));
        }
      },
      async create(data: DocData) {
        const col = self.ensureCollection(collectionName);
        if (col.has(id)) {
          throw makeFirestoreError(6, `Document already exists: ${collectionName}/${id}`);
        }
        col.set(id, deepClone(data));
      },
      async update(data: DocData) {
        const col = self.ensureCollection(collectionName);
        const prev = col.get(id);
        if (!prev) {
          throw makeFirestoreError(5, `No document to update: ${collectionName}/${id}`);
        }
        col.set(id, { ...deepClone(prev), ...deepClone(data) });
      },
      async delete() {
        self.ensureCollection(collectionName).delete(id);
      },
    };
  }

  private makeQuery(
    collectionName: string,
    filters: WhereFilter[] = [],
    orderSpec: Array<{ field: string; dir: "asc" | "desc" }> = [],
    limitCount?: number,
    afterCursorValues?: unknown[],
  ) {
    const self = this;
    return {
      collectionName,
      where(field: string, op: WhereFilter["op"], value: unknown) {
        return self.makeQuery(
          collectionName,
          [...filters, { field, op, value }],
          orderSpec,
          limitCount,
          afterCursorValues,
        );
      },
      orderBy(field: string, dir: "asc" | "desc" = "asc") {
        return self.makeQuery(
          collectionName,
          filters,
          [...orderSpec, { field, dir }],
          limitCount,
          afterCursorValues,
        );
      },
      limit(n: number) {
        return self.makeQuery(collectionName, filters, orderSpec, n, afterCursorValues);
      },
      startAfter(...values: unknown[]) {
        return self.makeQuery(collectionName, filters, orderSpec, limitCount, values);
      },
      async get() {
        const col = self.ensureCollection(collectionName);
        let items: Array<{ id: string; data: DocData }> = [];
        for (const [id, data] of col.entries()) {
          if (filters.every((f) => matchesFilter(data, f))) {
            items.push({ id, data });
          }
        }
        if (orderSpec.length > 0) {
          items.sort((a, b) => {
            for (const o of orderSpec) {
              const cmp = compareValues(
                getNestedField(a.data, o.field),
                getNestedField(b.data, o.field),
              );
              if (cmp !== 0) {
                return o.dir === "desc" ? -cmp : cmp;
              }
            }
            return 0;
          });
        }
        if (afterCursorValues && afterCursorValues.length > 0 && orderSpec.length > 0) {
          items = items.filter((item) => {
            for (let i = 0; i < Math.min(orderSpec.length, afterCursorValues.length); i++) {
              const o = orderSpec[i];
              if (!o) break;
              const cmp = compareValues(getNestedField(item.data, o.field), afterCursorValues[i]);
              if (cmp !== 0) {
                return o.dir === "desc" ? cmp < 0 : cmp > 0;
              }
            }
            return false;
          });
        }
        if (limitCount !== undefined) {
          items = items.slice(0, limitCount);
        }
        const docs = items.map((item) => self.makeDocSnap(collectionName, item.id, item.data));
        return {
          empty: docs.length === 0,
          size: docs.length,
          docs,
        };
      },
    };
  }

  collection(name: string) {
    const self = this;
    const baseQuery = this.makeQuery(name);
    return {
      ...baseQuery,
      doc(id?: string) {
        return self.docRef(name, id ?? crypto.randomUUID());
      },
    };
  }

  batch() {
    const ops: Array<() => Promise<void>> = [];
    return {
      set(
        ref: { set: (d: DocData, o?: { merge?: boolean }) => Promise<void> },
        data: DocData,
        opts?: { merge?: boolean },
      ) {
        ops.push(() => ref.set(data, opts));
      },
      update(ref: { update: (d: DocData) => Promise<void> }, data: DocData) {
        ops.push(() => ref.update(data));
      },
      delete(ref: { delete: () => Promise<void> }) {
        ops.push(() => ref.delete());
      },
      async commit() {
        if (ops.length > 500) {
          throw makeFirestoreError(3, `INVALID_ARGUMENT: Batch exceeds 500 writes (${ops.length})`);
        }
        for (const op of ops) {
          await op();
        }
      },
    };
  }

  async runTransaction<T>(fn: (tx: unknown) => Promise<T>): Promise<T> {
    const run = async (): Promise<T> => {
      // Snapshot full store to guarantee atomic rollback on failure
      const snapshot = new Map<string, Map<string, DocData>>();
      for (const [colName, colMap] of this.store.entries()) {
        const copy = new Map<string, DocData>();
        for (const [id, data] of colMap.entries()) {
          copy.set(id, deepClone(data));
        }
        snapshot.set(colName, copy);
      }

      const pendingWrites: Array<() => void> = [];
      const self = this;

      const tx = {
        async get(refOrQuery: { get: () => Promise<unknown> }) {
          return refOrQuery.get();
        },
        create(ref: { collectionName: string; id: string }, data: DocData) {
          pendingWrites.push(() => {
            const col = self.ensureCollection(ref.collectionName);
            if (col.has(ref.id)) {
              throw makeFirestoreError(
                6,
                `Document already exists: ${ref.collectionName}/${ref.id}`,
              );
            }
            col.set(ref.id, deepClone(data));
          });
          return tx;
        },
        set(
          ref: { collectionName: string; id: string },
          data: DocData,
          opts?: { merge?: boolean },
        ) {
          pendingWrites.push(() => {
            const col = self.ensureCollection(ref.collectionName);
            if (opts?.merge) {
              const prev = col.get(ref.id) ?? {};
              col.set(ref.id, { ...deepClone(prev), ...deepClone(data) });
            } else {
              col.set(ref.id, deepClone(data));
            }
          });
          return tx;
        },
        update(ref: { collectionName: string; id: string }, data: DocData) {
          pendingWrites.push(() => {
            const col = self.ensureCollection(ref.collectionName);
            const prev = col.get(ref.id);
            if (!prev) {
              throw makeFirestoreError(5, `No document to update: ${ref.collectionName}/${ref.id}`);
            }
            col.set(ref.id, { ...deepClone(prev), ...deepClone(data) });
          });
          return tx;
        },
        delete(ref: { collectionName: string; id: string }) {
          pendingWrites.push(() => {
            self.ensureCollection(ref.collectionName).delete(ref.id);
          });
          return tx;
        },
      };

      try {
        const result = await fn(tx);
        for (const write of pendingWrites) {
          write();
        }
        return result;
      } catch (err) {
        this.store.clear();
        for (const [colName, colMap] of snapshot.entries()) {
          this.store.set(colName, colMap);
        }
        throw err;
      }
    };

    const next = this.txChain.then(run, run);
    this.txChain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  asFirestore(): Firestore {
    return this as unknown as Firestore;
  }
}
