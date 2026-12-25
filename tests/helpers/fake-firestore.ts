import crypto from "node:crypto";
import { type Firestore, Timestamp } from "firebase-admin/firestore";

type DocData = Record<string, unknown>;

export interface FakeFirestoreOptions {
  retryTransactionsOnce?: boolean;
}

interface WhereFilter {
  field: string;
  op: "==" | "<" | "<=" | ">" | ">=" | "in";
  value: unknown;
}

function deepClone<T>(val: T): T {
  if (val === null || val === undefined || typeof val !== "object") {
    return val;
  }
  if (val instanceof Timestamp) {
    return new Timestamp(val.seconds, val.nanoseconds) as unknown as T;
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

function normalizeComparable(v: unknown): unknown {
  if (v instanceof Timestamp) return v.toMillis();
  if (v instanceof Date) return v.getTime();
  return v;
}

function compareValues(a: unknown, b: unknown): number {
  const normA = normalizeComparable(a);
  const normB = normalizeComparable(b);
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

function assertValidDocumentId(collectionName: string, id: string): void {
  if (
    typeof id !== "string" ||
    id.length === 0 ||
    id.includes("/") ||
    id === "." ||
    id === ".." ||
    /^__.*__$/.test(id)
  ) {
    throw makeFirestoreError(
      3,
      `INVALID_ARGUMENT: Value for argument "documentPath" is not a valid document ID: "${collectionName}/${id}"`,
    );
  }
}

export class FakeFirestore {
  readonly store = new Map<string, Map<string, DocData>>();
  private txChain: Promise<unknown> = Promise.resolve();
  private readonly retryTransactionsOnce: boolean;

  constructor(options: FakeFirestoreOptions = {}) {
    this.retryTransactionsOnce = options.retryTransactionsOnce ?? false;
  }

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
    assertValidDocumentId(collectionName, id);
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
      count() {
        return {
          get: async () => {
            const { size } = await this.get();
            return { data: () => ({ count: size }) };
          },
        };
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
          const firstCursor = afterCursorValues[0] as
            | { id?: string; data?: () => DocData | undefined }
            | undefined;
          const isDocSnapCursor =
            afterCursorValues.length === 1 &&
            firstCursor !== null &&
            typeof firstCursor === "object" &&
            typeof firstCursor.data === "function";
          const cursorData = isDocSnapCursor && firstCursor?.data ? firstCursor.data() : undefined;
          const cursorId = isDocSnapCursor ? firstCursor.id : undefined;

          items = items.filter((item) => {
            for (let i = 0; i < orderSpec.length; i++) {
              const o = orderSpec[i];
              if (!o) break;
              const cursorVal = isDocSnapCursor
                ? cursorData
                  ? getNestedField(cursorData, o.field)
                  : undefined
                : i < afterCursorValues.length
                  ? afterCursorValues[i]
                  : undefined;
              const cmp = compareValues(getNestedField(item.data, o.field), cursorVal);
              if (cmp !== 0) {
                return o.dir === "desc" ? cmp < 0 : cmp > 0;
              }
            }
            if (isDocSnapCursor && cursorId !== undefined) {
              const lastDir = orderSpec[orderSpec.length - 1]?.dir ?? "asc";
              const idCmp = item.id.localeCompare(cursorId);
              return lastDir === "desc" ? idCmp < 0 : idCmp > 0;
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
    const executeAttempt = async (commitWrites: boolean): Promise<T> => {
      // Snapshot full store to guarantee atomic rollback on failure or retry
      const snapshot = new Map<string, Map<string, DocData>>();
      for (const [colName, colMap] of this.store.entries()) {
        const copy = new Map<string, DocData>();
        for (const [id, data] of colMap.entries()) {
          copy.set(id, deepClone(data));
        }
        snapshot.set(colName, copy);
      }

      const pendingWrites: Array<() => void> = [];
      let hasWritten = false;
      const self = this;

      const recordWrite = (writeFn: () => void) => {
        hasWritten = true;
        pendingWrites.push(writeFn);
      };

      const tx = {
        async get(refOrQuery: { get: () => Promise<unknown> }) {
          if (hasWritten) {
            throw makeFirestoreError(
              3,
              "Firestore transactions require all reads to be executed before all writes.",
            );
          }
          return refOrQuery.get();
        },
        async getAll(...refs: Array<{ get: () => Promise<unknown> }>) {
          return Promise.all(refs.map((ref) => tx.get(ref)));
        },
        create(ref: { collectionName: string; id: string }, data: DocData) {
          recordWrite(() => {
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
          recordWrite(() => {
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
          recordWrite(() => {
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
          recordWrite(() => {
            self.ensureCollection(ref.collectionName).delete(ref.id);
          });
          return tx;
        },
      };

      const restoreSnapshot = () => {
        this.store.clear();
        for (const [colName, colMap] of snapshot.entries()) {
          this.store.set(colName, colMap);
        }
      };

      try {
        const result = await fn(tx);
        if (pendingWrites.length > 500) {
          throw makeFirestoreError(
            3,
            `INVALID_ARGUMENT: Transaction exceeds 500 writes (${pendingWrites.length})`,
          );
        }
        if (commitWrites) {
          for (const write of pendingWrites) {
            write();
          }
        } else {
          restoreSnapshot();
        }
        return result;
      } catch (err) {
        restoreSnapshot();
        throw err;
      }
    };

    const run = async (): Promise<T> => {
      if (this.retryTransactionsOnce) {
        await executeAttempt(false);
      }
      return executeAttempt(true);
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
