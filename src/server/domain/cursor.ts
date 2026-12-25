import "server-only";
import type { DocumentSnapshot, Firestore, Query } from "firebase-admin/firestore";
import { decodePaginationCursor, encodePaginationCursor } from "./schemas";
import { DomainError, type PaginatedResult } from "./types";

/**
 * Executes a workspace-scoped cursor-paginated Firestore query using a verified DocumentSnapshot cursor.
 * Rejects cursors pointing to nonexistent docs or documents belonging to another workspace (anti-oracle).
 */
export async function executeWorkspaceCursorQuery<T extends { id: string }>(params: {
  db: Firestore;
  collectionName: string;
  baseQuery: Query;
  workspaceId: string;
  limit: number;
  cursor?: string;
}): Promise<PaginatedResult<T>> {
  let query = params.baseQuery;

  if (params.cursor) {
    const { id: cursorDocId } = decodePaginationCursor(params.cursor);
    const cursorSnap = await params.db.collection(params.collectionName).doc(cursorDocId).get();
    const cursorData = cursorSnap.data() as { workspaceId?: unknown } | undefined;
    if (!cursorSnap.exists || cursorData?.workspaceId !== params.workspaceId) {
      throw new DomainError("INVALID_CURSOR", 400);
    }
    query = query.startAfter(cursorSnap as DocumentSnapshot);
  }

  const snap = await query.limit(params.limit + 1).get();
  const hasMore = snap.docs.length > params.limit;
  const pageDocs = hasMore ? snap.docs.slice(0, params.limit) : snap.docs;
  const items = pageDocs.map((doc) => doc.data() as T);
  const lastDoc = pageDocs.at(-1);

  return {
    items,
    nextCursor: hasMore && lastDoc ? encodePaginationCursor(lastDoc.id) : null,
  };
}
