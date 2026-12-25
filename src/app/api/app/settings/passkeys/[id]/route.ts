import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { handleAccountRouteError, requireAccountRouteActor } from "@/server/account/route-helpers";
import { deleteUserPasskey, renameUserPasskey } from "@/server/account/settings";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import { getRouteAuthDeps, scheduleOutboxDispatch } from "@/server/auth/route-guard";

const renameSchema = z.object({ name: z.string().min(1).max(80) }).strict();

export async function PATCH(request: NextRequest, context: { params: Promise<{ id: string }> }) {
  try {
    const { session, reqMeta } = await requireAccountRouteActor(request, {
      requireJsonContentType: true,
    });
    const parsed = await readBoundedJsonBody(request, renameSchema);
    if (!parsed.ok) {
      return NextResponse.json(
        { ok: false, code: parsed.code },
        { status: parsed.status, headers: { "Cache-Control": "no-store, private" } },
      );
    }
    const { id } = await context.params;
    const result = await renameUserPasskey(
      session,
      id,
      parsed.data.name,
      reqMeta,
      getRouteAuthDeps(),
    );
    return NextResponse.json(
      { ok: true, name: result.name },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleAccountRouteError(err, "PATCH /api/app/settings/passkeys/[id]");
  }
}

export async function DELETE(request: NextRequest, context: { params: Promise<{ id: string }> }) {
  try {
    const { session, reqMeta } = await requireAccountRouteActor(request, {
      requireStepUp: true,
      requireJsonContentType: false,
    });
    const { id } = await context.params;
    const result = await deleteUserPasskey(session, id, reqMeta, getRouteAuthDeps());
    scheduleOutboxDispatch(result.alertOutboxId);
    return NextResponse.json(
      { ok: true },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleAccountRouteError(err, "DELETE /api/app/settings/passkeys/[id]");
  }
}
