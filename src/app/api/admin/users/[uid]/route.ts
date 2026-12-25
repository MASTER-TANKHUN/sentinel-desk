import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { updateAdminUserRole, updateAdminUserStatus } from "@/server/admin/console";
import { handleAdminRouteError, requireAdminApiActor } from "@/server/admin/guard";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import { getRouteAuthDeps } from "@/server/auth/route-guard";

const adminUserMutationSchema = z.discriminatedUnion("action", [
  z.object({ action: z.enum(["suspend", "unsuspend", "force_revoke"]) }).strict(),
  z.object({ action: z.literal("set_role"), role: z.enum(["user", "admin"]) }).strict(),
]);

export async function PATCH(request: NextRequest, context: { params: Promise<{ uid: string }> }) {
  try {
    const { session, reqMeta } = await requireAdminApiActor(request, {
      requireStepUp: true,
      requireJsonContentType: true,
    });
    const parsed = await readBoundedJsonBody(request, adminUserMutationSchema);
    if (!parsed.ok) {
      return NextResponse.json(
        { ok: false, code: parsed.code },
        { status: parsed.status, headers: { "Cache-Control": "no-store, private" } },
      );
    }
    const { uid } = await context.params;
    const result =
      parsed.data.action === "set_role"
        ? await updateAdminUserRole(session, uid, parsed.data.role, reqMeta, getRouteAuthDeps())
        : await updateAdminUserStatus(
            session,
            uid,
            parsed.data.action,
            reqMeta,
            getRouteAuthDeps(),
          );

    return NextResponse.json(
      { ok: true, user: result.user },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleAdminRouteError(err, "PATCH /api/admin/users/[uid]");
  }
}
