import "server-only";
import type { NextRequest } from "next/server";
import { scheduleAuditOutboxDispatch } from "@/server/auth/route-guard";
import { verifyBearerPat } from "./api-tokens";
import { requireDomainActor } from "./authz";
import type { DomainActionContext, DomainDeps, PatScope } from "./types";

export function getDomainRouteDeps(): DomainDeps {
  return {
    scheduleAuditDrain: scheduleAuditOutboxDispatch,
  };
}

export async function requireV1Actor(
  request: NextRequest,
  requiredScope: PatScope,
  options: { allowPat?: boolean; requireJsonContentType?: boolean } = {},
): Promise<DomainActionContext> {
  return requireDomainActor(request, {
    allowPat: options.allowPat ?? true,
    requiredScope,
    requireJsonContentType: options.requireJsonContentType,
    verifyPat: (rawToken, reqMeta) => verifyBearerPat(rawToken, reqMeta),
  });
}

export async function requireSessionApiActor(
  request: NextRequest,
  options: { requireJsonContentType?: boolean; requireStepUp?: boolean } = {},
): Promise<DomainActionContext> {
  return requireDomainActor(request, {
    allowPat: false,
    requireJsonContentType: options.requireJsonContentType,
    requireStepUp: options.requireStepUp,
  });
}
