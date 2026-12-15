import { timingSafeEqual } from "node:crypto";

import { revalidatePath, revalidateTag } from "next/cache";
import { NextResponse } from "next/server";

import { opsapiNamespace } from "@/lib/opsapi/config";
import { cmsCacheTag } from "@/lib/opsapi/client";

/**
 * POST /api/revalidate: drop the cached blog so a just-published post shows
 * at once instead of within the 5-minute window. For the publishing skill (or
 * an OpsAPI webhook) to call after a post goes live:
 *
 *   curl -X POST https://www.wslvault.org/api/revalidate \
 *     -H "Authorization: Bearer $REVALIDATE_SECRET"
 *
 * The secret may also be sent as an x-revalidate-secret header. Not as a query
 * parameter: those end up in access logs.
 */

export const dynamic = "force-dynamic";

function secretMatches(given: string, expected: string): boolean {
  const a = Buffer.from(given);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

export async function POST(req: Request) {
  const expected = process.env.REVALIDATE_SECRET ?? "";
  if (expected.length < 16) {
    console.error("[revalidate] REVALIDATE_SECRET is unset or shorter than 16 characters; endpoint disabled.");
    return NextResponse.json({ ok: false, error: "Not configured" }, { status: 503 });
  }

  const auth = req.headers.get("authorization") ?? "";
  const given = auth.startsWith("Bearer ") ? auth.slice(7).trim() : (req.headers.get("x-revalidate-secret") ?? "");
  if (!given || !secretMatches(given, expected)) {
    return NextResponse.json({ ok: false, error: "Unauthorized" }, { status: 401 });
  }

  let namespace: string | null;
  try {
    namespace = opsapiNamespace();
  } catch {
    namespace = null;
  }
  if (!namespace) return NextResponse.json({ ok: false, error: "Namespace not configured" }, { status: 503 });

  // Expire now: the next request waits for fresh data rather than seeing stale.
  revalidateTag(cmsCacheTag(namespace), { expire: 0 });
  revalidatePath("/blogs", "layout");
  revalidatePath("/sitemap.xml");

  return NextResponse.json({ ok: true, namespace, revalidatedAt: new Date().toISOString() });
}
