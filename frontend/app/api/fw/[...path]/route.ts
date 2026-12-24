import type { NextRequest } from "next/server";
import { daemon, DaemonError } from "@/lib/server/daemon";
import { refusal } from "@/lib/server/guard";

export const dynamic = "force-dynamic";

/** Only these daemon routes are reachable from the browser. */
const ROUTES: Record<string, RegExp> = {
  GET: /^(status|tools|approvals|verify|policy|events\/stream|playground\/runs\/[0-9a-f]+)$/,
  POST: /^(tools\/(approve|revoke)|approvals\/[0-9a-f]+\/grant|policy\/validate|playground\/(poisoning|rugpull|taint|secret|benign))$/,
  PUT: /^policy$/,
};
const MAX_BODY = 512 * 1024;

async function handle(request: NextRequest, context: { params: Promise<{ path: string[] }> }) {
  const denied = refusal(request.headers);
  if (denied) return Response.json({ error: denied }, { status: 403 });
  const path = (await context.params).path.join("/");
  if (!ROUTES[request.method]?.test(path)) return Response.json({ error: "no such route" }, { status: 404 });

  const body = request.method === "GET" ? undefined : await request.text();
  if (body && body.length > MAX_BODY) return Response.json({ error: "request too large" }, { status: 413 });
  const after = request.nextUrl.searchParams.get("after");
  const query = after && /^\d+$/.test(after) ? `?after=${after}` : "";

  try {
    const response = await daemon(`/v1/${path}${query}`, {
      method: request.method,
      body: body || undefined,
      headers: body ? { "Content-Type": "application/json" } : {},
      signal: request.signal,
    });
    if (response.ok)
      return new Response(response.body, {
        headers: {
          "Content-Type": response.headers.get("content-type") ?? "application/json",
          "Cache-Control": "no-store",
        },
      });
    const detail = await response.json().then((d) => d.detail, () => null);
    return Response.json(
      { error: typeof detail === "string" ? detail : `daemon answered ${response.status}` },
      { status: response.status },
    );
  } catch (error) {
    if (error instanceof DaemonError) return Response.json({ error: error.message }, { status: error.status });
    throw error;
  }
}

export const GET = handle;
export const POST = handle;
export const PUT = handle;
