import "server-only";
import { readFile } from "node:fs/promises";
import path from "node:path";

/** The admin token is read here, on the server, and only ever sent to the loopback daemon. */
const LOOPBACK = new Set(["127.0.0.1", "localhost", "[::1]"]);

export class DaemonError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function daemonUrl(): string {
  const url = new URL(process.env.MCPFW_URL || "http://127.0.0.1:8765");
  if (url.protocol !== "http:" || !LOOPBACK.has(url.hostname))
    throw new DaemonError(500, "MCPFW_URL must be an http loopback address");
  return url.origin;
}

async function adminToken(): Promise<string> {
  const dir = process.env.MCPFW_DATA_DIR || path.join(/* turbopackIgnore: true */ process.cwd(), "..", "data");
  try {
    return (await readFile(path.join(/* turbopackIgnore: true */ dir, "keys", "admin.token"), "utf8")).trim();
  } catch {
    throw new DaemonError(503, "No admin token found. Start the daemon once: mcpfw daemon");
  }
}

export async function daemon(pathAndQuery: string, init: RequestInit = {}): Promise<Response> {
  const url = daemonUrl() + pathAndQuery;
  const token = await adminToken();
  let response: Response;
  try {
    response = await fetch(url, {
      ...init,
      cache: "no-store",
      redirect: "error",
      headers: { ...init.headers, Authorization: `Bearer ${token}` },
    });
  } catch {
    throw new DaemonError(502, "Daemon unreachable. Start it with: mcpfw daemon");
  }
  if (response.status === 401) throw new DaemonError(502, "The daemon rejected the admin token. Check MCPFW_DATA_DIR.");
  return response;
}
