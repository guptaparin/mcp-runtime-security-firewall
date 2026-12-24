/** Who may use the console's API: this machine's browser, on this origin only.
 *  The custom header stops other sites and header-less requests (an agent's fetch tool,
 *  a webhook tool). It does not stop a program that can run code as this user. */
export function refusal(headers: Headers): string {
  const host = headers.get("host") ?? "";
  if (!/^(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/.test(host)) return "host is not local";
  if (headers.get("x-mcpfw-console") !== "1") return "not a console request";
  const origin = headers.get("origin");
  if (origin && origin !== `http://${host}`) return "cross-origin request";
  const site = headers.get("sec-fetch-site");
  if (site && site !== "same-origin") return "cross-site request";
  return "";
}
