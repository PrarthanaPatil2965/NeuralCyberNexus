import { NextResponse, type NextRequest } from "next/server";
import { readSession } from "@/app/api/_lib/sessions";
import { PUBLIC_HOME, SHOW_PUBLIC_SITE, hiddenPageFallback, isWorkspacePathVisible } from "@/lib/feature-scope";

/**
 * Page gate (M10): the workspace console is only rendered for a signed-in
 * operator or admin. The /api proxy enforces the same rule server-side for
 * every data route, so this is not a client-side flag.
 */
export function proxy(request: NextRequest) {
  // The marketing homepage is out of scope for now: "/" opens the public,
  // no-login scam checker (/analyze is not matched below, so never gated).
  if (request.nextUrl.pathname === "/") {
    if (SHOW_PUBLIC_SITE) return NextResponse.next();
    return NextResponse.redirect(new URL(PUBLIC_HOME, request.url));
  }
  // Pages outside the current website scope are not served (see feature-scope).
  if (!isWorkspacePathVisible(request.nextUrl.pathname)) {
    const target = new URL(hiddenPageFallback(request.nextUrl.pathname), request.url);
    // Keep deep links (e.g. /workspace/audit?call=…) pointing at the same record.
    target.search = request.nextUrl.search;
    return NextResponse.redirect(target);
  }
  const token = request.cookies.get("asg_admin")?.value ?? null;
  if (readSession(token)) return NextResponse.next();
  const login = new URL("/login", request.url);
  login.searchParams.set("next", request.nextUrl.pathname);
  return NextResponse.redirect(login);
}

export const config = {
  matcher: ["/", "/workspace", "/workspace/:path*"],
};
