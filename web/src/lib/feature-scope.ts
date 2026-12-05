/**
 * Temporary website scope.
 *
 * Only the workspace pages listed here are shown in the console (sidebar,
 * command palette) and reachable by URL; every other page is redirected to
 * WORKSPACE_HOME by `src/proxy.ts`. Nothing is deleted: the hidden pages,
 * their components and the gateway endpoints behind them are all intact.
 * To bring a page back, add its path to this list.
 */
export const VISIBLE_WORKSPACE_PATHS: readonly string[] = [
  "/workspace/phishing",
  "/workspace/document-lab", // shown as "Protect AI agents"
];

/** Where "/workspace" and any hidden workspace page land. */
export const WORKSPACE_HOME = "/workspace/phishing";

/** The public, no-login scam checker. "/" lands here while SHOW_PUBLIC_SITE is off. */
export const PUBLIC_HOME = "/analyze";

export function isWorkspacePathVisible(pathname: string): boolean {
  const path = pathname.replace(/\/+$/, "") || "/";
  return VISIBLE_WORKSPACE_PATHS.some(
    (visible) => path === visible || path.startsWith(`${visible}/`),
  );
}

/** The public marketing homepage. Off: "/" goes to the public checker (PUBLIC_HOME). */
export const SHOW_PUBLIC_SITE = false;

/**
 * Document Lab's second stage (PatchProof: exploit -> patch -> verify on the
 * attacked tool's code). Off: only the document analysis and AgentShield's
 * decisions are shown. The gateway still computes it; the UI hides it.
 */
export const SHOW_CODE_FIX_STAGE = false;
