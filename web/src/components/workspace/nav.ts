import {
  Activity,
  BadgeCheck,
  BarChart3,
  Database,
  FileSearch,
  FlaskConical,
  Gauge,
  HeartPulse,
  Link2,
  Network,
  Scale,
  ScrollText,
  Settings2,
  ShieldAlert,
  UserCheck,
  Users,
  Wrench,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { isWorkspacePathVisible } from "@/lib/feature-scope";

export type WorkspaceNavItem = {
  href: string;
  label: string;
  description: string;
  icon: LucideIcon;
  exact?: boolean;
  badge?: "pending";
};

export type WorkspaceNavGroup = {
  label: string;
  items: WorkspaceNavItem[];
};

/** Every workspace page, including ones hidden by the current feature scope. */
export const allWorkspaceNavGroups: WorkspaceNavGroup[] = [
  {
    label: "Analyze",
    items: [
      {
        href: "/workspace/phishing",
        label: "Phishing & Link Risk Analyzer",
        description: "Check suspicious SMS, WhatsApp, email and links",
        icon: Link2,
      },
      {
        href: "/workspace/document-lab",
        label: "Protect AI agents",
        description: "Document Lab: stop instructions hidden in untrusted files",
        icon: FileSearch,
      },
    ],
  },
  {
    // What the analyzer's "If an AI assistant read this" checks recorded.
    label: "Monitor",
    items: [
      {
        href: "/workspace/activity",
        label: "Activity Monitor",
        description: "Every message checked as an AI-assistant action, with the decision",
        icon: Activity,
      },
      {
        href: "/workspace/analytics",
        label: "Analytics",
        description: "Checks over time: decisions, sources and detector performance",
        icon: BarChart3,
      },
      {
        href: "/workspace/threats",
        label: "Threat Intelligence",
        description: "Scam tactics found in checked messages, by severity",
        icon: ShieldAlert,
      },
      {
        href: "/workspace/approvals",
        label: "Approval Center",
        description: "Actions a message tried that wait for a human decision",
        icon: UserCheck,
        badge: "pending",
      },
    ],
  },
  {
    label: "Overview",
    items: [
      {
        href: "/workspace",
        label: "Overview",
        description: "Live boundary state and recent decisions",
        icon: Gauge,
        exact: true,
      },
    ],
  },
  {
    label: "Security",
    items: [
      {
        href: "/workspace/agents",
        label: "Agents & Sessions",
        description: "Sessions projected from audit metadata",
        icon: Users,
      },
      {
        href: "/workspace/tools",
        label: "Tools & Permissions",
        description: "Policy tool inventory and observed usage",
        icon: Wrench,
      },
      {
        href: "/workspace/mcp",
        label: "MCP Gateway",
        description: "Live MCP session and the can-it-fake-trust check",
        icon: Network,
      },
      {
        href: "/workspace/policy",
        label: "Policy Manager",
        description: "Read-only policy, integrity and evaluation order",
        icon: Scale,
      },
    ],
  },
  {
    label: "Testing",
    items: [
      {
        href: "/workspace/redteam",
        label: "Red Team Lab",
        description: "Isolated ON/OFF enforcement comparison",
        icon: FlaskConical,
      },
      {
        href: "/workspace/corpus",
        label: "RAG Corpus",
        description: "Untrusted retrieval corpus browser",
        icon: Database,
      },
      {
        href: "/workspace/audit",
        label: "Audit & Forensics",
        description: "Append-only decision trail",
        icon: ScrollText,
      },
      {
        href: "/workspace/evidence",
        label: "Security Evidence",
        description: "Historical artifacts and live runtime proof",
        icon: BadgeCheck,
      },
    ],
  },
  {
    label: "System",
    items: [
      {
        href: "/workspace/settings#health",
        label: "Gateway & Health",
        description: "Runtime status, detectors and authorization",
        icon: HeartPulse,
      },
      {
        href: "/workspace/settings#configuration",
        label: "Configuration",
        description: "Environment, limits and configuration actions",
        icon: Settings2,
      },
    ],
  },
];

export function navItemPath(item: WorkspaceNavItem): string {
  return item.href.split("#")[0];
}

/** The pages actually shown: see `@/lib/feature-scope`. */
export const workspaceNavGroups: WorkspaceNavGroup[] = allWorkspaceNavGroups
  .map((group) => ({
    ...group,
    items: group.items.filter((item) => isWorkspacePathVisible(navItemPath(item))),
  }))
  .filter((group) => group.items.length > 0);

export const workspaceNavItems = workspaceNavGroups.flatMap((group) => group.items);

export function navItemHash(item: WorkspaceNavItem): string | null {
  const index = item.href.indexOf("#");
  return index >= 0 ? item.href.slice(index) : null;
}
