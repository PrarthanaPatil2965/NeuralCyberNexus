import type { Metadata } from "next";
import { ActivityClient } from "@/components/workspace/activity-client";

export const metadata: Metadata = {
  title: "Activity Monitor",
  description:
    "Inspect live tool-call decisions and send a boundary check through the AgentShield policy decision point.",
};

export default async function ActivityPage({
  searchParams,
}: {
  searchParams: Promise<{ call?: string | string[] }>;
}) {
  const { call } = await searchParams;
  const initialCall = typeof call === "string" && call.trim() ? call.trim().slice(0, 120) : null;
  // key: a new deep link remounts with that record selected.
  return <ActivityClient key={initialCall ?? ""} initialCall={initialCall} />;
}
