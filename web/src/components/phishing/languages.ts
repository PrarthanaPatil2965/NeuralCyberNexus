/**
 * Languages for the phishing checker.
 *
 * English and Hindi are hand-written (ui-text.ts, and the reason_hi / *_hi
 * fields from the gateway). The others are machine-translated from the
 * English, once and offline, by scripts/translate_ui_sarvam.py with Sarvam
 * AI. Only the product's own fixed strings were translated; no user message
 * is ever sent to Sarvam, and the page makes no Sarvam calls. Each language
 * file is loaded only when that language is picked.
 */
import type { PhishingAnalysisResponse, PhishingFinding, PhishingStep } from "@/lib/api/types";
import { RECOVERY, UI } from "./ui-text";
import type { PhishingSample } from "./samples";

export type Lang = "en" | "hi" | "bn" | "gu" | "kn";

export interface LanguageOption {
  code: Lang;
  /** Name in its own script. */
  name: string;
  english: string;
  machine: boolean;
}

export const LANGUAGES: LanguageOption[] = [
  { code: "en", name: "English", english: "English", machine: false },
  { code: "hi", name: "हिन्दी", english: "Hindi", machine: false },
  { code: "bn", name: "বাংলা", english: "Bengali", machine: true },
  { code: "gu", name: "ગુજરાતી", english: "Gujarati", machine: true },
  { code: "kn", name: "ಕನ್ನಡ", english: "Kannada", machine: true },
];

export function isLang(value: unknown): value is Lang {
  return typeof value === "string" && LANGUAGES.some((l) => l.code === value);
}

export type UiText = (typeof UI)["en"];
type Item = { title: string; detail: string };

/** Shape of a generated i18n/<code>.json file. Every field is optional:
 *  anything missing falls back to English. */
export interface TextPack {
  ui?: Record<string, unknown>;
  recovery?: Item[];
  samples?: Record<string, string>;
  demos?: Record<string, string>;
  explain?: Record<string, { reason?: string; simple?: string }>;
  summaries?: Record<string, string>;
  steps?: Record<string, Partial<Item>>;
  meta?: { model?: string; generated?: string; kept_in_english?: string[] };
}

/** One dynamic import per language, so each is its own chunk. */
export async function loadPack(lang: Lang): Promise<TextPack | null> {
  const load = (m: { default: unknown }) => m.default as TextPack;
  switch (lang) {
    case "bn": return import("./i18n/bn.json").then(load);
    case "gu": return import("./i18n/gu.json").then(load);
    case "kn": return import("./i18n/kn.json").then(load);
    default: return null;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

/** English UI with any translated string (of the same shape) laid over it. */
function mergeUi(base: Record<string, unknown>, over: unknown): Record<string, unknown> {
  if (!isRecord(over)) return base;
  const out: Record<string, unknown> = { ...base };
  for (const [key, value] of Object.entries(base)) {
    const next = over[key];
    if (typeof value === "string" && typeof next === "string" && next.trim()) out[key] = next;
    else if (isRecord(value)) out[key] = mergeUi(value, next);
  }
  return out;
}

function fill(template: string, values: Record<string, string> | undefined): string {
  return template.replace(/\{(\w+)\}/g, (whole, name: string) => values?.[name] ?? whole);
}

/** Everything the checker shows, resolved for one language. */
export interface Texts {
  lang: Lang;
  t: UiText;
  /** True for machine-translated languages (show the notice). */
  machine: boolean;
  locale: string;
  recovery: Item[];
  sample: (sample: PhishingSample) => string;
  demo: (demo: { id: string; label: string; label_hi: string }) => string;
  reason: (finding: PhishingFinding, simple: boolean) => string;
  summary: (result: PhishingAnalysisResponse) => string;
  step: (step: PhishingStep) => Item;
}

export function makeTexts(lang: Lang, pack: TextPack | null): Texts {
  if (lang === "en" || lang === "hi") {
    const hi = lang === "hi";
    return {
      lang,
      t: UI[lang] as unknown as UiText,
      machine: false,
      locale: hi ? "hi-IN" : "en-IN",
      recovery: RECOVERY[lang],
      sample: (s) => (hi ? s.label_hi : s.label),
      demo: (d) => (hi ? d.label_hi : d.label),
      reason: (f, simple) =>
        (hi ? (simple ? f.simple_hi : f.reason_hi) : simple ? f.simple : f.reason) || f.reason,
      summary: (r) => (hi ? r.summary_hi : r.summary),
      step: (s) => (hi ? { title: s.title_hi, detail: s.detail_hi } : { title: s.title, detail: s.detail }),
    };
  }
  const p = pack ?? {};
  const recovery = RECOVERY.en.map((item, i) => ({
    title: p.recovery?.[i]?.title || item.title,
    detail: p.recovery?.[i]?.detail || item.detail,
  }));
  return {
    lang,
    t: mergeUi(UI.en as unknown as Record<string, unknown>, p.ui) as unknown as UiText,
    machine: true,
    locale: `${lang}-IN`,
    recovery,
    sample: (s) => p.samples?.[s.id] || s.label,
    demo: (d) => p.demos?.[d.id] || d.label,
    reason: (f, simple) => {
      const template = p.explain?.[f.key]?.[simple ? "simple" : "reason"];
      return template ? fill(template, f.values) : simple ? f.simple || f.reason : f.reason;
    },
    summary: (r) => p.summaries?.[r.scam_type] || r.summary,
    step: (s) => {
      const tr = s.id ? p.steps?.[s.id] : undefined;
      return { title: tr?.title || s.title, detail: tr?.detail || s.detail };
    },
  };
}
