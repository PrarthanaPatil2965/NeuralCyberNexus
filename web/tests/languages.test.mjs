// Language layer: fallbacks, template filling, and the generated packs.
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { registerHooks } from "node:module";
import { test } from "node:test";

// The app imports "./ui-text" without an extension (bundler style); let Node
// try ".ts" for relative imports so the real module is tested.
registerHooks({
  resolve(specifier, context, next) {
    try {
      return next(specifier, context);
    } catch (error) {
      if (specifier.startsWith(".") && !/\.\w+$/.test(specifier)) return next(`${specifier}.ts`, context);
      throw error;
    }
  },
});
const { LANGUAGES, isLang, makeTexts } = await import("../src/components/phishing/languages.ts");
const { UI } = await import("../src/components/phishing/ui-text.ts");

const I18N = new URL("../src/components/phishing/i18n/", import.meta.url);
const placeholders = (s) => [...s.matchAll(/\{\w+\}/g)].map((m) => m[0]).sort();

const finding = {
  key: "display_domain_mismatch", reason: "EN reason sbi", reason_hi: "HI", simple: "EN simple", simple_hi: "HI s",
  values: { brand: "sbi", host: "sbi-kyc.xyz" },
};

test("unknown language codes are rejected", () => {
  assert.equal(isLang("kn"), true);
  assert.equal(isLang("xx"), false);
  assert.equal(isLang(undefined), false);
});

test("missing pack falls back to English everywhere", () => {
  const tx = makeTexts("gu", null);
  assert.equal(tx.machine, true);
  assert.equal(tx.t.title, UI.en.title);
  assert.equal(tx.reason(finding, false), "EN reason sbi");
  assert.deepEqual(tx.step({ id: "pause", title: "T", detail: "D", title_hi: "", detail_hi: "" }), { title: "T", detail: "D" });
});

test("translated templates are filled with the finding's values", () => {
  const tx = makeTexts("kn", {
    ui: { title: "KN title", levels: { high: "KN high" } },
    explain: { display_domain_mismatch: { reason: "KN {brand} -> {host}" } },
    steps: { pause: { title: "KN pause" } },
  });
  assert.equal(tx.t.title, "KN title");
  assert.equal(tx.t.levels.high, "KN high");
  assert.equal(tx.t.levels.low, UI.en.levels.low); // partial nested object
  assert.equal(tx.reason(finding, false), "KN sbi -> sbi-kyc.xyz");
  assert.equal(tx.reason(finding, true), "EN simple"); // no simple template
  assert.deepEqual(tx.step({ id: "pause", title: "T", detail: "D", title_hi: "", detail_hi: "" }), { title: "KN pause", detail: "D" });
});

test("Hindi still uses the hand-written fields", () => {
  const tx = makeTexts("hi", null);
  assert.equal(tx.machine, false);
  assert.equal(tx.reason(finding, true), "HI s");
});

test("every generated pack exists, is marked machine-translated and keeps placeholders", () => {
  const source = JSON.parse(readFileSync(new URL("_source.en.json", I18N), "utf8"));
  const files = readdirSync(I18N).filter((f) => /^[a-z]{2}\.json$/.test(f));
  const machine = LANGUAGES.filter((l) => l.machine).map((l) => `${l.code}.json`).sort();
  assert.deepEqual(files.sort(), machine);
  for (const file of files) {
    const pack = JSON.parse(readFileSync(new URL(file, I18N), "utf8"));
    assert.equal(pack.meta.machine_translated, true, file);
    assert.equal(pack.meta.reviewed, false, file);
    for (const [path, english] of Object.entries(source)) {
      const value = path.split("/").reduce((node, part) => (node == null ? node : node[part]), pack);
      assert.equal(typeof value, "string", `${file}: ${path}`);
      assert.deepEqual(placeholders(value), placeholders(english), `${file}: ${path}`);
    }
  }
});
