"use client";

import { Globe, Link2, Mail, MessageSquareText, ShieldAlert } from "lucide-react";
import { useState } from "react";
import { Reveal } from "@/components/marketing/reveal";
import { INDICATOR_SET, type IndicatorGroup } from "@/components/phishing/indicators.generated";

const GROUPS: Array<{ id: IndicatorGroup; label: string; labelHi: string; note: string; icon: typeof Link2 }> = [
  {
    id: "message",
    label: "Message",
    labelHi: "मैसेज",
    note: "What the text asks for and how it pressures you.",
    icon: MessageSquareText,
  },
  {
    id: "link",
    label: "Link & domain",
    labelHi: "लिंक और डोमेन",
    note: "Where a link really goes, checked offline from the address itself.",
    icon: Link2,
  },
  {
    id: "email",
    label: "Sender & email",
    labelHi: "भेजने वाला और ईमेल",
    note: "Pasted sender addresses and email headers.",
    icon: Mail,
  },
  {
    id: "live",
    label: "Live link check",
    labelHi: "लाइव लिंक जाँच",
    note: "Only when you turn on the live check: redirects and website age, via a guarded request.",
    icon: Globe,
  },
];

export function IndicatorsSection() {
  const [group, setGroup] = useState<IndicatorGroup>("message");
  const [hindi, setHindi] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const { indicators, levels, hardStopFloor } = INDICATOR_SET;
  const current = GROUPS.find((g) => g.id === group)!;
  const inGroup = indicators.filter((i) => i.group === group).sort((a, b) => b.points - a.points);
  const PREVIEW = 8;
  const shown = expanded ? inGroup : inGroup.slice(0, PREVIEW);

  return (
    <section id="indicators" className="an-indicators-section">
      <div className="wrap">
        <Reveal className="section-header">
          <div>
            <p className="kicker">
              <span className="kicker-mark" /> Defined risk indicators
            </p>
            <h2 className="display display-lg">
              {indicators.length} named signs.
              <br />
              <span className="serif-accent">Nothing hidden.</span>
            </h2>
          </div>
          <div className="section-header-copy">
            <p>
              Every result is built only from this list. Each indicator adds fixed
              points (capped at 100). Indicators marked <strong>hard stop</strong>{" "}
              lift any message to at least {hardStopFloor} — High risk — on their own.
            </p>
            <div className="an-levels" aria-label="Risk levels">
              <span className="is-low">Low &lt;{levels.medium}</span>
              <span className="is-medium">
                Medium {levels.medium}–{levels.high - 1}
              </span>
              <span className="is-high">
                High {levels.high}–{levels.critical - 1}
              </span>
              <span className="is-critical">Critical {levels.critical}+</span>
            </div>
          </div>
        </Reveal>

        <div className="an-ind-shell">
          <div className="an-ind-top">
            <div className="docs-tabs" role="tablist" aria-label="Indicator groups">
              {GROUPS.map((g) => {
                const count = indicators.filter((i) => i.group === g.id).length;
                const GroupIcon = g.icon;
                return (
                  <button
                    key={g.id}
                    type="button"
                    role="tab"
                    aria-selected={group === g.id}
                    className={group === g.id ? "is-active" : ""}
                    onClick={() => {
                      setGroup(g.id);
                      setExpanded(false);
                    }}
                  >
                    <GroupIcon className="h-3.5 w-3.5" /> {hindi ? g.labelHi : g.label}{" "}
                    <span className="an-ind-count">{count}</span>
                  </button>
                );
              })}
            </div>
            <button
              type="button"
              className="docs-copy-button"
              onClick={() => setHindi((h) => !h)}
              aria-pressed={hindi}
            >
              {hindi ? "English" : "हिंदी"}
            </button>
          </div>
          <p className="an-ind-note">{current.note}</p>
          <ul className="an-ind-grid">
            {shown.map((item) => (
              <li key={item.key} className={item.hardStop ? "is-hard" : ""}>
                <div className="an-ind-head">
                  <code>{item.key}</code>
                  <span className="an-ind-points">+{item.points}</span>
                </div>
                <strong>{hindi ? item.titleHi : item.title}</strong>
                <p>{hindi ? item.detailHi : item.detail}</p>
                {item.hardStop ? (
                  <span className="an-ind-hard">
                    <ShieldAlert className="h-3 w-3" /> HARD STOP
                  </span>
                ) : null}
              </li>
            ))}
          </ul>
          {inGroup.length > PREVIEW ? (
            <button type="button" className="an-ind-more" onClick={() => setExpanded((e) => !e)}>
              {expanded ? "Show fewer" : `Show all ${inGroup.length} ${hindi ? current.labelHi : current.label.toLowerCase()} indicators`}
            </button>
          ) : null}
        </div>
      </div>
    </section>
  );
}
