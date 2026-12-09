import { useEffect, useRef, useState } from "react";

/** A pane of glass. Static highlights only: nothing here reacts to the pointer, so scrolling and hovering stay cheap. */
export function Glass({ as: Tag = "section", className = "", children, tilt: _legacy, ...rest }) {
  return (
    <Tag className={`glass ${className}`} {...rest}>
      {children}
    </Tag>
  );
}

export function PanelTitle({ children, aside, icon }) {
  return (
    <header className="ptitle">
      <h2>{icon}{children}</h2>
      {aside && <div className="aside">{aside}</div>}
    </header>
  );
}

export function Pill({ tone = "neutral", children, title }) {
  return <span className={`pill pill-${tone}`} title={title}>{children}</span>;
}

/** Small facts separated by hairlines instead of dots: Meta items={["ELF", "x86-64", "16 KB"]} */
export function Meta({ items, className = "" }) {
  const list = items.filter((x) => x !== null && x !== undefined && x !== "");
  return <div className={`meta ${className}`}>{list.map((x, i) => <span key={i}>{x}</span>)}</div>;
}

/** Counts up by writing straight to the DOM, so the surrounding tree never re-renders while it runs. */
export function CountUp({ value, duration = 700 }) {
  const ref = useRef(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const reduce = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    if (reduce || typeof value !== "number" || value < 20) { el.textContent = typeof value === "number" ? value.toLocaleString() : value; return; }
    let raf, t0;
    const step = (t) => {
      t0 ??= t;
      const k = Math.min(1, (t - t0) / duration);
      el.textContent = Math.round(value * (1 - Math.pow(1 - k, 3))).toLocaleString();
      if (k < 1) raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [value, duration]);
  return <span ref={ref}>{typeof value === "number" ? value.toLocaleString() : value}</span>;
}

export function CopyButton({ text, label = "Copy" }) {
  const [done, setDone] = useState(false);
  return (
    <button className="chip-btn" onClick={() => { navigator.clipboard?.writeText(text); setDone(true); setTimeout(() => setDone(false), 1200); }}>
      {done ? "Copied" : label}
    </button>
  );
}

export function Meter({ value, max = 1, tone = "amber", label }) {
  const pct = Math.max(2, Math.min(100, (value / max) * 100));
  return (
    <span className="meter" role="img" aria-label={label}>
      <i className={`tone-${tone}`} style={{ width: `${pct}%` }} />
    </span>
  );
}

/** Circular score. value/max drawn as an arc; the arc draws in once on mount (CSS only). */
export function Ring({ value, max, tone = "teal", size = 128, label, caption }) {
  const R = 50, C = 2 * Math.PI * R;
  const frac = max ? Math.max(0, Math.min(1, value / max)) : 0;
  return (
    <div className={`ring ring-${tone}`} style={{ width: size, height: size }} role="img" aria-label={`${label}: ${value} of ${max}`}>
      <svg viewBox="0 0 128 128">
        <circle className="ring-bg" cx="64" cy="64" r={R} />
        <circle className="ring-fg" cx="64" cy="64" r={R} style={{ "--len": C * frac, "--c": C }} transform="rotate(-90 64 64)" />
      </svg>
      <div className="ring-text"><b>{value}<small>/{max}</small></b>{caption && <span>{caption}</span>}</div>
    </div>
  );
}

export function Empty({ children }) {
  return <div className="empty">{children}</div>;
}

const P = {
  overview: "M3 11l9-8 9 8M5 10v10h5v-6h4v6h5V10",
  functions: "M4 6h16M4 12h10M4 18h16",
  graph: "M6 5a2 2 0 100 4 2 2 0 000-4zm12 0a2 2 0 100 4 2 2 0 000-4zM12 15a2 2 0 100 4 2 2 0 000-4zM7.5 8.5l3.5 7M16.5 8.5L13 15.5",
  strings: "M5 7h14M5 12h14M5 17h8",
  imports: "M12 3v12m0 0l-4-4m4 4l4-4M4 19h16",
  compare: "M8 4v16M16 4v16M4 8h8M12 16h8",
  moon: "M20 14A8 8 0 0110 4a8 8 0 1010 10z",
  sun: "M12 7a5 5 0 100 10 5 5 0 000-10zm0-5v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5M17.5 17.5L19 19M5 19l1.5-1.5M17.5 6.5L19 5",
  upload: "M12 16V4m0 0l-4 4m4-4l4 4M4 20h16",
  search: "M11 4a7 7 0 100 14 7 7 0 000-14zm9 16l-4-4",
  close: "M6 6l12 12M18 6L6 18",
  shield: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z",
  alert: "M12 4l9 16H3zM12 10v4m0 3v.01",
  check: "M5 12l4 4 10-10",
  dot: "M12 12m-2 0a2 2 0 104 0",
  loop: "M17 2l3 3-3 3M20 5H8a4 4 0 00-4 4v2M7 22l-3-3 3-3M4 19h12a4 4 0 004-4v-2",
  chevron: "M9 6l6 6-6 6",
  layers: "M12 3l9 5-9 5-9-5 9-5zM3 13l9 5 9-5M3 17.5l9 5 9-5",
  key: "M14 10a4 4 0 11-3.2 6.4L4 17v-3l2-.5V12h2l1.4-1.4A4 4 0 0114 10z",
  bolt: "M13 3L5 14h6l-1 7 8-11h-6l1-7z",
};
export function Icon({ name, size = 18, className = "" }) {
  return (
    <svg className={`icon ${className}`} width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={P[name] || P.dot} />
    </svg>
  );
}

export function Logo({ size = 30 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
      <defs>
        <linearGradient id="lg1" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#ffb25e" /><stop offset="1" stopColor="#ff7a3c" /></linearGradient>
        <linearGradient id="lg2" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#5eead4" /><stop offset="1" stopColor="#8b7bff" /></linearGradient>
      </defs>
      <rect x="2.5" y="2.5" width="19" height="19" rx="6" fill="url(#lg1)" opacity=".92" />
      <rect x="10.5" y="10.5" width="19" height="19" rx="6" fill="url(#lg2)" opacity=".78" />
      <rect x="10.5" y="10.5" width="11" height="11" rx="3" fill="#fff" opacity=".25" />
    </svg>
  );
}