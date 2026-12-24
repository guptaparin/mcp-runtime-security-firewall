import type { State } from "@/lib/layers";

export const TONE: Record<State, string> = {
  pass: "text-pass border-pass",
  block: "text-block border-block",
  redact: "text-redact border-redact",
  flag: "text-flag border-flag",
  skip: "text-dim border-rule",
};

export const DECISION: Record<string, { label: string; tone: string }> = {
  allow: { label: "allowed", tone: "text-pass" },
  redact: { label: "changed", tone: "text-redact" },
  block: { label: "blocked", tone: "text-block" },
};

export function Problem({ children }: { children: React.ReactNode }) {
  return (
    <p role="alert" className="border-b border-block bg-panel px-4 py-2 whitespace-pre-wrap text-block">
      {children}
    </p>
  );
}

export function Empty({ children }: { children: React.ReactNode }) {
  return <p className="max-w-[60ch] p-4 text-dim">{children}</p>;
}
