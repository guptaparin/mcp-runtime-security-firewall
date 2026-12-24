import { lineDiff, pretty } from "@/lib/diff";

const LIMIT = 4000; // lines rendered

export function Json({ value }: { value: unknown }) {
  const lines = pretty(value).split("\n");
  return (
    <pre className="overflow-auto p-4 font-mono text-xs leading-5">
      {lines.slice(0, LIMIT).join("\n")}
      {lines.length > LIMIT && `\n\n${lines.length - LIMIT} more lines not shown`}
    </pre>
  );
}

export function Diff({ before, after, labels }: { before: unknown; after: unknown; labels: [string, string] }) {
  const lines = lineDiff(pretty(before), pretty(after));
  const changed = lines.filter((l) => l.op !== " ").length;
  return (
    <div>
      <p className="flex flex-wrap gap-4 border-b border-rule px-4 py-1.5 text-dim">
        <span><span className="font-mono text-block">-</span> {labels[0]}</span>
        <span><span className="font-mono text-pass">+</span> {labels[1]}</span>
        <span className="ml-auto">{changed ? `${changed} changed lines` : "No differences"}</span>
      </p>
      <pre className="overflow-auto py-2 font-mono text-xs leading-5">
        {lines.slice(0, LIMIT).map((l, i) => (
          <div
            key={i}
            className={`px-4 whitespace-pre-wrap break-all ${
              l.op === "-" ? "bg-block/10 text-block" : l.op === "+" ? "bg-pass/10 text-pass" : ""
            }`}
          >
            {l.op} {l.text}
          </div>
        ))}
        {lines.length > LIMIT && <div className="px-4 text-dim">{lines.length - LIMIT} more lines not shown</div>}
      </pre>
    </div>
  );
}
