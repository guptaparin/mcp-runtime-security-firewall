export type DiffLine = { op: " " | "-" | "+"; text: string };

const MAX_CELLS = 4_000_000; // beyond this an exact diff would freeze the tab

/** Line diff by longest common subsequence, after trimming the shared ends. */
export function lineDiff(before: string, after: string): DiffLine[] {
  const a = before.split("\n");
  const b = after.split("\n");
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start++;
  let end = 0;
  while (end < a.length - start && end < b.length - start && a[a.length - 1 - end] === b[b.length - 1 - end]) end++;

  const x = a.slice(start, a.length - end);
  const y = b.slice(start, b.length - end);
  const line = (op: DiffLine["op"]) => (text: string) => ({ op, text });
  let middle: DiffLine[];
  if (x.length * y.length > MAX_CELLS) {
    middle = [...x.map(line("-")), ...y.map(line("+"))];
  } else {
    const common = Array.from({ length: x.length + 1 }, () => new Uint32Array(y.length + 1));
    for (let i = x.length - 1; i >= 0; i--)
      for (let j = y.length - 1; j >= 0; j--)
        common[i][j] = x[i] === y[j] ? common[i + 1][j + 1] + 1 : Math.max(common[i + 1][j], common[i][j + 1]);
    middle = [];
    let i = 0;
    let j = 0;
    while (i < x.length || j < y.length) {
      if (i < x.length && j < y.length && x[i] === y[j]) {
        middle.push({ op: " ", text: x[i] });
        i++;
        j++;
      } else if (i < x.length && (j === y.length || common[i + 1][j] >= common[i][j + 1])) {
        middle.push({ op: "-", text: x[i++] });
      } else {
        middle.push({ op: "+", text: y[j++] });
      }
    }
  }
  return [...a.slice(0, start).map(line(" ")), ...middle, ...a.slice(a.length - end).map(line(" "))];
}

/** Stable, readable JSON: keys sorted so that only real changes show up. */
export function pretty(value: unknown): string {
  return JSON.stringify(
    value,
    (_, v) =>
      v && typeof v === "object" && !Array.isArray(v)
        ? Object.fromEntries(Object.entries(v).sort(([p], [q]) => (p < q ? -1 : p > q ? 1 : 0)))
        : v,
    2,
  ) ?? "";
}
