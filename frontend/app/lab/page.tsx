import path from "node:path";
import { Lab } from "@/components/Lab";
import { loadLab } from "@/lib/bench";

export const dynamic = "force-dynamic"; // re-read the files on every visit

export default async function Page() {
  const bench = process.env.MCPFW_BENCH_DIR || path.join(/* turbopackIgnore: true */ process.cwd(), "..", "backend", "bench");
  return <Lab lab={await loadLab(bench)} />;
}
