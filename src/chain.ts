/**
 * chain — the per-host chain perceptor. Where correlationHints (plan.ts) reasons at the cluster
 * level (two targets share a stack / an IdP), this reads the PER-HOST ledger (host_checks: which
 * specific hosts a class actually fired on, and which answered differently) and turns it into
 * concrete, host-named chains the agent should record. Pure and dependency-free; the store assembles
 * its input from host_checks + targets + findings, and the correlation nudge surfaces the output.
 *
 * Three signals, all things only the per-host ledger can see:
 *   1. battery-replay   — a class 'found' on several hosts of one cluster is ONE bug across them.
 *   2. dev→prod pivot   — a leak on a non-production host is ammunition against its prod siblings.
 *   3. anomaly seed      — the host that answered differently is where the cluster assumption breaks.
 */

// A host whose name marks it non-production. Same vocabulary as plan.DEV_HOST, kept local so this
// module stays self-contained and independently testable.
const DEV_HOST = /(^|[.\-_/])(dev|develop|development|staging|stage|test|uat|qa|sandbox|preprod|pre-prod|demo)([.\-_/]|$)/i;

// Classes whose per-host hit yields something to carry elsewhere (a secret, a token, a dumped record)
// — the ones that make a dev→prod pivot worth calling out specifically.
const LOOT_CLASSES = new Set(["misconfig", "known_cve", "injection", "access_control"]);

export interface ChainCluster {
  name: string;
  tech?: string;
  hosts: string[];                        // the cluster's live member hosts
  found: { host: string; cls: string }[]; // per-host 'found' outcomes (battery or individual deep-dive)
  anomalies: string[];                    // hosts flagged as answering differently from the cluster
}
export interface ChainInput {
  clusters: ChainCluster[];
  findingText?: string;                   // concatenated finding text, to skip hosts already written up
}

const nameList = (ns: string[]): string => `${ns.slice(0, 4).join(", ")}${ns.length > 4 ? ` +${ns.length - 4}` : ""}`;
const uniq = (xs: string[]): string[] => [...new Set(xs)];

/**
 * Per-host chain hints, most actionable first, capped. Each names the specific hosts involved so a
 * weak model can act without re-deriving the links. Pure: given the same input it returns the same
 * lines, which is what lets the correlation gate treat them as deterministic leads.
 */
export function hostChainHints(input: ChainInput): string[] {
  const ft = (input.findingText || "").toLowerCase();
  const replay: string[] = [];
  const pivot: string[] = [];
  const anomaly: string[] = [];
  for (const c of input.clusters) {
    // 1. battery-replay: a class that fired on >= 2 of the cluster's hosts is one bug across them.
    const byClass = new Map<string, string[]>();
    for (const f of c.found) {
      const a = byClass.get(f.cls) || [];
      if (!a.includes(f.host)) a.push(f.host);
      byClass.set(f.cls, a);
    }
    for (const [cls, hosts] of byClass) {
      if (hosts.length < 2) continue;
      const unwritten = hosts.filter((h) => !ft.includes(h.toLowerCase()));
      if (!unwritten.length) continue; // every affected host already in a finding — nothing to nudge
      replay.push(
        `The ${cls} check fired on ${hosts.length} hosts in "${c.name}" (${nameList(hosts)}) — one bug across the cluster, ` +
        `not ${hosts.length} coincidences. Confirm it on a sample, then record ONE finding naming every affected host ` +
        `(${unwritten.length} of them aren't written up yet).`,
      );
    }
    // 2. dev→prod pivot: a loot-class hit on a non-production host, with prod siblings to carry it to.
    const devLoot = c.found.filter((f) => DEV_HOST.test(f.host) && LOOT_CLASSES.has(f.cls));
    const prod = c.hosts.filter((h) => !DEV_HOST.test(h));
    if (devLoot.length && prod.length) {
      const dh = uniq(devLoot.map((f) => f.host));
      const cls = uniq(devLoot.map((f) => f.cls));
      pivot.push(
        `Non-production host(s) in "${c.name}" exposed ${cls.join("/")} (${nameList(dh)}) — take any secrets, tokens, ` +
        `connection strings or data from them and replay against the production siblings (${nameList(prod)}); check for shared ` +
        `credentials and a debug/verbose mode left on in prod too.`,
      );
    }
    // 3. anomaly seed: the host that broke from its cluster is a lead in itself.
    if (c.anomalies.length) {
      anomaly.push(
        `${c.anomalies.length} host(s) in "${c.name}" answered differently from the cluster (${nameList(c.anomalies)}) — ` +
        `the odd host is where the cluster assumption breaks: a different build/version, debug left on, an extra app, a ` +
        `weaker config. Map each on its own; its difference is often the pivot the identical hosts don't give you.`,
      );
    }
  }
  // Interleave by kind so one noisy cluster doesn't crowd out the others, replay first (most concrete).
  return [...replay, ...pivot, ...anomaly].slice(0, 6);
}
