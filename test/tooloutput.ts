// Per-session tool-output cap: the global default, clamping, the resolver's override precedence,
// and a round-trip through store.setSessionToolOutput. Run:
//   OPERATOR_DB=<scratch>/x.db bun run test/tooloutput.ts
import * as store from "../src/store.ts";
import {
  TOOL_OUTPUT_LIMITS, TOOL_OUTPUT_CEILING, clampLines, clampBytes,
  resolveToolOutput, setSessionToolOutput,
} from "../src/store.ts";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) pass++; else { fail++; console.log("FAIL:", name); } };

store.open();

// clamping: never below a usable floor, never above opencode's own ceiling, rounded to ints
ok("lines clamp to floor", clampLines(1) === 20);
ok("lines clamp to ceiling", clampLines(9999) === 2000);
ok("lines round", clampLines(199.6) === 200);
ok("bytes clamp to floor", clampBytes(1) === 2048);
ok("bytes clamp to ceiling", clampBytes(999999) === 50 * 1024);
ok("ceiling is opencode's own default", TOOL_OUTPUT_CEILING.lines === 2000 && TOOL_OUTPUT_CEILING.bytes === 50 * 1024);

// global default sits inside the ceiling and is leaner than it
ok("default lines in range", TOOL_OUTPUT_LIMITS.max_lines >= 20 && TOOL_OUTPUT_LIMITS.max_lines <= TOOL_OUTPUT_CEILING.lines);
ok("default bytes in range", TOOL_OUTPUT_LIMITS.max_bytes >= 2048 && TOOL_OUTPUT_LIMITS.max_bytes <= TOOL_OUTPUT_CEILING.bytes);
ok("default is leaner than the ceiling", TOOL_OUTPUT_LIMITS.max_lines < TOOL_OUTPUT_CEILING.lines && TOOL_OUTPUT_LIMITS.max_bytes < TOOL_OUTPUT_CEILING.bytes);

// resolver: no override → the global default
ok("empty cfg → default", JSON.stringify(resolveToolOutput({})) === JSON.stringify(TOOL_OUTPUT_LIMITS));
ok("undefined cfg → default", JSON.stringify(resolveToolOutput()) === JSON.stringify(TOOL_OUTPUT_LIMITS));

// resolver: an override wins, independently per field, and is clamped
ok("override lines wins", resolveToolOutput({ toolOutput: { maxLines: 500 } }).max_lines === 500);
ok("one field overridden leaves the other at default", resolveToolOutput({ toolOutput: { maxLines: 500 } }).max_bytes === TOOL_OUTPUT_LIMITS.max_bytes);
ok("override bytes wins", resolveToolOutput({ toolOutput: { maxBytes: 8192 } }).max_bytes === 8192);
const clamped = resolveToolOutput({ toolOutput: { maxLines: 99999, maxBytes: 1 } });
ok("override is clamped to the ceiling/floor", clamped.max_lines === 2000 && clamped.max_bytes === 2048);

// round-trip through a real session row
const id = store.createSession({ title: "t", goalText: "g", scopeJson: "[]", configJson: JSON.stringify({ providerID: "operator-llm", context: "keep me" }) });
setSessionToolOutput(store.getSession(id)!, { maxLines: 300, maxBytes: 20 * 1024 });
let cfg: any = JSON.parse(store.getSession(id)!.config_json);
ok("override persists", cfg.toolOutput.maxLines === 300 && cfg.toolOutput.maxBytes === 20 * 1024);
ok("persisting the override leaves the rest of config alone", cfg.providerID === "operator-llm" && cfg.context === "keep me");
ok("resolver reads the persisted override", resolveToolOutput(cfg).max_lines === 300 && resolveToolOutput(cfg).max_bytes === 20 * 1024);

// setting with out-of-range values clamps on the way in, too
setSessionToolOutput(store.getSession(id)!, { maxLines: 1, maxBytes: 999999 });
cfg = JSON.parse(store.getSession(id)!.config_json);
ok("persist clamps out-of-range values", cfg.toolOutput.maxLines === 20 && cfg.toolOutput.maxBytes === 50 * 1024);

// clearing removes the key and falls back to the default
setSessionToolOutput(store.getSession(id)!, undefined);
cfg = JSON.parse(store.getSession(id)!.config_json);
ok("clearing removes the override key", cfg.toolOutput === undefined);
ok("clearing keeps the rest of config", cfg.providerID === "operator-llm");
ok("cleared session resolves to the default", JSON.stringify(resolveToolOutput(cfg)) === JSON.stringify(TOOL_OUTPUT_LIMITS));

// an empty override (no usable fields) is treated as a clear
setSessionToolOutput(store.getSession(id)!, { maxLines: 0 as any });
cfg = JSON.parse(store.getSession(id)!.config_json);
ok("empty override clears rather than storing junk", cfg.toolOutput === undefined);

console.log(`${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
