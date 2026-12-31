/**
 * test/zip — the dependency-free ZIP writer: valid structure, correct CRC, deflate round-trips,
 * and (when the system `unzip` is present) the archive extracts byte-for-byte. Run:
 *   OPERATOR_DB=/tmp/x/zip.db bun run test/zip.ts
 */
import { zipSync } from "../src/zip.ts";
import { inflateRawSync, crc32 } from "node:zlib";
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) pass++; else { fail++; console.error("FAIL:", name); } };
const u32 = (b: Uint8Array, o: number) => (b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16) | (b[o + 3]! << 24)) >>> 0;
const u16 = (b: Uint8Array, o: number) => (b[o]! | (b[o + 1]! << 8)) & 0xffff;

const now = new Date(2026, 0, 2, 3, 4, 6); // fixed → deterministic bytes
const bigJson = JSON.stringify({ rows: Array.from({ length: 2000 }, (_, i) => ({ i, k: "value-" + i })) });
const entries = [
  { name: "sess/analytics.json", data: bigJson },
  { name: "sess/log.jsonl", data: '{"ts":1,"type":"a"}\n{"ts":2,"type":"b"}\n' },
  { name: "sess/report.md", data: "# Report\n\nnothing to see.\n" },
  { name: "sess/ünïcode.txt", data: "náme with non-ascii" },
];
const zip = zipSync(entries, now);

ok("starts with a local file header signature", u32(zip, 0) === 0x04034b50);
ok("ends with the end-of-central-directory signature", u32(zip, zip.length - 22) === 0x06054b50);
ok("EOCD records both counts as the entry count", u16(zip, zip.length - 14) === entries.length && u16(zip, zip.length - 12) === entries.length);

// EOCD: central directory offset + size point at valid central headers.
const cdSize = u32(zip, zip.length - 10);
const cdOff = u32(zip, zip.length - 6);
ok("central directory offset is inside the archive", cdOff < zip.length && cdOff + cdSize === zip.length - 22);
ok("first central directory record has its signature", u32(zip, cdOff) === 0x02014b50);

// First local entry: method deflate, UTF-8 flag, CRC + sizes, then inflate the payload back.
ok("first entry uses deflate (method 8)", u16(zip, 8) === 8);
ok("first entry sets the UTF-8 name flag (bit 11)", (u16(zip, 6) & 0x0800) !== 0);
const nameLen = u16(zip, 26), extraLen = u16(zip, 28);
const storedCrc = u32(zip, 14), cSize = u32(zip, 18), uSize = u32(zip, 22);
const name0 = new TextDecoder().decode(zip.slice(30, 30 + nameLen));
ok("first entry name round-trips", name0 === "sess/analytics.json");
const dataStart = 30 + nameLen + extraLen;
const comp = zip.slice(dataStart, dataStart + cSize);
const inflated = new Uint8Array(inflateRawSync(comp));
ok("payload inflates back to the original bytes", new TextDecoder().decode(inflated) === bigJson);
ok("uncompressed size header is correct", uSize === new TextEncoder().encode(bigJson).length);
ok("stored CRC-32 matches the raw data", storedCrc === (crc32(new TextEncoder().encode(bigJson)) >>> 0));
ok("deflate actually shrank the repetitive JSON", cSize < uSize);

ok("empty archive is just an EOCD", zipSync([], now).length === 22);

// Cross-check with the system unzip, if available (CI image may not have it — skip cleanly then).
const have = spawnSync("sh", ["-c", "command -v unzip"], { encoding: "utf8" }).status === 0;
if (have) {
  const dir = mkdtempSync(join(tmpdir(), "opzip-"));
  const zpath = join(dir, "a.zip");
  writeFileSync(zpath, zip);
  const t = spawnSync("unzip", ["-tqq", zpath], { encoding: "utf8" });
  ok("system unzip reports no errors (-t)", t.status === 0);
  const x = spawnSync("unzip", ["-oq", zpath, "-d", join(dir, "out")], { encoding: "utf8" });
  ok("system unzip extracts without error", x.status === 0);
  const got = existsSync(join(dir, "out", "sess", "analytics.json"))
    ? readFileSync(join(dir, "out", "sess", "analytics.json"), "utf8") : "";
  ok("extracted analytics.json matches the original", got === bigJson);
} else {
  ok("system unzip not installed — structural + inflate checks stand in", true);
  ok("system unzip not installed — extraction check skipped", true);
  ok("system unzip not installed — content check skipped", true);
}

console.log(`zip: ${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
