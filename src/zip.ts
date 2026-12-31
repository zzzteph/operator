/**
 * zip — a tiny, dependency-free ZIP archive writer (DEFLATE, method 8).
 *
 * Bun's node:zlib gives us raw deflate + CRC-32, so a session's analytics + logs ship as one
 * compressed .zip without pulling in a zip library or shelling out to a `zip` binary the runtime
 * image may not have. JSON/NDJSON exports compress ~10x, so a 76 MB raw export becomes a few MB.
 *
 * Scope: 32-bit sizes only (no ZIP64) — fine for exports of tens/hundreds of MB; a single entry at
 * or past 4 GiB would need ZIP64, which we don't emit. Entry names are stored UTF-8 (general-purpose
 * flag bit 11 set) so non-ASCII paths round-trip.
 */
import { deflateRawSync, crc32 } from "node:zlib";

export interface ZipEntry {
  /** Path inside the archive, e.g. "session/analytics.json". */
  name: string;
  /** File bytes; a string is encoded UTF-8. */
  data: Uint8Array | string;
}

/** DOS date/time packing for a ZIP header (local time, 2-second resolution). */
function dosDateTime(d: Date): { time: number; date: number } {
  const time = (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1);
  const year = Math.max(1980, d.getFullYear());
  const date = ((year - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
  return { time: time & 0xffff, date: date & 0xffff };
}

/**
 * Build a ZIP archive (DEFLATE) from the given entries. Pure and in-memory: no deps, no disk, no
 * child process. Deterministic for a fixed `now`.
 */
export function zipSync(entries: ZipEntry[], now: Date = new Date()): Uint8Array {
  const enc = new TextEncoder();
  const { time, date } = dosDateTime(now);
  const parts: Uint8Array[] = [];       // local headers + data, in order
  const central: Uint8Array[] = [];     // central directory records
  let offset = 0;                       // running offset of the next local header

  for (const e of entries) {
    const nameBytes = enc.encode(e.name);
    const raw = typeof e.data === "string" ? enc.encode(e.data) : e.data;
    const comp = new Uint8Array(deflateRawSync(raw));
    const crc = crc32(raw) >>> 0;
    const uSize = raw.length >>> 0;
    const cSize = comp.length >>> 0;

    const lh = new DataView(new ArrayBuffer(30));
    lh.setUint32(0, 0x04034b50, true);  // local file header signature
    lh.setUint16(4, 20, true);          // version needed to extract (2.0)
    lh.setUint16(6, 0x0800, true);      // flags: bit 11 = UTF-8 name
    lh.setUint16(8, 8, true);           // compression method: deflate
    lh.setUint16(10, time, true);
    lh.setUint16(12, date, true);
    lh.setUint32(14, crc, true);
    lh.setUint32(18, cSize, true);
    lh.setUint32(22, uSize, true);
    lh.setUint16(26, nameBytes.length, true);
    lh.setUint16(28, 0, true);          // extra field length
    parts.push(new Uint8Array(lh.buffer), nameBytes, comp);

    const ch = new DataView(new ArrayBuffer(46));
    ch.setUint32(0, 0x02014b50, true);  // central directory header signature
    ch.setUint16(4, 20, true);          // version made by
    ch.setUint16(6, 20, true);          // version needed
    ch.setUint16(8, 0x0800, true);      // flags
    ch.setUint16(10, 8, true);          // method
    ch.setUint16(12, time, true);
    ch.setUint16(14, date, true);
    ch.setUint32(16, crc, true);
    ch.setUint32(20, cSize, true);
    ch.setUint32(24, uSize, true);
    ch.setUint16(28, nameBytes.length, true);
    ch.setUint16(30, 0, true);          // extra field length
    ch.setUint16(32, 0, true);          // comment length
    ch.setUint16(34, 0, true);          // disk number start
    ch.setUint16(36, 0, true);          // internal attributes
    ch.setUint32(38, 0, true);          // external attributes
    ch.setUint32(42, offset, true);     // relative offset of local header
    central.push(new Uint8Array(ch.buffer), nameBytes);

    offset += 30 + nameBytes.length + cSize;
  }

  const centralStart = offset;
  let centralSize = 0;
  for (const c of central) centralSize += c.length;

  const eocd = new DataView(new ArrayBuffer(22));
  eocd.setUint32(0, 0x06054b50, true);  // end of central directory signature
  eocd.setUint16(4, 0, true);           // this disk
  eocd.setUint16(6, 0, true);           // disk with central directory
  eocd.setUint16(8, entries.length & 0xffff, true);
  eocd.setUint16(10, entries.length & 0xffff, true);
  eocd.setUint32(12, centralSize >>> 0, true);
  eocd.setUint32(16, centralStart >>> 0, true);
  eocd.setUint16(20, 0, true);          // comment length

  const all = [...parts, ...central, new Uint8Array(eocd.buffer)];
  let total = 0;
  for (const p of all) total += p.length;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of all) { out.set(p, pos); pos += p.length; }
  return out;
}
