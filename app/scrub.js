// Note 263: what leaves this computer. Runs in the browser before anything is encrypted or uploaded.
// • EDI_PI / DoD ID columns: removed. With an org key, replaced by EDI_FP = the same HMAC fingerprint
//   StandsBoard makes (note 248), so roster matching still works. The ID itself never leaves.
// • SSN columns: removed. Date of birth: reduced to "Birth Month" (number), or removed if one exists.
// • Any other column holding 10-digit numbers (could be DoD IDs): removed, and any 10-digit run inside
//   text is blanked.

import { cafrsFingerprint } from './crypto.js';

const ID_HEAD = /^(EDI[_ ]?PI|EDIPI|DOD[_ ]?ID([_ ]?(NO|NUMBER|#))?|DODID|SSN|SOCIAL[_ ]SECURITY.*|SOC[_ ]SEC.*)$/;
const DOB_HEAD = /^(DOB|D\.O\.B\.?|DATE[_ ]?OF[_ ]?BIRTH|BIRTH[_ ]?DATE|BIRTHDATE|BIRTH[_ ]?DT)$/;
const TEN = /(^|\D)\d{10}(?!\d)/;

function head(c) {
  return String(c?.v ?? '').trim().toUpperCase();
}

function headerRow(rows) {
  let best = -1;
  let bestScore = 0;
  for (let i = 0; i < Math.min(rows.length, 15); i++) {
    const r = rows[i] || [];
    const filled = r.filter((c) => c && String(c.v).trim() !== '' && !c.n).length;
    const hit = r.some((c) => ID_HEAD.test(head(c)) || DOB_HEAD.test(head(c)) || head(c) === 'FLT_DATE' || head(c) === 'LNAME');
    const score = filled + (hit ? 100 : 0);
    if (score > bestScore) { best = i; bestScore = score; }
  }
  return best;
}

function monthOf(c) {
  if (!c || c.v === '') return '';
  const s = String(c.v).trim();
  if (c.n) {
    const v = parseFloat(s);
    if (v > 1000 && v < 80000) return String(new Date(Date.UTC(1899, 11, 30) + Math.floor(v) * 86400000).getUTCMonth() + 1);
    return '';
  }
  const names = ['JAN', 'FEB', 'MAR', 'APR', 'MAY', 'JUN', 'JUL', 'AUG', 'SEP', 'OCT', 'NOV', 'DEC'];
  const up = s.toUpperCase();
  for (let i = 0; i < 12; i++) if (up.includes(names[i])) return String(i + 1);
  let m = s.match(/^(\d{4})-(\d{1,2})-\d{1,2}/);
  if (m) return String(parseInt(m[2], 10));
  m = s.match(/^(\d{1,2})[/.-]\d{1,2}[/.-]\d{2,4}/);
  if (m) return String(parseInt(m[1], 10));
  return '';
}

function dropColumns(rows, cols) {
  if (!cols.size) return rows;
  return rows.map((r) => r.filter((_, i) => !cols.has(i)));
}

/**
 * Cleans every sheet. `orgKey` (32 bytes) or null. Returns { sheets, report: [lines], fpCount }.
 */
export async function scrub(book, orgKey) {
  const report = [];
  let fpCount = 0;
  const sheets = [];
  for (const sh of book.sheets) {
    let rows = sh.rows.map((r) => r.map((c) => ({ v: c ? c.v : '', n: c ? c.n : false })));
    const h = headerRow(rows);
    const drop = new Set();
    if (h >= 0) {
      const hdr = rows[h];
      const hasBM = hdr.some((c) => head(c) === 'BIRTH MONTH' || head(c) === 'BIRTH_MONTH');
      for (let i = 0; i < hdr.length; i++) {
        const name = head(hdr[i]);
        if (ID_HEAD.test(name)) {
          const isEDI = /EDI|DOD/.test(name);
          if (isEDI && orgKey) {
            hdr[i] = { v: 'EDI_FP', n: false };
            for (let r = h + 1; r < rows.length; r++) {
              const c = rows[r][i];
              const fp = c ? await cafrsFingerprint(c.v, orgKey) : null;
              rows[r][i] = { v: fp || '', n: false };
              if (fp) fpCount++;
            }
            report.push(`${sh.name}: ${name} replaced by a fingerprint (the ID isn't sent)`);
          } else {
            drop.add(i);
            report.push(`${sh.name}: ${name} removed`);
          }
        } else if (DOB_HEAD.test(name)) {
          if (hasBM) {
            drop.add(i);
            report.push(`${sh.name}: ${name} removed`);
          } else {
            hdr[i] = { v: 'Birth Month', n: false };
            for (let r = h + 1; r < rows.length; r++) rows[r][i] = { v: monthOf(rows[r][i]), n: true };
            report.push(`${sh.name}: ${name} cut to birth month`);
          }
        }
      }
    }
    // Any other column with 10-digit numbers.
    const width = Math.max(0, ...rows.map((r) => r.length));
    for (let i = 0; i < width; i++) {
      if (drop.has(i)) continue;
      if (h >= 0 && head(rows[h][i]) === 'EDI_FP') continue;
      let tens = 0;
      for (let r = h + 1; r < rows.length; r++) {
        const c = rows[r][i];
        if (c && /^\d{10}(\.0+)?$/.test(String(c.v).trim())) tens++;
      }
      if (tens > 0) {
        drop.add(i);
        report.push(`${sh.name}: column ${h >= 0 && rows[h][i] ? '"' + rows[h][i].v + '"' : i + 1} removed (10-digit numbers)`);
      }
    }
    rows = dropColumns(rows, drop);
    let blanked = 0;
    for (const r of rows) {
      for (const c of r) {
        if (!c.n && TEN.test(String(c.v)) && String(c.v).length < 200 && !/^[0-9a-f]{64}$/.test(String(c.v))) {
          c.v = String(c.v).replace(/\d{10}(?!\d)/g, (m, off, s) => (off > 0 && /\d/.test(s[off - 1]) ? m : '[removed]'));
          blanked++;
        }
      }
    }
    if (blanked) report.push(`${sh.name}: ${blanked} 10-digit number(s) blanked inside text`);
    sheets.push({ name: sh.name, rows });
  }
  return { sheets, report, fpCount };
}

/** Header row index and column map for a CAFRS Flight Data sheet (FLT_DATE + ACFT_MDS + HRS), or null. */
export function flightDataHeader(rows) {
  for (let i = 0; i < Math.min(rows.length, 10); i++) {
    const up = (rows[i] || []).map((c) => head(c));
    if (up.includes('FLT_DATE') && up.includes('ACFT_MDS') && (up.includes('HRS') || up.includes('FLT_HRS'))) {
      const col = {};
      up.forEach((n, k) => { if (n && col[n] === undefined) col[n] = k; });
      return { row: i, col };
    }
  }
  return null;
}
