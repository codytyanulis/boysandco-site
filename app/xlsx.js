// Small .xlsx / .csv reader and writer for the upload scrubber (note 263). No outside library:
// unzip/zip with the browser's own deflate, sheets read and rebuilt from cell values only, so nothing
// that was removed (EDI_PI, dates of birth) can survive in shared strings, comments or hidden parts.

const te = new TextEncoder();
const td = new TextDecoder();

// ---- zip ----

function u16(b, i) { return b[i] | (b[i + 1] << 8); }
function u32(b, i) { return (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24)) >>> 0; }

async function pipe(bytes, stream) {
  const s = new Blob([bytes]).stream().pipeThrough(stream);
  return new Uint8Array(await new Response(s).arrayBuffer());
}

async function unzip(buf) {
  const b = new Uint8Array(buf);
  let eocd = -1;
  for (let i = b.length - 22; i >= Math.max(0, b.length - 65557); i--) {
    if (u32(b, i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('Not an .xlsx file');
  const count = u16(b, eocd + 10);
  let p = u32(b, eocd + 16);
  const out = {};
  for (let n = 0; n < count; n++) {
    if (u32(b, p) !== 0x02014b50) break;
    const method = u16(b, p + 10);
    const comp = u32(b, p + 20);
    const nameLen = u16(b, p + 28);
    const extraLen = u16(b, p + 30);
    const commentLen = u16(b, p + 32);
    const local = u32(b, p + 42);
    const name = td.decode(b.subarray(p + 46, p + 46 + nameLen));
    p += 46 + nameLen + extraLen + commentLen;
    if (!name.startsWith('xl/') || !name.endsWith('.xml')) continue;
    if (!(name.includes('sharedStrings') || name.includes('worksheets/sheet') || name === 'xl/workbook.xml')) continue;
    const start = local + 30 + u16(b, local + 26) + u16(b, local + 28);
    const raw = b.subarray(start, start + comp);
    if (method === 0) out[name] = raw.slice();
    else if (method === 8) out[name] = await pipe(raw, new DecompressionStream('deflate-raw'));
  }
  return out;
}

const CRC = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(b) {
  let c = 0xffffffff;
  for (let i = 0; i < b.length; i++) c = CRC[(c ^ b[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

async function zip(files) {
  const parts = [];
  const central = [];
  let offset = 0;
  for (const [name, text] of files) {
    const nameB = te.encode(name);
    const data = te.encode(text);
    const comp = await pipe(data, new CompressionStream('deflate-raw'));
    const crc = crc32(data);
    const h = new DataView(new ArrayBuffer(30));
    h.setUint32(0, 0x04034b50, true); h.setUint16(4, 20, true); h.setUint16(6, 0x0800, true);
    h.setUint16(8, 8, true); h.setUint32(14, crc, true); h.setUint32(18, comp.length, true);
    h.setUint32(22, data.length, true); h.setUint16(26, nameB.length, true);
    parts.push(new Uint8Array(h.buffer), nameB, comp);
    const c = new DataView(new ArrayBuffer(46));
    c.setUint32(0, 0x02014b50, true); c.setUint16(4, 20, true); c.setUint16(6, 20, true); c.setUint16(8, 0x0800, true);
    c.setUint16(10, 8, true); c.setUint32(16, crc, true); c.setUint32(20, comp.length, true);
    c.setUint32(24, data.length, true); c.setUint16(28, nameB.length, true); c.setUint32(42, offset, true);
    central.push(new Uint8Array(c.buffer), nameB);
    offset += 30 + nameB.length + comp.length;
  }
  const cdSize = central.reduce((s, x) => s + x.length, 0);
  const e = new DataView(new ArrayBuffer(22));
  e.setUint32(0, 0x06054b50, true); e.setUint16(8, files.length, true); e.setUint16(10, files.length, true);
  e.setUint32(12, cdSize, true); e.setUint32(16, offset, true);
  const all = [...parts, ...central, new Uint8Array(e.buffer)];
  const out = new Uint8Array(all.reduce((s, x) => s + x.length, 0));
  let o = 0;
  for (const x of all) { out.set(x, o); o += x.length; }
  return out;
}

// ---- xlsx read ----
// A cell is { v: string, n: boolean } (n = number cell, kept as a number when written back).

function xml(bytes) {
  return new DOMParser().parseFromString(td.decode(bytes), 'application/xml');
}

function tags(node, name) {
  return Array.from(node.getElementsByTagNameNS('*', name));
}

function column(ref) {
  let n = 0;
  for (const ch of ref.toUpperCase()) {
    const a = ch.charCodeAt(0);
    if (a < 65 || a > 90) break;
    n = n * 26 + (a - 64);
  }
  return Math.max(0, n - 1);
}

export async function readXLSX(buf) {
  const files = await unzip(buf);
  const shared = files['xl/sharedStrings.xml']
    ? tags(xml(files['xl/sharedStrings.xml']), 'si').map((si) => tags(si, 't').map((t) => t.textContent).join(''))
    : [];
  const names = files['xl/workbook.xml'] ? tags(xml(files['xl/workbook.xml']), 'sheet').map((s) => s.getAttribute('name')) : [];
  const sheetFiles = Object.keys(files).filter((k) => k.startsWith('xl/worksheets/sheet'))
    .sort((a, b) => (parseInt(a.replace(/\D/g, ''), 10) || 0) - (parseInt(b.replace(/\D/g, ''), 10) || 0));
  const sheets = sheetFiles.map((f, i) => {
    const rows = [];
    for (const r of tags(xml(files[f]), 'row')) {
      const row = [];
      let col = -1;
      for (const c of tags(r, 'c')) {
        const ref = c.getAttribute('r');
        col = ref ? column(ref) : col + 1;
        const t = c.getAttribute('t') || '';
        const v = tags(c, 'v')[0]?.textContent ?? '';
        let cell;
        if (t === 's') cell = { v: shared[parseInt(v, 10)] ?? '', n: false };
        else if (t === 'inlineStr') cell = { v: tags(c, 't').map((x) => x.textContent).join(''), n: false };
        else if (t === 'str' || t === 'e') cell = { v, n: false };
        else cell = { v, n: v !== '' };
        row[col] = cell;
      }
      for (let k = 0; k < row.length; k++) if (!row[k]) row[k] = { v: '', n: false };
      rows.push(row);
    }
    return { name: names[i] || 'Sheet' + (i + 1), rows };
  });
  return { sheets };
}

// ---- xlsx write ----

function esc(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '');
}

function colName(i) {
  let s = '';
  let n = i + 1;
  while (n > 0) { const m = (n - 1) % 26; s = String.fromCharCode(65 + m) + s; n = Math.floor((n - 1) / 26); }
  return s;
}

export async function writeXLSX(sheets) {
  const strings = [];
  const index = new Map();
  const sid = (s) => {
    if (!index.has(s)) { index.set(s, strings.length); strings.push(s); }
    return index.get(s);
  };
  const sheetXML = sheets.map((sh) => {
    const rows = sh.rows.map((row, r) => {
      const cells = row.map((c, i) => {
        if (!c || c.v === '' || c.v == null) return '';
        const ref = colName(i) + (r + 1);
        if (c.n && /^-?\d+(\.\d+)?([eE][-+]?\d+)?$/.test(c.v)) return `<c r="${ref}"><v>${c.v}</v></c>`;
        return `<c r="${ref}" t="s"><v>${sid(String(c.v))}</v></c>`;
      }).join('');
      return `<row r="${r + 1}">${cells}</row>`;
    }).join('');
    return '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
      + '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>' + rows + '</sheetData></worksheet>';
  });
  const ns = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main';
  const rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
  const files = [
    ['[Content_Types].xml', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
      + '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
      + '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
      + sheets.map((_, i) => `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`).join('')
      + '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>'
      + '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>'],
    ['_rels/.rels', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
      + '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'],
    ['xl/workbook.xml', `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="${ns}" xmlns:r="${rel}"><sheets>`
      + sheets.map((s, i) => `<sheet name="${esc((s.name || 'Sheet' + (i + 1)).slice(0, 31))}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`).join('')
      + '</sheets></workbook>'],
    ['xl/_rels/workbook.xml.rels', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
      + sheets.map((_, i) => `<Relationship Id="rId${i + 1}" Type="${rel}/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`).join('')
      + `<Relationship Id="rId${sheets.length + 1}" Type="${rel}/sharedStrings" Target="sharedStrings.xml"/>`
      + `<Relationship Id="rId${sheets.length + 2}" Type="${rel}/styles" Target="styles.xml"/></Relationships>`],
    ['xl/styles.xml', `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="${ns}"><fonts count="1"><font><sz val="11"/><name val="Calibri"/></font></fonts>`
      + '<fills count="1"><fill><patternFill patternType="none"/></fill></fills><borders count="1"><border/></borders>'
      + '<cellStyleXfs count="1"><xf/></cellStyleXfs><cellXfs count="1"><xf/></cellXfs></styleSheet>'],
    ...sheetXML.map((x, i) => [`xl/worksheets/sheet${i + 1}.xml`, x]),
  ];
  // Shared strings last: every sheet has been walked by now.
  files.push(['xl/sharedStrings.xml', `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="${ns}" count="${strings.length}" uniqueCount="${strings.length}">`
    + strings.map((s) => `<si><t xml:space="preserve">${esc(s)}</t></si>`).join('') + '</sst>']);
  return zip(files);
}

// ---- csv ----

export function readCSV(text) {
  const rows = [];
  let row = [];
  let cell = '';
  let q = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (q) {
      if (ch === '"' && text[i + 1] === '"') { cell += '"'; i++; }
      else if (ch === '"') q = false;
      else cell += ch;
    } else if (ch === '"') q = true;
    else if (ch === ',') { row.push(cell); cell = ''; }
    else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && text[i + 1] === '\n') i++;
      row.push(cell); rows.push(row); row = []; cell = '';
    } else cell += ch;
  }
  if (cell !== '' || row.length) { row.push(cell); rows.push(row); }
  const numeric = /^-?\d+(\.\d+)?$/;
  return { sheets: [{ name: 'Sheet1', rows: rows.map((r) => r.map((v) => ({ v, n: numeric.test(v) }))) }] };
}

export function writeCSV(sheet) {
  return sheet.rows.map((r) => r.map((c) => {
    const v = c ? String(c.v) : '';
    return /[",\n\r]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v;
  }).join(',')).join('\r\n');
}
