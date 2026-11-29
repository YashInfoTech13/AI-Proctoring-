'use strict';
/* Excel (.xlsx) and Word (.docx) — write branded templates, read uploaded files. Zero dependencies. */
const { writeZip, readZip } = require('./zip');

const X = s => String(s ?? '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c])).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '');
const unX = s => String(s).replace(/&(lt|gt|quot|apos|amp|#\d+|#x[0-9a-f]+);/gi, (m, e) => e === 'lt' ? '<' : e === 'gt' ? '>' : e === 'quot' ? '"' : e === 'apos' ? "'" : e === 'amp' ? '&' : e[1].toLowerCase() === 'x' ? String.fromCodePoint(parseInt(e.slice(2), 16)) : String.fromCodePoint(parseInt(e.slice(1), 10)));

/* ---------- images (logo) ---------- */
function imageInfo(buf) {
  if (!buf || buf.length < 24) return null;
  if (buf[0] === 0x89 && buf.toString('ascii', 1, 4) === 'PNG') return { ext: 'png', mime: 'image/png', w: buf.readUInt32BE(16), h: buf.readUInt32BE(20) };
  if (buf[0] === 0xff && buf[1] === 0xd8) { let p = 2; while (p < buf.length - 9) { if (buf[p] !== 0xff) { p++; continue; } const m = buf[p + 1], len = buf.readUInt16BE(p + 2); if (m >= 0xc0 && m <= 0xcf && m !== 0xc4 && m !== 0xc8 && m !== 0xcc) return { ext: 'jpeg', mime: 'image/jpeg', w: buf.readUInt16BE(p + 7), h: buf.readUInt16BE(p + 5) }; p += 2 + len; } }
  return null;
}
const colName = n => { let s = ''; n++; while (n) { const m = (n - 1) % 26; s = String.fromCharCode(65 + m) + s; n = Math.floor((n - 1) / 26); } return s; };
const colIndex = ref => { let n = 0; for (const ch of ref.replace(/\d+/g, '')) n = n * 26 + ch.charCodeAt(0) - 64; return n - 1; };

/* ---------- XLSX writer ----------
   sheet: { name, rows: [[cell]], widths: [n], merges: ['A1:F1'], validations: [{ sqref, list }], freeze: rowNumber, heights: {row: pt}, image: { buf, col, row, maxH }, hidden }
   cell: string | number | { v, s }   s: 1 header, 2 title, 3 subtitle, 4 body, 5 example, 6 label, 7 note */
function writeXlsx({ sheets, title = 'Template', author = 'ProctorX', brand = '06222E' }) {
  const files = [];
  const styles = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<fonts count="7"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font><font><b/><sz val="18"/><color rgb="FF${brand}"/><name val="Calibri"/></font><font><sz val="10"/><color rgb="FF4A6773"/><name val="Calibri"/></font><font><i/><sz val="10"/><color rgb="FF4A6773"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FF${brand}"/><name val="Calibri"/></font><font><sz val="10"/><color rgb="FFB0004A"/><name val="Calibri"/></font></fonts>
<fills count="5"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF${brand}"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FFEEF8FB"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FFFFF1D2"/></patternFill></fill></fills>
<borders count="2"><border/><border><left style="thin"><color rgb="FFC2DCE5"/></left><right style="thin"><color rgb="FFC2DCE5"/></right><top style="thin"><color rgb="FFC2DCE5"/></top><bottom style="thin"><color rgb="FFC2DCE5"/></bottom></border></borders>
<cellStyleXfs count="1"><xf/></cellStyleXfs>
<cellXfs count="8"><xf/>
<xf fontId="1" fillId="2" borderId="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment wrapText="1" vertical="center" horizontal="center"/></xf>
<xf fontId="2" applyFont="1" applyAlignment="1"><alignment vertical="center"/></xf>
<xf fontId="3" applyFont="1" applyAlignment="1"><alignment wrapText="1" vertical="top"/></xf>
<xf fontId="0" borderId="1" applyBorder="1" applyAlignment="1"><alignment wrapText="1" vertical="top"/></xf>
<xf fontId="4" fillId="3" borderId="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment wrapText="1" vertical="top"/></xf>
<xf fontId="5" fillId="3" borderId="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment wrapText="1" vertical="top"/></xf>
<xf fontId="6" fillId="4" borderId="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment wrapText="1" vertical="top"/></xf>
</cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>`;
  const ct = ['<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>', '<Default Extension="xml" ContentType="application/xml"/>', '<Default Extension="png" ContentType="image/png"/>', '<Default Extension="jpeg" ContentType="image/jpeg"/>', '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>', '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>', '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'];
  const wbSheets = [], wbRels = [];
  sheets.forEach((sh, si) => {
    const n = si + 1;
    ct.push(`<Override PartName="/xl/worksheets/sheet${n}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`);
    wbSheets.push(`<sheet name="${X(sh.name).slice(0, 31)}" sheetId="${n}" ${sh.hidden ? 'state="hidden" ' : ''}r:id="rId${n}"/>`);
    wbRels.push(`<Relationship Id="rId${n}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${n}.xml"/>`);
    const rowsXml = sh.rows.map((row, ri) => {
      const r = ri + 1; const ht = sh.heights && sh.heights[r] ? ` ht="${sh.heights[r]}" customHeight="1"` : '';
      return `<row r="${r}"${ht}>${row.map((c, ci) => {
        if (c == null || c === '') return ''; const cell = typeof c === 'object' ? c : { v: c }; const ref = colName(ci) + r; const s = cell.s ? ` s="${cell.s}"` : '';
        if (cell.v == null || cell.v === '') return `<c r="${ref}"${s}/>`;
        return typeof cell.v === 'number' ? `<c r="${ref}"${s}><v>${cell.v}</v></c>` : `<c r="${ref}"${s} t="inlineStr"><is><t xml:space="preserve">${X(cell.v)}</t></is></c>`;
      }).join('')}</row>`;
    }).join('');
    const cols = sh.widths ? `<cols>${sh.widths.map((w, i) => `<col min="${i + 1}" max="${i + 1}" width="${w}" customWidth="1"/>`).join('')}</cols>` : '';
    const pane = sh.freeze ? `<sheetViews><sheetView workbookViewId="0"${si === 0 ? ' tabSelected="1"' : ''}><pane ySplit="${sh.freeze}" topLeftCell="A${sh.freeze + 1}" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>` : '<sheetViews><sheetView workbookViewId="0"/></sheetViews>';
    const merges = sh.merges && sh.merges.length ? `<mergeCells count="${sh.merges.length}">${sh.merges.map(m => `<mergeCell ref="${m}"/>`).join('')}</mergeCells>` : '';
    const dv = sh.validations && sh.validations.length ? `<dataValidations count="${sh.validations.length}">${sh.validations.map(v => `<dataValidation type="list" allowBlank="1" showErrorMessage="1" errorTitle="Choose from the list" error="Pick one of the values in the dropdown." sqref="${v.sqref}"><formula1>"${X(v.list.join(','))}"</formula1></dataValidation>`).join('')}</dataValidations>` : '';
    let drawing = '';
    if (sh.image && sh.image.buf) {
      const info = imageInfo(sh.image.buf);
      if (info) {
        const maxH = sh.image.maxH || 60; const h = Math.min(maxH, info.h); const w = Math.round(info.w * h / info.h); const EMU = 9525;
        ct.push(`<Override PartName="/xl/drawings/drawing${n}.xml" ContentType="application/vnd.openxmlformats-officedocument.drawing+xml"/>`);
        files.push({ name: `xl/media/logo${n}.${info.ext}`, data: sh.image.buf });
        files.push({ name: `xl/drawings/drawing${n}.xml`, data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><xdr:oneCellAnchor><xdr:from><xdr:col>${sh.image.col || 0}</xdr:col><xdr:colOff>76200</xdr:colOff><xdr:row>${sh.image.row || 0}</xdr:row><xdr:rowOff>57150</xdr:rowOff></xdr:from><xdr:ext cx="${w * EMU}" cy="${h * EMU}"/><xdr:pic><xdr:nvPicPr><xdr:cNvPr id="2" name="Logo"/><xdr:cNvPicPr><a:picLocks noChangeAspect="1"/></xdr:cNvPicPr></xdr:nvPicPr><xdr:blipFill><a:blip r:embed="rId1"/><a:stretch><a:fillRect/></a:stretch></xdr:blipFill><xdr:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="${w * EMU}" cy="${h * EMU}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></xdr:spPr></xdr:pic><xdr:clientData/></xdr:oneCellAnchor></xdr:wsDr>` });
        files.push({ name: `xl/drawings/_rels/drawing${n}.xml.rels`, data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="../media/logo${n}.${info.ext}"/></Relationships>` });
        files.push({ name: `xl/worksheets/_rels/sheet${n}.xml.rels`, data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/drawing" Target="../drawings/drawing${n}.xml"/></Relationships>` });
        drawing = '<drawing r:id="rId1"/>';
      }
    }
    files.push({ name: `xl/worksheets/sheet${n}.xml`, data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">${pane}<sheetFormatPr defaultRowHeight="15"/>${cols}<sheetData>${rowsXml}</sheetData>${merges}${dv}<pageMargins left="0.4" right="0.4" top="0.5" bottom="0.5" header="0.3" footer="0.3"/><pageSetup orientation="landscape" paperSize="9"/>${drawing}</worksheet>` });
  });
  files.push({ name: '[Content_Types].xml', data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">${ct.join('')}</Types>` });
  files.push({ name: '_rels/.rels', data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>' });
  files.push({ name: 'docProps/core.xml', data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><dc:title>${X(title)}</dc:title><dc:creator>${X(author)}</dc:creator></cp:coreProperties>` });
  files.push({ name: 'xl/workbook.xml', data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>${wbSheets.join('')}</sheets></workbook>` });
  files.push({ name: 'xl/_rels/workbook.xml.rels', data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${wbRels.join('')}<Relationship Id="rId${sheets.length + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>` });
  files.push({ name: 'xl/styles.xml', data: styles });
  return writeZip(files);
}

/* ---------- XLSX reader → [{ name, rows: [[string]] }] ---------- */
function readXlsx(buf) {
  const z = readZip(buf); const txt = n => z.has(n) ? z.get(n).toString('utf8') : '';
  const shared = []; const ss = txt('xl/sharedStrings.xml');
  for (const m of ss.matchAll(/<si>([\s\S]*?)<\/si>/g)) shared.push(unX([...m[1].matchAll(/<t[^>]*>([\s\S]*?)<\/t>/g)].map(x => x[1]).join('')));
  const wb = txt('xl/workbook.xml'); const rels = txt('xl/_rels/workbook.xml.rels');
  const relMap = {}; for (const m of rels.matchAll(/<Relationship\b([^>]*)\/?>/g)) { const id = (m[1].match(/Id="([^"]+)"/) || [])[1], t = (m[1].match(/Target="([^"]+)"/) || [])[1]; if (id && t) relMap[id] = t.replace(/^\/?xl\//, '').replace(/^\//, ''); }
  const out = [];
  for (const m of wb.matchAll(/<sheet\b([^>]*)\/?>/g)) {
    const name = unX((m[1].match(/name="([^"]*)"/) || [])[1] || ''); const rid = (m[1].match(/r:id="([^"]+)"/) || [])[1];
    const path = 'xl/' + (relMap[rid] || ''); const xml = txt(path); if (!xml) continue;
    const rows = [];
    for (const r of xml.matchAll(/<row\b([^>]*)>([\s\S]*?)<\/row>/g)) {
      const rn = +((r[1].match(/r="(\d+)"/) || [])[1] || rows.length + 1); const row = [];
      for (const c of r[2].matchAll(/<c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g)) {
        const ref = (c[1].match(/r="([A-Z]+)\d+"/) || [])[1]; const t = (c[1].match(/t="(\w+)"/) || [])[1]; const inner = c[2] || '';
        let v = '';
        if (t === 's') v = shared[+((inner.match(/<v>([\s\S]*?)<\/v>/) || [])[1])] ?? '';
        else if (t === 'inlineStr') v = unX([...inner.matchAll(/<t[^>]*>([\s\S]*?)<\/t>/g)].map(x => x[1]).join(''));
        else if (t === 'b') v = (inner.match(/<v>([\s\S]*?)<\/v>/) || [])[1] === '1' ? 'TRUE' : 'FALSE';
        else v = unX((inner.match(/<v>([\s\S]*?)<\/v>/) || [])[1] || '');
        row[ref ? colIndex(ref) : row.length] = v;
      }
      rows[rn - 1] = Array.from(row, x => x ?? '');
    }
    out.push({ name, rows: Array.from(rows, x => x || []) });
  }
  return out;
}

/* ---------- DOCX writer ----------
   blocks: { h: text, level } | { p: text, bold, size, color, italic, mono } | { table: [[text]], header: true, widths } | { pagebreak: 1 } */
function writeDocx({ blocks, header, title = 'Template', author = 'ProctorX', brand = '06222E' }) {
  const files = []; const hasLogo = header && header.logo && imageInfo(header.logo);
  const run = (t, o = {}) => `<w:r><w:rPr>${o.mono ? '<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:cs="Consolas"/>' : ''}${o.bold ? '<w:b/>' : ''}${o.italic ? '<w:i/>' : ''}${o.color ? `<w:color w:val="${o.color}"/>` : ''}${o.size ? `<w:sz w:val="${o.size * 2}"/><w:szCs w:val="${o.size * 2}"/>` : ''}</w:rPr>${String(t).split('\n').map((ln, i) => (i ? '<w:br/>' : '') + `<w:t xml:space="preserve">${X(ln)}</w:t>`).join('')}</w:r>`;
  const para = (t, o = {}) => `<w:p><w:pPr>${o.style ? `<w:pStyle w:val="${o.style}"/>` : ''}<w:spacing w:after="${o.after ?? 80}"/>${o.shade ? `<w:shd w:val="clear" w:color="auto" w:fill="${o.shade}"/>` : ''}</w:pPr>${Array.isArray(t) ? t.map(x => run(x.t, x)).join('') : run(t, o)}</w:p>`;
  const body = blocks.map(b => {
    if (b.h) return para(b.h, { style: b.level === 2 ? 'Heading2' : 'Heading1' });
    if (b.pagebreak) return '<w:p><w:r><w:br w:type="page"/></w:r></w:p>';
    if (b.table) {
      const cols = b.table[0].length; const widths = b.widths || Array(cols).fill(Math.floor(9600 / cols));
      return `<w:tbl><w:tblPr><w:tblW w:w="${widths.reduce((s, x) => s + x, 0)}" w:type="dxa"/><w:tblBorders>${['top', 'left', 'bottom', 'right', 'insideH', 'insideV'].map(s => `<w:${s} w:val="single" w:sz="4" w:color="C2DCE5"/>`).join('')}</w:tblBorders><w:tblCellMar><w:left w:w="80" w:type="dxa"/><w:right w:w="80" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid>${widths.map(w => `<w:gridCol w:w="${w}"/>`).join('')}</w:tblGrid>${b.table.map((row, ri) => `<w:tr>${row.map((c, ci) => `<w:tc><w:tcPr><w:tcW w:w="${widths[ci]}" w:type="dxa"/>${ri === 0 && b.header ? `<w:shd w:val="clear" w:color="auto" w:fill="${brand}"/>` : ''}</w:tcPr>${para(c, ri === 0 && b.header ? { bold: true, color: 'FFFFFF', size: 10, after: 0 } : { size: 10, after: 0 })}</w:tc>`).join('')}</w:tr>`).join('')}</w:tbl>${para('', { after: 60 })}`;
    }
    return para(b.p ?? '', b);
  }).join('');
  let hdr = '';
  if (header) {
    let pic = '';
    if (hasLogo) {
      const info = imageInfo(header.logo); const h = 48; const w = Math.round(info.w * h / info.h); const EMU = 9525;
      files.push({ name: `word/media/logo.${info.ext}`, data: header.logo });
      pic = `<w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="114300"><wp:extent cx="${w * EMU}" cy="${h * EMU}"/><wp:docPr id="1" name="Logo"/><a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:nvPicPr><pic:cNvPr id="1" name="Logo"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="rIdLogo"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="${w * EMU}" cy="${h * EMU}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r>`;
    }
    hdr = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"><w:tbl><w:tblPr><w:tblW w:w="9600" w:type="dxa"/><w:tblBorders><w:bottom w:val="single" w:sz="12" w:color="${brand}"/></w:tblBorders></w:tblPr><w:tblGrid><w:gridCol w:w="1300"/><w:gridCol w:w="8300"/></w:tblGrid><w:tr><w:tc><w:tcPr><w:tcW w:w="1300" w:type="dxa"/><w:vAlign w:val="center"/></w:tcPr><w:p>${pic}</w:p></w:tc><w:tc><w:tcPr><w:tcW w:w="8300" w:type="dxa"/><w:vAlign w:val="center"/></w:tcPr>${para(header.title, { bold: true, size: 15, color: brand, after: 0 })}${(header.lines || []).map(l => para(l, { size: 8.5, color: '4A6773', after: 0 })).join('')}</w:tc></w:tr></w:tbl><w:p/></w:hdr>`;
    files.push({ name: 'word/header1.xml', data: hdr });
    files.push({ name: 'word/_rels/header1.xml.rels', data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${hasLogo ? `<Relationship Id="rIdLogo" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/logo.${imageInfo(header.logo).ext}"/>` : ''}</Relationships>` });
  }
  files.push({ name: 'word/document.xml', data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body>${body}<w:sectPr>${header ? '<w:headerReference w:type="default" r:id="rIdHdr"/>' : ''}<w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1300" w:right="1000" w:bottom="1000" w:left="1000" w:header="500" w:footer="500" w:gutter="0"/></w:sectPr></w:body></w:document>` });
  files.push({ name: 'word/styles.xml', data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/><w:sz w:val="21"/></w:rPr></w:rPrDefault></w:docDefaults><w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style><w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:pPr><w:spacing w:before="240" w:after="120"/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:color w:val="${brand}"/><w:sz w:val="32"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:pPr><w:spacing w:before="200" w:after="80"/><w:outlineLvl w:val="1"/></w:pPr><w:rPr><w:b/><w:color w:val="${brand}"/><w:sz w:val="25"/></w:rPr></w:style></w:styles>` });
  files.push({ name: 'word/_rels/document.xml.rels', data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rIdStyles" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>${header ? '<Relationship Id="rIdHdr" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/header" Target="header1.xml"/>' : ''}</Relationships>` });
  files.push({ name: '[Content_Types].xml', data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/><Default Extension="jpeg" ContentType="image/jpeg"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>${header ? '<Override PartName="/word/header1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/>' : ''}<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>` });
  files.push({ name: '_rels/.rels', data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>' });
  files.push({ name: 'docProps/core.xml', data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>${X(title)}</dc:title><dc:creator>${X(author)}</dc:creator></cp:coreProperties>` });
  return writeZip(files);
}

/* ---------- DOCX reader → { lines: [string], tables: [[[cell]]] } ---------- */
function readDocx(buf) {
  const z = readZip(buf); const xml = (z.get('word/document.xml') || Buffer.from('')).toString('utf8');
  if (!xml) throw new Error('This Word file has no document body.');
  const ptext = p => unX(p.replace(/<w:tab\/>/g, '\t').replace(/<w:br[^>]*\/>/g, '\n').replace(/<w:t(?:\s[^>]*)?>([\s\S]*?)<\/w:t>/g, '\u0001$1\u0002').replace(/<[^>]+>/g, '').replace(/\u0001|\u0002/g, ''));
  const lines = []; const tables = [];
  const bodyXml = xml.replace(/<w:tbl>[\s\S]*?<\/w:tbl>/g, t => { const rows = [...t.matchAll(/<w:tr[\s>][\s\S]*?<\/w:tr>/g)].map(r => [...r[0].matchAll(/<w:tc>[\s\S]*?<\/w:tc>/g)].map(c => [...c[0].matchAll(/<w:p[\s>][\s\S]*?<\/w:p>/g)].map(p => ptext(p[0])).join('\n').trim())); tables.push(rows); return `\u0003TABLE${tables.length - 1}\u0003`; });
  for (const m of bodyXml.matchAll(/\u0003TABLE(\d+)\u0003|<w:p[\s>][\s\S]*?<\/w:p>/g)) {
    if (m[1] != null) { for (const row of tables[+m[1]]) lines.push(row.join('\t')); continue; }
    const auto = /<w:numPr>/.test(m[0]); const t = ptext(m[0]); lines.push(...t.split('\n'));
    if (auto && t.trim()) lines[lines.length - 1] = lines[lines.length - 1];
  }
  return { lines, tables };
}
module.exports = { writeXlsx, readXlsx, writeDocx, readDocx, imageInfo, colName };
