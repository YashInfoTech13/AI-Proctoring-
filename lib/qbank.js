'use strict';
/* Question-bank templates (Excel / Word / CSV) branded with the college, and a tolerant parser that
   turns an uploaded Excel, Word, PDF or CSV file into questions with Bloom's level and CO-PO mapping. */
const { writeXlsx, readXlsx, writeDocx, readDocx } = require('./ooxml');
const { extractText } = require('./pdftext');

const TYPES = { MCQ: 'mcq', MSQ: 'msq', TF: 'tf', NUM: 'num', FILL: 'fill', SHORT: 'short', LONG: 'short', DESCRIPTIVE: 'short', SUBJECTIVE: 'short', CODE: 'code', PROGRAM: 'code', PROGRAMMING: 'code' };
const TYPE_LABEL = { mcq: 'MCQ', msq: 'MSQ', tf: 'TF', num: 'NUM', fill: 'FILL', short: 'SHORT', code: 'CODE' };
const TYPE_NAME = { mcq: 'Single-correct MCQ', msq: 'Multiple-correct MCQ', tf: 'True / False', num: 'Numerical', fill: 'Fill in the blank', short: 'Subjective (written)', code: 'Programming' };
const BLOOM = [['L1', 'Remember', 'define, list, recall, name, state'], ['L2', 'Understand', 'explain, describe, classify, summarise'], ['L3', 'Apply', 'solve, use, compute, implement, demonstrate'], ['L4', 'Analyse', 'compare, differentiate, examine, debug'], ['L5', 'Evaluate', 'justify, assess, critique, choose'], ['L6', 'Create', 'design, construct, develop, formulate']];
const DIFF = ['Easy', 'Medium', 'Hard'];
const LANGS = { python: 'python', py: 'python', python3: 'python', javascript: 'javascript', js: 'javascript', node: 'javascript', c: 'c', 'c++': 'cpp', cpp: 'cpp', java: 'java' };
const POS = ['PO1 Engineering knowledge', 'PO2 Problem analysis', 'PO3 Design/development of solutions', 'PO4 Conduct investigations', 'PO5 Modern tool usage', 'PO6 Engineer and society', 'PO7 Environment and sustainability', 'PO8 Ethics', 'PO9 Individual and team work', 'PO10 Communication', 'PO11 Project management and finance', 'PO12 Life-long learning'];
const DEF_MARKS = { mcq: 1, msq: 2, tf: 1, num: 2, fill: 1, short: 5, code: 10 };

/* columns: key, header, width, aliases used to recognise reordered / renamed headers */
const COLS = [
  ['sno', 'S.No', 6, ['sno', 'sr', 'srno', 'no', 'qno', 'serial']],
  ['section', 'Section', 13, ['section', 'part']],
  ['type', 'Type', 9, ['type', 'qtype', 'questiontype']],
  ['text', 'Question', 46, ['question', 'questiontext', 'text', 'q']],
  ['A', 'Option A', 16, ['optiona', 'opta', 'a', 'option1']], ['B', 'Option B', 16, ['optionb', 'optb', 'b', 'option2']], ['C', 'Option C', 16, ['optionc', 'optc', 'c', 'option3']], ['D', 'Option D', 16, ['optiond', 'optd', 'd', 'option4']], ['E', 'Option E', 12, ['optione', 'opte', 'e', 'option5']], ['F', 'Option F', 12, ['optionf', 'optf', 'f', 'option6']],
  ['answer', 'Correct Answer / Model Answer', 30, ['correctanswer', 'answer', 'correctanswermodelanswer', 'key', 'modelanswer', 'solution', 'ans']],
  ['marks', 'Marks', 7, ['marks', 'mark', 'points', 'score']],
  ['bloom', "Bloom's Level", 13, ['bloomslevel', 'bloom', 'blooms', 'bloomlevel', 'btl', 'bl', 'rbt', 'rbtlevel', 'cognitivelevel']],
  ['co', 'CO', 7, ['co', 'courseoutcome', 'cos', 'comapping']],
  ['po', 'PO / PSO', 13, ['po', 'popso', 'programoutcome', 'pos', 'pomapping']],
  ['difficulty', 'Difficulty', 10, ['difficulty', 'level', 'difficultylevel', 'complexity']],
  ['topic', 'Unit / Topic', 16, ['unittopic', 'unit', 'topic', 'chapter', 'module']],
  ['keywords', 'Keywords (SHORT)', 22, ['keywords', 'keywordsshort', 'keyword', 'keypoints']],
  ['tol', 'Tolerance (NUM)', 10, ['tolerancenum', 'tolerance', 'tol']],
  ['lang', 'Language (CODE)', 11, ['languagecode', 'language', 'lang']],
  ['tests', 'Test Cases (CODE)', 34, ['testcasescode', 'testcases', 'tests', 'test']],
  ['starter', 'Starter Code (CODE)', 24, ['startercodecode', 'startercode', 'starter', 'template']],
];
const norm = s => String(s ?? '').toLowerCase().replace(/[^a-z0-9]/g, '');

/* ---------------- normalisers ---------------- */
const bloomOf = v => { const s = String(v ?? '').trim(); if (!s) return ''; const m = s.match(/(?:^|[^a-z])(?:l|k|btl|level)?\s*-?\s*([1-6])(?![0-9])/i); if (m) return 'L' + m[1]; const i = BLOOM.findIndex(b => norm(s).startsWith(norm(b[1]).slice(0, 5))); return i >= 0 ? BLOOM[i][0] : null; };
const coOf = v => { const s = String(v ?? '').trim(); if (!s) return ''; const m = s.match(/^(?:co)?\s*-?\s*(\d{1,2})$/i); return m ? 'CO' + +m[1] : (/^co\d{1,2}(,\s*co\d{1,2})*$/i.test(s.replace(/\s/g, '')) ? s.toUpperCase().replace(/\s/g, '').split(',')[0] : null); };
const posOf = v => String(v ?? '').split(/[,;/&\s]+/).map(x => x.trim().toUpperCase()).filter(Boolean).map(x => /^\d+$/.test(x) ? 'PO' + +x : x).filter(x => /^(PO|PSO)\d{1,2}$/.test(x));
const diffOf = v => { const s = norm(v); if (!s) return ''; if (/^(e|easy|low|simple|1)$/.test(s)) return 'Easy'; if (/^(m|med|medium|moderate|average|2)$/.test(s)) return 'Medium'; if (/^(h|hard|difficult|high|tough|3)$/.test(s)) return 'Hard'; return null; };
const unesc = s => String(s ?? '').replace(/\\n/g, '\n').replace(/\\t/g, '\t');
function parseTests(v) {
  const out = []; if (!v) return out;
  for (let line of String(v).split(/\r?\n|\s\|\|\s/)) {
    line = line.trim(); if (!line) continue; let hidden = false;
    const h = line.match(/^\[?\s*(hidden|h|private)\s*\]?\s*[:\-]?\s*/i); if (h) { hidden = true; line = line.slice(h[0].length); }
    const k = line.indexOf('=>'); if (k < 0) continue;
    out.push({ input: unesc(line.slice(0, k).trim()).replace(/\n?$/, '\n'), output: unesc(line.slice(k + 2).trim()), hidden });
  }
  return out;
}
function letterIdx(s, opts) {
  s = String(s ?? '').trim(); if (!s) return -1;
  const m = s.match(/^\(?\s*(?:option\s*)?([a-f])\s*\)?\.?$/i); if (m) return m[1].toUpperCase().charCodeAt(0) - 65;
  if (/^[1-6]$/.test(s) && opts.length >= +s && !opts.some(o => o.trim() === s)) return +s - 1;
  return opts.findIndex(o => o.trim().toLowerCase() === s.toLowerCase());
}

/* raw: { type, text, options[], answer, marks, bloom, co, po, difficulty, topic, keywords, tol, lang, tests, starter, section } → { q, errors[], warnings[] } */
function buildQuestion(raw) {
  const errors = [], warnings = []; const T = String(raw.type ?? '').trim().toUpperCase().replace(/[^A-Z]/g, '');
  let type = TYPES[T] || (T === 'TRUEFALSE' || T === 'TRUEORFALSE' ? 'tf' : T === 'NUMERIC' || T === 'NUMERICAL' ? 'num' : T === 'FIB' || T === 'FILLINTHEBLANK' || T === 'BLANK' ? 'fill' : T === 'MCQS' || T === 'SCQ' || T === 'SINGLE' ? 'mcq' : T === 'MCQM' || T === 'MULTIPLE' || T === 'MAQ' ? 'msq' : null);
  const text = String(raw.text ?? '').trim(); const options = (raw.options || []).map(o => String(o ?? '').trim()).filter(Boolean);
  if (!type && text) { if (options.length >= 2) type = 'mcq'; else if (raw.tests) type = 'code'; else { type = 'short'; warnings.push('Type was blank — treated as SHORT (subjective).'); } }
  if (!type) errors.push(`Unknown type "${raw.type}". Use MCQ, MSQ, TF, NUM, FILL, SHORT or CODE.`);
  if (!text) errors.push('Question text is empty.'); else if (text.length > 5000) errors.push('Question is longer than 5000 characters.');
  const q = { type, text: text.slice(0, 5000) };
  const ans = String(raw.answer ?? '').trim();
  if (type === 'mcq') {
    if (options.length < 2) errors.push('MCQ needs at least two options (Option A, Option B …).');
    const i = letterIdx(ans, options); if (i < 0 || i >= options.length) errors.push(ans ? `Correct answer "${ans}" does not match any option. Use the letter (A–F).` : 'Correct answer is missing — write the option letter, e.g. B.'); q.options = options; q.answer = i;
  } else if (type === 'msq') {
    if (options.length < 2) errors.push('MSQ needs at least two options.');
    const idx = [...new Set(ans.split(/[,;\s/&]+|and/i).map(x => letterIdx(x, options)).filter(i => i >= 0 && i < options.length))].sort();
    if (!idx.length) errors.push('Correct answers missing — write the letters, e.g. A, C.'); q.options = options; q.answers = idx;
  } else if (type === 'tf') {
    const s = norm(ans); const v = /^(t|true|yes|y|1|correct)$/.test(s) ? 0 : /^(f|false|no|n|0|incorrect|wrong)$/.test(s) ? 1 : -1;
    if (v < 0) errors.push('True/False answer must be True or False.'); q.options = ['True', 'False']; q.answer = v;
  } else if (type === 'num') {
    const m = ans.replace(/,/g, '').match(/^(-?\d+(?:\.\d+)?(?:e-?\d+)?)\s*(.*)$/i);
    if (!m) errors.push(`Numerical answer "${ans}" is not a number.`); else { q.answer = +m[1]; if (m[2]) q.unit = m[2].slice(0, 20); }
    const tol = parseFloat(raw.tol); q.tol = Number.isFinite(tol) && tol >= 0 ? tol : 0;
  } else if (type === 'fill') {
    const acc = ans.split(/\s*\|\s*|\s*;\s*|\s+\/\s+/).map(s => s.trim()).filter(Boolean);
    if (!acc.length) errors.push('Fill-in-the-blank needs at least one accepted answer (separate alternatives with | ).'); q.accepted = acc.slice(0, 10); q.cs = false;
    if (!/_{2,}/.test(text)) q.text += ' ____';
  } else if (type === 'short') {
    q.model = ans.slice(0, 6000); q.keywords = String(raw.keywords ?? '').split(/[,;|]/).map(s => s.trim().toLowerCase()).filter(Boolean).slice(0, 25);
    if (!q.model && !q.keywords.length) warnings.push('No model answer or keywords — this answer will be marked manually.');
    else if (!q.model) warnings.push('No model answer — marked by keywords only.');
  } else if (type === 'code') {
    const L = LANGS[norm(raw.lang) === 'cpp' ? 'cpp' : String(raw.lang ?? '').trim().toLowerCase()] || (raw.lang ? null : 'python');
    if (!L) errors.push(`Language "${raw.lang}" is not supported. Use Python, JavaScript, C, C++ or Java.`); q.lang = L || 'python';
    q.tests = parseTests(raw.tests); if (!q.tests.length) errors.push('Programming question needs at least one test case: input => expected output.');
    else if (!q.tests.some(t => t.hidden)) warnings.push('No hidden test cases — students can see every test.');
    q.starter = unesc(raw.starter || '').slice(0, 8000); q.model = ans ? unesc(ans).slice(0, 20000) : ''; q.timeLimit = 2;
    if (q.tests.length > 30) q.tests = q.tests.slice(0, 30);
  }
  const mk = parseFloat(raw.marks); q.marks = Number.isFinite(mk) && mk > 0 && mk <= 100 ? Math.round(mk * 2) / 2 : (type ? DEF_MARKS[type] : 1);
  if (raw.marks !== '' && raw.marks != null && !(mk > 0 && mk <= 100)) errors.push(`Marks "${raw.marks}" must be a number between 0.5 and 100.`);
  const b = bloomOf(raw.bloom); if (b === null) errors.push(`Bloom's level "${raw.bloom}" not recognised — use L1 to L6 (Remember … Create).`); q.bloom = b || '';
  if (!b && b !== null) warnings.push("Bloom's level not set.");
  const co = coOf(raw.co); if (co === null) errors.push(`CO "${raw.co}" not recognised — write it like CO1.`); q.co = co || '';
  if (!co && co !== null) warnings.push('CO not set.');
  q.po = posOf(raw.po); const d = diffOf(raw.difficulty); if (d === null) errors.push(`Difficulty "${raw.difficulty}" — use Easy, Medium or Hard.`); q.difficulty = d || 'Medium';
  q.topic = String(raw.topic ?? '').trim().slice(0, 80); if (raw.section) q.section = String(raw.section).trim().slice(0, 60);
  return { q, errors, warnings };
}

/* ---------------- branded templates ---------------- */
const dataUrlBuf = u => { const m = /^data:image\/(png|jpe?g);base64,(.+)$/i.exec(u || ''); return m ? Buffer.from(m[2], 'base64') : null; };
const brandLines = c => [[c.address, c.city, c.state, c.pincode].filter(Boolean).join(', '), [c.website, c.email, c.phone].filter(Boolean).join('  ·  '), c.affiliation ? 'Affiliated to ' + c.affiliation : ''].filter(Boolean);
const EXAMPLES = [
  { section: 'Part A', type: 'MCQ', text: 'Which data structure gives O(1) average lookup by key?', o: ['Linked list', 'Hash table', 'Binary heap', 'Stack'], answer: 'B', marks: 1, bloom: 'L1', co: 'CO1', po: 'PO1', difficulty: 'Easy', topic: 'Unit 1 – Hashing' },
  { section: 'Part A', type: 'MSQ', text: 'Select ALL stable sorting algorithms.', o: ['Merge sort', 'Quick sort', 'Insertion sort', 'Heap sort'], answer: 'A, C', marks: 2, bloom: 'L2', co: 'CO2', po: 'PO1, PO2', difficulty: 'Medium', topic: 'Unit 2 – Sorting' },
  { section: 'Part A', type: 'TF', text: 'A primary key column may contain NULL values.', o: [], answer: 'False', marks: 1, bloom: 'L1', co: 'CO1', po: 'PO1', difficulty: 'Easy', topic: 'Unit 3 – Keys' },
  { section: 'Part A', type: 'NUM', text: 'How many edges does a complete graph with 6 vertices have?', o: [], answer: '15', tol: '0', marks: 2, bloom: 'L3', co: 'CO3', po: 'PO2', difficulty: 'Medium', topic: 'Unit 4 – Graphs' },
  { section: 'Part A', type: 'FILL', text: 'The SQL keyword that removes duplicate rows is ____.', o: [], answer: 'DISTINCT', marks: 1, bloom: 'L1', co: 'CO1', po: 'PO1', difficulty: 'Easy', topic: 'Unit 3 – SQL' },
  { section: 'Part B', type: 'SHORT', text: 'Explain the purpose of an index in a database.', o: [], answer: 'An index is a data structure, usually a B-tree, that lets the database find rows quickly without scanning the whole table, making lookups faster at the cost of extra storage and slower writes.', keywords: 'b-tree, faster, lookup, scan, storage', marks: 5, bloom: 'L2', co: 'CO2', po: 'PO1, PO2', difficulty: 'Medium', topic: 'Unit 3 – Indexing' },
  { section: 'Part C', type: 'CODE', text: 'Read n and then n integers. Print their sum.', o: [], answer: 'n=int(input())\nprint(sum(map(int,input().split())))', lang: 'Python', tests: '3\\n4 9 2 => 15\n[hidden] 1\\n-5 => -5', starter: 'n = int(input())', marks: 10, bloom: 'L3', co: 'CO4', po: 'PO3, PO5', difficulty: 'Hard', topic: 'Unit 5 – Arrays' },
];

const BL = Object.fromEntries(BLOOM.map(b => [b[0], `${b[0]} ${b[1]}`]));
const LANG_LABEL = { python: 'Python', javascript: 'JavaScript', c: 'C', cpp: 'C++', java: 'Java' };
const esc = t => String(t ?? '').replace(/\n/g, '\\n');
function rowOf(q, i) {
  const L = x => String.fromCharCode(65 + x);
  const ans = q.type === 'mcq' ? L(q.answer) : q.type === 'msq' ? (q.answers || []).map(L).join(', ') : q.type === 'tf' ? (q.answer === 1 ? 'False' : 'True') : q.type === 'num' ? `${q.answer}${q.unit ? ' ' + q.unit : ''}` : q.type === 'fill' ? (q.accepted || []).join(' | ') : (q.model || '');
  const opts = q.type === 'mcq' || q.type === 'msq' ? q.options || [] : [];
  return [i + 1, q.section || '', TYPE_LABEL[q.type], q.text, ...[0, 1, 2, 3, 4, 5].map(k => opts[k] || ''), ans, q.marks, BL[q.bloom] || '', q.co || '', (q.po || []).join(', '), q.difficulty || '', q.topic || '', (q.keywords || []).join(', '), q.type === 'num' ? q.tol || 0 : '', q.type === 'code' ? LANG_LABEL[q.lang] || q.lang : '', q.type === 'code' ? (q.tests || []).map(t => `${t.hidden ? '[hidden] ' : ''}${esc(String(t.input).replace(/\n$/, ''))} => ${esc(t.output)}`).join('\n') : '', q.type === 'code' ? q.starter || '' : ''].map(v => ({ v, s: 4 }));
}
function templateXlsx(college = {}, subject = {}, items = null, cos = null) {
  const name = college.name || 'Your College'; const lines = brandLines(college); const W = COLS.length;
  const lastCol = String.fromCharCode(64 + Math.min(W, 26));
  const header = COLS.map(c => ({ v: c[1], s: 1 }));
  const ex = EXAMPLES.map(e => [`e.g.`, e.section, e.type, e.text, ...[0, 1, 2, 3, 4, 5].map(i => e.o[i] || ''), e.answer, e.marks, e.bloom, e.co, e.po, e.difficulty, e.topic, e.keywords || '', e.tol || '', e.lang || '', e.tests || '', e.starter || ''].map(v => ({ v, s: 5 })));
  const rows = [
    [null, null, { v: name, s: 2 }],
    [null, null, { v: lines.join('   |   ') || ' ', s: 3 }],
    [null, null, { v: "QUESTION BANK TEMPLATE  ·  Bloom's taxonomy  ·  CO-PO mapping", s: 6 }],
    [{ v: 'Subject Code', s: 6 }, null, { v: subject.code || '', s: 4 }, { v: 'Subject Name', s: 6 }, { v: subject.name || '', s: 4 }, { v: 'Year', s: 6 }, { v: subject.year || '', s: 4 }, { v: 'Semester', s: 6 }, { v: subject.sem || '', s: 4 }, { v: 'Department', s: 6 }, { v: subject.dept || '', s: 4 }, { v: 'Faculty', s: 6 }, { v: subject.faculty || '', s: 4 }],
    [{ v: items ? `Exported ${items.length} question(s) on ${new Date().toISOString().slice(0, 10)}. You can edit and upload this file again.` : 'Fill your questions from row 7 onward (one question per row). Rows marked e.g. are examples and are skipped on upload — overwrite or delete them. Use the dropdowns for Type, Bloom and Difficulty. See the Instructions sheet.', s: 7 }],
    header, ...(items ? items.map(rowOf) : ex),
  ];
  const sub = String(subject.code || '').replace(/[^A-Za-z0-9-]/g, '');
  const validations = [{ sqref: 'C7:C1000', list: Object.keys(TYPE_LABEL).map(k => TYPE_LABEL[k]) }, { sqref: 'M7:M1000', list: BLOOM.map(b => `${b[0]} ${b[1]}`) }, { sqref: 'N7:N1000', list: ['CO1', 'CO2', 'CO3', 'CO4', 'CO5', 'CO6'] }, { sqref: 'P7:P1000', list: DIFF }, { sqref: 'R7:R1000', list: ['Python', 'JavaScript', 'C', 'C++', 'Java'] }];
  const logo = dataUrlBuf(college.logo);
  const instr = [
    [{ v: name, s: 2 }], [{ v: 'How to fill the question bank', s: 6 }], [],
    [{ v: 'Column', s: 1 }, { v: 'What to write', s: 1 }],
    ...[['Type', 'MCQ (one correct) · MSQ (many correct) · TF (true/false) · NUM (numeric) · FILL (fill blank) · SHORT (subjective, auto-marked by match %) · CODE (programming, auto-marked by test cases)'],
      ['Question', 'The full question. For FILL, mark the blank with ____ (four underscores).'],
      ['Option A – F', 'Only for MCQ / MSQ. At least two options.'],
      ['Correct Answer', 'MCQ: one letter (B) · MSQ: letters (A, C) · TF: True or False · NUM: the number, optionally with unit (15 edges) · FILL: accepted answers separated by | (DISTINCT | distinct keyword) · SHORT: the model answer students are compared with · CODE: model solution (optional)'],
      ['Marks', 'Marks for the question (0.5 – 100). Blank = default for the type.'],
      ["Bloom's Level", BLOOM.map(b => `${b[0]} ${b[1]} (${b[2]})`).join(' · ')],
      ['CO', 'Course outcome of this question, e.g. CO1. Define COs and their PO strengths in the CO-PO Matrix sheet.'],
      ['PO / PSO', 'Programme outcomes this question maps to, comma separated, e.g. PO1, PO2, PSO1.'],
      ['Difficulty', 'Easy · Medium · Hard (used for blueprint-based random papers).'],
      ['Unit / Topic', 'Syllabus unit or topic, e.g. Unit 3 – Indexing. Lets the paper setter draw "2 questions from Unit 3".'],
      ['Keywords (SHORT)', 'Important words the answer should contain, comma separated. Improves auto-marking.'],
      ['Tolerance (NUM)', 'Allowed ± error for numerical answers, e.g. 0.01.'],
      ['Language (CODE)', 'Python, JavaScript, C, C++ or Java.'],
      ['Test Cases (CODE)', 'One test per line (Alt+Enter for a new line in a cell):  input => expected output.  Write \\n for a line break inside input/output. Put [hidden] in front of tests students must not see.'],
      ['Starter Code (CODE)', 'Optional code shown to the student at the start.'],
      ['Uploading', 'Save as .xlsx and upload in ProctorX → Question Bank → Upload. You will see a preview with any row errors before anything is imported. Word (.docx) and PDF files in the Word template format are accepted too.'],
    ].map(([a, b]) => [{ v: a, s: 6 }, { v: b, s: 4 }]),
  ];
  const coRows = [[{ v: name, s: 2 }], [{ v: 'CO-PO articulation matrix  (3 = high, 2 = medium, 1 = low, blank = none)', s: 6 }], [],
    [{ v: 'CO', s: 1 }, { v: 'Course Outcome statement', s: 1 }, ...Array.from({ length: 12 }, (_, i) => ({ v: 'PO' + (i + 1), s: 1 })), { v: 'PSO1', s: 1 }, { v: 'PSO2', s: 1 }, { v: 'PSO3', s: 1 }],
    ...Array.from({ length: Math.max(6, (cos || []).length) }, (_, i) => { const c = (cos || [])[i]; const hd = [...Array.from({ length: 12 }, (_, k) => 'PO' + (k + 1)), 'PSO1', 'PSO2', 'PSO3']; return [{ v: c ? c.co : 'CO' + (i + 1), s: 6 }, { v: c ? c.statement || '' : '', s: 4 }, ...hd.map(h => ({ v: c && c.map && c.map[h] ? c.map[h] : '', s: 4 }))]; }),
    [], [{ v: 'Programme Outcomes (NBA)', s: 6 }], ...POS.map(p => [{ v: p.split(' ')[0], s: 6 }, { v: p.slice(p.indexOf(' ') + 1), s: 4 }])];
  return writeXlsx({
    title: `${name} — Question Bank Template`, author: name,
    sheets: [
      { name: 'Question Bank', rows, widths: COLS.map(c => c[2]), merges: [`C1:${lastCol}1`, `C2:${lastCol}2`, `C3:${lastCol}3`, 'A4:B4', `A5:${lastCol}5`], validations, freeze: 6, heights: { 1: 30, 2: 20, 3: 20, 4: 20, 5: 32, 6: 30 }, image: logo ? { buf: logo, col: 0, row: 0, maxH: 64 } : null },
      { name: 'Instructions', rows: instr, widths: [20, 120] },
      { name: 'CO-PO Matrix', rows: coRows, widths: [8, 48, ...Array(15).fill(6)], validations: [{ sqref: 'C5:Q10', list: ['1', '2', '3'] }] },
    ],
  });
}

function templateDocx(college = {}, subject = {}) {
  const name = college.name || 'Your College';
  const blocks = [
    { h: 'Question Bank Template' },
    { p: "Bloom's taxonomy · CO-PO mapping · ready for upload to ProctorX", italic: true, color: '4A6773' },
    { table: [['Subject Code', subject.code || '', 'Subject Name', subject.name || ''], ['Year', String(subject.year || ''), 'Semester', String(subject.sem || '')], ['Department', subject.dept || '', 'Faculty', subject.faculty || '']], widths: [1800, 3000, 1800, 3000] },
    { h: 'How to write each question', level: 2 },
    { p: 'Start every question on a new line with Q and its number, then the type in square brackets. Put options on their own lines (A) … B) …), then the answer and one details line. Leave a blank line between questions. You can also save this file as PDF and upload the PDF.' },
    { table: [['Type', 'Meaning', 'Answer line'], ['[MCQ]', 'One correct option', 'Answer: B'], ['[MSQ]', 'More than one correct', 'Answer: A, C'], ['[TF]', 'True / False', 'Answer: False'], ['[NUM]', 'Numerical', 'Answer: 15   (add  Tolerance: 0.5 if needed)'], ['[FILL]', 'Fill in the blank (use ____)', 'Answer: DISTINCT | distinct'], ['[SHORT]', 'Subjective, auto-marked by match %', 'Model Answer: …   Keywords: a, b, c'], ['[CODE]', 'Programming, auto-marked by tests', 'Language: Python   Test: 3\\n4 9 2 => 15   Hidden Test: …']], header: true, widths: [1300, 3500, 4800] },
    { p: 'Details line:  Marks: 2 | Bloom: L2 | CO: CO1 | PO: PO1, PO2 | Difficulty: Easy | Unit: Unit 1 – Hashing', mono: true, size: 9 },
    { table: [['Level', "Bloom's", 'Typical verbs'], ...BLOOM.map(b => [b[0], b[1], b[2]])], header: true, widths: [1000, 2200, 6400] },
    { h: 'Examples (not imported — replace with your questions)', level: 2 },
    ...[
      'Example 1. [MCQ] Which data structure gives O(1) average lookup by key?\nA) Linked list\nB) Hash table\nC) Binary heap\nD) Stack\nAnswer: B\nMarks: 1 | Bloom: L1 | CO: CO1 | PO: PO1 | Difficulty: Easy | Unit: Unit 1 – Hashing',
      'Example 2. [SHORT] Explain the purpose of an index in a database.\nModel Answer: An index is a data structure, usually a B-tree, that lets the database find rows quickly without scanning the whole table.\nKeywords: b-tree, faster, lookup, scan\nMarks: 5 | Bloom: L2 | CO: CO2 | PO: PO1, PO2 | Difficulty: Medium | Unit: Unit 3',
      'Example 3. [CODE] Read n and then n integers. Print their sum.\nLanguage: Python\nTest: 3\\n4 9 2 => 15\nHidden Test: 1\\n-5 => -5\nMarks: 10 | Bloom: L3 | CO: CO4 | PO: PO3, PO5 | Difficulty: Hard | Unit: Unit 5',
    ].map(t => ({ p: t, mono: true, size: 9, shade: 'EEF8FB', after: 160 })),
    { h: 'Your questions', level: 2 },
    { p: 'Q1. [MCQ] ' }, { p: 'A) ' }, { p: 'B) ' }, { p: 'C) ' }, { p: 'D) ' }, { p: 'Answer: ' }, { p: 'Marks:  | Bloom:  | CO:  | PO:  | Difficulty:  | Unit: ' }, { p: '' },
    { pagebreak: 1 }, { h: 'CO-PO articulation matrix', level: 2 }, { p: '3 = high, 2 = medium, 1 = low. Optional, used for CO attainment reports.', size: 9, color: '4A6773' },
    { table: [['CO', 'Statement', ...Array.from({ length: 12 }, (_, i) => 'PO' + (i + 1))], ...Array.from({ length: 6 }, (_, i) => ['CO' + (i + 1), '', ...Array(12).fill('')])], header: true, widths: [600, 2640, ...Array(12).fill(530)] },
  ];
  return writeDocx({ blocks, title: `${name} — Question Bank Template`, author: name, header: { title: name, logo: dataUrlBuf(college.logo), lines: brandLines(college) } });
}

function templateCsv() {
  const q = v => /[",\n]/.test(v) ? '"' + String(v).replace(/"/g, '""') + '"' : String(v);
  return '﻿' + [COLS.map(c => c[1]), ...EXAMPLES.slice(0, 3).map(e => ['e.g.', e.section, e.type, e.text, ...[0, 1, 2, 3, 4, 5].map(i => e.o[i] || ''), e.answer, e.marks, e.bloom, e.co, e.po, e.difficulty, e.topic, '', '', '', '', ''])].map(r => r.map(q).join(',')).join('\r\n') + '\r\n';
}

/* ---------------- parsing ---------------- */
function parseCsv(text) {
  text = text.replace(/^﻿/, ''); const rows = []; let row = [], f = '', q = false;
  const sep = (text.split('\n')[0].match(/;/g) || []).length > (text.split('\n')[0].match(/,/g) || []).length ? ';' : ',';
  for (let i = 0; i < text.length; i++) { const c = text[i]; if (q) { if (c === '"') { if (text[i + 1] === '"') { f += '"'; i++; } else q = false; } else f += c; } else if (c === '"') q = true; else if (c === sep) { row.push(f); f = ''; } else if (c === '\n') { row.push(f.replace(/\r$/, '')); rows.push(row); row = []; f = ''; } else f += c; }
  if (f || row.length) { row.push(f); rows.push(row); } return rows;
}
const META_KEYS = { subjectcode: 'code', coursecode: 'code', subjectname: 'name', coursename: 'name', subject: 'name', year: 'year', semester: 'sem', sem: 'sem', department: 'dept', dept: 'dept', faculty: 'faculty', facultyname: 'faculty', papersetter: 'faculty' };
function metaFromRows(rows, upto) { const meta = {}; for (const r of rows.slice(0, upto)) for (let i = 0; i < r.length - 1; i++) { const k = META_KEYS[norm(r[i])]; if (k && !meta[k]) { const v = r.slice(i + 1).find(x => String(x ?? '').trim()); if (v != null && !META_KEYS[norm(v)]) meta[k] = String(v).trim(); } } return meta; }

function parseTable(rows, sheetName = '') {
  const res = { questions: [], errors: [], warnings: [], meta: {}, cos: [] };
  let hi = -1, map = null;
  for (let r = 0; r < Math.min(rows.length, 40); r++) {
    const cells = (rows[r] || []).map(norm); const m = {};
    cells.forEach((c, i) => { if (!c) return; for (const [key, , , al] of COLS) if (m[key] == null && al.includes(c)) { m[key] = i; break; } });
    if (m.text != null && (m.type != null || m.A != null || m.answer != null)) { hi = r; map = m; break; }
  }
  if (hi < 0) return null;
  res.meta = metaFromRows(rows, hi);
  for (let r = hi + 1; r < rows.length; r++) {
    const row = rows[r] || []; const g = k => map[k] != null ? String(row[map[k]] ?? '').trim() : '';
    if (!row.some(x => String(x ?? '').trim())) continue;
    if (/^(e\.?g\.?|example|sample)/i.test(g('sno'))) continue;
    if (!g('text') && !g('type')) continue;
    const raw = { section: g('section'), type: g('type'), text: g('text'), options: ['A', 'B', 'C', 'D', 'E', 'F'].map(g), answer: map.answer != null ? String(row[map.answer] ?? '').trim() : '', marks: g('marks'), bloom: g('bloom'), co: g('co'), po: g('po'), difficulty: g('difficulty'), topic: g('topic'), keywords: g('keywords'), tol: g('tol'), lang: g('lang'), tests: g('tests'), starter: g('starter') };
    const b = buildQuestion(raw); const where = `${sheetName ? sheetName + ' ' : ''}row ${r + 1}`;
    if (b.errors.length) res.errors.push({ where, row: r + 1, text: raw.text.slice(0, 80), msgs: b.errors });
    else { b.q._src = where; res.questions.push(b.q); if (b.warnings.length) res.warnings.push({ where, row: r + 1, text: raw.text.slice(0, 80), msgs: b.warnings }); }
  }
  return res;
}

function parseCoMatrix(rows) {
  const cos = []; let hdr = -1; for (let r = 0; r < Math.min(rows.length, 20); r++) if (norm((rows[r] || [])[0]) === 'co' && (rows[r] || []).some(c => /^PO\d+$/i.test(String(c).trim()))) { hdr = r; break; }
  if (hdr < 0) return cos; const h = rows[hdr].map(c => String(c ?? '').trim().toUpperCase());
  for (let r = hdr + 1; r < rows.length; r++) { const row = rows[r] || []; const co = coOf(row[0]); if (!co) { if (cos.length) break; continue; } const map = {}; h.forEach((k, i) => { if (/^(PO|PSO)\d+$/.test(k)) { const v = parseInt(row[i], 10); if (v >= 1 && v <= 3) map[k] = v; } }); const st = String(row[1] ?? '').trim(); if (st || Object.keys(map).length) cos.push({ co, statement: st.slice(0, 400), map }); }
  return cos;
}

/* structured text: "Q1. [MCQ] text" … used for Word & PDF */
function parseText(lines, srcLabel = 'line') {
  const res = { questions: [], errors: [], warnings: [], meta: {}, cos: [] };
  const K = /^\s*(answer|correct answer|ans|model answer|solution|keywords?|marks?|bloom'?s?(?: level)?|btl|co|po|pso|po\s*\/\s*pso|difficulty|unit|topic|tolerance|tol|language|lang|test|tests?|hidden test|starter|starter code|section|type)\s*(?::|\s[-–]\s)\s*/i;
  const QSTART = /^\s*(?:Q(?:uestion)?\s*\.?\s*(\d+)|(\d+))\s*[.):\-]\s*(?:\[\s*([A-Za-z /]+?)\s*\]|\(\s*([A-Za-z /]+?)\s*\))?\s*(.*)$/;
  const EXSTART = /^\s*(example|sample|e\.g\.)\s*\d*\s*[.:)]/i;
  let cur = null, mode = null, skip = false, section = '';
  const finish = () => {
    if (!cur) return; const raw = cur.raw; raw.text = cur.text.join('\n').trim(); raw.options = cur.opts; raw.section = raw.section || section;
    if (cur.tests.length) raw.tests = cur.tests.join('\n'); if (cur.code.answer) raw.answer = cur.code.answer.join('\n'); if (cur.code.starter) raw.starter = cur.code.starter.join('\n');
    if (!raw.text && !raw.options.some(Boolean) && !raw.tests) { cur = null; mode = null; return; }
    const b = buildQuestion(raw); const where = `Q${cur.n} (${srcLabel} ${cur.line})`;
    if (b.errors.length) res.errors.push({ where, row: cur.line, text: raw.text.slice(0, 80), msgs: b.errors }); else { b.q._src = where; res.questions.push(b.q); if (b.warnings.length) res.warnings.push({ where, row: cur.line, text: raw.text.slice(0, 80), msgs: b.warnings }); }
    cur = null; mode = null;
  };
  for (let i = 0; i < lines.length; i++) {
    const line = String(lines[i] ?? '').replace(/ /g, ' ').replace(/[–—]/g, m => m); const t = line.trim();
    if (!cur && META_KEYS[norm(t)] && !res.meta[META_KEYS[norm(t)]]) { const nx = String(lines[i + 1] ?? '').trim(); if (nx && !META_KEYS[norm(nx)] && (META_KEYS[norm(t)] !== 'code' ? /^\d{1,4}$|^[A-Z][\w.&-]*( [\w.&-]+){0,4}$/.test(nx) && !/^(how|subject|year|semester)/i.test(nx) : /^[A-Z]{2,6}[\s-]?\d{2,4}[A-Z]?$/i.test(nx))) res.meta[META_KEYS[norm(t)]] = nx; }
    if (!cur) { const mm = t.split('\t'); for (let j = 0; j < mm.length - 1; j++) { const k = META_KEYS[norm(mm[j])]; if (k && mm[j + 1].trim() && !res.meta[k]) res.meta[k] = mm[j + 1].trim(); } }
    if (EXSTART.test(t)) { finish(); skip = true; continue; }
    const sec = t.match(/^(?:section|part)\s+([A-Z0-9]+)\b\s*[-–:]?\s*(.*)$/i); if (sec && !K.test(t) && t.length < 80 && !QSTART.test(t)) { finish(); section = t; continue; }
    const qs = t.match(QSTART);
    if (qs && (qs[3] || qs[4] || /^\s*Q/i.test(t)) && !/^\s*\d+\s*[.)]\s*$/.test(t)) { finish(); skip = false; cur = { n: qs[1] || qs[2], line: i + 1, raw: { type: qs[3] || qs[4] || '' }, text: qs[5] ? [qs[5]] : [], opts: [], tests: [], code: {} }; mode = 'text'; if (!qs[5] && !qs[3] && !qs[4]) mode = 'text'; continue; }
    if (skip || !cur) continue;
    if (!t) { if (mode === 'answer' || mode === 'starter') { (cur.code[mode] ||= []).push(''); } continue; }
    const om = t.match(/^\(?([A-Fa-f])[).:\]](?:\s+(.*))?$/);
    if (om && (mode === 'text' || mode === 'opts') && cur.opts.length === om[1].toUpperCase().charCodeAt(0) - 65) { cur.opts.push((om[2] || '').trim()); mode = 'opts'; continue; }
    // a details line with several "Key: value" pairs separated by |
    if (/\|/.test(t) && K.test(t.split('|')[0])) { for (const part of t.split('|')) { const km = part.match(K); if (km) setKey(cur, km[1], part.slice(km[0].length).trim()); } mode = 'meta'; continue; }
    const km = t.match(K);
    if (km) { const key = km[1].toLowerCase().replace(/[^a-z ]/g, '').trim(); const val = t.slice(km[0].length); const m2 = setKey(cur, key, val, true); mode = m2 || 'meta'; continue; }
    if (mode === 'answer' || mode === 'starter') { (cur.code[mode] ||= []).push(line.replace(/\s+$/, '')); continue; }
    if (mode === 'model') { cur.raw.answer = (cur.raw.answer ? cur.raw.answer + ' ' : '') + t; continue; }
    if (mode === 'text') cur.text.push(t); else if (mode === 'opts' && cur.opts.length) cur.opts[cur.opts.length - 1] += ' ' + t;
  }
  finish();
  function setKey(c, key, val, single) {
    key = key.toLowerCase().replace(/[^a-z /]/g, '').trim();
    if (/^(answer|correct answer|ans)$/.test(key)) { if ((c.raw.type || '').toUpperCase() === 'CODE') { c.code.answer = val ? [val] : []; return 'answer'; } c.raw.answer = val; return /short|long|desc|subj/i.test(c.raw.type) ? 'model' : null; }
    if (/^(model answer)$/.test(key)) { c.raw.answer = val; return 'model'; }
    if (key === 'solution') { c.code.answer = val ? [val] : []; return 'answer'; }
    if (/^(starter|starter code)$/.test(key)) { c.code.starter = val ? [val] : []; return 'starter'; }
    if (/^keyword/.test(key)) c.raw.keywords = val;
    else if (/^mark/.test(key)) c.raw.marks = val.replace(/[^\d.]/g, '');
    else if (/^(bloom|btl)/.test(key)) c.raw.bloom = val;
    else if (key === 'co') c.raw.co = val;
    else if (/^(po|pso|po \/ pso|po\/pso)$/.test(key)) c.raw.po = (c.raw.po ? c.raw.po + ', ' : '') + val;
    else if (key === 'difficulty') c.raw.difficulty = val;
    else if (key === 'unit' || key === 'topic') c.raw.topic = val;
    else if (/^tol/.test(key)) c.raw.tol = val;
    else if (/^lang/.test(key)) c.raw.lang = val;
    else if (key === 'hidden test') c.tests.push('[hidden] ' + val);
    else if (/^tests?$/.test(key)) c.tests.push(val);
    else if (key === 'section') c.raw.section = val;
    else if (key === 'type') c.raw.type = val;
    return null;
  }
  return res;
}

function parseFile(filename, buf) {
  const ext = String(filename || '').toLowerCase().split('.').pop(); const head = buf.subarray(0, 5).toString('latin1');
  let out = null; let kind = '';
  if (head.startsWith('PK')) {
    const isX = ext === 'xlsx' || ext === 'xlsm' || (ext !== 'docx' && buf.includes('xl/workbook'));
    if (isX) {
      kind = 'Excel'; const sheets = readXlsx(buf); let cos = [];
      for (const sh of sheets) { const p = parseTable(sh.rows, sheets.length > 1 ? sh.name : ''); if (p) { if (!out) out = p; else { out.questions.push(...p.questions); out.errors.push(...p.errors); out.warnings.push(...p.warnings); } } const m = parseCoMatrix(sh.rows); if (m.length) cos = m; }
      if (!out) throw new Error('Could not find the header row (Type, Question, Option A …) in any sheet. Download the template and keep its header row.');
      out.cos = cos;
    } else {
      kind = 'Word'; const d = readDocx(buf);
      for (const t of d.tables) { const p = parseTable(t, 'table'); if (p && (p.questions.length || p.errors.length)) { if (!out) out = p; else { out.questions.push(...p.questions); out.errors.push(...p.errors); } } }
      const txt = parseText(d.lines, 'paragraph');
      if (!out || txt.questions.length || txt.errors.length) { if (out) { out.questions.push(...txt.questions); out.errors.push(...txt.errors); out.warnings.push(...txt.warnings); out.meta = { ...txt.meta, ...out.meta }; } else out = txt; }
      for (const t of d.tables) { const m = parseCoMatrix(t); if (m.length) out.cos = m; }
    }
  } else if (head === '%PDF-') {
    kind = 'PDF'; let lines = extractText(buf);
    { const cnt = new Map(); for (const l of lines) cnt.set(l, (cnt.get(l) || 0) + 1); const head = new Set(lines.slice(0, 6).filter(l => cnt.get(l) > 1)); lines = lines.filter((l, i) => i < 6 || !head.has(l)); } // drop repeating page headers
    if (lines.join('').replace(/\s/g, '').length < 20) throw new Error('This PDF has no readable text (it looks scanned). Upload the Word or Excel file instead, or export the PDF from Word.');
    out = parseText(lines, 'line');
  } else {
    kind = 'CSV'; const text = buf.toString('utf8'); const rows = parseCsv(text); out = parseTable(rows);
    if (!out) { out = parseText(text.split(/\r?\n/), 'line'); kind = 'Text'; }
  }
  // duplicate detection within the file
  const seen = new Map(); for (const q of out.questions) { const k = q.type + '|' + norm(q.text); if (seen.has(k)) out.warnings.push({ where: q._src, msgs: [`Duplicate of ${seen.get(k)}.`], text: q.text.slice(0, 80) }); else seen.set(k, q._src); }
  if (!out.questions.length && !out.errors.length) throw new Error(`No questions found in this ${kind} file. Use the downloadable template — each question needs a Type and Question.`);
  out.kind = kind; return out;
}

module.exports = { templateXlsx, templateDocx, templateCsv, parseFile, buildQuestion, parseText, parseTable, BLOOM, DIFF, TYPE_LABEL, TYPE_NAME, POS, norm };
