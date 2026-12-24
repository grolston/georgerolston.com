/* JSON / YAML linter and formatter — parsing and formatting happen in this page; nothing is uploaded. */
import { parseAllDocuments, parseDocument } from '../vendor/yaml.mjs';

const { el, $ } = GR;
const input = $('#input'), output = $('#output'), report = $('#report'), indentSel = $('#indent'), minifyBtn = $('#minify'), outPanel = $('#out-panel'), stats = $('#stats');
const kind = () => document.querySelector('input[name="kind"]:checked').value;

function excerpt(src, line, col) {
	const text = (src.split('\n')[line - 1] || '').replace(/\t/g, ' ');
	const start = Math.max(0, col - 60), shown = text.slice(start, start + 110);
	return shown + '\n' + ' '.repeat(Math.max(0, col - 1 - start)) + '^';
}

function problem(src, message, line, col) {
	return el('li', null, el('strong', { text: line ? 'Line ' + line + (col ? ', column ' + col : '') + ': ' : '' }), message,
		line ? el('pre', { class: 'out', style: 'margin-top:0.5rem', text: excerpt(src, line, col || 1) }) : null);
}

function showProblems(state, title, items) {
	report.replaceChildren(el('div', { class: 'msg', 'data-state': state, role: state === 'bad' ? 'alert' : 'status' }, el('strong', { text: title }), items.length ? el('ul', null, items) : null));
}

function jsonPosition(error, src) {
	const msg = String(error.message);
	let m = /position (\d+)/.exec(msg);
	if (m) { const before = src.slice(0, +m[1]); return { line: before.split('\n').length, col: +m[1] - before.lastIndexOf('\n') }; }
	m = /line (\d+) column (\d+)/.exec(msg);
	return m ? { line: +m[1], col: +m[2] } : {};
}

// Walks the text as strict JSON and reports the first place it goes wrong, since browsers no longer say where.
function findJsonError(src) {
	const n = src.length, num = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null/y;
	let i = 0;
	const fail = (msg, pos = i) => { throw { pos, msg }; };
	const ws = () => { while (i < n && ' \t\n\r'.includes(src[i])) i++; };
	function string() {
		const start = i; i++;
		while (i < n) {
			const c = src[i];
			if (c === '"') { i++; return; }
			if (c === '\\') {
				const e = src[i + 1];
				if (e && '"\\/bfnrt'.includes(e)) i += 2;
				else if (e === 'u' && /^[0-9a-fA-F]{4}$/.test(src.substr(i + 2, 4))) i += 6;
				else fail('Invalid escape sequence in a string');
				continue;
			}
			if (c < ' ') fail(c === '\n' || c === '\r' ? 'A string is missing its closing quote before the end of the line' : 'Unescaped control character (such as a tab) inside a string');
			i++;
		}
		fail('A string is missing its closing quote', start);
	}
	function value() {
		ws();
		if (i >= n) fail('Unexpected end of input — a value is missing');
		const c = src[i];
		if (c === '{') {
			i++; ws();
			if (src[i] === '}') { i++; return; }
			for (;;) {
				ws();
				if (src[i] !== '"') fail(i >= n ? 'Unexpected end of input — a closing } is missing' : src[i] === '}' ? 'Trailing comma before }' : src[i] === '/' || src[i] === '#' ? 'Comments are not allowed in JSON' : 'Property names must be wrapped in double quotes');
				string(); ws();
				if (src[i] !== ':') fail('Expected a colon after the property name');
				i++; value(); ws();
				if (src[i] === ',') { i++; continue; }
				if (src[i] === '}') { i++; return; }
				fail(i >= n ? 'Unexpected end of input — a closing } is missing' : 'Expected a comma or } after this value');
			}
		}
		if (c === '[') {
			i++; ws();
			if (src[i] === ']') { i++; return; }
			for (;;) {
				ws();
				if (src[i] === ']') fail('Trailing comma before ]');
				value(); ws();
				if (src[i] === ',') { i++; continue; }
				if (src[i] === ']') { i++; return; }
				fail(i >= n ? 'Unexpected end of input — a closing ] is missing' : 'Expected a comma or ] after this item');
			}
		}
		if (c === '"') return string();
		num.lastIndex = i;
		const m = num.exec(src);
		if (!m) fail(c === "'" ? 'Strings must use double quotes, not single quotes' : c === '/' || c === '#' ? 'Comments are not allowed in JSON' : c === ',' ? 'Unexpected comma — a value is missing' : 'Unexpected character ' + JSON.stringify(c));
		i += m[0].length;
	}
	try { value(); ws(); if (i < n) fail('Unexpected text after the end of the JSON value'); return null; }
	catch (e) { if (e && typeof e.pos === 'number') return e; return null; }
}

function formatJson(src, minify) {
	let value;
	try { value = JSON.parse(src); }
	catch (e) {
		const found = findJsonError(src), before = found ? src.slice(0, found.pos) : '';
		const pos = found ? { line: before.split('\n').length, col: found.pos - before.lastIndexOf('\n') } : jsonPosition(e, src);
		showProblems('bad', 'Invalid JSON', [problem(src, found ? found.msg : String(e.message).replace(/^JSON\.parse: /, ''), pos.line, pos.col)]);
		return null;
	}
	const warnings = [];
	try {
		// JSON is close enough to YAML that the YAML parser can spot repeated keys, which JSON.parse silently merges.
		parseDocument(src).errors.filter((e) => e.code === 'DUPLICATE_KEY').slice(0, 10)
			.forEach((e) => warnings.push(problem(src, 'Duplicate key — only the last value is kept.', e.linePos && e.linePos[0].line, e.linePos && e.linePos[0].col)));
	} catch (e) { /* lint extras are best-effort */ }
	if (/(^|[^\w."])-?\d{17,}(?![\w.])/.test(src.replace(/"(?:[^"\\]|\\.)*"/g, '""'))) warnings.push(el('li', { text: 'Contains very large whole numbers. JavaScript cannot hold integers above 9,007,199,254,740,991 exactly, so those digits may have been rounded in the output.' }));
	const indent = indentSel.value === 'tab' ? '\t' : +indentSel.value;
	const text = minify ? JSON.stringify(value) : JSON.stringify(value, null, indent);
	if (warnings.length) showProblems('warn', 'Valid JSON, with warnings', warnings);
	else showProblems('ok', 'Valid JSON', []);
	return text;
}

function formatYaml(src) {
	let docs;
	try { docs = parseAllDocuments(src); } catch (e) { showProblems('bad', 'Invalid YAML', [el('li', { text: e.message })]); return null; }
	if (!Array.isArray(docs) || !docs.length) { showProblems('warn', 'The input holds no YAML document.', []); return null; }
	const firstLine = (e) => String(e.message).split('\n')[0].replace(/ at line \d+, column \d+:?$/, '');
	const pos = (e) => (e.linePos && e.linePos[0]) || {};
	const errors = docs.flatMap((d) => d.errors), warnings = docs.flatMap((d) => d.warnings);
	if (errors.length) {
		showProblems('bad', errors.length === 1 ? 'Invalid YAML' : 'Invalid YAML — ' + errors.length + ' problems', errors.slice(0, 20).map((e) => problem(src, firstLine(e), pos(e).line, pos(e).col)));
		return null;
	}
	const indent = indentSel.value === 'tab' ? 2 : +indentSel.value;
	const text = docs.map((d, i) => { if (i > 0) d.directives.docStart = true; return d.toString({ indent, lineWidth: 0, flowCollectionPadding: false }); }).join('');
	if (warnings.length) showProblems('warn', 'Valid YAML, with warnings', warnings.slice(0, 20).map((e) => problem(src, firstLine(e), pos(e).line, pos(e).col)));
	else showProblems('ok', 'Valid YAML' + (docs.length > 1 ? ' — ' + docs.length + ' documents' : ''), []);
	return text;
}

function run(minify) {
	const src = input.value;
	if (!src.trim()) { showProblems('warn', 'Paste some ' + kind().toUpperCase() + ' to format.', []); outPanel.hidden = true; return; }
	const text = kind() === 'json' ? formatJson(src, minify) : formatYaml(src);
	outPanel.hidden = text == null;
	if (text == null) return;
	output.value = text;
	stats.textContent = text.split('\n').length.toLocaleString() + ' lines · ' + text.length.toLocaleString() + ' characters';
}

function syncKind() {
	const json = kind() === 'json';
	minifyBtn.hidden = !json;
	indentSel.querySelector('[value="tab"]').hidden = !json;
	if (!json && indentSel.value === 'tab') indentSel.value = '2';
	input.placeholder = json ? '{"name": "example", "tags": ["a", "b"]}' : 'name: example\ntags:\n  - a\n  - b';
	report.replaceChildren(); outPanel.hidden = true;
}

document.querySelectorAll('input[name="kind"]').forEach((r) => r.addEventListener('change', syncKind));
$('#format').addEventListener('click', () => run(false));
minifyBtn.addEventListener('click', () => run(true));
$('#clear').addEventListener('click', () => { input.value = ''; report.replaceChildren(); outPanel.hidden = true; input.focus(); });
$('#copy').addEventListener('click', function () { GR.copy(output.value, this); });
input.addEventListener('keydown', (e) => { if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') { e.preventDefault(); run(false); } });
syncKind();
