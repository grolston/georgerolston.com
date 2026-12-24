/* Resolver comparison — one DNS question, several public DNS-over-HTTPS resolvers, side by side. */
(function () {
	'use strict';
	var el = GR.el, $ = GR.$;
	var form = $('#lookup'), input = $('#q'), typeSel = $('#type'), result = $('#result'), button = $('#go');
	var LETTERS = 'ABCDEFGH', STATES = ['info', 'warn', 'bad', 'ok'];

	function compare() {
		var raw = input.value.trim(), type = typeSel.value, ip = GR.ip(raw), name;
		if (ip) { name = ip.arpa; type = 'PTR'; typeSel.value = 'PTR'; }
		else name = type === 'PTR' ? null : GR.host(raw);
		if (!name) { result.replaceChildren(GR.msg('warn', type === 'PTR' ? 'PTR lookups need an IP address.' : 'Enter a host name such as example.com, or an IP address for a reverse lookup.')); return; }
		button.disabled = true;
		result.replaceChildren(el('p', { class: 'muted', style: 'margin-top:1rem', text: 'Asking ' + GR.RESOLVERS.length + ' resolvers for ' + type + ' records of ' + name + '…' }));
		Promise.all(GR.RESOLVERS.map(function (res) {
			return GR.doh(res, name, type).then(function (m) { return { res: res, m: m }; }, function (e) { return { res: res, error: e.message }; });
		})).then(function (rows) { show(name, type, rows); }).then(function () { button.disabled = false; });
	}

	function show(name, type, rows) {
		var groups = [];
		rows.forEach(function (r) {
			if (!r.m) return;
			r.values = r.m.records.map(function (x) { return x.data; }).sort();
			r.key = r.m.rcodeName + '|' + r.values.join('\n').toLowerCase();
			var g = groups.filter(function (x) { return x.key === r.key; })[0];
			if (!g) { g = { key: r.key, rows: [] }; groups.push(g); }
			g.rows.push(r); r.group = g;
		});
		groups.sort(function (a, b) { return b.rows.length - a.rows.length; });
		groups.forEach(function (g, i) { g.letter = LETTERS[i] || '?'; g.state = groups.length === 1 ? 'ok' : STATES[i % STATES.length]; });
		var answered = rows.filter(function (r) { return r.m; }).length, failed = rows.length - answered;

		var state, title, text;
		if (!answered) { state = 'bad'; title = 'No resolver could be reached'; text = 'Check your connection, or whether a content blocker is stopping requests to DNS-over-HTTPS services.'; }
		else if (groups.length === 1) {
			state = 'ok'; title = 'All ' + answered + ' resolvers agree';
			var first = groups[0].rows[0];
			text = first.m.rcode === 3 ? 'Every resolver says this name does not exist (NXDOMAIN).' : first.values.length ? 'Every resolver returned the same ' + type + ' record' + (first.values.length === 1 ? '.' : 's.') : 'Every resolver says the name exists but has no ' + type + ' records.';
		} else {
			state = 'warn'; title = groups.length + ' different answers';
			var failing = rows.filter(function (r) { return r.m && r.m.rcode === 2; }).length;
			if (failing && failing < answered) text = failing + ' of ' + answered + ' resolvers fail with SERVFAIL while the rest answer. When the failing ones are the DNSSEC-validating resolvers, the domain\u2019s DNSSEC setup is usually broken — run the DNSSEC Check on this name.';
			else text = 'Resolvers disagree. That is expected while a change is still propagating (old answers stay cached until their TTL runs out), and for services that hand out different addresses by region or balance load across many servers.';
		}
		if (failed && answered) text += ' ' + failed + (failed === 1 ? ' resolver' : ' resolvers') + ' did not respond.';

		var list = el('div', { class: 'cards' }, rows.map(function (r) {
			if (!r.m) return el('section', { class: 'card' }, el('div', { class: 'head' }, el('h3', { text: r.res.name }), GR.chip('no answer', 'none')), el('p', { class: 'muted', text: r.error + '.' }));
			var chain = r.m.answers.filter(function (x) { return x.type === 5 && type !== 'CNAME'; }).map(function (x) { return x.data; });
			var ttl = r.m.records.length ? Math.min.apply(null, r.m.records.map(function (x) { return x.ttl; })) : null;
			return el('section', { class: 'card' },
				el('div', { class: 'head' }, el('h3', { text: r.res.name }), groups.length > 1 ? GR.chip('answer ' + r.group.letter, r.group.state) : GR.chip(r.m.rcodeName, r.m.rcode === 0 ? 'ok' : 'warn')),
				r.values.length ? el('pre', { class: 'out wrapit', text: r.values.join('\n') })
					: el('p', { class: 'muted', text: r.m.rcode === 0 ? 'No ' + type + ' records (the name exists).' : r.m.rcode === 3 ? 'NXDOMAIN — the name does not exist.' : r.m.rcodeName + (r.m.comment ? ' — ' + r.m.comment : '') }),
				chain.length ? el('p', { class: 'hint break', text: 'via CNAME ' + chain.join(' → ') }) : null,
				el('p', { class: 'src', text: [r.res.note, r.m.rcodeName, ttl != null ? 'TTL ' + ttl + 's' : null, r.m.ms + ' ms', r.m.ad ? 'DNSSEC validated' : null].filter(Boolean).join(' · ') }));
		}));

		result.replaceChildren(el('div', { class: 'panel' },
			el('div', { class: 'head' }, el('h2', null, type + ' records for ', el('span', { class: 'mono break', text: name })),
				GR.copyBtn(rows.map(function (r) { return r.res.name + ': ' + (r.m ? (r.values.join(', ') || r.m.rcodeName) : 'no answer'); }).join('\n'), 'Copy results')),
			el('div', { class: 'verdict', 'data-state': state }, el('div', null, el('strong', { text: title }), el('p', { text: text }))),
			list));
	}

	form.addEventListener('submit', function (e) { e.preventDefault(); compare(); });
	var p = new URLSearchParams(location.search);
	if (p.get('type') && GR.TYPES[p.get('type').toUpperCase()]) typeSel.value = p.get('type').toUpperCase();
	if (p.get('q')) { input.value = p.get('q'); compare(); }
})();
