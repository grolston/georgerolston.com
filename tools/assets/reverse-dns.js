/* Reverse DNS — PTR lookups through in-addr.arpa and ip6.arpa, with forward confirmation. */
(function () {
	'use strict';
	var el = GR.el, $ = GR.$;
	var form = $('#lookup'), input = $('#ip'), result = $('#result'), button = $('#go');

	function lookup() {
		var raw = input.value.trim(), ip = GR.ip(raw);
		if (!ip) { result.replaceChildren(GR.msg('warn', raw ? '"' + raw + '" is not an IPv4 or IPv6 address.' : 'Enter an IPv4 or IPv6 address.')); return; }
		button.disabled = true;
		result.replaceChildren(el('p', { class: 'muted', style: 'margin-top:1rem', text: 'Looking up ' + ip.arpa + '…' }));
		GR.dohAny(ip.arpa, 'PTR').then(function (m) {
			var names = m.records;
			return Promise.all(names.map(function (r) {
				return GR.dohAny(r.data, ip.version === 4 ? 'A' : 'AAAA').then(function (f) {
					return { rec: r, addrs: f.records.map(function (x) { return x.data; }), match: f.records.some(function (x) { return x.data === ip.text; }) };
				}, function () { return { rec: r, addrs: null, match: false }; });
			})).then(function (rows) { show(ip, m, rows); });
		}).catch(function (e) {
			result.replaceChildren(GR.msg('bad', 'The DNS-over-HTTPS resolvers could not be reached (' + e.message + '). Check your connection or any content blocker and try again.'));
		}).then(function () { button.disabled = false; });
	}

	function show(ip, m, rows) {
		var body;
		if (rows.length) {
			body = el('ul', { class: 'list' }, rows.map(function (r) {
				var state = r.addrs === null ? 'none' : r.match ? 'ok' : 'warn';
				var note = r.addrs === null ? 'Forward lookup failed' : r.match ? 'Forward lookup returns this address' : r.addrs.length ? 'Forward lookup returns ' + r.addrs.join(', ') : 'Name has no ' + (ip.version === 4 ? 'A' : 'AAAA') + ' record';
				return el('li', { 'data-state': state },
					el('span', null, el('span', { class: 'mono', text: r.rec.data }), el('small', { text: note + ' · TTL ' + r.rec.ttl + 's' })),
					el('span', { class: 'r', text: r.match ? 'Forward-confirmed' : 'Not confirmed' }));
			}));
		} else {
			var why = m.rcode === 3 ? 'No PTR record exists for this address (NXDOMAIN).'
				: m.rcode === 0 ? 'The reverse zone exists but holds no PTR record for this address.'
				: 'The resolver answered ' + m.rcodeName + ', which usually means the reverse zone\u2019s name servers are broken or unreachable.';
			body = GR.msg(m.rcode === 2 ? 'bad' : 'warn', why + (ip.special ? ' This is ' + ip.special + ', so only a DNS server inside that network can answer for it.' : ''));
		}
		var names = rows.map(function (r) { return r.rec.data; });
		result.replaceChildren(el('div', { class: 'panel' },
			el('div', { class: 'head' }, el('h2', { text: rows.length ? (rows.length === 1 ? '1 PTR record' : rows.length + ' PTR records') : 'No PTR record' }), names.length ? GR.copyBtn(names.join('\n'), 'Copy names') : null),
			body,
			el('div', { style: 'height:1.1rem' }),
			GR.kv([
				['Address', el('span', { class: 'mono', text: ip.text })],
				['Query name', el('span', { class: 'mono break', text: ip.arpa })],
				['Record type', 'PTR'],
				['Answered by', m.resolver.name + ' in ' + m.ms + ' ms'],
				['More', ip.special ? null : el('a', { href: '/tools/ip-lookup/?ip=' + encodeURIComponent(ip.text), text: 'Full report on this IP' })]
			])
		));
	}

	form.addEventListener('submit', function (e) { e.preventDefault(); lookup(); });
	$('#mine').addEventListener('click', function () {
		var b = this; b.disabled = true;
		GR.json('https://api64.ipify.org?format=json', { timeout: 7000 }).then(function (j) { input.value = j.ip; lookup(); }, function () {
			result.replaceChildren(GR.msg('warn', 'Could not detect your public IP — a content blocker may be stopping the request to ipify.org.'));
		}).then(function () { b.disabled = false; });
	});
	var q = new URLSearchParams(location.search).get('ip');
	if (q) { input.value = q; lookup(); }
})();
