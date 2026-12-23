/* WHOIS via RDAP — registration data for domains, IP networks and AS numbers. */
(function () {
	'use strict';
	var el = GR.el, $ = GR.$;
	var form = $('#lookup'), input = $('#q'), result = $('#result'), button = $('#go');

	function classify(raw) {
		var s = raw.trim(), m;
		if ((m = /^as(?:n)?\s*(\d{1,10})$/i.exec(s))) return { kind: 'autnum', q: m[1], label: 'AS' + m[1] };
		if ((m = /^(.+)\/(\d{1,3})$/.exec(s)) && GR.ip(m[1])) return { kind: 'ip', q: GR.ip(m[1]).text + '/' + m[2], label: GR.ip(m[1]).text + '/' + m[2] };
		var ip = GR.ip(s);
		if (ip) return { kind: 'ip', q: ip.text, label: ip.text, special: ip.special };
		var host = GR.host(s);
		if (host && host.indexOf('.') > 0) return { kind: 'domain', q: host, label: host };
		return null;
	}

	function get(kind, q) {
		return GR.fetch('https://rdap.org/' + kind + '/' + q, { timeout: 15000 }).then(function (r) {
			if (r.ok) return r.json();
			var e = new Error('HTTP ' + r.status); e.status = r.status; throw e;
		});
	}

	// Registries only hold registrable names, so "www.example.co.uk" walks up to "example.co.uk".
	function getDomain(name, tries) {
		return get('domain', name).then(function (data) { return { data: data, name: name }; }, function (e) {
			var rest = name.split('.').slice(1);
			if (e.status === 404 && rest.length >= 2 && tries > 0) return getDomain(rest.join('.'), tries - 1);
			throw e;
		});
	}

	function days(date) { var d = new Date(date); return isNaN(d) ? null : Math.round((d - Date.now()) / 864e5); }

	function contacts(data, skip) {
		var ents = GR.rdapEntities(data).filter(function (e) { return !skip || !e.roles.some(function (r) { return skip.indexOf(r) >= 0; }); });
		if (!ents.length) return null;
		var ul = el('ul', { class: 'list' });
		ents.slice(0, 12).forEach(function (e) {
			var c = e.card, lines = [c.org && c.org !== c.name ? c.org : '', c.emails.join(', '), c.tels.join(', '), c.address].filter(Boolean);
			ul.append(el('li', null,
				el('span', null, c.name || c.org || e.handle || 'Redacted', lines.length ? el('small', { text: lines.join(' · ') }) : null),
				el('span', { class: 'r', text: e.roles.join(', ') })));
		});
		return ul;
	}

	function statusChips(list) {
		if (!list || !list.length) return null;
		return el('span', { class: 'chips' }, list.map(function (s) {
			var bad = /hold|pending delete|redemption|inactive/i.test(s);
			return GR.chip(String(s), bad ? 'warn' : null);
		}));
	}

	function viewDomain(d) {
		var ents = GR.rdapEntities(d);
		function role(r) { return ents.filter(function (e) { return e.roles.indexOf(r) >= 0; })[0]; }
		var registrar = role('registrar'), abuse = role('abuse'), registrant = role('registrant');
		var iana = registrar && (registrar.entity.publicIds || []).filter(function (p) { return /iana/i.test(p.type); })[0];
		var exp = GR.rdapEvent(d, 'expiration'), left = exp ? days(exp) : null;
		var ns = (d.nameservers || []).map(function (n) { return String(n.ldhName || '').toLowerCase(); }).filter(Boolean);
		var signed = d.secureDNS ? d.secureDNS.delegationSigned : undefined;
		var related = (d.links || []).filter(function (l) { return l.rel === 'related' && /^https:\/\//.test(l.href || ''); })[0];
		var name = String(d.ldhName || '').toLowerCase();
		var holder = registrant && (registrant.card.org || registrant.card.name);
		return [
			GR.kv([
				['Domain', el('span', { class: 'mono', text: d.unicodeName && d.unicodeName.toLowerCase() !== name ? d.unicodeName + ' (' + name + ')' : name })],
				['Registrar', registrar && (registrar.card.name || registrar.handle) + (iana ? ' (IANA ID ' + iana.identifier + ')' : '')],
				['Registered', GR.rdapEvent(d, 'registration')],
				['Expires', exp && el('span', null, exp + ' ', left != null ? GR.chip(left < 0 ? 'expired' : 'in ' + left + ' days', left < 30 ? 'warn' : 'ok') : null)],
				['Last changed', GR.rdapEvent(d, 'last changed')],
				['Status', statusChips(d.status)],
				['Name servers', ns.length ? el('span', { class: 'mono', text: ns.join(', ') }) : null],
				['DNSSEC', signed === undefined ? null : el('span', null, GR.chip(signed ? 'signed' : 'not signed', signed ? 'ok' : null), ' ', el('a', { href: '/tools/dnssec-check/?q=' + encodeURIComponent(name), text: 'check the chain' }))],
				['Registrant', holder ? (/redacted|privacy|withheld/i.test(holder) ? 'Redacted for privacy' : holder) : 'Not published by the registry'],
				['Abuse contact', abuse && [abuse.card.emails[0], abuse.card.tels[0]].filter(Boolean).join(' · ')],
				['Registrar record', related && el('a', { href: related.href, rel: 'noopener', target: '_blank', text: 'Open the registrar\u2019s RDAP record' })]
			]),
			contactsBlock(d, ['registrar', 'abuse'])
		];
	}

	function viewNetwork(d, isAs) {
		var cidr = (d.cidr0_cidrs || []).map(function (c) { return (c.v4prefix || c.v6prefix) + '/' + c.length; }).join(', ');
		return [
			GR.kv([
				[isAs ? 'AS name' : 'Network name', d.name],
				['Handle', d.handle],
				[isAs ? 'AS numbers' : 'Range', isAs ? (d.startAutnum === d.endAutnum ? 'AS' + d.startAutnum : 'AS' + d.startAutnum + ' – AS' + d.endAutnum) : el('span', { class: 'mono', text: (d.startAddress || '') + ' – ' + (d.endAddress || '') })],
				['CIDR', cidr && el('span', { class: 'mono', text: cidr })],
				['Allocation type', d.type], ['Country', d.country], ['Parent', d.parentHandle],
				['Status', statusChips(d.status)],
				['Registered', GR.rdapEvent(d, 'registration')], ['Last changed', GR.rdapEvent(d, 'last changed')],
				['Registry', d.port43 && String(d.port43).replace(/^whois\./, '').toUpperCase()]
			]),
			contactsBlock(d)
		];
	}

	function contactsBlock(d, skip) {
		var list = contacts(d, skip);
		return list ? el('div', { style: 'margin-top:1.2rem' }, el('h3', { text: 'Contacts' }), list) : null;
	}

	function show(kind, label, data, note) {
		var raw = JSON.stringify(data, null, 2);
		var body = kind === 'domain' ? viewDomain(data) : viewNetwork(data, kind === 'autnum');
		result.replaceChildren(el('div', { class: 'panel' },
			el('div', { class: 'head' }, el('h2', { text: (kind === 'domain' ? 'Domain' : kind === 'ip' ? 'IP network' : 'Autonomous system') + ' record' }),
				kind === 'ip' && label.indexOf('/') < 0 ? el('a', { class: 'btn small', href: '/tools/ip-lookup/?ip=' + encodeURIComponent(label), text: 'Full IP report' }) : null),
			note ? GR.msg('info', note) : null, note ? el('div', { style: 'height:0.9rem' }) : null,
			body,
			el('details', null, el('summary', { text: 'Raw RDAP response (JSON)' }),
				el('div', { class: 'head' }, el('span', { class: 'muted mono', style: 'font-size:0.75rem', text: raw.length.toLocaleString() + ' characters' }), GR.copyBtn(raw)),
				el('pre', { class: 'out', text: raw }))
		));
	}

	function fail(c, e) {
		var direct = el('a', { href: 'https://rdap.org/' + c.kind + '/' + c.q, rel: 'noopener', target: '_blank', text: 'open the record directly' });
		var text;
		if (e.status === 404) text = c.kind === 'domain'
			? ['No RDAP record found for ', el('strong', { text: c.label }), '. Either the name is not registered, or its registry does not offer RDAP yet — several country-code domains still only have classic WHOIS.']
			: ['No RDAP record found for ', el('strong', { text: c.label }), '.'];
		else if (e.status === 429) text = ['rdap.org is rate-limiting requests from your network. Wait a minute and try again.'];
		else if (e.status) text = ['The RDAP server answered with an error (', e.message, '). You can ', direct, '.'];
		else text = ['The browser could not read the answer. The registry\u2019s RDAP server may not allow requests from web pages, or it timed out. You can ', direct, ' in a new tab.'];
		result.replaceChildren(GR.msg(e.status === 404 ? 'warn' : 'bad', text));
	}

	function lookup() {
		var c = classify(input.value);
		if (!c) { result.replaceChildren(GR.msg('warn', 'Enter a domain (example.com), an IP address or range (203.0.113.7, 2001:db8::/32) or an AS number (AS15169).')); return; }
		if (c.special) { result.replaceChildren(GR.msg('info', c.label + ' is ' + c.special + ', so no registry holds a public record for it.')); return; }
		button.disabled = true;
		result.replaceChildren(el('p', { class: 'muted', style: 'margin-top:1rem', text: 'Asking the registry…' }));
		var p = c.kind === 'domain'
			? getDomain(c.q, 3).then(function (r) { show('domain', r.name, r.data, r.name !== c.q ? 'Registries only hold registrable names, so this is the record for ' + r.name + '.' : null); })
			: get(c.kind, c.q).then(function (d) { show(c.kind, c.label, d); });
		p.catch(function (e) { fail(c, e); }).then(function () { button.disabled = false; });
	}

	form.addEventListener('submit', function (e) { e.preventDefault(); lookup(); });
	var q = new URLSearchParams(location.search).get('q');
	if (q) { input.value = q; lookup(); }
})();
