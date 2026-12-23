/* DNSSEC check — reads the AD flag from validating resolvers and shows the DS / DNSKEY chain. */
(function () {
	'use strict';
	var el = GR.el, $ = GR.$;
	var form = $('#lookup'), input = $('#q'), result = $('#result'), button = $('#go');
	var VALIDATORS = ['google', 'cloudflare', 'controld', 'dnssb'];
	var ALGS = { 1: 'RSA/MD5', 3: 'DSA/SHA-1', 5: 'RSA/SHA-1', 6: 'DSA-NSEC3-SHA1', 7: 'RSASHA1-NSEC3-SHA1', 8: 'RSA/SHA-256', 10: 'RSA/SHA-512', 12: 'GOST', 13: 'ECDSA P-256/SHA-256', 14: 'ECDSA P-384/SHA-384', 15: 'Ed25519', 16: 'Ed448' };
	var WEAK_ALG = [1, 3, 5, 6, 7, 12], DIGESTS = { 1: 'SHA-1', 2: 'SHA-256', 3: 'GOST', 4: 'SHA-384' };

	function keyTag(data) {
		var p = data.split(' '), flags = +p[0], bin = atob(p.slice(3).join('')), bytes = [flags >> 8, flags & 255, +p[1], +p[2]], ac = 0, i;
		for (i = 0; i < bin.length; i++) bytes.push(bin.charCodeAt(i));
		for (i = 0; i < bytes.length; i++) ac += (i & 1) ? bytes[i] : bytes[i] << 8;
		ac += (ac >> 16) & 0xFFFF;
		return ac & 0xFFFF;
	}

	function check() {
		var name = GR.host(input.value);
		if (!name) { result.replaceChildren(GR.msg('warn', 'Enter a domain name such as example.com.')); return; }
		button.disabled = true;
		result.replaceChildren(el('p', { class: 'muted', style: 'margin-top:1rem', text: 'Asking ' + VALIDATORS.length + ' validating resolvers about ' + name + '…' }));

		var probes = Promise.all(VALIDATORS.map(function (id) {
			return GR.doh(id, name, 'A', { do: true }).then(function (m) { return { res: GR.resolver(id), m: m }; }, function (e) { return { res: GR.resolver(id), error: e.message }; });
		}));
		// CD=1 switches validation off: it shows what the zone publishes even when validation would fail.
		var unchecked = probes.then(function (rows) {
			return rows.some(function (r) { return r.m && r.m.rcode === 2; }) ? GR.dohAny(name, 'A', { do: true, cd: true }).then(function (m) { return m.rcode; }, function () { return null; }) : null;
		});
		var chain = GR.dohAny(name, 'SOA', { cd: true }).then(function (m) {
			var soa = m.answers.concat(m.authority).filter(function (r) { return r.type === 6; })[0];
			if (!soa) return null;
			return Promise.all([GR.dohAny(soa.name, 'DS', { cd: true }), GR.dohAny(soa.name, 'DNSKEY', { cd: true })]).then(function (r) {
				return { apex: soa.name, ds: r[0].records, keys: r[1].records };
			});
		}).catch(function () { return null; });

		Promise.all([probes, unchecked, chain]).then(function (r) { show(name, r[0], r[1], r[2]); })
			.catch(function (e) { result.replaceChildren(GR.msg('bad', 'Check failed: ' + e.message)); })
			.then(function () { button.disabled = false; });
	}

	function show(name, rows, cdRcode, chain) {
		var answered = rows.filter(function (r) { return r.m; }), state, title, text;
		var secure = answered.filter(function (r) { return r.m.ad; }).length;
		var servfail = answered.filter(function (r) { return r.m.rcode === 2; }).length;
		var nx = answered.length && answered.every(function (r) { return r.m.rcode === 3; });
		var hasDs = chain && chain.ds.length, hasKeys = chain && chain.keys.length;

		if (!answered.length) { state = 'bad'; title = 'Could not check'; text = 'None of the resolvers could be reached from your browser.'; }
		else if (servfail && (cdRcode === 0 || cdRcode === 3)) {
			state = 'bad'; title = 'Bogus — DNSSEC validation fails';
			text = 'Validating resolvers refuse to answer for this name (SERVFAIL), yet the same question succeeds when validation is switched off. The signatures, keys or DS record are broken, so anyone using a validating resolver cannot reach this domain.';
		} else if (servfail === answered.length) { state = 'bad'; title = 'Resolvers return SERVFAIL'; text = 'Every resolver failed, with or without validation. The domain\u2019s name servers are not answering, which is a DNS outage rather than a DNSSEC problem.'; }
		else if (secure === answered.length) {
			state = 'ok'; title = nx ? 'Secure — the name does not exist, and that answer is authenticated' : 'Secure — answers are DNSSEC-validated';
			text = 'All ' + answered.length + ' resolvers set the AD (Authenticated Data) flag, meaning they verified the signature chain from the root down to this name.';
		} else if (secure) { state = 'warn'; title = 'Mixed results'; text = secure + ' of ' + answered.length + ' resolvers validated the answer. This can happen briefly while DS or key changes spread.'; }
		else if (nx) { state = 'info'; title = 'The name does not exist'; text = 'Resolvers answered NXDOMAIN, so there is nothing to validate. The chain below belongs to the closest zone that does exist' + (chain && chain.apex ? ' (' + chain.apex + ').' : '.'); }
		else if (hasDs) { state = 'warn'; title = 'DS record present, but answers were not validated'; text = 'The parent zone publishes a DS record, yet no resolver set the AD flag. The chain of trust may be incomplete.'; }
		else if (hasKeys) { state = 'warn'; title = 'Signed, but not anchored in the parent zone'; text = 'The zone publishes DNSKEY records, but its parent has no DS record pointing at them, so resolvers treat it as unsigned. Add the DS record at your registrar to finish the setup.'; }
		else { state = 'info'; title = 'Not signed'; text = 'This zone does not use DNSSEC. Answers resolve normally but cannot be cryptographically verified, so they could be forged in transit.'; }

		var list = el('ul', { class: 'list' }, rows.map(function (r) {
			if (!r.m) return el('li', { 'data-state': 'none' }, el('span', null, r.res.name, el('small', { text: r.error })), el('span', { class: 'r', text: 'No answer' }));
			return el('li', { 'data-state': r.m.rcode === 2 ? 'bad' : r.m.ad ? 'ok' : 'none' },
				el('span', null, r.res.name, el('small', { text: r.m.rcodeName + ' · ' + r.m.ms + ' ms' })),
				el('span', { class: 'r', text: r.m.rcode === 2 ? 'SERVFAIL' : r.m.ad ? 'AD flag set' : 'AD flag not set' }));
		}));

		var chainView;
		if (!chain) chainView = el('p', { class: 'muted', text: 'Could not find the zone for this name.' });
		else {
			var dsTags = chain.ds.map(function (r) { return +r.data.split(' ')[0]; });
			var keys = chain.keys.map(function (r) { var p = r.data.split(' '), tag = null; try { tag = keyTag(r.data); } catch (e) { /* malformed key */ } return { flags: +p[0], alg: +p[2], tag: tag }; });
			var keyTags = keys.map(function (k) { return k.tag; });
			chainView = [
				GR.kv([['Zone', el('span', { class: 'mono', text: chain.apex || '. (root)' })]]),
				el('h3', { style: 'margin-top:1.1rem', text: 'DS records in the parent zone' }),
				chain.ds.length ? el('ul', { class: 'list' }, chain.ds.map(function (r) {
					var p = r.data.split(' '), ok = keyTags.indexOf(+p[0]) >= 0, weak = +p[2] === 1 || WEAK_ALG.indexOf(+p[1]) >= 0;
					return el('li', { 'data-state': !ok ? 'bad' : weak ? 'warn' : 'ok' },
						el('span', null, 'Key tag ' + p[0], el('small', { text: (ALGS[p[1]] || 'algorithm ' + p[1]) + ' · ' + (DIGESTS[p[2]] || 'digest ' + p[2]) + ' digest ' + p.slice(3).join('').slice(0, 16) + '…' })),
						el('span', { class: 'r', text: !ok ? 'No matching key' : weak ? 'Weak algorithm' : 'Matches a key' }));
				})) : el('p', { class: 'muted', text: 'None. Without a DS record the parent zone does not vouch for this zone\u2019s keys.' }),
				el('h3', { style: 'margin-top:1.1rem', text: 'DNSKEY records in the zone' }),
				keys.length ? el('ul', { class: 'list' }, keys.map(function (k) {
					var ksk = (k.flags & 1) === 1, used = dsTags.indexOf(k.tag) >= 0;
					return el('li', { 'data-state': WEAK_ALG.indexOf(k.alg) >= 0 ? 'warn' : used ? 'ok' : 'none' },
						el('span', null, (ksk ? 'Key-signing key' : 'Zone-signing key') + ' · tag ' + (k.tag == null ? '?' : k.tag), el('small', { text: (ALGS[k.alg] || 'algorithm ' + k.alg) + ' · flags ' + k.flags })),
						el('span', { class: 'r', text: used ? 'Referenced by DS' : ksk ? 'Not in DS' : '' }));
				})) : el('p', { class: 'muted', text: 'None. The zone is not signed.' })
			];
		}

		result.replaceChildren(
			el('div', { class: 'panel' },
				el('div', { class: 'verdict', 'data-state': state }, el('div', null, el('strong', { text: title }), el('p', { text: text }))),
				el('h3', { style: 'margin-top:1.2rem', text: 'What each validating resolver said about ' + name }), list),
			el('div', { class: 'panel' }, el('h2', { text: 'Chain of trust' }), chainView)
		);
	}

	form.addEventListener('submit', function (e) { e.preventDefault(); check(); });
	var q = new URLSearchParams(location.search).get('q');
	if (q) { input.value = q; check(); }
})();
