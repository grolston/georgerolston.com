/* IP Lookup — builds a plain-language report on a public IP address from public data sources. */
(function () {
	'use strict';
	var el = GR.el, $ = GR.$;

	var BLOCKLISTS = [
		{ zone: 'dnsbl.dronebl.org', name: 'DroneBL', about: 'Botnet drones, open proxies and compromised hosts',
			codes: { 3: 'IRC drone', 5: 'Bottler', 6: 'Spambot or drone', 7: 'DDoS drone', 8: 'Open SOCKS proxy', 9: 'Open HTTP proxy', 10: 'Proxy chain', 11: 'Web page proxy', 12: 'Open DNS resolver', 13: 'Brute-force attacker', 14: 'Open Wingate proxy', 15: 'Compromised router', 16: 'Autorooting worm', 17: 'Botnet member', 19: 'Abused VPN' } },
		{ zone: 'rbl.efnetrbl.org', name: 'EFnet RBL', about: 'Open proxies, Tor nodes and flooding drones',
			codes: { 1: 'Open proxy', 2: 'Spamtrap hit', 3: 'Spamtrap hit', 4: 'Tor node', 5: 'Drone or flooder' } },
		{ zone: 'bl.blocklist.de', name: 'blocklist.de', about: 'Hosts reported for SSH, mail and web attacks' },
		{ zone: 'bl.spamcop.net', name: 'SpamCop', about: 'Recent spam sources' },
		{ zone: 'psbl.surriel.com', name: 'PSBL', about: 'Spam sent to spamtraps' },
		{ zone: 'dnsbl-1.uceprotect.net', name: 'UCEPROTECT Level 1', about: 'Single addresses sending spam' },
		{ zone: 'bl.mailspike.net', name: 'Mailspike', about: 'Mail sender reputation' },
		{ zone: 'all.s5h.net', name: 's5h.net', about: 'Spam sources' }
	];

	// Crawlers that publish a reverse-DNS naming scheme, so they can be confirmed with a forward lookup.
	var CRAWLERS = [
		[/\.googlebot\.com$|^(google-proxy|rate-limited-proxy)-[\d-]+\.google\.com$/, 'Googlebot'],
		[/\.search\.msn\.com$/, 'Bingbot'], [/\.crawl\.yahoo\.net$/, 'Yahoo Slurp'],
		[/\.yandex\.(ru|net|com)$/, 'YandexBot'], [/\.crawl\.baidu\.(com|jp)$/, 'Baiduspider'],
		[/\.applebot\.apple\.com$/, 'Applebot'], [/\.petalsearch\.com$/, 'PetalBot'],
		[/\.crawl\.amazonbot\.amazon$/, 'Amazonbot'], [/\.semrush\.com$/, 'SemrushBot'],
		[/\.ahrefs\.(com|net)$/, 'AhrefsBot'], [/\.mj12bot\.com$/, 'Majestic MJ12bot'],
		[/\.archive\.org$/, 'Internet Archive'], [/\.qwant\.com$/, 'Qwantbot'], [/\.seznam\.cz$/, 'SeznamBot']
	];

	// Usual use of well-known ports. A label only: InternetDB does not say what is actually listening.
	var SERVICES = {
		20: 'FTP data', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 67: 'DHCP', 69: 'TFTP', 80: 'HTTP', 88: 'Kerberos',
		110: 'POP3', 111: 'RPCbind', 123: 'NTP', 135: 'MS RPC', 137: 'NetBIOS', 139: 'NetBIOS', 143: 'IMAP', 161: 'SNMP', 179: 'BGP',
		389: 'LDAP', 443: 'HTTPS', 445: 'SMB', 465: 'SMTPS', 500: 'IPsec IKE', 514: 'Syslog', 554: 'RTSP', 587: 'SMTP submission',
		623: 'IPMI', 631: 'IPP printing', 636: 'LDAPS', 853: 'DNS over TLS', 873: 'rsync', 993: 'IMAPS', 995: 'POP3S', 1080: 'SOCKS proxy',
		1194: 'OpenVPN', 1433: 'SQL Server', 1521: 'Oracle DB', 1701: 'L2TP', 1723: 'PPTP', 1883: 'MQTT', 1900: 'SSDP / UPnP', 2049: 'NFS',
		2082: 'cPanel', 2083: 'cPanel TLS', 2086: 'WHM', 2087: 'WHM TLS', 2375: 'Docker API', 2376: 'Docker API TLS', 3128: 'HTTP proxy',
		3306: 'MySQL', 3389: 'Remote Desktop', 4500: 'IPsec NAT-T', 5060: 'SIP', 5061: 'SIP TLS', 5432: 'PostgreSQL', 5672: 'AMQP',
		5900: 'VNC', 5985: 'WinRM', 5986: 'WinRM TLS', 6379: 'Redis', 6443: 'Kubernetes API', 7547: 'TR-069', 8080: 'HTTP alternate',
		8443: 'HTTPS alternate', 9200: 'Elasticsearch', 11211: 'Memcached', 27017: 'MongoDB', 51820: 'WireGuard'
	};

	var VPN_LIST = 'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt';
	var vpnRanges = null;

	/* ---------- data sources ---------- */
	function srcBlocklists(ip) {
		var rev = ip.parts.slice().reverse().join('.');
		return Promise.all(BLOCKLISTS.map(function (b) {
			return GR.dohAny(rev + '.' + b.zone, 'A').then(function (m) {
				if (m.rcode !== 0 && m.rcode !== 3) return { list: b, error: true };
				var hits = m.records.map(function (r) { return r.data; }).filter(function (d) { return /^127\./.test(d) && !/^127\.255\./.test(d); });
				var refused = m.records.some(function (r) { return /^127\.255\./.test(r.data); });
				if (refused && !hits.length) return { list: b, error: true };
				return { list: b, listed: hits.length > 0, codes: hits.map(function (d) { return +d.split('.')[3]; }) };
			}, function () { return { list: b, error: true }; });
		}));
	}

	function srcTor(ip) {
		var rev = ip.parts.slice().reverse().join('.');
		return GR.dohAny(rev + '.dnsel.torproject.org', 'A').then(function (m) {
			if (m.rcode !== 0 && m.rcode !== 3) throw new Error(m.rcodeName);
			return m.records.some(function (r) { return /^127\.0\.0\./.test(r.data); });
		});
	}

	function srcVpnList(ip) {
		if (!vpnRanges) vpnRanges = GR.fetch(VPN_LIST, { timeout: 20000 }).then(function (r) {
			if (!r.ok) throw new Error('HTTP ' + r.status);
			return r.text();
		}).then(function (t) { return t.split('\n').filter(Boolean); });
		vpnRanges.catch(function () { vpnRanges = null; });
		return vpnRanges.then(function (ranges) {
			for (var i = 0; i < ranges.length; i++) if (GR.inCidr4(ip.int, ranges[i])) return ranges[i];
			return false;
		});
	}

	function srcPtr(ip) {
		return GR.dohAny(ip.arpa, 'PTR').then(function (m) {
			var names = m.records.map(function (r) { return r.data; }), claim = null;
			names.some(function (n) {
				return CRAWLERS.some(function (c) { if (c[0].test(n)) { claim = { host: n, name: c[1] }; return true; } return false; });
			});
			if (!claim) return { names: names, bot: null };
			return GR.dohAny(claim.host, ip.version === 4 ? 'A' : 'AAAA').then(function (f) {
				claim.verified = f.records.some(function (r) { return r.data === ip.text; });
				return { names: names, bot: claim };
			}, function () { claim.verified = false; return { names: names, bot: claim }; });
		});
	}

	function srcShodan(ip) {
		return GR.fetch('https://internetdb.shodan.io/' + ip.text).then(function (r) {
			if (r.status === 404) return { none: true };
			if (!r.ok) throw new Error('HTTP ' + r.status);
			return r.json();
		});
	}

	/* ---------- report ---------- */
	function report(mount, ip) {
		var s = { geo: null, priv: null, shodan: null, ptr: null, rdap: null, tor: null, lists: null, vpn: null };
		function run(key, promise) {
			promise.then(function (v) { s[key] = { ok: true, v: v }; }, function (e) { s[key] = { ok: false, error: (e && e.message) || 'Unavailable' }; })
				.then(function () { mount.replaceChildren(view(ip, s)); });
		}
		mount.replaceChildren(view(ip, s));
		run('geo', GR.json('https://api.ipquery.io/' + ip.text));
		run('priv', GR.json('https://iplocate.io/api/lookup/' + ip.text));
		run('shodan', srcShodan(ip));
		run('ptr', srcPtr(ip));
		run('rdap', GR.json('https://rdap.org/ip/' + ip.text, { timeout: 15000 }));
		if (ip.version === 4) {
			run('tor', srcTor(ip)); run('lists', srcBlocklists(ip)); run('vpn', srcVpnList(ip));
		} else {
			s.tor = s.lists = s.vpn = { ok: false, error: 'IPv4 only' };
		}
	}

	// undefined = still loading, null = source unavailable, otherwise the picked value.
	function pick(slot, fn) {
		if (slot === null) return undefined;
		if (!slot.ok) return null;
		try { var v = fn(slot.v); return v === undefined ? null : v; } catch (e) { return null; }
	}

	function anyOf(sources) {
		var yes = sources.filter(function (x) { return x[1] === true; }).map(function (x) { return x[0]; });
		if (yes.length) return { v: true, by: yes };
		if (sources.some(function (x) { return x[1] === undefined; })) return { v: undefined };
		var no = sources.filter(function (x) { return x[1] === false; }).length;
		return no ? { v: false, n: no } : { v: null };
	}

	function flag(label, state, value, detail) {
		return el('li', { class: 'flag', 'data-state': state }, el('span', { class: 'k', text: label }), el('span', { class: 'v', text: value }), detail ? el('span', { class: 'd', text: detail }) : null);
	}

	function boolFlag(label, r, badState, yesText) {
		if (r.v === true) return flag(label, badState, yesText || 'Yes', 'Reported by ' + r.by.join(', '));
		if (r.v === undefined) return flag(label, 'wait', 'Checking…');
		if (r.v === false) return flag(label, 'ok', 'No', 'Per ' + r.n + (r.n === 1 ? ' source' : ' sources'));
		return flag(label, 'none', 'Unknown', 'No source answered');
	}

	function card(title, body, source, wide) {
		return el('section', { class: 'card' + (wide ? ' wide' : '') }, el('h3', { text: title }), body, source ? el('p', { class: 'src', text: 'Source: ' + source }) : null);
	}

	function pending(slot, render) {
		if (slot === null) return el('p', { class: 'muted', text: 'Checking…' });
		if (!slot.ok) return el('p', { class: 'muted', text: 'Not available — ' + slot.error + '.' });
		return render(slot.v);
	}

	function view(ip, s) {
		var listed = pick(s.lists, function (v) { return v.filter(function (x) { return x.listed; }); });
		var answered = pick(s.lists, function (v) { return v.filter(function (x) { return !x.error; }).length; });
		function code(zone, codes) {
			return pick(s.lists, function (v) {
				var hit = v.filter(function (x) { return x.list.zone === zone; })[0];
				if (!hit || hit.error) return undefined;
				return !!hit.listed && hit.codes.some(function (c) { return codes.indexOf(c) >= 0; });
			});
		}
		function tag(name) { return pick(s.shodan, function (v) { return v.none ? undefined : (v.tags || []).indexOf(name) >= 0; }); }

		var tor = anyOf([
			['Tor Project exit list', pick(s.tor, function (v) { return v; })], ['ipquery.io', pick(s.geo, function (v) { return v.risk.is_tor; })],
			['IPLocate', pick(s.priv, function (v) { return v.privacy.is_tor; })], ['Shodan', tag('tor')], ['EFnet RBL', code('rbl.efnetrbl.org', [4])]
		]);
		var vpn = anyOf([
			['ipquery.io', pick(s.geo, function (v) { return v.risk.is_vpn; })], ['IPLocate', pick(s.priv, function (v) { return v.privacy.is_vpn; })],
			['X4BNet VPN ranges', pick(s.vpn, function (v) { return v !== false; })], ['Shodan', tag('vpn')], ['DroneBL', code('dnsbl.dronebl.org', [19])]
		]);
		var proxy = anyOf([
			['ipquery.io', pick(s.geo, function (v) { return v.risk.is_proxy; })], ['IPLocate', pick(s.priv, function (v) { return v.privacy.is_proxy; })],
			['Shodan', tag('proxy')], ['DroneBL', code('dnsbl.dronebl.org', [8, 9, 10, 11, 14])], ['EFnet RBL', code('rbl.efnetrbl.org', [1])]
		]);
		var hosting = anyOf([
			['ipquery.io', pick(s.geo, function (v) { return v.risk.is_datacenter; })], ['IPLocate', pick(s.priv, function (v) { return v.privacy.is_hosting; })], ['Shodan', tag('cloud')]
		]);
		var abuser = anyOf([['IPLocate', pick(s.priv, function (v) { return v.privacy.is_abuser; })]]);
		var bot = pick(s.ptr, function (v) { return v.bot; });
		var ports = pick(s.shodan, function (v) { return v.none ? [] : (v.ports || []).slice().sort(function (a, b) { return a - b; }); });
		var unscanned = pick(s.shodan, function (v) { return !!v.none; }) === true;
		var vulns = pick(s.shodan, function (v) { return v.none ? [] : (v.vulns || []); });

		/* summary sentence */
		var who = pick(s.priv, function (v) { return v.company.name || v.asn.name; }) || pick(s.geo, function (v) { return v.isp.org || v.isp.isp; });
		var asn = pick(s.geo, function (v) { return v.isp.asn; }) || pick(s.priv, function (v) { return v.asn.asn; });
		var place = pick(s.geo, function (v) { return [v.location.city, v.location.country].filter(Boolean).join(', '); }) || pick(s.priv, function (v) { return [v.city, v.country].filter(Boolean).join(', '); });
		var about = 'IPv' + ip.version + ' address';
		if (who) about += ' operated by ' + who + (asn ? ' (' + asn + ')' : '');
		if (place) about += (who ? ', located around ' : ' located around ') + place;

		/* verdict */
		var concerns = [], loading = Object.keys(s).some(function (k) { return s[k] === null; }), level = 'ok';
		function raise(l) { if (l === 'bad' || level === 'ok') level = l; }
		if (tor.v === true) { concerns.push('a Tor exit node'); raise('bad'); }
		if (vpn.v === true) { concerns.push('a VPN endpoint'); raise('warn'); }
		if (proxy.v === true && tor.v !== true) { concerns.push('an open or anonymising proxy'); raise('warn'); }
		if (listed && listed.length) { concerns.push('on ' + listed.length + (listed.length === 1 ? ' blocklist' : ' blocklists')); raise(listed.length > 1 ? 'bad' : 'warn'); }
		if (abuser.v === true) { concerns.push('reported for abusive activity'); raise('warn'); }
		if (vulns && vulns.length) { concerns.push('running services with ' + vulns.length + ' known ' + (vulns.length === 1 ? 'vulnerability' : 'vulnerabilities')); raise('bad'); }
		if (bot && !bot.verified) { concerns.push('named like ' + bot.name + ' but not confirmed as one'); raise('warn'); }
		var title, text;
		if (concerns.length) {
			title = level === 'bad' ? 'Flagged' : 'Worth a closer look';
			text = 'This address is ' + concerns.join(', ').replace(/, ([^,]*)$/, ' and $1') + '.' + (loading ? ' Still checking other sources…' : '');
		} else if (loading) { level = 'wait'; title = 'Checking…'; text = 'Asking each data source about this address.'; }
		else { title = 'No known issues found'; text = 'None of the sources below flag this address. That means nothing is on record, not that it is guaranteed safe.'; }
		if (bot && bot.verified) text += ' It is a verified ' + bot.name + ' crawler.';

		var flags = el('ul', { class: 'flags' },
			boolFlag('Tor exit node', tor, 'bad'), boolFlag('VPN endpoint', vpn, 'warn'), boolFlag('Proxy', proxy, 'warn'),
			boolFlag('Hosting / datacenter', hosting, 'info'),
			bot === undefined ? flag('Known crawler', 'wait', 'Checking…')
				: bot ? (bot.verified ? flag('Known crawler', 'info', bot.name, 'Confirmed by forward DNS') : flag('Known crawler', 'warn', 'Unconfirmed', 'Name claims ' + bot.name))
				: flag('Known crawler', bot === null && s.ptr && !s.ptr.ok ? 'none' : 'ok', bot === null && s.ptr && !s.ptr.ok ? 'Unknown' : 'No', 'Reverse DNS check'),
			listed === undefined ? flag('Blocklists', 'wait', 'Checking…')
				: listed === null ? flag('Blocklists', 'none', 'Not checked', s.lists.error)
				: flag('Blocklists', listed.length > 1 ? 'bad' : listed.length ? 'warn' : 'ok', listed.length ? 'Listed on ' + listed.length : 'Not listed', answered + ' of ' + BLOCKLISTS.length + ' lists answered'),
			boolFlag('Abuse reports', abuser, 'warn'),
			ports === undefined ? flag('Open ports', 'wait', 'Checking…') : ports === null ? flag('Open ports', 'none', 'Unknown')
				: unscanned ? flag('Open ports', 'none', 'No data', 'Not in Shodan’s records')
				: flag('Open ports', ports.length ? 'info' : 'ok', ports.length ? String(ports.length) : 'None seen', ports.length ? ports.slice(0, 8).join(', ') + (ports.length > 8 ? '…' : '') : 'Per Shodan scans'),
			vulns === undefined ? flag('Known vulnerabilities', 'wait', 'Checking…') : vulns === null ? flag('Known vulnerabilities', 'none', 'Unknown')
				: unscanned ? flag('Known vulnerabilities', 'none', 'No data', 'Not in Shodan’s records')
				: flag('Known vulnerabilities', vulns.length ? 'bad' : 'ok', vulns.length ? String(vulns.length) : 'None seen', 'Per Shodan scans')
		);

		/* detail cards */
		var hostnames = (pick(s.ptr, function (v) { return v.names; }) || []).slice();
		var network = GR.kv([
			['Organisation', who], ['ASN', asn],
			['Network type', pick(s.priv, function (v) { return v.asn.type || v.company.type; })],
			['Route', pick(s.priv, function (v) { return v.asn.route; })],
			['Location', pick(s.geo, function (v) { return [v.location.city, v.location.state, v.location.country].filter(Boolean).join(', '); }) || place],
			['Time zone', pick(s.geo, function (v) { return v.location.timezone; })],
			['Mobile network', pick(s.geo, function (v) { return v.risk.is_mobile ? 'Yes' : undefined; })],
			['Reverse DNS', hostnames.length ? hostnames.join(', ') : (s.ptr && s.ptr.ok ? 'No PTR record' : null)]
		]);
		if (!network.children.length) network = el('p', { class: 'muted', text: s.geo === null || s.priv === null ? 'Checking…' : 'No network details available.' });

		var openPorts = pending(s.shodan, function () {
			if (unscanned) return el('p', { class: 'muted', text: 'Shodan has no record of this address. Either its scans found nothing listening, or it has not been scanned.' });
			if (!ports.length) return el('p', { class: 'muted', text: 'Shodan knows this address but lists no open ports.' });
			return el('ul', { class: 'ports' }, ports.map(function (p) {
				return el('li', null, el('span', { class: 'n', text: String(p) }), el('span', { class: 's', text: SERVICES[p] || 'Other' }));
			}));
		});

		var exposure = pending(s.shodan, function (v) {
			if (v.none) return el('p', { class: 'muted', text: 'No Shodan record for this address.' });
			function chips(list, state) { return el('span', { class: 'chips' }, list.map(function (x) { return GR.chip(String(x), state); })); }
			return GR.kv([
				['Tags', v.tags && v.tags.length ? chips(v.tags) : null],
				['Hostnames', v.hostnames && v.hostnames.length ? v.hostnames.join(', ') : null],
				['Software', v.cpes && v.cpes.length ? v.cpes.map(function (c) { return String(c).replace(/^cpe:\/[aoh]:/, '').replace(/:/g, ' '); }).join(', ') : null],
				['Vulnerabilities', v.vulns && v.vulns.length ? el('span', { class: 'chips' }, v.vulns.slice(0, 40).map(function (id) {
					return /^CVE-\d{4}-\d+$/.test(id) ? el('a', { class: 'chip', 'data-state': 'bad', href: 'https://nvd.nist.gov/vuln/detail/' + id, rel: 'noopener', target: '_blank', text: id }) : GR.chip(String(id), 'bad');
				}), v.vulns.length > 40 ? ' +' + (v.vulns.length - 40) + ' more' : null) : 'None seen'],
				['Full record', el('a', { href: 'https://www.shodan.io/host/' + ip.text, rel: 'noopener', target: '_blank', text: 'Open on shodan.io' })]
			]);
		});

		var reputation = pending(s.lists, function (v) {
			var ul = el('ul', { class: 'list' });
			if (s.tor && s.tor.ok) ul.append(el('li', { 'data-state': s.tor.v ? 'bad' : 'ok' }, el('span', null, 'Tor Project exit list', el('small', { text: 'Addresses currently acting as Tor exits' })), el('span', { class: 'r', text: s.tor.v ? 'Listed' : 'Not listed' })));
			v.forEach(function (x) {
				var why = x.listed ? x.codes.map(function (c) { return (x.list.codes && x.list.codes[c]) || null; }).filter(Boolean).join(', ') : '';
				ul.append(el('li', { 'data-state': x.error ? 'none' : x.listed ? 'bad' : 'ok' },
					el('span', null, x.list.name, el('small', { text: why || x.list.about })),
					el('span', { class: 'r', text: x.error ? 'No answer' : x.listed ? 'Listed' : 'Not listed' })));
			});
			return ul;
		});

		var registration = pending(s.rdap, function (v) {
			var ents = GR.rdapEntities(v);
			function byRole(role) { return ents.filter(function (e) { return e.roles.indexOf(role) >= 0; })[0]; }
			var owner = byRole('registrant') || byRole('administrative'), abuse = byRole('abuse');
			var cidr = (v.cidr0_cidrs || []).map(function (c) { return (c.v4prefix || c.v6prefix) + '/' + c.length; }).join(', ');
			return GR.kv([
				['Network name', v.name], ['Range', cidr || (v.startAddress ? v.startAddress + ' – ' + v.endAddress : null)],
				['Handle', v.handle], ['Allocation', v.type], ['Country', v.country],
				['Registered to', owner && (owner.card.name || owner.card.org || owner.handle)],
				['Abuse contact', abuse && (abuse.card.emails[0] || abuse.card.name)],
				['Registered', GR.rdapEvent(v, 'registration')], ['Last changed', GR.rdapEvent(v, 'last changed')],
				['More', el('a', { href: '/tools/whois-rdap/?q=' + encodeURIComponent(ip.text), text: 'Full RDAP record' })]
			]);
		});

		return el('div', null,
			el('div', { class: 'head' }, el('div', { class: 'big', text: ip.text }), GR.copyBtn(ip.text)),
			el('p', { class: 'muted', style: 'margin:0 0 0.9rem', text: about + '.' }),
			el('div', { class: 'verdict', 'data-state': level }, el('div', null, el('strong', { text: title }), el('p', { text: text }))),
			flags,
			el('div', { class: 'cards' },
				card('Open ports' + (ports && ports.length ? ' (' + ports.length + ')' : ''), openPorts, 'Shodan InternetDB (weekly scan data, not a live scan)', true),
				card('Network and location', network, 'ipquery.io, IPLocate, reverse DNS'),
				card('Software and vulnerabilities', exposure, 'Shodan InternetDB (weekly scan data)'),
				card('Reputation', ip.version === 4 ? reputation : el('p', { class: 'muted', text: 'DNS blocklists and the Tor exit list only cover IPv4 addresses.' }), 'DNS blocklists queried over DNS-over-HTTPS'),
				card('Registration', registration, 'RDAP from the regional internet registry'))
		);
	}

	/* ---------- "your IP" ---------- */
	var mine = $('#mine');
	function detect() {
		mine.replaceChildren(el('p', { class: 'muted', text: 'Detecting your public IP address…' }));
		function get(url) { return GR.json(url, { timeout: 7000 }).then(function (j) { return GR.ip(j.ip); }, function () { return null; }); }
		Promise.all([get('https://api.ipify.org?format=json'), get('https://api6.ipify.org?format=json')]).then(function (r) {
			var v4 = r[0] && r[0].version === 4 ? r[0] : null, v6 = r[1] && r[1].version === 6 ? r[1] : null;
			if (!v4 && !v6) {
				mine.replaceChildren(GR.msg('warn', 'Could not detect your public IP. A content blocker or privacy extension may be stopping the request to ipify.org. You can still look up any address above.'));
				return;
			}
			var target = el('div');
			var also = v4 && v6 ? el('p', { class: 'hint' }, 'You also have an IPv6 address: ', el('span', { class: 'mono break', text: v6.text }), ' ',
				el('button', { type: 'button', class: 'linkbtn', text: 'report on it instead', onclick: function () { report(target, v6); } })) : null;
			mine.replaceChildren(target, also || '');
			report(target, v4 || v6);
		});
	}
	$('#recheck').addEventListener('click', detect);

	/* ---------- look up any IP ---------- */
	var form = $('#lookup'), input = $('#ip'), result = $('#result');
	function lookup() {
		var raw = input.value.trim(), ip = GR.ip(raw), slot = el('div');
		result.replaceChildren(slot);
		if (!raw) { slot.append(GR.msg('warn', 'Enter an IPv4 or IPv6 address.')); return; }
		if (!ip) { slot.append(GR.msg('warn', '"' + raw + '" is not an IP address. To find the address behind a domain name, use the Resolver Comparison tool.')); return; }
		if (ip.special) { slot.append(GR.msg('info', ip.text + ' is ' + ip.special + '. It is not routable on the public internet, so public data sources have nothing on it.')); return; }
		report(slot, ip);
	}
	form.addEventListener('submit', function (e) { e.preventDefault(); lookup(); });

	var q = new URLSearchParams(location.search).get('ip');
	if (q) { input.value = q; lookup(); }
	detect();
})();
