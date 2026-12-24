/* Utilities & Tools — shared helpers. Everything here runs in the browser. */
(function () {
	'use strict';
	var GR = window.GR = {};

	/* ---------- DOM ---------- */
	GR.$ = function (sel, root) { return (root || document).querySelector(sel); };

	// Builds elements without innerHTML, so text from remote services can never become markup.
	GR.el = function (tag, attrs) {
		var node = document.createElement(tag);
		if (attrs) Object.keys(attrs).forEach(function (k) {
			var v = attrs[k];
			if (v == null || v === false) return;
			if (k === 'class') node.className = v;
			else if (k === 'text') node.textContent = v;
			else if (k.slice(0, 2) === 'on') node.addEventListener(k.slice(2), v);
			else node.setAttribute(k, v === true ? '' : v);
		});
		var kids = Array.prototype.slice.call(arguments, 2);
		(function add(list) {
			list.forEach(function (c) {
				if (c == null || c === false) return;
				if (Array.isArray(c)) add(c);
				else node.append(c.nodeType ? c : document.createTextNode(String(c)));
			});
		})(kids);
		return node;
	};

	GR.chip = function (text, state) { return GR.el('span', { class: 'chip', 'data-state': state || null, text: text }); };

	GR.kv = function (rows) {
		var dl = GR.el('dl', { class: 'kv' });
		rows.forEach(function (r) {
			if (!r || r[1] == null || r[1] === '' || (Array.isArray(r[1]) && !r[1].length)) return;
			dl.append(GR.el('dt', { text: r[0] }), GR.el('dd', null, r[1]));
		});
		return dl;
	};

	GR.msg = function (state, text) { return GR.el('div', { class: 'msg', 'data-state': state, role: state === 'bad' ? 'alert' : null }, text); };

	GR.copy = function (text, btn) {
		function done(ok) {
			if (!btn) return;
			var old = btn.dataset.label || btn.textContent;
			btn.dataset.label = old;
			btn.textContent = ok ? 'Copied' : 'Copy failed';
			btn.classList.toggle('done', ok);
			clearTimeout(btn._t);
			btn._t = setTimeout(function () { btn.textContent = old; btn.classList.remove('done'); }, 1600);
		}
		function fallback() {
			var ta = GR.el('textarea', { style: 'position:fixed;top:0;left:0;opacity:0' });
			ta.value = text; document.body.append(ta); ta.select();
			var ok = false; try { ok = document.execCommand('copy'); } catch (e) { /* ignore */ }
			ta.remove(); done(ok);
		}
		if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(function () { done(true); }, fallback);
		else fallback();
	};

	GR.copyBtn = function (getText, label) {
		var b = GR.el('button', { type: 'button', class: 'btn small', text: label || 'Copy' });
		b.addEventListener('click', function () { GR.copy(typeof getText === 'function' ? getText() : getText, b); });
		return b;
	};

	/* ---------- fetch ---------- */
	GR.fetch = function (url, opts) {
		opts = opts || {};
		var ctl = new AbortController();
		var timer = setTimeout(function () { ctl.abort(); }, opts.timeout || 12000);
		return fetch(url, { headers: opts.headers || {}, signal: ctl.signal, credentials: 'omit', referrerPolicy: 'no-referrer' })
			.then(function (r) { clearTimeout(timer); return r; }, function (e) {
				clearTimeout(timer);
				throw new Error(e && e.name === 'AbortError' ? 'Timed out' : 'Request blocked or network error');
			});
	};

	GR.json = function (url, opts) {
		return GR.fetch(url, opts).then(function (r) {
			if (!r.ok) { var e = new Error(r.status === 429 ? 'Rate limit reached (HTTP 429)' : 'HTTP ' + r.status); e.status = r.status; throw e; }
			return r.json();
		});
	};

	/* ---------- IP addresses ---------- */
	function parseV4(s) {
		var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
		if (!m) return null;
		var p = m.slice(1).map(Number);
		for (var i = 0; i < 4; i++) if (p[i] > 255 || (m[i + 1].length > 1 && m[i + 1][0] === '0')) return null;
		return p;
	}

	function parseV6(s) {
		if (!/^[0-9a-fA-F:.]+$/.test(s) || s.indexOf(':') < 0) return null;
		var tail = null;
		if (s.indexOf('.') >= 0) {
			var cut = s.lastIndexOf(':');
			var v4 = parseV4(s.slice(cut + 1));
			if (!v4) return null;
			tail = [(v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]];
			s = s.slice(0, cut + 1) + '0:0';
		}
		var halves = s.split('::');
		if (halves.length > 2) return null;
		function groups(part) {
			if (part === '') return [];
			return part.split(':').map(function (h) { return /^[0-9a-fA-F]{1,4}$/.test(h) ? parseInt(h, 16) : NaN; });
		}
		var head = groups(halves[0]), rest = halves.length === 2 ? groups(halves[1]) : null, g;
		if (head.some(isNaN) || (rest && rest.some(isNaN))) return null;
		if (rest) {
			var fill = 8 - head.length - rest.length;
			if (fill < 1) return null;
			g = head.concat(new Array(fill).fill(0), rest);
		} else {
			if (head.length !== 8) return null;
			g = head;
		}
		if (tail) { g[6] = tail[0]; g[7] = tail[1]; }
		return g;
	}

	function v6Text(g) {
		var best = -1, bestLen = 0, i = 0;
		while (i < 8) {
			if (g[i] !== 0) { i++; continue; }
			var j = i; while (j < 8 && g[j] === 0) j++;
			if (j - i > bestLen && j - i > 1) { best = i; bestLen = j - i; }
			i = j;
		}
		var hex = g.map(function (x) { return x.toString(16); });
		if (best < 0) return hex.join(':');
		return hex.slice(0, best).join(':') + '::' + hex.slice(best + bestLen).join(':');
	}

	var SPECIAL4 = [
		['0.0.0.0', 8, '"this network" (0.0.0.0/8)'], ['10.0.0.0', 8, 'private address space (10.0.0.0/8, RFC 1918)'],
		['100.64.0.0', 10, 'carrier-grade NAT shared space (100.64.0.0/10)'], ['127.0.0.0', 8, 'loopback (127.0.0.0/8)'],
		['169.254.0.0', 16, 'link-local (169.254.0.0/16)'], ['172.16.0.0', 12, 'private address space (172.16.0.0/12, RFC 1918)'],
		['192.0.0.0', 24, 'IETF protocol assignments (192.0.0.0/24)'], ['192.0.2.0', 24, 'documentation range (192.0.2.0/24)'],
		['192.168.0.0', 16, 'private address space (192.168.0.0/16, RFC 1918)'], ['198.18.0.0', 15, 'benchmarking range (198.18.0.0/15)'],
		['198.51.100.0', 24, 'documentation range (198.51.100.0/24)'], ['203.0.113.0', 24, 'documentation range (203.0.113.0/24)'],
		['224.0.0.0', 4, 'multicast (224.0.0.0/4)'], ['240.0.0.0', 4, 'reserved (240.0.0.0/4)']
	];

	function v4Int(p) { return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0; }
	function inCidr4(n, base, bits) { var mask = bits === 0 ? 0 : (0xFFFFFFFF << (32 - bits)) >>> 0; return ((n & mask) >>> 0) === ((base & mask) >>> 0); }

	// Returns { version, text, parts, special, arpa } or null when the text is not an IP address.
	GR.ip = function (input) {
		var s = String(input || '').trim().replace(/^\[|\]$/g, '');
		var p4 = parseV4(s), i;
		if (p4) {
			var n = v4Int(p4), special = null;
			for (i = 0; i < SPECIAL4.length; i++) if (inCidr4(n, v4Int(parseV4(SPECIAL4[i][0])), SPECIAL4[i][1])) { special = SPECIAL4[i][2]; break; }
			return { version: 4, text: p4.join('.'), parts: p4, int: n, special: special, arpa: p4.slice().reverse().join('.') + '.in-addr.arpa' };
		}
		var g = parseV6(s);
		if (!g) return null;
		var sp = null;
		if (g.every(function (x) { return x === 0; })) sp = 'the unspecified address (::)';
		else if (g.slice(0, 7).every(function (x) { return x === 0; }) && g[7] === 1) sp = 'loopback (::1)';
		else if (g.slice(0, 5).every(function (x) { return x === 0; }) && g[5] === 0xffff) sp = 'an IPv4-mapped address — look up the IPv4 address instead';
		else if ((g[0] & 0xfe00) === 0xfc00) sp = 'unique local address space (fc00::/7)';
		else if ((g[0] & 0xffc0) === 0xfe80) sp = 'link-local (fe80::/10)';
		else if ((g[0] & 0xff00) === 0xff00) sp = 'multicast (ff00::/8)';
		else if (g[0] === 0x2001 && g[1] === 0x0db8) sp = 'documentation range (2001:db8::/32)';
		var nib = g.map(function (x) { return ('000' + x.toString(16)).slice(-4); }).join('').split('').reverse().join('.');
		return { version: 6, text: v6Text(g), parts: g, special: sp, arpa: nib + '.ip6.arpa' };
	};

	GR.inCidr4 = function (ipInt, cidr) {
		var parts = cidr.split('/'), base = parseV4(parts[0]);
		return base ? inCidr4(ipInt, v4Int(base), parts[1] == null ? 32 : +parts[1]) : false;
	};

	// Turns pasted text (URL, host with port, mixed case, unicode) into a plain host name, or null.
	GR.host = function (input) {
		var s = String(input || '').trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').replace(/[\/?#].*$/, '').replace(/^.*@/, '').replace(/\.$/, '');
		if (!s || /\s/.test(s)) return null;
		try { s = new URL('http://' + s).hostname; } catch (e) { return null; }
		return /^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$/.test(s) ? s : null;
	};

	/* ---------- DNS over HTTPS ---------- */
	var TYPES = GR.TYPES = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33, DS: 43, RRSIG: 46, NSEC: 47, DNSKEY: 48, NSEC3: 50, HTTPS: 65, CAA: 257 };
	var TYPE_NAMES = {}; Object.keys(TYPES).forEach(function (k) { TYPE_NAMES[TYPES[k]] = k; });
	GR.typeName = function (n) { return TYPE_NAMES[n] || 'TYPE' + n; };
	var RCODES = ['NOERROR', 'FORMERR', 'SERVFAIL', 'NXDOMAIN', 'NOTIMP', 'REFUSED'];
	GR.rcodeName = function (n) { return RCODES[n] || 'RCODE' + n; };

	// "json" resolvers speak the Google/Cloudflare JSON API; "wire" resolvers speak RFC 8484 binary DNS.
	GR.RESOLVERS = [
		{ id: 'google', name: 'Google Public DNS', note: '8.8.8.8', kind: 'json', url: 'https://dns.google/resolve', validates: true },
		{ id: 'cloudflare', name: 'Cloudflare', note: '1.1.1.1', kind: 'json', url: 'https://cloudflare-dns.com/dns-query', validates: true },
		{ id: 'dnssb', name: 'DNS.SB', note: '185.222.222.222', kind: 'json', url: 'https://doh.dns.sb/dns-query', validates: true },
		{ id: 'controld', name: 'Control D', note: '76.76.2.0', kind: 'wire', url: 'https://freedns.controld.com/p0', validates: true },
		{ id: 'alidns', name: 'AliDNS', note: '223.5.5.5', kind: 'json', url: 'https://dns.alidns.com/resolve', validates: false }
	];
	GR.resolver = function (id) { return GR.RESOLVERS.filter(function (r) { return r.id === id; })[0]; };

	function hex(u, a, b) { var s = ''; for (var i = a; i < b; i++) s += ('0' + u[i].toString(16)).slice(-2); return s.toUpperCase(); }
	function b64(u, a, b) { var s = ''; for (var i = a; i < b; i++) s += String.fromCharCode(u[i]); return btoa(s); }
	function txt(u, a, b) { var s = ''; for (var i = a; i < b; i++) s += String.fromCharCode(u[i]); try { return decodeURIComponent(escape(s)); } catch (e) { return s; } }

	function readName(u, off) {
		var labels = [], end = -1, guard = 0;
		while (guard++ < 128 && off < u.length) {
			var len = u[off];
			if (len === 0) { off++; break; }
			if ((len & 0xC0) === 0xC0) { if (end < 0) end = off + 2; off = ((len & 0x3F) << 8) | u[off + 1]; continue; }
			labels.push(txt(u, off + 1, off + 1 + len)); off += len + 1;
		}
		return [labels.join('.').toLowerCase(), end < 0 ? off : end];
	}

	// Decodes record data to the usual text form. `u` is the whole message so compressed names resolve.
	function rdata(type, u, p, len) {
		var d = new DataView(u.buffer, u.byteOffset, u.byteLength), end = p + len, a, b;
		switch (type) {
			case 1: return len === 4 ? [u[p], u[p + 1], u[p + 2], u[p + 3]].join('.') : hex(u, p, end);
			case 28: if (len !== 16) return hex(u, p, end); a = []; for (b = 0; b < 8; b++) a.push(d.getUint16(p + b * 2)); return v6Text(a);
			case 2: case 5: case 12: return readName(u, p)[0];
			case 15: return d.getUint16(p) + ' ' + readName(u, p + 2)[0];
			case 16: a = ''; while (p < end) { b = u[p]; a += txt(u, p + 1, p + 1 + b); p += b + 1; } return a;
			case 6: a = readName(u, p); b = readName(u, a[1]); p = b[1];
				return [a[0], b[0], d.getUint32(p), d.getUint32(p + 4), d.getUint32(p + 8), d.getUint32(p + 12), d.getUint32(p + 16)].join(' ');
			case 33: return [d.getUint16(p), d.getUint16(p + 2), d.getUint16(p + 4), readName(u, p + 6)[0]].join(' ');
			case 43: return [d.getUint16(p), u[p + 2], u[p + 3], hex(u, p + 4, end)].join(' ');
			case 48: return [d.getUint16(p), u[p + 2], u[p + 3], b64(u, p + 4, end)].join(' ');
			case 46: return [GR.typeName(d.getUint16(p)), u[p + 2], 'keytag ' + d.getUint16(p + 16)].join(' ');
			case 257: b = u[p + 1]; return u[p] + ' ' + txt(u, p + 2, p + 2 + b) + ' "' + txt(u, p + 2 + b, end) + '"';
			default: return '\\# ' + len + ' ' + hex(u, p, end);
		}
	}

	function stripDot(s) { return s.replace(/\.$/, '').toLowerCase(); }

	// Makes answers from different resolvers comparable (trailing dots, quoting, letter case).
	function tidy(type, data) {
		data = String(data);
		var m = /^\\#\s+(\d+)\s*([0-9a-fA-F\s]*)$/.exec(data);
		if (m && [1, 2, 5, 6, 12, 15, 16, 28, 33, 43, 48, 257].indexOf(type) >= 0) {
			var h = m[2].replace(/\s+/g, ''), u = new Uint8Array(h.length / 2);
			for (var i = 0; i < u.length; i++) u[i] = parseInt(h.substr(i * 2, 2), 16);
			try { data = rdata(type, u, 0, u.length); } catch (e) { /* keep generic form */ }
		}
		switch (type) {
			case 2: case 5: case 12: return stripDot(data);
			case 15: case 33: return data.split(/\s+/).map(function (x, i, all) { return i === all.length - 1 ? stripDot(x) : x; }).join(' ');
			case 6: return data.split(/\s+/).map(function (x, i) { return i < 2 ? stripDot(x) : x; }).join(' ');
			case 16: var parts = data.match(/"((?:[^"\\]|\\.)*)"/g);
				return parts ? parts.map(function (q) { return q.slice(1, -1).replace(/\\(.)/g, '$1'); }).join('') : data;
			case 28: var g = parseV6(data); return g ? v6Text(g) : data;
			case 43: return data.split(/\s+/).map(function (x, i) { return i >= 3 ? x.toUpperCase() : x; }).join(' ').replace(/^(\d+ \d+ \d+) (.*)$/, function (_, a, b) { return a + ' ' + b.replace(/\s+/g, ''); });
			case 48: return data.replace(/^(\d+\s+\d+\s+\d+)\s+(.*)$/, function (_, a, b) { return a.replace(/\s+/g, ' ') + ' ' + b.replace(/\s+/g, ''); });
			default: return data;
		}
	}

	function record(name, type, ttl, data) { return { name: stripDot(name || ''), type: type, typeName: GR.typeName(type), ttl: ttl, data: tidy(type, data) }; }

	function encodeQuery(name, type, o) {
		var bytes = [0, 0, 0x01, (o.cd ? 0x10 : 0) | 0x20, 0, 1, 0, 0, 0, 0, 0, o.do ? 1 : 0];
		name.replace(/\.$/, '').split('.').forEach(function (label) {
			if (!label) return;
			bytes.push(label.length);
			for (var i = 0; i < label.length; i++) bytes.push(label.charCodeAt(i) & 0xFF);
		});
		bytes.push(0, type >> 8, type & 0xFF, 0, 1);
		if (o.do) bytes.push(0, 0, 41, 0x10, 0x00, 0, 0, 0x80, 0x00, 0, 0);
		return btoa(String.fromCharCode.apply(null, bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
	}

	function parseMessage(buf) {
		var u = new Uint8Array(buf), d = new DataView(buf);
		if (u.length < 12) throw new Error('Short DNS reply');
		var flags = d.getUint16(2), counts = [d.getUint16(4), d.getUint16(6), d.getUint16(8)], p = 12, i;
		for (i = 0; i < counts[0]; i++) p = readName(u, p)[1] + 4;
		function section(n) {
			var out = [];
			for (var k = 0; k < n; k++) {
				var nm = readName(u, p); p = nm[1];
				var type = d.getUint16(p), ttl = d.getUint32(p + 4), len = d.getUint16(p + 8); p += 10;
				out.push(record(nm[0], type, ttl, rdata(type, u, p, len))); p += len;
			}
			return out;
		}
		var answers = section(counts[1]), authority = section(counts[2]);
		return { rcode: flags & 0xF, ad: !!(flags & 0x20), tc: !!(flags & 0x200), answers: answers, authority: authority };
	}

	// One DNS question to one resolver. Rejects on network errors; resolves with the parsed reply otherwise.
	GR.doh = function (res, name, type, o) {
		o = o || {};
		if (typeof res === 'string') res = GR.resolver(res);
		var t = typeof type === 'number' ? type : TYPES[type], started = performance.now(), p;
		if (res.kind === 'json') {
			var q = '?name=' + encodeURIComponent(name) + '&type=' + t + (o.do ? '&do=1' : '') + (o.cd ? '&cd=1' : '');
			p = GR.json(res.url + q, { headers: { Accept: 'application/dns-json' }, timeout: o.timeout || 8000 }).then(function (j) {
				function map(list) { return (list || []).map(function (r) { return record(r.name, r.type, r.TTL, r.data); }); }
				return { rcode: j.Status, ad: !!j.AD, tc: !!j.TC, answers: map(j.Answer), authority: map(j.Authority), comment: j.Comment };
			});
		} else {
			p = GR.fetch(res.url + '?dns=' + encodeQuery(name, t, o), { headers: { Accept: 'application/dns-message' }, timeout: o.timeout || 8000 }).then(function (r) {
				if (!r.ok) throw new Error('HTTP ' + r.status);
				return r.arrayBuffer();
			}).then(parseMessage);
		}
		return p.then(function (m) {
			m.resolver = res; m.ms = Math.round(performance.now() - started); m.rcodeName = GR.rcodeName(m.rcode);
			m.records = m.answers.filter(function (r) { return r.type === t; });
			return m;
		});
	};

	// Tries resolvers in turn until one answers. Used where any trustworthy answer will do.
	GR.dohAny = function (name, type, o, order) {
		order = order || ['cloudflare', 'google', 'controld'];
		return order.reduce(function (chain, id) {
			return chain.catch(function () { return GR.doh(id, name, type, o); });
		}, Promise.reject(new Error('no resolver')));
	};

	/* ---------- RDAP helpers ---------- */
	// Reads the useful parts of an RDAP entity's jCard.
	GR.vcard = function (entity) {
		var out = { name: '', org: '', emails: [], tels: [], address: '' };
		var items = entity && entity.vcardArray && entity.vcardArray[1];
		(Array.isArray(items) ? items : []).forEach(function (it) {
			var key = it[0], val = it[3];
			if (key === 'fn' && typeof val === 'string') out.name = val;
			else if (key === 'org') out.org = Array.isArray(val) ? val.join(', ') : String(val || '');
			else if (key === 'email' && typeof val === 'string') out.emails.push(val);
			else if (key === 'tel' && typeof val === 'string') out.tels.push(val.replace(/^tel:/, ''));
			else if (key === 'adr') out.address = (it[1] && it[1].label) || (Array.isArray(val) ? val.filter(Boolean).join(', ') : '');
		});
		out.address = String(out.address || '').replace(/\s*\n\s*/g, ', ');
		return out;
	};

	// Flattens nested RDAP entities into [{ roles, handle, card, entity }].
	GR.rdapEntities = function (obj) {
		var out = [];
		(function walk(list, depth) {
			(Array.isArray(list) ? list : []).forEach(function (e) {
				out.push({ roles: e.roles || [], handle: e.handle || '', card: GR.vcard(e), entity: e });
				if (depth < 3) walk(e.entities, depth + 1);
			});
		})(obj && obj.entities, 0);
		return out;
	};

	GR.rdapEvent = function (obj, action) {
		var ev = ((obj && obj.events) || []).filter(function (e) { return e.eventAction === action; })[0];
		if (!ev || !ev.eventDate) return '';
		var d = new Date(ev.eventDate);
		return isNaN(d) ? String(ev.eventDate) : d.toISOString().slice(0, 10);
	};

	/* ---------- "More tools" footer ---------- */
	GR.TOOLS = [
		['ip-lookup', 'IP Lookup'], ['whois-rdap', 'WHOIS via RDAP'], ['reverse-dns', 'Reverse DNS'], ['dnssec-check', 'DNSSEC Check'],
		['resolver-compare', 'Resolver Comparison'], ['password-generator', 'Password Generator'], ['formatter', 'Linter & Formatter']
	];
	document.addEventListener('DOMContentLoaded', function () {
		var ul = GR.$('#more');
		if (ul) GR.TOOLS.forEach(function (t) {
			if (location.pathname.indexOf('/' + t[0] + '/') >= 0) return;
			ul.append(GR.el('li', null, GR.el('a', { href: '/tools/' + t[0] + '/', text: t[1] })));
		});
		var y = GR.$('#year'); if (y) y.textContent = new Date().getFullYear();
	});
})();
