/* Password generator — uses the browser's cryptographic random source; nothing is sent or stored. */
(function () {
	'use strict';
	var $ = GR.$;
	var SETS = { lower: 'abcdefghijklmnopqrstuvwxyz', upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', digits: '0123456789', symbols: '!@#$%^&*()-_=+[]{};:,.?/' };
	var LOOKALIKE = /[O0oIl1|]/g;
	var out = $('#password'), range = $('#length'), num = $('#length-num'), meter = $('#meter'), strength = $('#strength'), note = $('#note');

	// Uniform integer in [0, n): values above the largest multiple of n are thrown away to avoid modulo bias.
	function randInt(n) {
		var limit = Math.floor(4294967296 / n) * n, buf = new Uint32Array(1);
		do { crypto.getRandomValues(buf); } while (buf[0] >= limit);
		return buf[0] % n;
	}

	function generate() {
		var len = Math.max(4, Math.min(128, parseInt(num.value, 10) || 16));
		var sets = Object.keys(SETS).filter(function (k) { return $('#' + k).checked; }).map(function (k) {
			return $('#plain').checked ? SETS[k].replace(LOOKALIKE, '') : SETS[k];
		});
		if (!sets.length) {
			out.textContent = '—'; out.dataset.value = ''; meter.style.width = '0'; strength.textContent = ''; 
			note.textContent = 'Select at least one character type.'; return;
		}
		var pool = sets.join(''), chars = [], i, j, t;
		// One character from every selected type, the rest from the whole pool, then shuffled.
		for (i = 0; i < sets.length && i < len; i++) chars.push(sets[i][randInt(sets[i].length)]);
		while (chars.length < len) chars.push(pool[randInt(pool.length)]);
		for (i = chars.length - 1; i > 0; i--) { j = randInt(i + 1); t = chars[i]; chars[i] = chars[j]; chars[j] = t; }
		var pw = chars.join(''), bits = Math.round(len * Math.log2(pool.length));
		out.textContent = pw; out.dataset.value = pw;
		var level = bits < 50 ? ['Weak', 'bad'] : bits < 75 ? ['Fair', 'warn'] : bits < 110 ? ['Strong', 'ok'] : ['Very strong', 'ok'];
		meter.style.width = Math.min(100, Math.round(bits / 128 * 100)) + '%';
		meter.parentNode.dataset.state = level[1];
		strength.textContent = level[0] + ' · about ' + bits + ' bits of entropy';
		strength.dataset.state = level[1];
		note.textContent = len + ' characters drawn from a pool of ' + pool.length + '.';
	}

	range.addEventListener('input', function () { num.value = range.value; generate(); });
	num.addEventListener('input', function () { range.value = Math.min(+range.max, Math.max(+range.min, +num.value || 0)); generate(); });
	num.addEventListener('blur', function () { num.value = Math.max(4, Math.min(128, parseInt(num.value, 10) || 16)); });
	Array.prototype.forEach.call(document.querySelectorAll('.check input'), function (c) { c.addEventListener('change', generate); });
	$('#again').addEventListener('click', generate);
	$('#copy').addEventListener('click', function () { if (out.dataset.value) GR.copy(out.dataset.value, this); });

	if (!window.crypto || !crypto.getRandomValues) { note.textContent = 'This browser has no secure random source, so passwords cannot be generated here.'; return; }
	generate();
})();
