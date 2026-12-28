const $ = (s) => document.querySelector(s);
const $$ = (s) => document.querySelectorAll(s);
const show = (el) => el.classList.remove('hidden');
const hide = (el) => el.classList.add('hidden');

async function send(msg) {
	return await chrome.runtime.sendMessage(msg);
}

let _caidoDebounceTimer = null;

async function render() {
	const s = await send({ type: 'get-state' });
	const stateChip = $('#state-chip');
	if (s.paired) {
		stateChip.textContent = s.paused ? 'PAUSED' : 'LIVE';
		stateChip.className = 'state-chip ' + (s.paused ? 'muted' : 'live');
	} else {
		stateChip.textContent = 'UNPAIRED';
		stateChip.className = 'state-chip';
	}

	if (!s.paired) {
		show($('#pair-form'));
		hide($('#target-pick'));
		hide($('#active'));
		return;
	}
	if (!s.targetId) {
		hide($('#pair-form'));
		show($('#target-pick'));
		hide($('#active'));
		await loadTargets();
		return;
	}

	hide($('#pair-form'));
	hide($('#target-pick'));
	show($('#active'));
	$('#target-name').textContent = s.targetName || s.targetId;
	$('#scope-count').textContent = s.scopeHostCount;
	$('#s-sent').textContent = s.stats.sent;
	$('#s-captured').textContent = s.stats.captured;
	$('#s-filtered').textContent = s.stats.filtered;
	$('#s-caido').textContent = s.stats.caido_mirrored;
	$('#pause-btn').textContent = s.paused ? 'Resume' : 'Pause';

	// Reflect scope mode
	for (const btn of $$('.mode-btn')) {
		btn.classList.toggle('active', btn.dataset.mode === s.scopeMode);
	}
	// Reflect caido endpoint (only update if the user isn't editing)
	const caidoInput = $('#caido-endpoint');
	if (document.activeElement !== caidoInput) {
		caidoInput.value = s.caidoEndpoint || '';
	}
}

async function loadTargets() {
	const sel = $('#target-select');
	sel.innerHTML = '<option>loading…</option>';
	const r = await send({ type: 'list-targets' });
	if (!r.ok) {
		sel.innerHTML = '<option>(auth failed — check token)</option>';
		return;
	}
	sel.innerHTML = '';
	for (const t of r.targets) {
		const opt = document.createElement('option');
		opt.value = t.id;
		opt.textContent = t.name || t.id;
		sel.appendChild(opt);
	}
}

$('#pair-btn').addEventListener('click', async () => {
	const baseUrl = $('#base-url').value.trim();
	const token = $('#token').value.trim();
	$('#pair-error').classList.add('hidden');
	if (!baseUrl || !token) {
		$('#pair-error').textContent = 'URL and token required.';
		show($('#pair-error'));
		return;
	}
	try {
		const res = await fetch(`${baseUrl.replace(/\/$/, '')}/api/v1/connectors/targets`, {
			headers: { Authorization: `Bearer ${token}` }
		});
		if (!res.ok) throw new Error(`HTTP ${res.status}`);
		await send({ type: 'pair', baseUrl, token, targetId: null, targetName: null });
		await render();
	} catch (err) {
		$('#pair-error').textContent = `Auth failed: ${err.message}`;
		show($('#pair-error'));
	}
});

$('#save-target-btn').addEventListener('click', async () => {
	const sel = $('#target-select');
	const id = sel.value;
	const name = sel.options[sel.selectedIndex]?.text;
	await send({ type: 'pair', targetId: id, targetName: name });
	await render();
});

$('#pause-btn').addEventListener('click', async () => {
	const s = await send({ type: 'get-state' });
	await send({ type: 'pause', paused: !s.paused });
	await render();
});

$('#unpair-btn').addEventListener('click', async () => {
	await send({ type: 'unpair' });
	await render();
});

// Scope-mode selector
for (const btn of $$('.mode-btn')) {
	btn.addEventListener('click', async () => {
		await send({ type: 'set-scope-mode', mode: btn.dataset.mode });
		await render();
	});
}

// Caido endpoint — debounced save on input. Background validates scheme.
const _caidoInput = $('#caido-endpoint');
_caidoInput.addEventListener('input', (e) => {
	const value = e.target.value.trim();
	if (_caidoDebounceTimer) clearTimeout(_caidoDebounceTimer);
	_caidoDebounceTimer = setTimeout(async () => {
		const r = await send({ type: 'set-caido-endpoint', endpoint: value || null });
		_caidoInput.classList.toggle('invalid', !r?.ok);
		_caidoInput.title = r?.ok ? '' : r?.error || 'invalid';
	}, 400);
});

render();
setInterval(render, 1500);
