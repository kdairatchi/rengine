const $ = (s) => document.querySelector(s);
const show = (el) => el.classList.remove('hidden');
const hide = (el) => el.classList.add('hidden');

async function send(msg) {
	return await chrome.runtime.sendMessage(msg);
}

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
	$('#s-failed').textContent = s.stats.failed;
	$('#pause-btn').textContent = s.paused ? 'Resume' : 'Pause';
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
	// Try listing targets with these creds; if that succeeds, persist pair.
	try {
		const res = await fetch(`${baseUrl.replace(/\/$/, '')}/api/v1/connectors/targets`, {
			headers: { Authorization: `Bearer ${token}` }
		});
		if (!res.ok) throw new Error(`HTTP ${res.status}`);
		// Save without a target yet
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
	const s = await send({ type: 'get-state' });
	await send({ type: 'pair', baseUrl: s.baseUrl, token: null, targetId: id, targetName: name });
	// NOTE: token was already set on first pair; refresh re-reads it from storage via background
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

render();
setInterval(render, 1500);
