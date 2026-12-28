// reNgine content script — injects a floating overlay showing what
// reNgine already knows about the current page's host.

(function () {
	if (window.__rengineOverlayLoaded) return;
	window.__rengineOverlayLoaded = true;

	function makeOverlay() {
		const el = document.createElement('div');
		el.id = 'rengine-overlay';
		el.innerHTML = `
			<div class="rengine-overlay__header">
				<span class="rengine-overlay__dot"></span>
				<span class="rengine-overlay__title">reNgine</span>
				<button class="rengine-overlay__close" title="Hide">×</button>
			</div>
			<div class="rengine-overlay__body">
				<div class="rengine-overlay__row"><span class="rengine-overlay__k">host</span><span class="rengine-overlay__v" id="rengine-host">—</span></div>
				<div class="rengine-overlay__row"><span class="rengine-overlay__k">state</span><span class="rengine-overlay__v" id="rengine-state">loading…</span></div>
				<div class="rengine-overlay__row"><span class="rengine-overlay__k">findings</span><span class="rengine-overlay__v" id="rengine-findings">—</span></div>
			</div>
		`;
		document.documentElement.appendChild(el);

		el.querySelector('.rengine-overlay__close').addEventListener('click', () => {
			el.style.display = 'none';
		});
		return el;
	}

	async function refresh() {
		const host = location.hostname;
		const overlay = document.getElementById('rengine-overlay') || makeOverlay();
		overlay.querySelector('#rengine-host').textContent = host;

		try {
			const reply = await chrome.runtime.sendMessage({
				type: 'get-findings-for-url',
				host
			});
			if (!reply?.ok) {
				overlay.querySelector('#rengine-state').textContent = reply?.reason || 'offline';
				overlay.querySelector('#rengine-findings').textContent = '—';
				return;
			}
			const d = reply.data || {};
			const vulnCount = d.vulnerability_count ?? d.findings ?? 0;
			const triage = d.triage_state ?? d.state ?? 'none';
			overlay.querySelector('#rengine-state').textContent = String(triage);
			overlay.querySelector('#rengine-findings').textContent = String(vulnCount);
		} catch (err) {
			overlay.querySelector('#rengine-state').textContent = 'error';
		}
	}

	// Initial + on SPA nav
	refresh();
	let lastHost = location.hostname;
	setInterval(() => {
		if (location.hostname !== lastHost) {
			lastHost = location.hostname;
			refresh();
		}
	}, 2000);
})();
