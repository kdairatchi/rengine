// reNgine browser extension — service worker (MV3).
//
// Responsibilities:
//   * Pair with a reNgine instance via (baseUrl, token).
//   * Pull target scope from /connectors/scope on pair.
//   * Intercept webRequest events, scope-gate + dedup, stream to
//     /connectors/ingest.
//   * Expose state over runtime messages for the popup + content
//     script.

const DEFAULT_STATE = {
	paired: false,
	paused: false,
	baseUrl: null,
	token: null,
	targetId: null,
	targetName: null,
	scope: null, // {hosts: Set, patterns: [RegExp]}
	stats: { captured: 0, sent: 0, failed: 0, filtered: 0 },
	dedupCache: new Set() // sha256 keys (session-scoped)
};

let state = { ...DEFAULT_STATE, dedupCache: new Set() };

// -------- Storage helpers --------
async function loadPersisted() {
	const got = await chrome.storage.local.get([
		'baseUrl',
		'token',
		'targetId',
		'targetName',
		'paired',
		'paused'
	]);
	state = {
		...state,
		baseUrl: got.baseUrl ?? null,
		token: got.token ?? null,
		targetId: got.targetId ?? null,
		targetName: got.targetName ?? null,
		paired: !!got.paired,
		paused: !!got.paused
	};
	if (state.paired && state.baseUrl && state.token && state.targetId) {
		await refreshScope();
	}
}

async function persist() {
	await chrome.storage.local.set({
		baseUrl: state.baseUrl,
		token: state.token,
		targetId: state.targetId,
		targetName: state.targetName,
		paired: state.paired,
		paused: state.paused
	});
}

// -------- Scope management --------
async function refreshScope() {
	if (!state.baseUrl || !state.token || !state.targetId) return;
	try {
		const res = await fetch(
			`${state.baseUrl.replace(/\/$/, '')}/api/v1/connectors/scope?target_id=${encodeURIComponent(
				state.targetId
			)}`,
			{ headers: { Authorization: `Bearer ${state.token}` } }
		);
		if (!res.ok) throw new Error(`scope HTTP ${res.status}`);
		const body = await res.json();
		const hosts = new Set((body.hosts || []).map((h) => h.toLowerCase()));
		const patterns = (body.patterns || []).map((p) => {
			try {
				return new RegExp(p);
			} catch {
				return null;
			}
		}).filter(Boolean);
		state.scope = { hosts, patterns };
		await setBadge(state.stats.sent);
	} catch (err) {
		console.warn('[rengine] scope refresh failed:', err);
		// keep previous scope; a stale scope beats an open filter
	}
}

// Refresh every 60s while paired
chrome.alarms.create('scope-refresh', { periodInMinutes: 1 });
chrome.alarms.onAlarm.addListener((alarm) => {
	if (alarm.name === 'scope-refresh' && state.paired) refreshScope();
});

// -------- Scope gate (client-side) --------
function inScope(url) {
	if (!state.scope) return false;
	let u;
	try {
		u = new URL(url);
	} catch {
		return false;
	}
	const host = u.hostname.toLowerCase();
	if (state.scope.hosts.has(host)) return true;
	// wildcard hosts: *.example.com
	for (const h of state.scope.hosts) {
		if (h.startsWith('*.') && host.endsWith(h.slice(1))) return true;
	}
	for (const p of state.scope.patterns) {
		if (p.test(url)) return true;
	}
	return false;
}

// -------- Dedup --------
async function sha256Hex(s) {
	const buf = new TextEncoder().encode(s);
	const hash = await crypto.subtle.digest('SHA-256', buf);
	return Array.from(new Uint8Array(hash))
		.map((b) => b.toString(16).padStart(2, '0'))
		.join('');
}

async function dedupKey(method, url, bodySnippet) {
	return await sha256Hex(`${method}|${url}|${bodySnippet || ''}`);
}

// -------- Ingest --------
async function sendOne(payload) {
	if (!state.baseUrl || !state.token) return;
	try {
		const res = await fetch(
			`${state.baseUrl.replace(/\/$/, '')}/api/v1/connectors/ingest`,
			{
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					Authorization: `Bearer ${state.token}`
				},
				body: JSON.stringify(payload)
			}
		);
		if (!res.ok) throw new Error(`ingest HTTP ${res.status}`);
		state.stats.sent += 1;
	} catch (err) {
		console.warn('[rengine] ingest failed:', err);
		state.stats.failed += 1;
	}
	await setBadge(state.stats.sent);
}

// -------- Request interception --------
chrome.webRequest.onBeforeRequest.addListener(
	async (details) => {
		if (!state.paired || state.paused) return;
		const { method, url, type, tabId } = details;
		// Skip chrome internal + the reNgine instance itself
		if (!url.startsWith('http')) return;
		if (state.baseUrl && url.startsWith(state.baseUrl)) return;

		if (!inScope(url)) {
			state.stats.filtered += 1;
			return;
		}

		state.stats.captured += 1;
		const key = await dedupKey(method, url, '');
		if (state.dedupCache.has(key)) return;
		state.dedupCache.add(key);

		// Fire-and-forget ingest
		sendOne({
			url,
			method,
			source_tool: 'proxy',
			resource_type: type,
			captured_at: new Date().toISOString(),
			target_id: state.targetId
		});
	},
	{ urls: ['<all_urls>'] }
);

// -------- Badge --------
async function setBadge(count) {
	let text = '';
	if (!state.paired) text = '○';
	else if (state.paused) text = '‖';
	else if (count > 0) text = count > 999 ? '1k+' : String(count);
	chrome.action.setBadgeText({ text });
	chrome.action.setBadgeBackgroundColor({
		color: state.paired ? (state.paused ? '#888' : '#D7FF00') : '#555'
	});
}

// -------- Runtime messages (from popup + content) --------
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
	(async () => {
		switch (msg?.type) {
			case 'get-state':
				sendResponse({
					paired: state.paired,
					paused: state.paused,
					baseUrl: state.baseUrl,
					targetId: state.targetId,
					targetName: state.targetName,
					stats: state.stats,
					scopeHostCount: state.scope?.hosts.size || 0
				});
				break;
			case 'pair':
				state.baseUrl = msg.baseUrl?.trim() || null;
				state.token = msg.token?.trim() || null;
				state.targetId = msg.targetId || null;
				state.targetName = msg.targetName || null;
				state.paired = !!(state.baseUrl && state.token && state.targetId);
				state.paused = false;
				await persist();
				await refreshScope();
				await setBadge(state.stats.sent);
				sendResponse({ ok: state.paired });
				break;
			case 'unpair':
				state = { ...DEFAULT_STATE, dedupCache: new Set() };
				await chrome.storage.local.clear();
				await setBadge(0);
				sendResponse({ ok: true });
				break;
			case 'pause':
				state.paused = !!msg.paused;
				await persist();
				await setBadge(state.stats.sent);
				sendResponse({ ok: true });
				break;
			case 'list-targets':
				try {
					const res = await fetch(
						`${state.baseUrl?.replace(/\/$/, '')}/api/v1/connectors/targets`,
						{ headers: { Authorization: `Bearer ${state.token}` } }
					);
					sendResponse({ ok: res.ok, targets: res.ok ? await res.json() : [] });
				} catch (err) {
					sendResponse({ ok: false, error: String(err) });
				}
				break;
			case 'get-findings-for-url': {
				// Called by content.js for the overlay
				if (!state.paired) {
					sendResponse({ ok: false, reason: 'not paired' });
					break;
				}
				try {
					const res = await fetch(
						`${state.baseUrl.replace(/\/$/, '')}/api/v1/connectors/host?host=${encodeURIComponent(
							msg.host
						)}`,
						{ headers: { Authorization: `Bearer ${state.token}` } }
					);
					sendResponse({ ok: res.ok, data: res.ok ? await res.json() : null });
				} catch (err) {
					sendResponse({ ok: false, error: String(err) });
				}
				break;
			}
			default:
				sendResponse({ ok: false, error: 'unknown message' });
		}
	})();
	return true; // keep channel open for async sendResponse
});

// Startup
loadPersisted().then(() => setBadge(state.stats.sent));
