// reNgine browser extension — service worker (MV3). v0.2.0 (ticket 32b).
//
// New in v0.2:
//   * Scope modes: strict | referer-one-hop | prompt-per-request.
//   * Caido pass-through: mirror in-scope captures to the operator's
//     own Caido endpoint alongside the reNgine ingest.
//   * Response metadata capture: content-type + status via onCompleted.

const SCOPE_MODES = {
	STRICT: 'strict',             // only exact scope matches
	REFERER_ONE_HOP: 'referer_one_hop', // follow one hop of same-origin navigation
	PROMPT: 'prompt'              // operator decides per-request (not UI'd for v1 — streams all with a tag)
};

const DEFAULT_STATE = {
	paired: false,
	paused: false,
	baseUrl: null,
	token: null,
	targetId: null,
	targetName: null,
	scope: null,
	scopeMode: SCOPE_MODES.STRICT,
	caidoEndpoint: null,
	stats: {
		captured: 0, sent: 0, failed: 0,
		filtered: 0, caido_mirrored: 0, caido_failed: 0
	},
	dedupCache: new Set(),
	allowedRefererHosts: new Set() // populated in referer_one_hop mode
};

let state = { ...DEFAULT_STATE, dedupCache: new Set(), allowedRefererHosts: new Set() };

// -------- Storage helpers --------
async function loadPersisted() {
	const got = await chrome.storage.local.get([
		'baseUrl', 'token', 'targetId', 'targetName', 'paired', 'paused',
		'scopeMode', 'caidoEndpoint'
	]);
	state = {
		...state,
		baseUrl: got.baseUrl ?? null,
		token: got.token ?? null,
		targetId: got.targetId ?? null,
		targetName: got.targetName ?? null,
		paired: !!got.paired,
		paused: !!got.paused,
		scopeMode: got.scopeMode ?? SCOPE_MODES.STRICT,
		caidoEndpoint: got.caidoEndpoint ?? null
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
		paused: state.paused,
		scopeMode: state.scopeMode,
		caidoEndpoint: state.caidoEndpoint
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
			try { return new RegExp(p); } catch { return null; }
		}).filter(Boolean);
		state.scope = { hosts, patterns };
		await setBadge(state.stats.sent);
	} catch (err) {
		console.warn('[rengine] scope refresh failed:', err);
	}
}

chrome.alarms.create('scope-refresh', { periodInMinutes: 1 });
chrome.alarms.onAlarm.addListener((alarm) => {
	if (alarm.name === 'scope-refresh' && state.paired) refreshScope();
});

// -------- Scope gate --------
function hostMatches(host) {
	if (!state.scope) return false;
	if (state.scope.hosts.has(host)) return true;
	for (const h of state.scope.hosts) {
		if (h.startsWith('*.') && host.endsWith(h.slice(1))) return true;
	}
	return false;
}

function inScope(url, initiator) {
	if (!state.scope) return { ok: false, reason: 'no-scope' };
	let u;
	try { u = new URL(url); } catch { return { ok: false, reason: 'bad-url' }; }
	const host = u.hostname.toLowerCase();

	if (hostMatches(host)) {
		// Mark as a potential referer for one-hop mode
		if (state.scopeMode === SCOPE_MODES.REFERER_ONE_HOP) {
			state.allowedRefererHosts.add(host);
		}
		return { ok: true, tag: 'in-scope' };
	}

	for (const p of state.scope.patterns) {
		if (p.test(url)) return { ok: true, tag: 'pattern-match' };
	}

	// referer_one_hop: allow if initiator host was itself in-scope
	if (state.scopeMode === SCOPE_MODES.REFERER_ONE_HOP && initiator) {
		try {
			const iu = new URL(initiator);
			if (state.allowedRefererHosts.has(iu.hostname.toLowerCase())) {
				return { ok: true, tag: 'referer-one-hop' };
			}
		} catch {
			// ignore
		}
	}

	// prompt mode: for v1 we tag-and-stream rather than block
	if (state.scopeMode === SCOPE_MODES.PROMPT) {
		return { ok: true, tag: 'out-of-scope-prompt' };
	}

	return { ok: false, reason: 'out-of-scope' };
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

	// Caido pass-through: fire-and-forget mirror to operator's endpoint
	if (state.caidoEndpoint) {
		try {
			await fetch(state.caidoEndpoint, {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify(payload)
			});
			state.stats.caido_mirrored += 1;
		} catch {
			state.stats.caido_failed += 1;
		}
	}
}

// -------- Response metadata hook --------
// Keyed by requestId so onCompleted can enrich the payload we built in
// onBeforeRequest, before the ingest fires. We use a small bounded map.
const _pending = new Map();
const _MAX_PENDING = 2000;

function _rememberRequest(requestId, payload) {
	if (_pending.size > _MAX_PENDING) {
		// crude eviction — drop the first 500 entries
		let n = 0;
		for (const k of _pending.keys()) {
			_pending.delete(k);
			if (++n > 500) break;
		}
	}
	_pending.set(requestId, payload);
}

function _mimeOf(headers) {
	if (!headers) return null;
	for (const h of headers) {
		if ((h.name || '').toLowerCase() === 'content-type') return h.value;
	}
	return null;
}

chrome.webRequest.onBeforeRequest.addListener(
	async (details) => {
		if (!state.paired || state.paused) return;
		const { method, url, type, initiator, requestId } = details;
		if (!url.startsWith('http')) return;
		if (state.baseUrl && url.startsWith(state.baseUrl)) return;
		if (state.caidoEndpoint && url.startsWith(state.caidoEndpoint)) return;

		const scope = inScope(url, initiator);
		if (!scope.ok) {
			state.stats.filtered += 1;
			return;
		}

		state.stats.captured += 1;
		const key = await dedupKey(method, url, '');
		if (state.dedupCache.has(key)) return;
		state.dedupCache.add(key);

		const payload = {
			url,
			method,
			source_tool: 'proxy',
			resource_type: type,
			captured_at: new Date().toISOString(),
			target_id: state.targetId,
			scope_tag: scope.tag
		};
		_rememberRequest(requestId, payload);

		// Fire immediately; onCompleted will patch and re-send only
		// when we care about mime/status — but to keep it simple for
		// v1 we fire once here. 32c can switch to fire-on-complete.
		sendOne(payload);
	},
	{ urls: ['<all_urls>'] }
);

chrome.webRequest.onCompleted.addListener(
	(details) => {
		if (!state.paired || state.paused) return;
		const payload = _pending.get(details.requestId);
		if (!payload) return;
		payload.status_code = details.statusCode;
		payload.content_type = _mimeOf(details.responseHeaders);
		_pending.delete(details.requestId);
		// v1 does not re-ingest; enriched payload is available if the
		// background wants to hand it to the overlay later.
	},
	{ urls: ['<all_urls>'] },
	['responseHeaders']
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

// -------- Runtime messages --------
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
					scopeMode: state.scopeMode,
					caidoEndpoint: state.caidoEndpoint,
					stats: state.stats,
					scopeHostCount: state.scope?.hosts.size || 0
				});
				break;
			case 'pair':
				state.baseUrl = msg.baseUrl?.trim() || state.baseUrl;
				state.token = msg.token?.trim() || state.token;
				state.targetId = msg.targetId ?? state.targetId;
				state.targetName = msg.targetName ?? state.targetName;
				state.paired = !!(state.baseUrl && state.token && state.targetId);
				state.paused = false;
				await persist();
				await refreshScope();
				await setBadge(state.stats.sent);
				sendResponse({ ok: state.paired });
				break;
			case 'unpair':
				state = {
					...DEFAULT_STATE,
					dedupCache: new Set(),
					allowedRefererHosts: new Set()
				};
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
			case 'set-scope-mode':
				if (Object.values(SCOPE_MODES).includes(msg.mode)) {
					state.scopeMode = msg.mode;
					state.allowedRefererHosts.clear();
					await persist();
					sendResponse({ ok: true });
				} else {
					sendResponse({ ok: false, error: 'unknown mode' });
				}
				break;
			case 'set-caido-endpoint': {
				const raw = (msg.endpoint || '').trim();
				if (!raw) {
					state.caidoEndpoint = null;
					await persist();
					sendResponse({ ok: true });
					break;
				}
				// Only accept http:// / https:// — fetch() silently
				// drops other schemes and an operator typo like
				// `localhost:8080/mirror` (no scheme) would never work.
				let parsed;
				try {
					parsed = new URL(raw);
				} catch {
					sendResponse({ ok: false, error: 'invalid URL' });
					break;
				}
				if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
					sendResponse({ ok: false, error: 'only http(s) allowed' });
					break;
				}
				state.caidoEndpoint = parsed.toString();
				await persist();
				sendResponse({ ok: true });
				break;
			}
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
	return true;
});

loadPersisted().then(() => setBadge(state.stats.sent));
