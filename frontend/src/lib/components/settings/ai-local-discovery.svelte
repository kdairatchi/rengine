<script lang="ts">
	import { toast } from 'svelte-sonner';
	import ZapIcon from '@lucide/svelte/icons/zap';
	import ServerIcon from '@lucide/svelte/icons/server';
	import PlugIcon from '@lucide/svelte/icons/plug';
	import SearchIcon from '@lucide/svelte/icons/search';
	import PlusIcon from '@lucide/svelte/icons/plus';
	import CheckIcon from '@lucide/svelte/icons/check';
	import CircleCheckIcon from '@lucide/svelte/icons/circle-check';
	import CircleXIcon from '@lucide/svelte/icons/circle-x';
	import LoaderIcon from '@lucide/svelte/icons/loader';
	import PlayIcon from '@lucide/svelte/icons/play';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { aiApi, type LocalEndpoint, type LocalModel, type LocalTestResult } from '$lib/api/ai';
	import { ai } from '$lib/stores/ai.svelte';

	let scanning = $state(false);
	let probing = $state(false);
	let found = $state<LocalEndpoint[]>([]);
	let candidatesTried = $state<string[]>([]);
	let customUrl = $state('');
	let customToken = $state('');
	let adding = $state<string | null>(null);
	let testing = $state<string | null>(null); // key = `${base_url}::${model_id}`
	let testResults = $state<Record<string, LocalTestResult>>({});
	// Bearer token per endpoint (base_url → token), used by Test and Add.
	// Seeded from the custom-probe token the operator pasted at probe time.
	let endpointTokens = $state<Record<string, string>>({});

	// Already-added detection: any connection whose base_url matches
	// a discovered endpoint gets an "Added" state on its card.
	const addedBases = $derived.by(() => {
		const set = new Set<string>();
		for (const c of ai.connections) {
			if (c.base_url) set.add(c.base_url.replace(/\/+$/, ''));
		}
		return set;
	});

	function formatSize(bytes: number | null): string | null {
		if (!bytes) return null;
		const gb = bytes / (1024 ** 3);
		if (gb >= 1) return `${gb.toFixed(1)}GB`;
		const mb = bytes / (1024 ** 2);
		return `${mb.toFixed(0)}MB`;
	}

	function latencyClass(ms: number | null): string {
		if (ms === null) return '';
		if (ms < 50) return 'latency-fast';
		if (ms < 200) return 'latency-ok';
		return 'latency-slow';
	}

	function resultKey(base: string, model: string): string {
		return `${base}::${model}`;
	}

	async function scan() {
		scanning = true;
		try {
			const r = await aiApi.discoverLocal();
			found = r.endpoints;
			candidatesTried = r.candidates_tried;
			if (r.endpoints.length === 0) {
				toast.info(`No local AI endpoint responded (${r.candidates_tried.length} probed).`);
			} else {
				const total = r.endpoints.reduce((n, e) => n + e.models.length, 0);
				toast.success(`${r.endpoints.length} endpoint(s), ${total} model(s)`);
			}
		} catch (e) {
			toast.error(e instanceof Error ? e.message : String(e));
		} finally {
			scanning = false;
		}
	}

	async function probeCustom() {
		if (!customUrl.trim()) return;
		probing = true;
		const url = customUrl.trim();
		const token = customToken.trim();
		try {
			const r = await aiApi.probeLocal(url, token || null);
			if (r.error) {
				toast.error(`Probe failed: ${r.error}`);
				return;
			}
			found = [r, ...found.filter((e) => e.base_url !== r.base_url)];
			// Remember the token for subsequent Test / Add on this endpoint.
			if (token) endpointTokens = { ...endpointTokens, [r.base_url]: token };
			toast.success(`Found: ${r.server_hint} — ${r.models.length} model(s)`);
		} catch (e) {
			toast.error(e instanceof Error ? e.message : String(e));
		} finally {
			probing = false;
		}
	}

	async function testModel(ep: LocalEndpoint, model: LocalModel) {
		const k = resultKey(ep.base_url, model.id);
		testing = k;
		try {
			const token = endpointTokens[ep.base_url] || null;
			const r = await aiApi.testLocalModel(ep.base_url, model.id, token);
			testResults = { ...testResults, [k]: r };
			if (r.ok) {
				toast.success(`${model.id} · ${r.latency_ms}ms`);
			} else {
				toast.error(`${model.id}: ${r.error}`);
			}
		} catch (e) {
			toast.error(e instanceof Error ? e.message : String(e));
		} finally {
			testing = null;
		}
	}

	async function addConnection(ep: LocalEndpoint, model?: LocalModel) {
		adding = ep.base_url;
		try {
			const host = ep.base_url.replace(/^https?:\/\//, '').split('/')[0];
			const name = `${ep.server_hint} (${host})`;
			// Persist the operator-supplied bearer (remote server). For truly
			// local servers that need no token, keep the "local" placeholder so
			// provider-connection records stay well-formed.
			const token = endpointTokens[ep.base_url];
			const created = await aiApi.createConnection({
				name,
				provider: 'openai_compatible',
				base_url: ep.base_url,
				api_key: token && token.trim() ? token.trim() : 'local',
				model: model?.id || ep.models[0]?.id || null,
				use: ai.connections.length === 0
			});
			await ai.refreshStatus();
			toast.success(`Added ${created.name}`);
		} catch (e) {
			toast.error(e instanceof Error ? e.message : String(e));
		} finally {
			adding = null;
		}
	}
</script>

<section class="ai-local">
	<header class="ai-local-header">
		<div class="ai-local-title">
			<ZapIcon class="size-4 text-[var(--accent)]" />
			<h3>Local AI</h3>
			<span class="hint">LM Studio · Ollama · llama.cpp · any OpenAI-compatible server</span>
		</div>
		<Button size="sm" variant="outline" onclick={scan} disabled={scanning}>
			{#if scanning}
				<LoaderIcon class="size-4 animate-spin" />
				Scanning…
			{:else}
				<SearchIcon class="size-4" />
				Scan
			{/if}
		</Button>
	</header>

	{#if found.length > 0}
		<div class="ai-local-grid">
			{#each found as ep}
				{@const normalBase = ep.base_url.replace(/\/+$/, '')}
				{@const alreadyAdded = addedBases.has(normalBase)}
				<article class="ai-local-card" class:already-added={alreadyAdded}>
					<div class="ai-local-card-top">
						<div class="ai-local-hint">
							<ServerIcon class="size-3.5" />
							<span>{ep.server_hint}</span>
							{#if ep.latency_ms !== null}
								<span class="latency-chip {latencyClass(ep.latency_ms)}">
									{ep.latency_ms}ms
								</span>
							{/if}
						</div>
						{#if alreadyAdded}
							<span class="added-chip">
								<CheckIcon class="size-3" />
								Added
							</span>
						{:else}
							<Button
								size="sm"
								variant="outline"
								onclick={() => addConnection(ep)}
								disabled={adding === ep.base_url}
							>
								{#if adding === ep.base_url}
									<LoaderIcon class="size-3.5 animate-spin" />
									Adding…
								{:else}
									<PlusIcon class="size-3.5" />
									Add
								{/if}
							</Button>
						{/if}
					</div>

					<div class="ai-local-url" title={ep.base_url}>{ep.base_url}</div>

					{#if ep.models.length === 0}
						<div class="ai-local-nomodels">no models loaded — click Load in the server UI</div>
					{:else}
						<ul class="ai-local-models">
							{#each ep.models.slice(0, 8) as m (m.id)}
								{@const key = resultKey(ep.base_url, m.id)}
								{@const result = testResults[key]}
								<li class="ai-local-model" class:loaded={m.loaded}>
									<div class="ai-local-model-row">
										<div class="ai-local-model-id" title={m.id}>
											{#if m.loaded}
												<span class="loaded-dot" title="Loaded"></span>
											{/if}
											{m.id}
										</div>
										<div class="ai-local-model-meta">
											{#if m.parameter_size}
												<span class="meta-chip">{m.parameter_size}</span>
											{/if}
											{#if m.context_length}
												<span class="meta-chip" title="context window">
													{(m.context_length / 1024).toFixed(0)}K ctx
												</span>
											{/if}
											{#if formatSize(m.size_bytes)}
												<span class="meta-chip">{formatSize(m.size_bytes)}</span>
											{/if}
										</div>
										<button
											class="test-btn"
											type="button"
											onclick={() => testModel(ep, m)}
											disabled={testing === key}
											title="Send a one-shot ping to this model"
										>
											{#if testing === key}
												<LoaderIcon class="size-3 animate-spin" />
											{:else if result?.ok}
												<CircleCheckIcon class="size-3 text-[var(--accent)]" />
											{:else if result && !result.ok}
												<CircleXIcon class="size-3 text-red-400" />
											{:else}
												<PlayIcon class="size-3" />
											{/if}
										</button>
									</div>
									{#if result}
										<div class="test-result" class:fail={!result.ok}>
											{#if result.ok}
												<span>✓ {result.latency_ms}ms</span>
												{#if result.reply}
													<span class="test-reply" title={result.reply}>{result.reply}</span>
												{/if}
											{:else}
												<span>✗ {result.error}</span>
											{/if}
										</div>
									{/if}
								</li>
							{/each}
							{#if ep.models.length > 8}
								<li class="ai-local-model-more">
									+{ep.models.length - 8} more
								</li>
							{/if}
						</ul>
					{/if}
				</article>
			{/each}
		</div>
	{/if}

	<div class="ai-local-custom">
		<div class="ai-local-custom-label">
			<PlugIcon class="size-3.5" />
			<span>Custom endpoint — local tunnel or remote OpenAI-compatible host</span>
		</div>
		<div class="ai-local-custom-row">
			<Input
				class="ai-local-url-input"
				type="url"
				placeholder="http://172.29.0.1:15337/v1  or  https://my-remote-ai/v1"
				bind:value={customUrl}
				disabled={probing}
			/>
			<Input
				class="ai-local-token-input"
				type="password"
				placeholder="API token (optional — paste for remote)"
				bind:value={customToken}
				disabled={probing}
				autocomplete="off"
				spellcheck={false}
			/>
			<Button
				size="sm"
				variant="outline"
				onclick={probeCustom}
				disabled={probing || !customUrl.trim()}
			>
				{#if probing}
					<LoaderIcon class="size-4 animate-spin" />
					Probing…
				{:else}
					Probe
				{/if}
			</Button>
		</div>
		<p class="ai-local-custom-note">
			The token is sent as <code>Authorization: Bearer &lt;token&gt;</code> on probe,
			test, and chat — and saved with the connection when you Add it, same shape
			as other provider tokens. Leave blank for truly-local servers.
		</p>
	</div>

	{#if candidatesTried.length > 0}
		<details class="ai-local-tried">
			<summary>Probed {candidatesTried.length} candidate(s)</summary>
			<ul>
				{#each candidatesTried as c}
					<li>{c}</li>
				{/each}
			</ul>
		</details>
	{/if}
</section>

<style>
	.ai-local {
		display: flex;
		flex-direction: column;
		gap: 12px;
		padding: 14px 16px;
		border-bottom: 1px solid var(--border);
	}

	.ai-local-header {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 8px;
	}
	.ai-local-title {
		display: flex;
		align-items: center;
		gap: 8px;
	}
	.ai-local-title h3 {
		margin: 0;
		font-size: 14px;
		font-weight: 600;
	}
	.ai-local-title .hint {
		font-size: 12px;
		color: var(--muted-foreground, hsl(var(--muted-foreground)));
	}

	.ai-local-grid {
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(320px, 1fr));
		gap: 10px;
	}
	.ai-local-card {
		display: flex;
		flex-direction: column;
		gap: 8px;
		border: 1px solid var(--border);
		border-radius: 6px;
		padding: 12px 14px;
		transition: border-color 0.12s;
	}
	.ai-local-card.already-added {
		opacity: 0.75;
	}
	.ai-local-card:hover {
		border-color: color-mix(in oklab, var(--accent) 50%, var(--border));
	}
	.ai-local-card-top {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 8px;
	}
	.ai-local-hint {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		font-size: 12px;
		font-weight: 600;
	}
	.latency-chip {
		font-family: ui-monospace, 'SF Mono', Menlo, monospace;
		font-size: 11px;
		font-weight: 400;
		padding: 1px 6px;
		border: 1px solid var(--border);
		border-radius: 3px;
		color: var(--muted-foreground, hsl(var(--muted-foreground)));
	}
	.latency-chip.latency-fast {
		border-color: var(--accent);
		color: var(--accent);
	}
	.latency-chip.latency-ok {
		color: var(--muted-foreground, hsl(var(--muted-foreground)));
	}
	.latency-chip.latency-slow {
		color: #ff9f6a;
		border-color: #ff9f6a33;
	}

	.added-chip {
		display: inline-flex;
		align-items: center;
		gap: 4px;
		font-size: 11px;
		padding: 3px 8px;
		border: 1px solid var(--accent);
		color: var(--accent);
		border-radius: 3px;
		letter-spacing: 0.06em;
		text-transform: uppercase;
	}

	.ai-local-url {
		font-family: ui-monospace, 'SF Mono', Menlo, monospace;
		font-size: 12px;
		color: var(--muted-foreground, hsl(var(--muted-foreground)));
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}

	.ai-local-models {
		list-style: none;
		padding: 0;
		margin: 0;
		display: flex;
		flex-direction: column;
		gap: 4px;
	}
	.ai-local-model {
		display: flex;
		flex-direction: column;
		gap: 4px;
		border-top: 1px solid var(--border);
		padding-top: 6px;
	}
	.ai-local-model:first-child {
		border-top: none;
		padding-top: 0;
	}
	.ai-local-model-row {
		display: grid;
		grid-template-columns: 1fr auto auto;
		align-items: center;
		gap: 6px;
	}
	.ai-local-model-id {
		font-family: ui-monospace, 'SF Mono', Menlo, monospace;
		font-size: 12px;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
		display: inline-flex;
		align-items: center;
		gap: 6px;
	}
	.loaded-dot {
		display: inline-block;
		width: 6px;
		height: 6px;
		border-radius: 50%;
		background: var(--accent);
	}
	.ai-local-model-meta {
		display: inline-flex;
		gap: 4px;
	}
	.meta-chip {
		font-family: ui-monospace, 'SF Mono', Menlo, monospace;
		font-size: 11px;
		padding: 1px 5px;
		border: 1px solid var(--border);
		border-radius: 3px;
		color: var(--muted-foreground, hsl(var(--muted-foreground)));
	}

	.test-btn {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		background: transparent;
		border: 1px solid var(--border);
		border-radius: 3px;
		padding: 4px 6px;
		cursor: pointer;
		color: var(--muted-foreground, hsl(var(--muted-foreground)));
		transition: border-color 0.1s, color 0.1s;
	}
	.test-btn:hover:not(:disabled) {
		border-color: var(--accent);
		color: var(--accent);
	}
	.test-btn:disabled {
		opacity: 0.5;
		cursor: wait;
	}

	.test-result {
		font-family: ui-monospace, 'SF Mono', Menlo, monospace;
		font-size: 11px;
		padding: 3px 6px;
		border-left: 2px solid var(--accent);
		padding-left: 6px;
		color: var(--muted-foreground, hsl(var(--muted-foreground)));
		display: flex;
		gap: 8px;
		align-items: center;
	}
	.test-result.fail {
		border-left-color: #ff6a5b;
		color: #ff9f6a;
	}
	.test-reply {
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
		opacity: 0.75;
	}

	.ai-local-model-more {
		font-family: ui-monospace, 'SF Mono', Menlo, monospace;
		font-size: 11px;
		color: var(--muted-foreground, hsl(var(--muted-foreground)));
		padding: 4px 0;
		text-align: center;
		font-style: italic;
	}
	.ai-local-nomodels {
		font-size: 12px;
		font-style: italic;
		color: var(--muted-foreground, hsl(var(--muted-foreground)));
		padding: 4px 0;
	}

	.ai-local-custom {
		display: flex;
		flex-direction: column;
		gap: 6px;
	}
	.ai-local-custom-label {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		font-size: 12px;
		color: var(--muted-foreground, hsl(var(--muted-foreground)));
	}
	.ai-local-custom-row {
		display: flex;
		gap: 6px;
		flex-wrap: wrap;
	}
	.ai-local-custom-row :global(input) {
		font-family: ui-monospace, 'SF Mono', Menlo, monospace;
		font-size: 12px;
	}
	.ai-local-custom-row :global(.ai-local-url-input) {
		flex: 1 1 260px;
		min-width: 0;
	}
	.ai-local-custom-row :global(.ai-local-token-input) {
		flex: 1 1 180px;
		min-width: 0;
	}
	.ai-local-custom-note {
		font-size: 11px;
		color: var(--muted-foreground, hsl(var(--muted-foreground)));
		margin: 0;
		line-height: 1.4;
	}
	.ai-local-custom-note code {
		font-family: ui-monospace, 'SF Mono', Menlo, monospace;
		font-size: 10.5px;
		padding: 1px 4px;
		border-radius: 3px;
		background: color-mix(in oklab, var(--muted, #2a2d33) 70%, transparent);
	}

	.ai-local-tried {
		font-size: 11px;
		color: var(--muted-foreground, hsl(var(--muted-foreground)));
	}
	.ai-local-tried summary {
		cursor: pointer;
	}
	.ai-local-tried ul {
		list-style: none;
		padding: 6px 0 0 16px;
		margin: 0;
		font-family: ui-monospace, 'SF Mono', Menlo, monospace;
	}
</style>
