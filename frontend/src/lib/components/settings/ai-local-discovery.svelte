<script lang="ts">
	import { toast } from 'svelte-sonner';
	import ZapIcon from '@lucide/svelte/icons/zap';
	import ServerIcon from '@lucide/svelte/icons/server';
	import PlugIcon from '@lucide/svelte/icons/plug';
	import SearchIcon from '@lucide/svelte/icons/search';
	import PlusIcon from '@lucide/svelte/icons/plus';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { aiApi, type LocalEndpoint } from '$lib/api/ai';
	import { ai } from '$lib/stores/ai.svelte';

	let scanning = $state(false);
	let probing = $state(false);
	let found = $state<LocalEndpoint[]>([]);
	let candidatesTried = $state<string[]>([]);
	let customUrl = $state('');
	let adding = $state<string | null>(null);

	async function scan() {
		scanning = true;
		try {
			const r = await aiApi.discoverLocal();
			found = r.endpoints;
			candidatesTried = r.candidates_tried;
			if (r.endpoints.length === 0) {
				toast.info(`No local AI endpoint responded (${r.candidates_tried.length} probed).`);
			} else {
				toast.success(`${r.endpoints.length} local endpoint(s) found`);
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
		try {
			const r = await aiApi.probeLocal(customUrl.trim());
			if (r.error) {
				toast.error(`Probe failed: ${r.error}`);
				return;
			}
			// Replace any existing match or append
			found = [r, ...found.filter((e) => e.base_url !== r.base_url)];
			toast.success(`Found: ${r.server_hint} — ${r.models.length} model(s)`);
		} catch (e) {
			toast.error(e instanceof Error ? e.message : String(e));
		} finally {
			probing = false;
		}
	}

	async function addConnection(endpoint: LocalEndpoint, model?: string) {
		adding = endpoint.base_url;
		try {
			const name =
				`${endpoint.server_hint} (${endpoint.base_url.replace(/^https?:\/\//, '').split('/')[0]})`;
			const created = await aiApi.createConnection({
				name,
				provider: 'openai_compatible',
				base_url: endpoint.base_url,
				api_key: 'local', // local servers accept any token
				model: model || endpoint.models[0] || null,
				use: ai.connections.length === 0 // auto-use when it's the first one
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
			<SearchIcon class="size-4" />
			{scanning ? 'Scanning…' : 'Scan'}
		</Button>
	</header>

	{#if found.length > 0}
		<div class="ai-local-grid">
			{#each found as ep}
				<article class="ai-local-card">
					<div class="ai-local-card-top">
						<div class="ai-local-hint">
							<ServerIcon class="size-3.5" />
							<span>{ep.server_hint}</span>
						</div>
						<Button
							size="sm"
							variant="outline"
							onclick={() => addConnection(ep)}
							disabled={adding === ep.base_url}
						>
							<PlusIcon class="size-3.5" />
							{adding === ep.base_url ? 'Adding…' : 'Add'}
						</Button>
					</div>
					<div class="ai-local-url" title={ep.base_url}>{ep.base_url}</div>
					{#if ep.models.length > 0}
						<div class="ai-local-models">
							{#each ep.models.slice(0, 4) as m}
								<Badge variant="secondary" class="ai-local-model">{m}</Badge>
							{/each}
							{#if ep.models.length > 4}
								<span class="ai-local-model-more">+{ep.models.length - 4}</span>
							{/if}
						</div>
					{:else}
						<div class="ai-local-nomodels">no models loaded</div>
					{/if}
				</article>
			{/each}
		</div>
	{/if}

	<div class="ai-local-custom">
		<div class="ai-local-custom-label">
			<PlugIcon class="size-3.5" />
			<span>Custom endpoint (override LOCAL_AI_ENDPOINTS env for this probe)</span>
		</div>
		<div class="ai-local-custom-row">
			<Input
				type="url"
				placeholder="http://my-vps-tailscale:1234/v1"
				bind:value={customUrl}
				disabled={probing}
			/>
			<Button size="sm" variant="outline" onclick={probeCustom} disabled={probing || !customUrl.trim()}>
				{probing ? 'Probing…' : 'Probe'}
			</Button>
		</div>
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
		grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
		gap: 8px;
	}
	.ai-local-card {
		display: flex;
		flex-direction: column;
		gap: 6px;
		border: 1px solid var(--border);
		border-radius: 6px;
		padding: 10px 12px;
	}
	.ai-local-card-top {
		display: flex;
		align-items: center;
		justify-content: space-between;
	}
	.ai-local-hint {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		font-size: 12px;
		font-weight: 600;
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
		display: flex;
		flex-wrap: wrap;
		gap: 4px;
	}
	.ai-local-model-more {
		font-family: ui-monospace, 'SF Mono', Menlo, monospace;
		font-size: 11px;
		color: var(--muted-foreground, hsl(var(--muted-foreground)));
		padding: 2px 6px;
	}
	.ai-local-nomodels {
		font-size: 11px;
		font-style: italic;
		color: var(--muted-foreground, hsl(var(--muted-foreground)));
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
	}
	.ai-local-custom-row :global(input) {
		font-family: ui-monospace, 'SF Mono', Menlo, monospace;
		font-size: 12px;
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
