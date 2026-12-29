<script lang="ts">
	import { onMount } from 'svelte';
	import {
		scanEnginesApi,
		type AvailableScanner,
		type AvailableScannersResponse
	} from '$lib/api/scan-engines';
	import { Button } from '$lib/components/ui/button';
	import { Switch } from '$lib/components/ui/switch';

	interface Props {
		toggles: Record<string, boolean>;
		onchange?: (next: Record<string, boolean>) => void;
	}

	let { toggles = $bindable({}), onchange }: Props = $props();

	let data = $state<AvailableScannersResponse | null>(null);
	let loading = $state(true);
	let error = $state<string | null>(null);
	let filter = $state('');

	onMount(async () => {
		try {
			data = await scanEnginesApi.availableScanners();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load scanner catalog';
		} finally {
			loading = false;
		}
	});

	function isOn(s: AvailableScanner): boolean {
		if (s.capability_name in toggles) return toggles[s.capability_name];
		return s.default_on;
	}

	function setOn(s: AvailableScanner, on: boolean) {
		const next = { ...toggles };
		if (on === s.default_on) {
			delete next[s.capability_name];
		} else {
			next[s.capability_name] = on;
		}
		toggles = next;
		onchange?.(next);
	}

	function matchesFilter(s: AvailableScanner): boolean {
		if (!filter.trim()) return true;
		const f = filter.toLowerCase();
		return (
			s.capability_name.toLowerCase().includes(f) ||
			s.label.toLowerCase().includes(f) ||
			s.description.toLowerCase().includes(f) ||
			s.source.toLowerCase().includes(f)
		);
	}

	function resetAll() {
		toggles = {};
		onchange?.({});
	}
</script>

<div class="space-y-4">
	<div class="flex items-center justify-between gap-3">
		<input
			type="text"
			placeholder="Filter by name, source, description…"
			bind:value={filter}
			class="h-9 w-full rounded-md border bg-background px-3 text-sm"
		/>
		<Button variant="outline" size="sm" onclick={resetAll}>Reset defaults</Button>
	</div>

	{#if error}
		<div class="rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm">
			{error}
		</div>
	{:else if loading}
		<p class="text-sm text-muted-foreground">Loading scanner catalog…</p>
	{:else if data}
		{#each Object.entries(data.grouped) as [stage, rows] (stage)}
			{@const visible = rows.filter(matchesFilter)}
			{#if visible.length > 0}
				<div class="rounded-lg border bg-card">
					<div class="border-b bg-muted/40 px-4 py-2 text-sm font-medium">
						{stage}
						<span class="ml-2 text-xs text-muted-foreground">
							{visible.length} scanner{visible.length === 1 ? '' : 's'}
						</span>
					</div>
					<div class="divide-y">
						{#each visible as s (s.capability_name + ':' + s.stage)}
							<label
								class="flex items-start gap-3 px-4 py-3 text-sm hover:bg-muted/30"
							>
								<Switch
									checked={isOn(s)}
									onCheckedChange={(v: boolean) => setOn(s, v)}
								/>
								<div class="min-w-0 flex-1">
									<div class="flex items-center gap-2">
										<span class="font-medium">{s.label}</span>
										<code class="text-xs text-muted-foreground">{s.capability_name}</code>
									</div>
									<div class="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
										<span>source: {s.source}</span>
										{#if s.severity_ceiling}
											<span>severity ceiling: {s.severity_ceiling}</span>
										{/if}
										{#if s.supports_kinds.length > 0}
											<span>kinds: {s.supports_kinds.join(', ')}</span>
										{/if}
										{#if s.default_on}
											<span class="text-emerald-500">default-on</span>
										{:else}
											<span>default-off</span>
										{/if}
									</div>
									{#if s.description}
										<div class="mt-1 text-xs text-muted-foreground">{s.description}</div>
									{/if}
								</div>
							</label>
						{/each}
					</div>
				</div>
			{/if}
		{/each}

		{#if Object.keys(toggles).length > 0}
			<div class="rounded-md border border-amber-500/30 bg-amber-500/5 p-3 text-xs">
				<div class="font-medium">Overrides vs. default ({Object.keys(toggles).length})</div>
				<div class="mt-1 font-mono text-muted-foreground">
					{JSON.stringify(toggles, null, 2)}
				</div>
			</div>
		{/if}
	{/if}
</div>
