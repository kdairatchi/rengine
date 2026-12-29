<script lang="ts">
	import { onMount } from 'svelte';
	import {
		artifactsApi,
		type SourceAuditProvider,
		type SourceAuditSettingField
	} from '$lib/api/artifacts';
	import { Button } from '$lib/components/ui/button';
	import * as Dialog from '$lib/components/ui/dialog';
	import { Switch } from '$lib/components/ui/switch';
	import { toast } from 'svelte-sonner';

	interface Props {
		open: boolean;
		sha256: string;
		onclose?: () => void;
		onqueued?: () => void;
	}

	let { open = $bindable(false), sha256, onclose, onqueued }: Props = $props();

	let providers = $state<SourceAuditProvider[]>([]);
	let selectedSlug = $state<string>('');
	let settings = $state<Record<string, unknown>>({});
	let loading = $state(false);
	let dispatching = $state(false);
	let error = $state<string | null>(null);

	$effect(() => {
		if (open && providers.length === 0 && !loading) {
			void load();
		}
	});

	async function load() {
		loading = true;
		error = null;
		try {
			const res = await artifactsApi.sourceAuditProviders();
			providers = res.providers;
			if (providers.length > 0 && !selectedSlug) {
				selectedSlug = providers[0].slug;
				resetSettingsFor(providers[0]);
			}
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load source-audit providers';
		} finally {
			loading = false;
		}
	}

	function resetSettingsFor(p: SourceAuditProvider) {
		const next: Record<string, unknown> = {};
		for (const field of p.settings) {
			next[field.name] = field.default;
		}
		settings = next;
	}

	function pickProvider(slug: string) {
		selectedSlug = slug;
		const p = providers.find((x) => x.slug === slug);
		if (p) resetSettingsFor(p);
	}

	function selectedProvider(): SourceAuditProvider | undefined {
		return providers.find((p) => p.slug === selectedSlug);
	}

	async function dispatch() {
		const p = selectedProvider();
		if (!p) return;
		// Only send non-null, non-empty values — defaults land on the server.
		const cleaned: Record<string, unknown> = {};
		for (const [k, v] of Object.entries(settings)) {
			if (v === null || v === undefined || v === '') continue;
			cleaned[k] = v;
		}
		dispatching = true;
		try {
			const result = await artifactsApi.dispatchSourceAudit(sha256, {
				provider: p.slug,
				settings: cleaned
			});
			toast.success(`${p.label} queued`, {
				description: `Run ${result.run.id.slice(0, 8)} · ${
					result.cloned ? 'source cloned' : 'source cached'
				}${result.local_path ? ` · ${result.local_path}` : ''}`
			});
			open = false;
			onqueued?.();
		} catch (e) {
			const msg = e instanceof Error ? e.message : 'Dispatch failed';
			toast.error(msg);
		} finally {
			dispatching = false;
		}
	}

	function updateField(field: SourceAuditSettingField, raw: string) {
		if (field.type === 'int') {
			const n = parseInt(raw, 10);
			settings = { ...settings, [field.name]: Number.isFinite(n) ? n : field.default };
			return;
		}
		if (field.type === 'float') {
			const n = parseFloat(raw);
			settings = { ...settings, [field.name]: Number.isFinite(n) ? n : field.default };
			return;
		}
		settings = { ...settings, [field.name]: raw || null };
	}
</script>

<Dialog.Root bind:open>
	<Dialog.Content class="max-w-2xl">
		<Dialog.Header>
			<Dialog.Title>Source audit</Dialog.Title>
			<Dialog.Description>
				Pick a source-audit backend. Each one reads the binary's
				<code>source_repo</code> chip and audits the cloned tree.
			</Dialog.Description>
		</Dialog.Header>

		{#if error}
			<div class="rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm">
				{error}
			</div>
		{:else if loading}
			<p class="text-sm text-muted-foreground">Loading providers…</p>
		{:else}
			<div class="space-y-4">
				<div class="space-y-2">
					<label for="source-audit-provider" class="text-sm font-medium">Provider</label>
					<select
						id="source-audit-provider"
						value={selectedSlug}
						onchange={(e) => pickProvider((e.currentTarget as HTMLSelectElement).value)}
						class="h-9 w-full rounded-md border bg-background px-3 text-sm"
					>
						{#each providers as p (p.slug)}
							<option value={p.slug}>
								{p.label} · {p.cost_class}
							</option>
						{/each}
					</select>
					{#if selectedProvider()}
						<p class="text-xs text-muted-foreground">
							{selectedProvider()?.description}
						</p>
					{/if}
				</div>

				{#if selectedProvider()}
					<div class="space-y-3 rounded-lg border bg-card p-4">
						<div class="text-sm font-medium">Settings</div>
						{#each selectedProvider()!.settings as field (field.name)}
							<div class="space-y-1">
								<label for={`sa-field-${field.name}`} class="text-xs font-medium">
									{field.label}
									{#if field.required}<span class="text-destructive">*</span>{/if}
								</label>
								{#if field.type === 'bool'}
									<div class="flex items-center gap-2">
										<Switch
											checked={Boolean(settings[field.name])}
											onCheckedChange={(v: boolean) =>
												(settings = { ...settings, [field.name]: v })}
										/>
										<span class="text-xs text-muted-foreground">
											{settings[field.name] ? 'on' : 'off'}
										</span>
									</div>
								{:else if field.type === 'int' || field.type === 'float'}
									<input
										id={`sa-field-${field.name}`}
										type="number"
										step={field.type === 'float' ? '0.1' : '1'}
										value={(settings[field.name] as number | null | undefined) ?? ''}
										oninput={(e) => updateField(field, (e.currentTarget as HTMLInputElement).value)}
										class="h-9 w-full rounded-md border bg-background px-3 text-sm"
									/>
								{:else}
									<input
										id={`sa-field-${field.name}`}
										type="text"
										value={(settings[field.name] as string | null | undefined) ?? ''}
										oninput={(e) => updateField(field, (e.currentTarget as HTMLInputElement).value)}
										class="h-9 w-full rounded-md border bg-background px-3 font-mono text-sm"
									/>
								{/if}
								{#if field.description}
									<p class="text-xs text-muted-foreground">{field.description}</p>
								{/if}
							</div>
						{/each}
					</div>
				{/if}
			</div>
		{/if}

		<Dialog.Footer>
			<Button variant="ghost" onclick={() => { open = false; onclose?.(); }}>
				Cancel
			</Button>
			<Button onclick={dispatch} disabled={dispatching || !selectedProvider()}>
				{dispatching ? 'Queuing…' : 'Queue scan'}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
