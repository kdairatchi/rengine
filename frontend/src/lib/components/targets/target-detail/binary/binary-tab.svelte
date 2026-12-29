<script lang="ts">
	import { onMount } from 'svelte';
	import { artifactsApi, type BinaryForTarget } from '$lib/api/artifacts';
	import { formatCount } from '$lib/utilities/numbers';
	import { Button } from '$lib/components/ui/button';
	import { toast } from 'svelte-sonner';

	interface Props {
		targetId: string;
	}

	let { targetId }: Props = $props();

	let binaries = $state<BinaryForTarget[]>([]);
	let loading = $state(true);
	let error = $state<string | null>(null);

	async function load() {
		loading = true;
		error = null;
		try {
			binaries = await artifactsApi.binariesForTarget(targetId);
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load binaries';
		} finally {
			loading = false;
		}
	}

	async function rescan(sha256: string) {
		try {
			await artifactsApi.rescan(sha256);
			toast.success('Rescan queued');
			await load();
		} catch (e) {
			toast.error(e instanceof Error ? e.message : 'Rescan failed');
		}
	}

	onMount(load);

	function formatBytes(n: number) {
		if (n < 1024) return `${n} B`;
		if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
		if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
		return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
	}
</script>

<div class="space-y-4 p-4">
	<div class="flex items-center justify-between">
		<h2 class="text-lg font-semibold">Binaries</h2>
		<Button variant="outline" size="sm" onclick={load} disabled={loading}>
			{loading ? 'Loading…' : 'Refresh'}
		</Button>
	</div>

	{#if error}
		<div class="rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm">
			{error}
		</div>
	{:else if loading}
		<p class="text-sm text-muted-foreground">Loading linked binaries…</p>
	{:else if binaries.length === 0}
		<p class="text-sm text-muted-foreground">
			No binaries linked to this target yet. Upload one via the Add Target dialog or
			POST a binary to <code>/api/v1/artifacts/ingest/upload</code>.
		</p>
	{:else}
		<div class="space-y-3">
			{#each binaries as b (b.id)}
				<div class="rounded-lg border bg-card p-4">
					<div class="flex items-start justify-between gap-4">
						<div class="min-w-0 space-y-1">
							<div class="font-medium">{b.original_filename || b.sha256.slice(0, 16)}</div>
							<div class="flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs text-muted-foreground">
								<span>sha256: {b.sha256.slice(0, 20)}…</span>
								<span>{b.kind}</span>
								<span>{b.arch || '-'}</span>
								<span>{formatBytes(b.size_bytes)}</span>
							</div>
							<div class="text-xs text-muted-foreground">
								first seen {new Date(b.first_seen).toLocaleString()}
								· last seen {new Date(b.last_seen).toLocaleString()}
							</div>
						</div>
						<div class="flex flex-col gap-2">
							<Button variant="outline" size="sm" onclick={() => rescan(b.sha256)}>
								Rescan
							</Button>
							<a
								class="text-xs text-muted-foreground hover:text-foreground"
								href={`/binaries/${b.sha256}`}>Open details →</a
							>
						</div>
					</div>
				</div>
			{/each}
		</div>
		<p class="text-xs text-muted-foreground">
			{formatCount(binaries.length)} {binaries.length === 1 ? 'binary' : 'binaries'} linked to this target. Static
			analysis (manifest parse, ELF mitigations, string secrets) runs at ingest time; the
			full artifact-provider stage fires on a scan. Marketplace-added scanners that mark
			<code>metadata_json.role=artifact_provider</code> extend the provider list — tool
			picker UI for static + dynamic selection is tracked in the Binary/APK end-to-end
			ticket.
		</p>
	{/if}
</div>
