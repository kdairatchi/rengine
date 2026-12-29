<script lang="ts">
	import { onMount } from 'svelte';
	import {
		artifactsApi,
		type AndroidScan,
		type BinaryForTarget,
		type BinarySourceChip,
		type SourceScanRun
	} from '$lib/api/artifacts';
	import { formatCount } from '$lib/utilities/numbers';
	import { Button } from '$lib/components/ui/button';
	import { toast } from 'svelte-sonner';
	import SourceAuditDialog from './source-audit-dialog.svelte';

	interface Props {
		targetId: string;
	}

	let { targetId }: Props = $props();

	let binaries = $state<BinaryForTarget[]>([]);
	let androidScans = $state<AndroidScan[]>([]);
	let noirScans = $state<SourceScanRun[]>([]);
	let sourceChipsBySha = $state<Record<string, BinarySourceChip[]>>({});
	let loading = $state(true);
	let error = $state<string | null>(null);

	async function load() {
		loading = true;
		error = null;
		try {
			const [bs, as_, ns_] = await Promise.all([
				artifactsApi.binariesForTarget(targetId),
				artifactsApi.androidScans(50).catch(() => []),
				artifactsApi.noirScans(50).catch(() => [])
			]);
			binaries = bs;
			androidScans = as_;
			noirScans = ns_;
			// Fetch source chips per binary — determines whether to
			// offer the Source scan button.
			const chipEntries = await Promise.all(
				bs.map((b) =>
					artifactsApi
						.sourcesForBinary(b.sha256)
						.then((chips) => [b.sha256, chips] as const)
						.catch(() => [b.sha256, []] as const)
				)
			);
			sourceChipsBySha = Object.fromEntries(chipEntries);
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load binaries';
		} finally {
			loading = false;
		}
	}

	async function rescan(sha256: string) {
		try {
			await artifactsApi.rescan(sha256);
			toast.success('Static rescan queued — operator-selected marketplace providers will run');
			await load();
		} catch (e) {
			toast.error(e instanceof Error ? e.message : 'Rescan failed');
		}
	}

	async function runDynamic(sha256: string) {
		try {
			const run = await artifactsApi.queueAndroidScan(sha256, {});
			toast.success(`Dynamic scan queued · run ${run.id.slice(0, 8)}`);
			await load();
		} catch (e) {
			toast.error(e instanceof Error ? e.message : 'Dynamic scan failed');
		}
	}

	let sourceAuditDialogOpen = $state(false);
	let sourceAuditSha = $state<string>('');

	function openSourceAudit(sha256: string) {
		sourceAuditSha = sha256;
		sourceAuditDialogOpen = true;
	}

	function dynamicRunsFor(binary_id: string): AndroidScan[] {
		return androidScans.filter((s) => s.binary_id === binary_id).slice(0, 3);
	}

	function noirRunsFor(sha256: string): SourceScanRun[] {
		return noirScans
			.filter((s) => s.target && s.target.includes(sha256))
			.slice(0, 3);
	}

	function hasSourceRepo(sha256: string): boolean {
		const chips = sourceChipsBySha[sha256] || [];
		return chips.some((c) => c.kind === 'source_repo' && c.present);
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
							{#if dynamicRunsFor(b.id).length > 0}
								<div class="pt-2">
									<div class="text-xs font-medium">Recent dynamic runs</div>
									<ul class="mt-1 space-y-1 text-xs text-muted-foreground">
										{#each dynamicRunsFor(b.id) as r (r.id)}
											<li class="flex gap-3 font-mono">
												<span>{r.id.slice(0, 8)}</span>
												<span>{r.state}</span>
												<span>{new Date(r.created_at).toLocaleString()}</span>
											</li>
										{/each}
									</ul>
								</div>
							{/if}
							{#if noirRunsFor(b.sha256).length > 0}
								<div class="pt-2">
									<div class="text-xs font-medium">Recent noir source runs</div>
									<ul class="mt-1 space-y-1 text-xs text-muted-foreground">
										{#each noirRunsFor(b.sha256) as r (r.id)}
											<li class="flex gap-3 font-mono">
												<span>{r.id.slice(0, 8)}</span>
												<span>{r.state}</span>
												<span>{new Date(r.created_at).toLocaleString()}</span>
											</li>
										{/each}
									</ul>
								</div>
							{/if}
						</div>
						<div class="flex flex-col gap-2">
							<Button variant="outline" size="sm" onclick={() => rescan(b.sha256)}>
								Static rescan
							</Button>
							{#if b.kind === 'apk'}
								<Button variant="outline" size="sm" onclick={() => runDynamic(b.sha256)}>
									Run dynamic
								</Button>
							{/if}
							{#if hasSourceRepo(b.sha256)}
								<Button variant="outline" size="sm" onclick={() => openSourceAudit(b.sha256)}>
									Source audit…
								</Button>
							{/if}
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
			{formatCount(binaries.length)} {binaries.length === 1 ? 'binary' : 'binaries'} linked to this target.
			Static run = every ingest-time provider + marketplace container + AI pack
			(filter per-scan via scan context scanner_toggles). Dynamic run (APK) queues an
			Android emulator run with Frida instrumentation. Source scan requires a
			<code>source_repo</code> chip on the binary; attach via
			<code>POST /artifacts/binary/{'{sha256}'}/sources</code> (kind=<code>source_repo</code>).
		</p>
	{/if}
</div>

<SourceAuditDialog
	bind:open={sourceAuditDialogOpen}
	sha256={sourceAuditSha}
	onqueued={load}
/>
