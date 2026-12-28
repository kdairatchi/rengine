<script lang="ts">
	// Lane 12 — Android dynamic-analysis runs page.
	// Three panels, top to bottom:
	//   1. Capability report (what this worker can do — greys out modes
	//      that would fail before a run is kicked off).
	//   2. Recent runs table (reads GET /artifacts/android/scans).
	//   3. Live stream drawer when a specific run is selected and the
	//      stock SSE channel carries an ANDROID_RUN_MESSAGE for its id.

	import { onMount, onDestroy, untrack } from 'svelte';
	import { page } from '$app/state';
	import { replaceState } from '$app/navigation';
	import {
		artifactsApi,
		type AndroidCapabilityReport,
		type AndroidCapability,
		type AndroidScan
	} from '$lib/api/artifacts';
	import { SSEChannel, SSEEventType, type AndroidRunMessageEvent } from '$lib/types/sse';
	import { sseStore } from '$lib/stores/sse.svelte';
	import { projectsStore } from '$lib/stores/projects.svelte';
	import * as Card from '$lib/components/ui/card';
	import * as Dialog from '$lib/components/ui/dialog';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Textarea } from '$lib/components/ui/textarea';
	import PageHeader from '$lib/components/page-header.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import RefreshButton from '$lib/components/refresh-button.svelte';
	import Radio from '@lucide/svelte/icons/radio';
	import CheckCircle2 from '@lucide/svelte/icons/check-circle-2';
	import XCircle from '@lucide/svelte/icons/x-circle';
	import Plus from '@lucide/svelte/icons/plus';
	import { pageTitle } from '$lib/utilities/page-title';

	const RUN_PARAM = 'run';
	const MAX_LIVE = 200;

	let caps = $state<AndroidCapability[] | null>(null);
	let capsError = $state<string | null>(null);
	let runs = $state<AndroidScan[] | null>(null);
	let runsError = $state<string | null>(null);
	let loading = $state(true);

	let selectedRunId = $state<string | null>(null);
	let liveMessages = $state<Array<{ ts: number; msg: Record<string, unknown> }>>([]);
	let liveUnsubscribe: (() => void) | null = null;

	// Queue-run dialog state. The POST route takes a sha256; the
	// operator pastes it from a binary page. Runtime list reflects
	// what's actually implemented today — add new values here when
	// their adapter lands (ADR-0004).
	const RUNTIMES = ['redroid', 'mobsf'] as const;
	type RuntimeChoice = (typeof RUNTIMES)[number];
	let queueOpen = $state(false);
	let queueSha256 = $state('');
	let queueRuntime = $state<RuntimeChoice>('redroid');
	let queueFridaScriptsText = $state('');
	let queueTestPlan = $state('');
	let queueSubmitting = $state(false);
	let queueError = $state<string | null>(null);
	const SHA256_RE = /^[a-f0-9]{64}$/i;
	const queueValid = $derived(
		SHA256_RE.test(queueSha256.trim()) && !queueSubmitting,
	);

	function openQueueDialog(): void {
		queueSha256 = '';
		queueRuntime = 'redroid';
		queueFridaScriptsText = '';
		queueTestPlan = '';
		queueError = null;
		queueSubmitting = false;
		queueOpen = true;
	}

	async function submitQueueDialog(): Promise<void> {
		if (!queueValid) return;
		queueSubmitting = true;
		queueError = null;
		const scripts = queueFridaScriptsText
			.split(/[\n,]/)
			.map((s) => s.trim())
			.filter(Boolean);
		try {
			await artifactsApi.queueAndroidScan(queueSha256.trim().toLowerCase(), {
				runtime: queueRuntime,
				frida_scripts: scripts,
				test_plan: queueTestPlan.trim() || null,
				project_id: projectsStore.activeProject?.id ?? null,
			});
			queueOpen = false;
			await loadRuns();
		} catch (e) {
			queueError = e instanceof Error ? e.message : String(e);
		} finally {
			queueSubmitting = false;
		}
	}

	const title = $derived(pageTitle('Android runs'));
	$effect(() => {
		if (typeof document !== 'undefined') document.title = title;
	});

	$effect(() => {
		const q = page.url.searchParams.get(RUN_PARAM);
		if (q !== selectedRunId) {
			untrack(() => selectRun(q));
		}
	});

	async function loadCaps(): Promise<void> {
		try {
			const report: AndroidCapabilityReport = await artifactsApi.androidCapabilities();
			caps = report.capabilities ?? [];
			capsError = null;
		} catch (e) {
			capsError = e instanceof Error ? e.message : String(e);
			caps = [];
		}
	}

	async function loadRuns(): Promise<void> {
		try {
			runs = await artifactsApi.listAndroidScans(50);
			runsError = null;
		} catch (e) {
			runsError = e instanceof Error ? e.message : String(e);
			runs = [];
		}
	}

	async function refreshAll(): Promise<void> {
		loading = true;
		await Promise.all([loadCaps(), loadRuns()]);
		loading = false;
	}

	function selectRun(run_id: string | null): void {
		selectedRunId = run_id;
		liveMessages = [];
		liveUnsubscribe?.();
		liveUnsubscribe = null;

		// Reflect in URL without a page reload so refreshing keeps state.
		const url = new URL(page.url);
		if (run_id) url.searchParams.set(RUN_PARAM, run_id);
		else url.searchParams.delete(RUN_PARAM);
		replaceState(url, page.state);

		if (!run_id) return;

		const project_id = projectsStore.activeProject?.id;
		if (!project_id) return;

		// Subscribe to the stock project SSE channel, filter on run_id.
		liveUnsubscribe = sseStore.on<AndroidRunMessageEvent>(
			SSEChannel.project(project_id),
			SSEEventType.ANDROID_RUN_MESSAGE,
			(evt) => {
				if (evt.run_id !== run_id) return;
				liveMessages = [...liveMessages, { ts: Date.now(), msg: evt.msg }].slice(-MAX_LIVE);
			}
		);
	}

	function stateBadge(state: string): { variant: 'default' | 'secondary' | 'destructive' | 'outline'; label: string } {
		switch (state) {
			case 'succeeded':
				return { variant: 'default', label: 'succeeded' };
			case 'failed':
				return { variant: 'destructive', label: 'failed' };
			case 'running':
				return { variant: 'secondary', label: 'running' };
			default:
				return { variant: 'outline', label: state };
		}
	}

	function findingsCount(run: AndroidScan): number {
		const rj = run.result_json as { findings?: unknown };
		return Array.isArray(rj?.findings) ? rj.findings.length : 0;
	}

	onMount(() => {
		void refreshAll();
	});

	onDestroy(() => {
		liveUnsubscribe?.();
		liveUnsubscribe = null;
	});
</script>

<PageHeader
	title="Android runs"
	description="Dynamic-analysis runs (redroid + Frida) and the worker capabilities behind them."
	actions={queueActions}
/>

{#snippet queueActions()}
	<Button size="sm" onclick={openQueueDialog}>
		<Plus class="size-4" />
		New run
	</Button>
{/snippet}

<Dialog.Root bind:open={queueOpen}>
	<Dialog.Content size="sm">
		<Dialog.Header>
			<Dialog.Title>Queue an Android dynamic-analysis run</Dialog.Title>
			<Dialog.Description>
				Paste the binary's sha256 from its Artifacts page. The run executes
				on a worker with the chosen runtime configured; if it is not, the
				row lands as <code class="font-mono">failed</code> with the reason in
				<code class="font-mono">stderr</code>.
			</Dialog.Description>
		</Dialog.Header>
		<form
			class="space-y-4"
			onsubmit={(e) => {
				e.preventDefault();
				void submitQueueDialog();
			}}
		>
			<div class="space-y-1.5">
				<Label for="queue-sha256">APK sha256</Label>
				<Input
					id="queue-sha256"
					class="font-mono"
					placeholder="64 lowercase hex chars"
					bind:value={queueSha256}
					autocomplete="off"
					spellcheck={false}
				/>
			</div>
			<div class="space-y-1.5">
				<Label for="queue-runtime">Runtime</Label>
				<select
					id="queue-runtime"
					class="flex h-9 w-full rounded-md border bg-background px-3 py-1 text-sm shadow-xs"
					bind:value={queueRuntime}
				>
					{#each RUNTIMES as rt (rt)}
						<option value={rt}>{rt}</option>
					{/each}
				</select>
			</div>
			<div class="space-y-1.5">
				<Label for="queue-scripts">Frida scripts (redroid only)</Label>
				<Input
					id="queue-scripts"
					placeholder="intercept_crypto.js, trace_ipc.js"
					bind:value={queueFridaScriptsText}
					autocomplete="off"
					spellcheck={false}
				/>
				<p class="text-xs text-muted-foreground">
					Comma or newline separated. Ignored for mobsf.
				</p>
			</div>
			<div class="space-y-1.5">
				<Label for="queue-plan">Test plan</Label>
				<Textarea
					id="queue-plan"
					rows={3}
					placeholder="e.g. exercise login + deep link"
					bind:value={queueTestPlan}
				/>
			</div>
			{#if queueError}
				<p class="text-sm text-destructive">{queueError}</p>
			{/if}
			<Dialog.Footer>
				<Button
					type="button"
					variant="outline"
					onclick={() => (queueOpen = false)}
					disabled={queueSubmitting}
				>
					Cancel
				</Button>
				<Button type="submit" disabled={!queueValid}>
					{queueSubmitting ? 'Queueing…' : 'Queue run'}
				</Button>
			</Dialog.Footer>
		</form>
	</Dialog.Content>
</Dialog.Root>

<section class="space-y-4 p-4">
	<!-- Capability panel -->
	<Card.Root>
		<Card.Header>
			<div class="flex items-center justify-between">
				<div>
					<Card.Title>Worker capabilities</Card.Title>
					<Card.Description>
						What this worker can actually do for Android dynamic-analysis runs.
						An unavailable capability is probed at the OS level; its reason
						line names the exact missing piece.
					</Card.Description>
				</div>
				<RefreshButton onclick={refreshAll} busy={loading} />
			</div>
		</Card.Header>
		<Card.Content>
			{#if capsError}
				<p class="text-sm text-destructive">Could not read capabilities: {capsError}</p>
			{:else if !caps}
				<p class="text-sm text-muted-foreground">Loading…</p>
			{:else if caps.length === 0}
				<EmptyState title="No capabilities reported" />
			{:else}
				<ul class="grid gap-2 md:grid-cols-2">
					{#each caps as cap (cap.name)}
						<li class="flex items-start gap-2 rounded border p-2">
							{#if cap.status === 'available'}
								<CheckCircle2 class="mt-0.5 size-4 text-emerald-500" />
							{:else}
								<XCircle class="mt-0.5 size-4 text-muted-foreground" />
							{/if}
							<div class="min-w-0 flex-1">
								<div class="flex items-center gap-2">
									<code class="font-mono text-xs">{cap.name}</code>
									<Badge variant={cap.status === 'available' ? 'default' : 'outline'}>
										{cap.status}
									</Badge>
								</div>
								<p class="mt-0.5 text-xs text-muted-foreground">{cap.reason}</p>
							</div>
						</li>
					{/each}
				</ul>
			{/if}
		</Card.Content>
	</Card.Root>

	<!-- Runs table -->
	<Card.Root>
		<Card.Header>
			<Card.Title>Recent runs</Card.Title>
			<Card.Description>
				Up to 50 most recent dynamic-analysis runs across binaries in this
				project. Click a row to open the live stream (works only while the
				run is in <code>running</code> state and the worker is in live mode).
			</Card.Description>
		</Card.Header>
		<Card.Content>
			{#if runsError}
				<p class="text-sm text-destructive">Could not read runs: {runsError}</p>
			{:else if !runs}
				<p class="text-sm text-muted-foreground">Loading…</p>
			{:else if runs.length === 0}
				<EmptyState title="No Android runs yet" description="Queue one via the Binary page or API." />
			{:else}
				<div class="overflow-x-auto">
					<table class="w-full text-sm">
						<thead>
							<tr class="text-left text-xs uppercase text-muted-foreground">
								<th class="p-2">State</th>
								<th class="p-2">Runtime</th>
								<th class="p-2">Binary</th>
								<th class="p-2">Started</th>
								<th class="p-2">Finished</th>
								<th class="p-2 text-right">Findings</th>
								<th class="p-2 text-right">Exit</th>
							</tr>
						</thead>
						<tbody>
							{#each runs as run (run.id)}
								{@const b = stateBadge(run.state)}
								<tr
									class="cursor-pointer border-t hover:bg-muted/40 {selectedRunId === run.id
										? 'bg-muted/60'
										: ''}"
									onclick={() => selectRun(run.id)}
								>
									<td class="p-2"><Badge variant={b.variant}>{b.label}</Badge></td>
									<td class="p-2 font-mono text-xs">{run.runtime}</td>
									<td class="p-2 font-mono text-xs">{run.binary_id.slice(0, 8)}…</td>
									<td class="p-2 text-xs text-muted-foreground">
										{run.started_at ?? '—'}
									</td>
									<td class="p-2 text-xs text-muted-foreground">
										{run.finished_at ?? '—'}
									</td>
									<td class="p-2 text-right">{findingsCount(run)}</td>
									<td class="p-2 text-right font-mono text-xs">{run.exit_code ?? '—'}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</Card.Content>
	</Card.Root>

	<!-- Live stream -->
	{#if selectedRunId}
		<Card.Root>
			<Card.Header>
				<div class="flex items-center justify-between">
					<div>
						<Card.Title>
							<Radio class="inline size-4 text-emerald-500" />
							Live stream · <code class="font-mono text-xs">{selectedRunId}</code>
						</Card.Title>
						<Card.Description>
							Frida <code>send()</code> and log messages received on
							<code>project:&lt;id&gt;</code> SSE channel, filtered to this run.
							New lines append; older lines scroll off at {MAX_LIVE} items.
						</Card.Description>
					</div>
					<Button variant="outline" size="sm" onclick={() => selectRun(null)}>Close</Button>
				</div>
			</Card.Header>
			<Card.Content>
				{#if liveMessages.length === 0}
					<p class="text-sm text-muted-foreground">
						Waiting for messages. If this run already finished, or the
						worker is in batch mode, nothing new will arrive on the bus.
					</p>
				{:else}
					<ol class="max-h-96 space-y-1 overflow-auto rounded bg-muted/30 p-2 font-mono text-xs">
						{#each liveMessages as line (line.ts)}
							<li class="whitespace-pre-wrap">
								<span class="text-muted-foreground">
									{new Date(line.ts).toISOString().slice(11, 23)}
								</span>
								· {JSON.stringify(line.msg)}
							</li>
						{/each}
					</ol>
				{/if}
			</Card.Content>
		</Card.Root>
	{/if}
</section>
