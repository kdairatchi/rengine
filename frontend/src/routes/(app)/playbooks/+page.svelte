<script lang="ts">
	import { onMount } from 'svelte';
	import { playbooksApi, type Playbook, type PlaybookRun, type PlaybookStep } from '$lib/api/playbooks';
	import { projectsStore } from '$lib/stores/projects.svelte';
	import { pageTitle } from '$lib/utilities/page-title';
	import Play from '@lucide/svelte/icons/play';
	import Plus from '@lucide/svelte/icons/plus';
	import Trash from '@lucide/svelte/icons/trash-2';
	import CircleCheck from '@lucide/svelte/icons/circle-check';
	import CircleX from '@lucide/svelte/icons/circle-x';
	import Loader from '@lucide/svelte/icons/loader';
	import ListOrdered from '@lucide/svelte/icons/list-ordered';

	let books = $state<Playbook[]>([]);
	let selectedSlug = $state<string | null>(null);
	let recentRun = $state<PlaybookRun | null>(null);
	let loading = $state(true);
	let error = $state<string | null>(null);
	let creating = $state(false);

	// Create form state
	let newName = $state('');
	let newDescription = $state('');
	let newSteps = $state<PlaybookStep[]>([{ kind: 'doctor', config: {} }]);

	const STEP_KINDS: PlaybookStep['kind'][] = [
		'doctor',
		'marketplace_install',
		'strix_source',
		'android_scan'
	];

	const STEP_SCHEMA: Record<PlaybookStep['kind'], { field: string; label: string; placeholder?: string }[]> = {
		doctor: [{ field: 'intake_kind', label: 'Intake kind', placeholder: 'target.url' }],
		marketplace_install: [{ field: 'slug', label: 'Pack slug', placeholder: 'strix' }],
		strix_source: [
			{ field: 'source_repo_url', label: 'Source repo URL', placeholder: 'https://github.com/x/y' },
			{ field: 'source_ref', label: 'Ref (branch/commit)', placeholder: 'main' }
		],
		android_scan: [
			{ field: 'sha256', label: 'APK sha256', placeholder: '64-char hex' },
			{ field: 'runtime', label: 'Runtime', placeholder: 'stub' }
		]
	};

	let selected = $derived(books.find((b) => b.slug === selectedSlug) ?? null);

	async function load() {
		loading = true;
		error = null;
		try {
			const pid = projectsStore.activeProject?.id;
			if (!pid) {
				error = 'No project selected.';
				return;
			}
			books = await playbooksApi.list(pid);
			if (books.length > 0 && !selectedSlug) selectedSlug = books[0].slug;
		} catch (e) {
			error = e instanceof Error ? e.message : String(e);
		} finally {
			loading = false;
		}
	}

	async function create() {
		try {
			const pid = projectsStore.activeProject?.id;
			if (!pid) return;
			const book = await playbooksApi.create(pid, {
				name: newName.trim(),
				description: newDescription.trim(),
				steps: newSteps
			});
			books = [book, ...books];
			selectedSlug = book.slug;
			creating = false;
			newName = '';
			newDescription = '';
			newSteps = [{ kind: 'doctor', config: {} }];
		} catch (e) {
			error = e instanceof Error ? e.message : String(e);
		}
	}

	async function remove(slug: string) {
		const pid = projectsStore.activeProject?.id;
		if (!pid) return;
		await playbooksApi.remove(pid, slug);
		books = books.filter((b) => b.slug !== slug);
		if (selectedSlug === slug) selectedSlug = books[0]?.slug ?? null;
	}

	async function run(slug: string) {
		const pid = projectsStore.activeProject?.id;
		if (!pid) return;
		recentRun = await playbooksApi.run(pid, slug);
		// Poll the run for terminal state
		for (let i = 0; i < 180; i++) {
			await new Promise((r) => setTimeout(r, 2000));
			try {
				const fresh = await playbooksApi.getRun(recentRun.id);
				recentRun = fresh;
				if (['succeeded', 'failed', 'aborted'].includes(fresh.state)) break;
			} catch {
				// transient, keep polling
			}
		}
	}

	function addStep() {
		newSteps = [...newSteps, { kind: 'doctor', config: {} }];
	}

	function removeStep(i: number) {
		newSteps = newSteps.filter((_, idx) => idx !== i);
	}

	function updateStepKind(i: number, kind: PlaybookStep['kind']) {
		newSteps = newSteps.map((s, idx) => (idx === i ? { kind, config: {} } : s));
	}

	function updateStepConfig(i: number, field: string, value: string) {
		newSteps = newSteps.map((s, idx) =>
			idx === i ? { ...s, config: { ...s.config, [field]: value } } : s
		);
	}

	function stepStateClass(state: string): string {
		switch (state) {
			case 'succeeded':
				return 'border-[var(--accent)] text-[var(--accent-fg)] bg-[color-mix(in_oklab,var(--accent)_15%,transparent)]';
			case 'failed':
			case 'timeout':
				return 'border-red-500/40 text-red-300 bg-red-500/10';
			case 'running':
				return 'border-amber-500/40 text-amber-300 bg-amber-500/10 animate-pulse';
			case 'skipped':
				return 'border-border text-muted-foreground/60';
			default:
				return 'border-border text-muted-foreground';
		}
	}

	function StepIcon(state: string) {
		switch (state) {
			case 'succeeded':
				return CircleCheck;
			case 'failed':
			case 'timeout':
				return CircleX;
			case 'running':
				return Loader;
			default:
				return ListOrdered;
		}
	}

	onMount(() => {
		pageTitle.set('Playbooks');
	});

	// React to activeProject becoming available — the store may not be hydrated
	// when the page mounts, so onMount alone drops us into "no project selected".
	let lastLoadedPid = $state<string | null>(null);
	$effect(() => {
		const pid = projectsStore.activeProject?.id ?? null;
		if (pid && pid !== lastLoadedPid) {
			lastLoadedPid = pid;
			void load();
		}
	});
</script>

<div class="flex h-full flex-col gap-6 p-6">
	<header class="flex items-start justify-between gap-4">
		<div>
			<h1 class="text-2xl font-semibold tracking-tight">Playbooks</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Operator-composed scan recipes. Chain marketplace installs, Strix audits, Android scans, and doctor runs into one unified flow.
			</p>
		</div>
		<button
			class="inline-flex items-center gap-2 rounded-md border border-[var(--accent)] bg-[color-mix(in_oklab,var(--accent)_15%,transparent)] px-3 py-1.5 text-sm text-[var(--accent-fg)] hover:bg-[color-mix(in_oklab,var(--accent)_22%,transparent)]"
			onclick={() => (creating = !creating)}
		>
			<Plus class="h-4 w-4" />
			New playbook
		</button>
	</header>

	{#if error}
		<div class="rounded-md border border-red-500/40 bg-red-500/10 p-4 font-mono text-sm text-red-300">
			{error}
		</div>
	{/if}

	{#if creating}
		<section class="rounded-lg border border-[var(--accent)]/40 bg-card p-4">
			<h2 class="mb-3 text-sm font-semibold uppercase tracking-wider">Compose new</h2>
			<div class="flex flex-col gap-3">
				<label class="flex flex-col gap-1">
					<span class="text-xs uppercase tracking-wider text-muted-foreground">Name</span>
					<input
						type="text"
						bind:value={newName}
						placeholder="e.g. Install Strix then audit"
						class="rounded border border-border bg-card px-3 py-2 text-sm font-mono outline-none focus:border-[var(--accent)]"
					/>
				</label>
				<label class="flex flex-col gap-1">
					<span class="text-xs uppercase tracking-wider text-muted-foreground">Description</span>
					<input
						type="text"
						bind:value={newDescription}
						class="rounded border border-border bg-card px-3 py-2 text-sm font-mono outline-none focus:border-[var(--accent)]"
					/>
				</label>

				<div>
					<div class="mb-2 flex items-center justify-between">
						<span class="text-xs uppercase tracking-wider text-muted-foreground">Steps</span>
						<button
							class="text-xs text-[var(--accent-fg)] hover:text-[var(--accent)] font-mono uppercase tracking-wider"
							onclick={addStep}
						>
							+ Add step
						</button>
					</div>
					<div class="flex flex-col gap-2">
						{#each newSteps as step, i (i)}
							<div class="rounded border border-border bg-card p-3">
								<div class="mb-2 flex items-center gap-2">
									<span class="font-mono text-xs text-muted-foreground">#{i}</span>
									<select
										class="flex-1 rounded border border-border bg-card px-2 py-1 text-sm font-mono outline-none focus:border-[var(--accent)]"
										value={step.kind}
										onchange={(e) =>
											updateStepKind(i, (e.currentTarget as HTMLSelectElement).value as PlaybookStep['kind'])}
									>
										{#each STEP_KINDS as k}
											<option value={k}>{k}</option>
										{/each}
									</select>
									<button
										class="rounded border border-border p-1 text-muted-foreground hover:border-red-500/40 hover:text-red-400"
										onclick={() => removeStep(i)}
										aria-label="Remove step"
									>
										<Trash class="h-4 w-4" />
									</button>
								</div>
								{#each STEP_SCHEMA[step.kind] as f}
									<label class="mb-1 flex flex-col gap-1 last:mb-0">
										<span class="text-xs uppercase tracking-wider text-muted-foreground">{f.label}</span>
										<input
											type="text"
											placeholder={f.placeholder}
											value={(step.config[f.field] ?? '') as string}
											oninput={(e) =>
												updateStepConfig(i, f.field, (e.currentTarget as HTMLInputElement).value)}
											class="rounded border border-border bg-card px-2 py-1.5 text-xs font-mono outline-none focus:border-[var(--accent)]"
										/>
									</label>
								{/each}
							</div>
						{/each}
					</div>
				</div>

				<div class="flex gap-2">
					<button
						class="rounded border border-[var(--accent)] bg-[color-mix(in_oklab,var(--accent)_15%,transparent)] px-3 py-1.5 text-sm text-[var(--accent-fg)] hover:bg-[color-mix(in_oklab,var(--accent)_22%,transparent)]"
						onclick={create}
						disabled={!newName.trim() || newSteps.length === 0}
					>
						Create
					</button>
					<button
						class="rounded border border-border px-3 py-1.5 text-sm hover:bg-muted"
						onclick={() => (creating = false)}
					>
						Cancel
					</button>
				</div>
			</div>
		</section>
	{/if}

	<div class="grid grid-cols-1 gap-6 lg:grid-cols-[280px_1fr]">
		<!-- Sidebar: playbook list -->
		<aside class="flex flex-col gap-2">
			<h2 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
				Saved · <span class="font-mono">{books.length}</span>
			</h2>
			{#if loading}
				<div class="text-sm text-muted-foreground">Loading…</div>
			{:else if books.length === 0}
				<div class="rounded border border-dashed border-border p-4 text-center text-sm text-muted-foreground">
					No playbooks yet. Compose one above.
				</div>
			{:else}
				{#each books as book (book.id)}
					<button
						class="group flex items-start justify-between gap-2 rounded border border-border bg-card p-3 text-left transition hover:border-[var(--accent)]/60
							{selectedSlug === book.slug ? 'border-[var(--accent)]' : ''}"
						onclick={() => (selectedSlug = book.slug)}
					>
						<div class="min-w-0 flex-1">
							<div class="truncate font-mono text-sm">{book.name}</div>
							<div class="mt-1 font-mono text-xs text-muted-foreground">
								{book.steps.length} step{book.steps.length === 1 ? '' : 's'} · {book.on_step_fail}
							</div>
						</div>
					</button>
				{/each}
			{/if}
		</aside>

		<!-- Detail panel -->
		<section>
			{#if selected}
				<div class="rounded-lg border border-border bg-card p-5">
					<div class="mb-3 flex items-start justify-between gap-4">
						<div>
							<h2 class="font-mono text-lg">{selected.name}</h2>
							{#if selected.description}
								<p class="mt-1 text-sm text-muted-foreground">{selected.description}</p>
							{/if}
							<div class="mt-2 font-mono text-xs text-muted-foreground">
								slug: {selected.slug} · on-fail: {selected.on_step_fail}
							</div>
						</div>
						<div class="flex gap-2">
							<button
								class="inline-flex items-center gap-2 rounded border border-[var(--accent)] bg-[color-mix(in_oklab,var(--accent)_15%,transparent)] px-3 py-1.5 text-sm text-[var(--accent-fg)] hover:bg-[color-mix(in_oklab,var(--accent)_22%,transparent)]"
								onclick={() => run(selected.slug)}
							>
								<Play class="h-4 w-4" />
								Run
							</button>
							<button
								class="rounded border border-border p-1.5 text-muted-foreground hover:border-red-500/40 hover:text-red-400"
								onclick={() => remove(selected.slug)}
								aria-label="Delete"
							>
								<Trash class="h-4 w-4" />
							</button>
						</div>
					</div>

					<h3 class="mt-4 mb-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
						Steps
					</h3>
					<ol class="flex flex-col gap-2">
						{#each selected.steps as step}
							<li class="flex items-center gap-3 rounded border border-border bg-card p-3">
								<span class="font-mono text-xs text-muted-foreground">#{step.idx}</span>
								<span class="rounded border border-border px-2 py-0.5 font-mono text-xs uppercase tracking-wider">
									{step.kind}
								</span>
								<span class="truncate font-mono text-xs text-muted-foreground">
									{JSON.stringify(step.config)}
								</span>
							</li>
						{/each}
					</ol>
				</div>

				<!-- Recent run output -->
				{#if recentRun && recentRun.playbook_id === selected.id}
					<div class="mt-4 rounded-lg border border-border bg-card p-5">
						<div class="mb-3 flex items-center gap-3">
							<h3 class="flex-1 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
								Latest run · <span class="font-mono text-foreground">{recentRun.id.slice(0, 8)}</span>
							</h3>
							<span class="font-mono text-xs uppercase tracking-wider {stepStateClass(recentRun.state)} rounded border px-2 py-0.5">
								{recentRun.state}
							</span>
						</div>
						<ol class="flex flex-col gap-2">
							{#each recentRun.step_results as sr (sr.idx)}
								{@const Icon = StepIcon(sr.state)}
								<li class="flex items-start gap-3 rounded border p-3 {stepStateClass(sr.state)}">
									<Icon class="h-4 w-4 flex-shrink-0 {sr.state === 'running' ? 'animate-spin' : ''}" />
									<div class="min-w-0 flex-1">
										<div class="font-mono text-xs">
											#{sr.idx} · {sr.kind} · {sr.state}
										</div>
										{#if sr.output}
											<div class="mt-1 whitespace-pre-wrap break-all font-mono text-xs text-muted-foreground">
												{sr.output}
											</div>
										{/if}
									</div>
								</li>
							{/each}
						</ol>
					</div>
				{/if}
			{:else if !loading && !creating}
				<div class="rounded-lg border border-dashed border-border p-8 text-center text-sm text-muted-foreground">
					Select a playbook or compose a new one.
				</div>
			{/if}
		</section>
	</div>
</div>
