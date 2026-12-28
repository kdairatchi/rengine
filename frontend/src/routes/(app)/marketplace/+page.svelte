<script lang="ts">
	import { onMount } from 'svelte';
	import { marketplaceApi, type Pack, type PackDetail } from '$lib/api/marketplace';
	import { pageTitle } from '$lib/utilities/page-title';
	import Package from '@lucide/svelte/icons/package';
	import Download from '@lucide/svelte/icons/download';
	import RefreshCw from '@lucide/svelte/icons/refresh-cw';
	import CircleCheck from '@lucide/svelte/icons/circle-check';
	import CircleX from '@lucide/svelte/icons/circle-x';
	import PauseCircle from '@lucide/svelte/icons/pause-circle';
	import Loader from '@lucide/svelte/icons/loader';
	import X from '@lucide/svelte/icons/x';
	import Clock from '@lucide/svelte/icons/clock';

	let openPackSlug = $state<string | null>(null);
	let openPackDetail = $state<PackDetail | null>(null);

	const SCHEDULE_OPTIONS: { label: string; sec: number | null }[] = [
		{ label: 'Off', sec: null },
		{ label: 'Hourly', sec: 3600 },
		{ label: 'Daily', sec: 24 * 3600 },
		{ label: 'Weekly', sec: 7 * 24 * 3600 }
	];

	async function openPanel(slug: string) {
		openPackSlug = slug;
		openPackDetail = null;
		try {
			openPackDetail = await marketplaceApi.getPack(slug);
		} catch (e) {
			actionError = e instanceof Error ? e.message : String(e);
		}
	}

	function closePanel() {
		openPackSlug = null;
		openPackDetail = null;
	}

	async function setSchedule(slug: string, interval_sec: number | null) {
		try {
			const updated = await marketplaceApi.schedulePack(slug, interval_sec);
			packs = packs.map((p) => (p.slug === slug ? updated : p));
			if (openPackDetail?.slug === slug) {
				openPackDetail = { ...openPackDetail, ...updated };
			}
		} catch (e) {
			actionError = e instanceof Error ? e.message : String(e);
		}
	}

	function currentSchedule(pack: Pack): string {
		if (!pack.refresh_interval_sec) return 'off';
		const sec = pack.refresh_interval_sec;
		if (sec >= 7 * 24 * 3600) return 'weekly';
		if (sec >= 24 * 3600) return 'daily';
		if (sec >= 3600) return 'hourly';
		return `${sec}s`;
	}

	let packs = $state<Pack[]>([]);
	let loading = $state(true);
	let error = $state<string | null>(null);
	let kindFilter = $state<string | null>(null);
	let stateFilter = $state<string | null>(null);

	// Group packs by kind for the layout
	let grouped = $derived.by(() => {
		const by: Record<string, Pack[]> = {};
		for (const p of packs) {
			if (kindFilter && p.kind !== kindFilter) continue;
			if (stateFilter && p.state !== stateFilter) continue;
			(by[p.kind] ??= []).push(p);
		}
		return by;
	});

	const KIND_LABEL: Record<string, string> = {
		docker_image: 'Docker Images',
		binary: 'Binaries',
		frida_script: 'Frida Scripts',
		wordlist: 'Wordlists',
		template: 'Templates',
		apk_sample: 'APK Samples'
	};

	let installingSlug = $state<string | null>(null);
	let actionError = $state<string | null>(null);

	async function load() {
		loading = true;
		error = null;
		try {
			packs = await marketplaceApi.listPacks();
		} catch (e) {
			error = e instanceof Error ? e.message : String(e);
		} finally {
			loading = false;
		}
	}

	async function install(slug: string) {
		installingSlug = slug;
		actionError = null;
		try {
			const result = await marketplaceApi.installPack(slug);
			// Optimistic update: flip to installing locally, then poll
			packs = packs.map((p) => (p.slug === slug ? { ...p, state: result.state } : p));
			// Poll for terminal state (installed/failed) for up to 30s
			for (let i = 0; i < 15; i++) {
				await new Promise((r) => setTimeout(r, 2000));
				try {
					const fresh = await marketplaceApi.listPacks();
					packs = fresh;
					const cur = fresh.find((p) => p.slug === slug);
					if (cur && ['installed', 'failed'].includes(cur.state)) break;
				} catch {
					// transient — keep polling
				}
			}
		} catch (e) {
			actionError = e instanceof Error ? e.message : String(e);
		} finally {
			installingSlug = null;
		}
	}

	async function toggleDisabled(slug: string, currentlyDisabled: boolean) {
		actionError = null;
		try {
			const updated = await marketplaceApi.disablePack(slug, !currentlyDisabled);
			packs = packs.map((p) => (p.slug === slug ? updated : p));
		} catch (e) {
			actionError = e instanceof Error ? e.message : String(e);
		}
	}

	onMount(() => {
		pageTitle.set('Marketplace');
		void load();
	});

	function stateClass(state: string): string {
		switch (state) {
			case 'installed':
				return 'bg-[color-mix(in_oklab,var(--accent)_18%,transparent)] text-[var(--accent-fg)] border-[var(--accent)]';
			case 'available':
				return 'bg-muted/40 text-muted-foreground border-border';
			case 'installing':
			case 'refreshing':
				return 'bg-amber-500/15 text-amber-300 border-amber-500/40 animate-pulse';
			case 'failed':
				return 'bg-red-500/15 text-red-300 border-red-500/40';
			case 'disabled':
				return 'bg-muted/40 text-muted-foreground/60 border-border/60';
			case 'outdated':
				return 'bg-orange-500/15 text-orange-300 border-orange-500/40';
			default:
				return 'bg-muted text-muted-foreground border-border';
		}
	}

	function StateIcon(state: string) {
		switch (state) {
			case 'installed':
				return CircleCheck;
			case 'failed':
				return CircleX;
			case 'disabled':
				return PauseCircle;
			case 'installing':
			case 'refreshing':
				return Loader;
			default:
				return Download;
		}
	}
</script>

<div class="flex h-full flex-col gap-6 p-6">
	<header class="flex items-start justify-between gap-4">
		<div>
			<h1 class="text-2xl font-semibold tracking-tight">Marketplace</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Packs of tools, APKs, scripts, and wordlists. Install once; the doctor and scans read install state from here.
			</p>
		</div>
		<button
			class="inline-flex items-center gap-2 rounded-md border border-border px-3 py-1.5 text-sm hover:bg-muted"
			onclick={load}
			disabled={loading}
			aria-label="Refresh"
		>
			<RefreshCw class="h-4 w-4 {loading ? 'animate-spin' : ''}" />
			Refresh
		</button>
	</header>

	<!-- Filter bar -->
	<div class="flex flex-wrap items-center gap-2 border-b border-border pb-3">
		<span class="text-xs uppercase tracking-wider text-muted-foreground">Kind</span>
		{#each ['docker_image', 'binary', 'frida_script', 'wordlist', 'template', 'apk_sample'] as k}
			<button
				class="rounded-md border px-2 py-1 text-xs font-mono transition
					{kindFilter === k
					? 'border-[var(--accent)] bg-[color-mix(in_oklab,var(--accent)_15%,transparent)] text-[var(--accent-fg)]'
					: 'border-border text-muted-foreground hover:text-foreground'}"
				onclick={() => (kindFilter = kindFilter === k ? null : k)}
			>
				{KIND_LABEL[k]}
			</button>
		{/each}
		<span class="ml-4 text-xs uppercase tracking-wider text-muted-foreground">State</span>
		{#each ['installed', 'available', 'failed', 'disabled'] as s}
			<button
				class="rounded-md border px-2 py-1 text-xs font-mono transition
					{stateFilter === s
					? 'border-[var(--accent)] bg-[color-mix(in_oklab,var(--accent)_15%,transparent)] text-[var(--accent-fg)]'
					: 'border-border text-muted-foreground hover:text-foreground'}"
				onclick={() => (stateFilter = stateFilter === s ? null : s)}
			>
				{s}
			</button>
		{/each}
	</div>

	{#if error}
		<div class="rounded-md border border-red-500/40 bg-red-500/10 p-4 font-mono text-sm text-red-300">
			{error}
		</div>
	{:else if loading}
		<div class="text-sm text-muted-foreground">Loading packs…</div>
	{:else if packs.length === 0}
		<div class="rounded-md border border-dashed border-border p-8 text-center text-sm text-muted-foreground">
			No packs seeded yet. Run alembic upgrade head.
		</div>
	{:else}
		{#if actionError}
			<div class="rounded-md border border-red-500/40 bg-red-500/10 p-3 font-mono text-sm text-red-300">
				{actionError}
			</div>
		{/if}
		<div class="flex flex-col gap-8">
			{#each Object.entries(grouped) as [kind, list]}
				<section>
					<h2 class="mb-3 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
						{KIND_LABEL[kind] ?? kind} · <span class="font-mono">{list.length}</span>
					</h2>
					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
						{#each list as pack (pack.id)}
							{@const Icon = StateIcon(pack.state)}
							<article
								class="group relative overflow-hidden rounded-lg border border-border bg-card p-4 transition hover:border-[var(--accent)]/60 cursor-pointer"
								onclick={() => openPanel(pack.slug)}
								role="button"
								tabindex="0"
								onkeydown={(e) => (e.key === 'Enter' || e.key === ' ') && openPanel(pack.slug)}
							>
								<div class="flex items-start justify-between gap-3">
									<div class="flex items-center gap-2 min-w-0">
										<Package class="h-4 w-4 flex-shrink-0 text-muted-foreground" />
										<h3 class="truncate font-mono text-sm font-medium">{pack.name}</h3>
									</div>
									<span
										class="inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-mono uppercase tracking-wider {stateClass(
											pack.state
										)}"
									>
										<Icon class="h-3 w-3 {pack.state === 'installing' || pack.state === 'refreshing' ? 'animate-spin' : ''}" />
										{pack.state}
									</span>
								</div>
								<p class="mt-2 text-xs text-muted-foreground line-clamp-3">
									{pack.description}
								</p>
								<div class="mt-3 flex items-center justify-between gap-2">
									<div class="min-w-0 text-[11px] font-mono text-muted-foreground/70">
										<span class="truncate block">{pack.slug}</span>
									</div>
									{#if pack.state === 'disabled'}
										<button
											class="inline-flex items-center gap-1 rounded border border-border px-2 py-1 text-xs hover:bg-muted"
											onclick={(e) => { e.stopPropagation(); toggleDisabled(pack.slug, true); }}
										>
											Enable
										</button>
									{:else if pack.state === 'installing' || pack.state === 'refreshing' || installingSlug === pack.slug}
										<button
											class="inline-flex items-center gap-1 rounded border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-xs text-amber-300"
											disabled
										>
											<Loader class="h-3 w-3 animate-spin" />
											{pack.state === 'refreshing' ? 'Refreshing' : 'Installing'}
										</button>
									{:else}
										<button
											class="inline-flex items-center gap-1 rounded border border-border px-2 py-1 text-xs hover:border-[var(--accent)] hover:text-[var(--accent-fg)]"
											onclick={(e) => { e.stopPropagation(); install(pack.slug); }}
										>
											<Download class="h-3 w-3" />
											{pack.state === 'installed' ? 'Refresh' : 'Install'}
										</button>
									{/if}
								</div>
								{#if pack.refresh_interval_sec}
									<div class="mt-2 inline-flex items-center gap-1 font-mono text-xs text-muted-foreground">
										<Clock class="h-3 w-3" />
										{currentSchedule(pack)}
									</div>
								{/if}
								{#if pack.last_error}
									<p class="mt-2 border-t border-red-500/30 pt-2 font-mono text-xs text-red-400 line-clamp-2">
										{pack.last_error}
									</p>
								{/if}
							</article>
						{/each}
					</div>
				</section>
			{/each}
		</div>
	{/if}
</div>

<!-- Ticket 44c: slide-over side panel — install log + schedule control -->
{#if openPackSlug}
	<div
		class="fixed inset-0 z-40 bg-black/50"
		onclick={closePanel}
		role="button"
		tabindex="-1"
		onkeydown={(e) => e.key === 'Escape' && closePanel()}
		aria-label="Close panel"
	></div>
	<aside class="fixed right-0 top-0 z-50 h-full w-[480px] max-w-full overflow-y-auto border-l border-border bg-background">
		<header class="sticky top-0 flex items-center justify-between gap-3 border-b border-border bg-background px-5 py-4">
			<h2 class="truncate font-mono text-sm font-medium">
				{openPackDetail?.name ?? openPackSlug}
			</h2>
			<button
				class="rounded border border-border p-1.5 hover:border-[var(--accent)] hover:text-[var(--accent)]"
				onclick={closePanel}
				aria-label="Close"
			>
				<X class="h-4 w-4" />
			</button>
		</header>
		<div class="flex flex-col gap-5 p-5">
			{#if !openPackDetail}
				<div class="text-sm text-muted-foreground">Loading…</div>
			{:else}
				<section>
					<h3 class="mb-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
						Slug · Kind · State
					</h3>
					<div class="flex flex-wrap items-center gap-2 font-mono text-xs">
						<span class="rounded border border-border px-2 py-0.5">{openPackDetail.slug}</span>
						<span class="rounded border border-border px-2 py-0.5">{openPackDetail.kind}</span>
						<span class="rounded border border-border px-2 py-0.5">{openPackDetail.state}</span>
					</div>
					{#if openPackDetail.description}
						<p class="mt-2 text-xs text-muted-foreground">{openPackDetail.description}</p>
					{/if}
				</section>

				<section>
					<h3 class="mb-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
						Refresh schedule
					</h3>
					<div class="flex flex-wrap gap-2">
						{#each SCHEDULE_OPTIONS as opt}
							<button
								class="rounded border px-3 py-1.5 font-mono text-xs transition
									{openPackDetail.refresh_interval_sec === opt.sec
										? 'border-[var(--accent)] bg-[color-mix(in_oklab,var(--accent)_15%,transparent)] text-[var(--accent-fg)]'
										: 'border-border text-muted-foreground hover:border-[var(--accent)]/60'}"
								onclick={() => setSchedule(openPackDetail!.slug, opt.sec)}
							>
								{opt.label}
							</button>
						{/each}
					</div>
					{#if openPackDetail.next_refresh_at}
						<p class="mt-2 font-mono text-xs text-muted-foreground">
							next: {new Date(openPackDetail.next_refresh_at).toLocaleString()}
						</p>
					{/if}
				</section>

				{#if openPackDetail.install_recipe}
					<section>
						<h3 class="mb-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
							Install recipe
						</h3>
						<pre class="overflow-x-auto rounded border border-border bg-card p-3 font-mono text-xs text-muted-foreground">{openPackDetail.install_recipe}</pre>
					</section>
				{/if}

				{#if openPackDetail.last_install_log}
					<section>
						<h3 class="mb-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
							Last install log
						</h3>
						<pre class="max-h-64 overflow-y-auto overflow-x-auto rounded border border-border bg-card p-3 font-mono text-xs text-muted-foreground whitespace-pre-wrap">{openPackDetail.last_install_log}</pre>
					</section>
				{/if}

				{#if openPackDetail.last_error}
					<section>
						<h3 class="mb-2 text-xs font-semibold uppercase tracking-wider text-red-400">
							Last error
						</h3>
						<pre class="max-h-32 overflow-y-auto overflow-x-auto rounded border border-red-500/40 bg-red-500/5 p-3 font-mono text-xs text-red-300 whitespace-pre-wrap">{openPackDetail.last_error}</pre>
					</section>
				{/if}
			{/if}
		</div>
	</aside>
{/if}
