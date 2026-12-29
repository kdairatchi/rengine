<script lang="ts">
	import { onMount } from 'svelte';
	import { marketplaceApi, type Pack, type PackDetail, type CreatePackIn } from '$lib/api/marketplace';
	import { aiApi } from '$lib/api/ai';
	import type { AiConnection } from '$lib/types/ai';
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
		// Only ai_provider packs need the picker; fetch lazily and once.
		if (openPackDetail?.kind === 'ai_provider') ensureConnections();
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
		apk_sample: 'APK Samples',
		ai_provider: 'AI Providers',
		template_source: 'Template Sources',
		artifact_provider: 'Artifact Providers'
	};

	let installingSlug = $state<string | null>(null);
	let actionError = $state<string | null>(null);

	// AI connections for the credential picker. Loaded lazily the first
	// time an operator opens an ai_provider pack's slide-over.
	let aiConnections = $state<AiConnection[] | null>(null);
	let loadingConnections = $state(false);

	async function ensureConnections() {
		if (aiConnections !== null || loadingConnections) return;
		loadingConnections = true;
		try {
			aiConnections = await aiApi.connections();
		} catch (e) {
			actionError = e instanceof Error ? e.message : String(e);
			aiConnections = [];
		} finally {
			loadingConnections = false;
		}
	}

	async function assignCredential(slug: string, credId: string | null) {
		try {
			const updated = await marketplaceApi.setCredential(slug, credId);
			packs = packs.map((p) => (p.slug === slug ? updated : p));
			if (openPackDetail?.slug === slug) {
				openPackDetail = { ...openPackDetail, credential_ref: credId };
			}
		} catch (e) {
			actionError = e instanceof Error ? e.message : String(e);
		}
	}

	// ---- Add-pack dialog ------------------------------------------------
	let addOpen = $state(false);
	let addTab = $state<'inline' | 'manifest_url' | 'discover_image'>('inline');
	let addSubmitting = $state(false);
	let addError = $state<string | null>(null);
	// Inline tab — a raw manifest JSON textarea.
	let addInlineJson = $state('');
	// Manifest URL tab.
	let addManifestUrl = $state('');
	// Discover tab — image name that already came out of /discover.
	let addDiscoverImage = $state('');
	let addCredentialRef = $state<string | null>(null);

	function openAddDialog() {
		addOpen = true;
		addTab = 'inline';
		addError = null;
		addInlineJson = '';
		addManifestUrl = '';
		addDiscoverImage = '';
		addCredentialRef = null;
		ensureConnections();
	}

	function closeAddDialog() {
		if (addSubmitting) return;
		addOpen = false;
	}

	async function submitAddDialog() {
		addSubmitting = true;
		addError = null;
		try {
			const body: CreatePackIn = {};
			if (addCredentialRef) body.credential_ref = addCredentialRef;
			if (addTab === 'inline') {
				try {
					body.manifest_json = JSON.parse(addInlineJson) as Record<string, unknown>;
				} catch (parseErr) {
					throw new Error(
						`manifest JSON is not valid: ${
							parseErr instanceof Error ? parseErr.message : String(parseErr)
						}`
					);
				}
			} else if (addTab === 'manifest_url') {
				if (!addManifestUrl.trim()) throw new Error('manifest URL is required');
				body.manifest_url = addManifestUrl.trim();
			} else if (addTab === 'discover_image') {
				if (!addDiscoverImage.trim()) throw new Error('image name is required');
				body.discover_image = addDiscoverImage.trim();
			}
			const created = await marketplaceApi.createPack(body);
			packs = [created, ...packs];
			addOpen = false;
		} catch (e) {
			addError = e instanceof Error ? e.message : String(e);
		} finally {
			addSubmitting = false;
		}
	}

	// Pack cards need credential-awareness the user can scan at a glance.
	function requiresCredential(pack: Pack): boolean {
		return pack.kind === 'ai_provider' && !pack.credential_ref;
	}

	function credentialLabel(id: string | null | undefined): string | null {
		if (!id || !aiConnections) return null;
		const c = aiConnections.find((x) => x.id === id);
		return c ? `${c.name} · ${c.provider}/${c.model}` : id;
	}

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
		<div class="flex items-center gap-2">
			<button
				class="inline-flex items-center gap-2 rounded-md border border-[var(--accent)] bg-[color-mix(in_oklab,var(--accent)_15%,transparent)] px-3 py-1.5 text-sm text-[var(--accent-fg)] hover:bg-[color-mix(in_oklab,var(--accent)_25%,transparent)]"
				onclick={openAddDialog}
				aria-label="Add pack"
			>
				+ Add pack
			</button>
			<button
				class="inline-flex items-center gap-2 rounded-md border border-border px-3 py-1.5 text-sm hover:bg-muted"
				onclick={load}
				disabled={loading}
				aria-label="Refresh"
			>
				<RefreshCw class="h-4 w-4 {loading ? 'animate-spin' : ''}" />
				Refresh
			</button>
		</div>
	</header>

	<!-- Filter bar -->
	<div class="flex flex-wrap items-center gap-2 border-b border-border pb-3">
		<span class="text-xs uppercase tracking-wider text-muted-foreground">Kind</span>
		{#each ['ai_provider', 'docker_image', 'binary', 'frida_script', 'wordlist', 'template', 'template_source', 'apk_sample'] as k}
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
										{#if pack.state === 'installed' && pack.health_status && pack.health_status !== 'unknown'}
											{@const h = pack.health_status}
											<span
												class="inline-block h-1.5 w-1.5 flex-shrink-0 rounded-full {h === 'healthy' ? 'bg-emerald-400' : h === 'degraded' ? 'bg-warning' : 'bg-destructive'}"
												title={pack.health_message
													? `${h}: ${pack.health_message}${pack.last_health_check_at ? ` (checked ${new Date(pack.last_health_check_at).toLocaleString()})` : ''}`
													: h}
												aria-label="Health {h}"
											></span>
										{/if}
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
								{#if requiresCredential(pack)}
									<div class="mt-2 inline-flex items-center gap-1 rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wider text-amber-300">
										Requires credential
									</div>
								{:else if pack.kind === 'ai_provider' && pack.credential_ref}
									<div class="mt-2 inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wider text-emerald-300">
										Credential set
									</div>
								{/if}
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

				{#if openPackDetail.kind === 'ai_provider'}
					<section>
						<h3 class="mb-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
							AI credential
						</h3>
						{#if loadingConnections}
							<p class="text-xs text-muted-foreground">Loading connections…</p>
						{:else if !aiConnections || aiConnections.length === 0}
							<p class="rounded border border-amber-500/40 bg-amber-500/5 p-2 text-xs text-amber-300">
								No AI connections saved. Add one under <a class="underline" href="/settings">Settings → AI</a> first.
							</p>
						{:else}
							<select
								class="w-full rounded border border-border bg-background px-2 py-1.5 font-mono text-xs"
								value={openPackDetail.credential_ref ?? ''}
								onchange={(e) =>
									assignCredential(
										openPackDetail!.slug,
										(e.currentTarget as HTMLSelectElement).value || null
									)}
							>
								<option value="">— none —</option>
								{#each aiConnections as c}
									<option value={c.id}>{c.name} · {c.provider}/{c.model}</option>
								{/each}
							</select>
							{#if openPackDetail.credential_ref}
								<p class="mt-2 font-mono text-[11px] text-muted-foreground">
									assigned: {credentialLabel(openPackDetail.credential_ref)}
								</p>
							{/if}
						{/if}
					</section>
				{/if}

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

<!-- Add-pack dialog — three input shapes mirror POST /marketplace/packs. -->
{#if addOpen}
	<div
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4"
		onclick={closeAddDialog}
		role="button"
		tabindex="-1"
		onkeydown={(e) => e.key === 'Escape' && closeAddDialog()}
		aria-label="Close dialog"
	>
		<div
			class="w-full max-w-xl rounded-lg border border-border bg-background shadow-xl"
			onclick={(e) => e.stopPropagation()}
			role="presentation"
		>
			<header class="flex items-center justify-between border-b border-border px-5 py-4">
				<h2 class="font-mono text-sm font-medium">Add a marketplace pack</h2>
				<button
					class="rounded border border-border p-1 hover:border-[var(--accent)] hover:text-[var(--accent)]"
					onclick={closeAddDialog}
					disabled={addSubmitting}
					aria-label="Close"
				>
					<X class="h-4 w-4" />
				</button>
			</header>
			<div class="flex flex-col gap-4 p-5">
				<nav class="flex gap-1 border-b border-border">
					{#each [{ id: 'inline', label: 'Inline manifest' }, { id: 'manifest_url', label: 'Manifest URL' }, { id: 'discover_image', label: 'Promote discover' }] as tab}
						<button
							class="-mb-px border-b-2 px-3 py-1.5 font-mono text-xs transition
								{addTab === tab.id
									? 'border-[var(--accent)] text-[var(--accent-fg)]'
									: 'border-transparent text-muted-foreground hover:text-foreground'}"
							onclick={() => (addTab = tab.id as typeof addTab)}
						>
							{tab.label}
						</button>
					{/each}
				</nav>

				{#if addTab === 'inline'}
					<label class="flex flex-col gap-1">
						<span class="text-xs text-muted-foreground">
							Paste a pack manifest as JSON. See <code class="font-mono">examples/ai-providers/</code> for working shapes.
						</span>
						<textarea
							class="h-56 rounded border border-border bg-card p-3 font-mono text-xs"
							bind:value={addInlineJson}
							placeholder={'{"slug":"ai.fabric.summarize","name":"Fabric · summarize","kind":"ai_provider","description":"...","install_recipe":"docker pull kayvan/fabric:latest","metadata":{"runner_type":"fabric","fabric_pattern":"summarize"}}'}
						></textarea>
					</label>
				{:else if addTab === 'manifest_url'}
					<label class="flex flex-col gap-1">
						<span class="text-xs text-muted-foreground">
							URL the server will GET for the manifest JSON. Must be reachable from the API container.
						</span>
						<input
							class="rounded border border-border bg-background px-3 py-1.5 font-mono text-xs"
							bind:value={addManifestUrl}
							placeholder="https://example.com/packs/fabric-summarize.manifest.json"
						/>
					</label>
				{:else}
					<label class="flex flex-col gap-1">
						<span class="text-xs text-muted-foreground">
							DockerHub image name. The backend looks it up through <code class="font-mono">/discover</code> and builds a docker-image pack from the top result.
						</span>
						<input
							class="rounded border border-border bg-background px-3 py-1.5 font-mono text-xs"
							bind:value={addDiscoverImage}
							placeholder="kayvan/fabric"
						/>
					</label>
				{/if}

				<section class="rounded border border-border bg-card p-3">
					<h3 class="mb-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
						Optional: assign AI credential
					</h3>
					{#if loadingConnections}
						<p class="text-xs text-muted-foreground">Loading connections…</p>
					{:else if !aiConnections || aiConnections.length === 0}
						<p class="text-xs text-muted-foreground">
							No AI connections saved. Only set this for <code class="font-mono">ai_provider</code> packs.
						</p>
					{:else}
						<select
							class="w-full rounded border border-border bg-background px-2 py-1.5 font-mono text-xs"
							bind:value={addCredentialRef}
						>
							<option value={null}>— none —</option>
							{#each aiConnections as c}
								<option value={c.id}>{c.name} · {c.provider}/{c.model}</option>
							{/each}
						</select>
					{/if}
				</section>

				{#if addError}
					<div class="rounded border border-red-500/40 bg-red-500/10 p-2 font-mono text-xs text-red-300">
						{addError}
					</div>
				{/if}
			</div>
			<footer class="flex items-center justify-end gap-2 border-t border-border px-5 py-4">
				<button
					class="rounded border border-border px-3 py-1.5 text-xs hover:bg-muted"
					onclick={closeAddDialog}
					disabled={addSubmitting}
				>
					Cancel
				</button>
				<button
					class="rounded border border-[var(--accent)] bg-[color-mix(in_oklab,var(--accent)_15%,transparent)] px-3 py-1.5 text-xs text-[var(--accent-fg)] hover:bg-[color-mix(in_oklab,var(--accent)_25%,transparent)] disabled:opacity-50"
					onclick={submitAddDialog}
					disabled={addSubmitting}
				>
					{addSubmitting ? 'Creating…' : 'Create pack'}
				</button>
			</footer>
		</div>
	</div>
{/if}
