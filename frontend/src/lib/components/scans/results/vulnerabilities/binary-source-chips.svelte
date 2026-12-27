<!--
  Ticket 33 — Source + release link chips for binary/APK findings.

  Reads `GET /api/artifacts/binary/{sha256}/sources` and renders one chip
  per `UI_CHIP_KINDS`. Absent kinds render greyed-out with a tooltip
  "no source URL recorded" so the operator can tell "didn't find" from
  "no link exists".

  Props:
    sha256      - the binary's content-address; used to fetch sources
    showAbsent  - render greyed-out chips for kinds without a URL (default true)
-->
<script lang="ts">
	import ExternalLink from '@lucide/svelte/icons/external-link';
	import Hint from '$lib/components/hint.svelte';
	import { Badge } from '$lib/components/ui/badge';

	interface Chip {
		kind: string;
		present: boolean;
		url: string | null;
		provider: string | null;
		confidence: string | null;
	}

	interface Props {
		sha256: string;
		showAbsent?: boolean;
	}

	let { sha256, showAbsent = true }: Props = $props();

	let chips = $state<Chip[]>([]);
	let loading = $state(true);
	let error = $state<string | null>(null);

	const KIND_LABELS: Record<string, string> = {
		source_repo: 'Source',
		release_binary: 'Release',
		installer: 'Installer',
		apk_store: 'Store',
		mirror: 'Mirror',
		vendor_site: 'Vendor'
	};

	async function load() {
		loading = true;
		error = null;
		try {
			const r = await fetch(`/api/artifacts/binary/${sha256}/sources`);
			if (!r.ok) {
				error = `fetch failed: ${r.status}`;
				chips = [];
				return;
			}
			chips = (await r.json()) as Chip[];
		} catch (e) {
			error = e instanceof Error ? e.message : String(e);
			chips = [];
		} finally {
			loading = false;
		}
	}

	$effect(() => {
		if (sha256) {
			void load();
		}
	});

	function hintFor(chip: Chip): string {
		const label = KIND_LABELS[chip.kind] ?? chip.kind;
		if (!chip.present) {
			return `${label}: no source URL recorded`;
		}
		const provider = chip.provider ? ` (${chip.provider})` : '';
		const conf = chip.confidence === 'operator_verified' ? ' — verified' : '';
		return `${label}${provider}${conf}`;
	}
</script>

<div class="binary-source-chips" data-sha={sha256}>
	{#if loading}
		<span class="chip chip--loading">…</span>
	{:else if error}
		<Hint text={error}>
			{#snippet child(props)}
				<span class="chip chip--error" {...props}>sources unavailable</span>
			{/snippet}
		</Hint>
	{:else}
		{#each chips.filter((c) => showAbsent || c.present) as chip (chip.kind)}
			<Hint text={hintFor(chip)}>
				{#snippet child(props)}
					{#if chip.present && chip.url}
						<a
							class="chip chip--present"
							href={chip.url}
							target="_blank"
							rel="noopener noreferrer"
							{...props}
						>
							<ExternalLink size={12} />
							<span class="chip__label">{KIND_LABELS[chip.kind] ?? chip.kind}</span>
						</a>
					{:else}
						<span class="chip chip--absent" aria-disabled="true" {...props}>
							<span class="chip__label">{KIND_LABELS[chip.kind] ?? chip.kind}</span>
						</span>
					{/if}
				{/snippet}
			</Hint>
		{/each}
	{/if}
</div>

<style>
	.binary-source-chips {
		display: inline-flex;
		flex-wrap: wrap;
		gap: 4px;
		align-items: center;
	}
	.chip {
		display: inline-flex;
		align-items: center;
		gap: 4px;
		padding: 1px 6px;
		border-radius: 10px;
		font-size: 11px;
		line-height: 16px;
		border: 1px solid transparent;
		text-decoration: none;
	}
	.chip__label {
		white-space: nowrap;
	}
	.chip--present {
		color: var(--chip-fg, #e5e7eb);
		background: var(--chip-bg, rgba(124, 189, 255, 0.12));
		border-color: var(--chip-border, rgba(124, 189, 255, 0.35));
	}
	.chip--present:hover {
		background: var(--chip-hover, rgba(124, 189, 255, 0.2));
	}
	.chip--absent {
		color: var(--chip-absent-fg, #6b7280);
		background: transparent;
		border-color: var(--chip-absent-border, rgba(107, 114, 128, 0.3));
		cursor: not-allowed;
		opacity: 0.6;
	}
	.chip--loading {
		color: var(--chip-absent-fg, #6b7280);
	}
	.chip--error {
		color: var(--chip-error-fg, #ef4444);
		border: 1px solid var(--chip-error-border, rgba(239, 68, 68, 0.4));
	}
</style>
