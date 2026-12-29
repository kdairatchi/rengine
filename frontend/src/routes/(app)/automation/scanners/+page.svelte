<script lang="ts">
	import ScannerTogglePanel from '$lib/components/engines/scanner-toggle-panel.svelte';

	// T-101 — standalone catalog page so operators can review every
	// toggleable scanner. The ScannerTogglePanel is also embedded by
	// the scan-engine edit page; here it runs read-only (toggles
	// locally but there is no persist target).
	let toggles = $state<Record<string, boolean>>({});
</script>

<svelte:head>
	<title>Scanner catalog · reNgine</title>
</svelte:head>

<div class="space-y-4 p-6">
	<div class="space-y-1">
		<h1 class="text-2xl font-semibold">Scanner catalog</h1>
		<p class="text-sm text-muted-foreground">
			Every toggleable scanner — Nuclei / Dalfox / Krait (live-host), hardcoded
			Python artifact providers, template-JSON providers, marketplace container
			packs, AI providers, and source-audit backends (Strix, Noir). Toggle keys
			map directly to <code>ScanContext.scanner_toggles</code>; the engine YAML
			editor consumes the same list.
		</p>
	</div>

	<ScannerTogglePanel bind:toggles />
</div>
