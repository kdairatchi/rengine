/**
 * Label-selection + hint helpers for binary-source-chips.svelte.
 *
 * Extracted from the component so the label branching stays unit-testable.
 * See `binary-source-chips.labels.test.ts` alongside.
 *
 * Added for 47-05/03c: the REGISTRY chip kind renders its provider as
 * the label (`npm`, `PyPI`, `Docker`, `GHCR`) because the generic
 * "Registry" word loses which registry the blob came from.
 */

export interface Chip {
	kind: string;
	present: boolean;
	url: string | null;
	provider: string | null;
	confidence: string | null;
}

export const KIND_LABELS: Record<string, string> = {
	source_repo: 'Source',
	release_binary: 'Release',
	registry: 'Registry',
	installer: 'Installer',
	apk_store: 'Store',
	mirror: 'Mirror',
	vendor_site: 'Vendor'
};

export const REGISTRY_PROVIDER_LABELS: Record<string, string> = {
	npmjs: 'npm',
	pypi: 'PyPI',
	dockerhub: 'Docker',
	ghcr: 'GHCR',
	crates_io: 'crates.io'
};

export function labelFor(chip: Chip): string {
	if (chip.kind === 'registry' && chip.provider) {
		const pretty = REGISTRY_PROVIDER_LABELS[chip.provider];
		if (pretty) return pretty;
	}
	return KIND_LABELS[chip.kind] ?? chip.kind;
}

export function hintFor(chip: Chip): string {
	const label = labelFor(chip);
	if (!chip.present) {
		return `${label}: no source URL recorded`;
	}
	const providerSuffix =
		chip.kind !== 'registry' && chip.provider ? ` (${chip.provider})` : '';
	const conf = chip.confidence === 'operator_verified' ? ' — verified' : '';
	return `${label}${providerSuffix}${conf}`;
}
