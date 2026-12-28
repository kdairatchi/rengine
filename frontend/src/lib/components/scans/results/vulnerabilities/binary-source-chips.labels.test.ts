import { describe, expect, it } from 'vitest';
import {
	KIND_LABELS,
	REGISTRY_PROVIDER_LABELS,
	hintFor,
	labelFor,
	type Chip
} from './binary-source-chips.labels';

function chip(partial: Partial<Chip>): Chip {
	return {
		kind: 'source_repo',
		present: true,
		url: 'https://example.com',
		provider: null,
		confidence: null,
		...partial
	};
}

describe('labelFor', () => {
	it('renders a known non-registry kind via KIND_LABELS', () => {
		expect(labelFor(chip({ kind: 'source_repo' }))).toBe('Source');
		expect(labelFor(chip({ kind: 'release_binary' }))).toBe('Release');
		expect(labelFor(chip({ kind: 'apk_store' }))).toBe('Store');
	});

	it('falls back to the raw kind for unknown kinds', () => {
		expect(labelFor(chip({ kind: 'unheard_of_kind' }))).toBe('unheard_of_kind');
	});

	it('swaps in the provider name on a registry chip', () => {
		expect(
			labelFor(chip({ kind: 'registry', provider: 'npmjs' }))
		).toBe('npm');
		expect(
			labelFor(chip({ kind: 'registry', provider: 'pypi' }))
		).toBe('PyPI');
		expect(
			labelFor(chip({ kind: 'registry', provider: 'dockerhub' }))
		).toBe('Docker');
		expect(
			labelFor(chip({ kind: 'registry', provider: 'ghcr' }))
		).toBe('GHCR');
	});

	it('falls back to "Registry" when a registry chip has no provider', () => {
		expect(labelFor(chip({ kind: 'registry', provider: null }))).toBe('Registry');
	});

	it('falls back to "Registry" for an unknown registry provider', () => {
		expect(
			labelFor(chip({ kind: 'registry', provider: 'mystery_registry' }))
		).toBe('Registry');
	});

	it('covers every documented kind via KIND_LABELS', () => {
		const kinds = [
			'source_repo',
			'release_binary',
			'registry',
			'installer',
			'apk_store',
			'mirror',
			'vendor_site'
		];
		for (const k of kinds) {
			expect(KIND_LABELS[k], `missing label for ${k}`).toBeTruthy();
		}
	});
});

describe('hintFor', () => {
	it('tells the operator when a source URL is absent', () => {
		expect(hintFor(chip({ kind: 'source_repo', present: false, url: null }))).toBe(
			'Source: no source URL recorded'
		);
		expect(
			hintFor(chip({ kind: 'registry', present: false, url: null, provider: 'npmjs' }))
		).toBe('npm: no source URL recorded');
	});

	it('appends the provider in parentheses for non-registry chips', () => {
		expect(
			hintFor(chip({ kind: 'source_repo', provider: 'github' }))
		).toBe('Source (github)');
	});

	it('does not double the provider on a registry chip (label already is the provider)', () => {
		expect(
			hintFor(chip({ kind: 'registry', provider: 'npmjs' }))
		).toBe('npm');
	});

	it('marks operator-verified sources in the hint', () => {
		expect(
			hintFor(
				chip({
					kind: 'source_repo',
					provider: 'github',
					confidence: 'operator_verified'
				})
			)
		).toBe('Source (github) — verified');
	});

	it('leaves auto-detected sources unmarked', () => {
		expect(
			hintFor(
				chip({
					kind: 'source_repo',
					provider: 'github',
					confidence: 'auto_detected'
				})
			)
		).toBe('Source (github)');
	});
});

describe('REGISTRY_PROVIDER_LABELS', () => {
	it('matches the backend BinarySourceProvider enum names for packages', () => {
		// Keep this in lockstep with shared/models/binary_source.py.
		const expected = ['npmjs', 'pypi', 'dockerhub', 'ghcr', 'crates_io'];
		for (const k of expected) {
			expect(REGISTRY_PROVIDER_LABELS[k], `missing pretty label for ${k}`).toBeTruthy();
		}
	});
});
