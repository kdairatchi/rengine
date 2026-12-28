import { describe, expect, it } from 'vitest';
import { ARTIFACT_KIND_ICON, getArtifactKindIcon } from '$lib/config/icons';
import {
	ARTIFACT_KINDS,
	ARTIFACT_KIND_LABEL,
	PACKAGE_KINDS,
	isArtifactKind,
	type ArtifactKind
} from './artifact';

describe('ArtifactKind', () => {
	it('isArtifactKind narrows correctly', () => {
		expect(isArtifactKind('npm_package')).toBe(true);
		expect(isArtifactKind('elf')).toBe(true);
		expect(isArtifactKind('not-a-kind')).toBe(false);
		expect(isArtifactKind(123)).toBe(false);
		expect(isArtifactKind(null)).toBe(false);
	});

	it('label map is exhaustive over the enum', () => {
		for (const k of ARTIFACT_KINDS) {
			expect(ARTIFACT_KIND_LABEL[k], `missing label for ${k}`).toBeTruthy();
		}
	});

	it('icon map is exhaustive over the enum', () => {
		for (const k of ARTIFACT_KINDS) {
			expect(ARTIFACT_KIND_ICON[k], `missing icon for ${k}`).toBeDefined();
		}
	});

	it('getArtifactKindIcon returns the same component the map has', () => {
		for (const k of ARTIFACT_KINDS) {
			expect(getArtifactKindIcon(k)).toBe(ARTIFACT_KIND_ICON[k]);
		}
	});

	it('PACKAGE_KINDS lists the three launch package kinds', () => {
		const expected: ArtifactKind[] = ['npm_package', 'pypi_package', 'docker_image'];
		expect([...PACKAGE_KINDS]).toEqual(expected);
	});
});
