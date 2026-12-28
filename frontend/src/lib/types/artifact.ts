/**
 * ArtifactKind — the discriminator on an Artifact.
 *
 * Mirrors `shared.definitions.artifacts.ArtifactKind` on the backend.
 * Keep this union exhaustive: TypeScript's `Record<ArtifactKind, …>`
 * then forces every map (icon table, label table, scanner list) to
 * cover every kind.
 */
export const ARTIFACT_KINDS = [
	'elf',
	'pe',
	'macho',
	'macho_universal',
	'dyld_cache',
	'apk',
	'npm_package',
	'pypi_package',
	'docker_image',
	'unknown'
] as const;

export type ArtifactKind = (typeof ARTIFACT_KINDS)[number];

export function isArtifactKind(x: unknown): x is ArtifactKind {
	return typeof x === 'string' && (ARTIFACT_KINDS as readonly string[]).includes(x);
}

/** Short labels for chips + modal pills. Keep compact — 11px text floor. */
export const ARTIFACT_KIND_LABEL: Record<ArtifactKind, string> = {
	elf: 'ELF',
	pe: 'PE',
	macho: 'Mach-O',
	macho_universal: 'Mach-O fat',
	dyld_cache: 'dyld cache',
	apk: 'APK',
	npm_package: 'npm',
	pypi_package: 'pypi',
	docker_image: 'docker',
	unknown: 'unknown'
};

/** Package-manager kinds — what 47-02 preview accepts. */
export const PACKAGE_KINDS: readonly ArtifactKind[] = [
	'npm_package',
	'pypi_package',
	'docker_image'
];
