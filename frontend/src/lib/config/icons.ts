import type { ArtifactKind } from '$lib/types/artifact';
import { TargetType } from '$lib/types/target';
import Github from '@lucide/svelte/icons/github';
import Globe from '@lucide/svelte/icons/globe';
import MapPin from '@lucide/svelte/icons/map-pin';
import Network from '@lucide/svelte/icons/network';
import Hash from '@lucide/svelte/icons/hash';
import Building2 from '@lucide/svelte/icons/building-2';
import Link2 from '@lucide/svelte/icons/link-2';
import Server from '@lucide/svelte/icons/server';
import FileCode2 from '@lucide/svelte/icons/file-code-2';
import Smartphone from '@lucide/svelte/icons/smartphone';
import Shield from '@lucide/svelte/icons/shield';
import Radar from '@lucide/svelte/icons/radar';
import Route from '@lucide/svelte/icons/route';
import ScanSearch from '@lucide/svelte/icons/scan-search';
import Biohazard from '@lucide/svelte/icons/biohazard';
import SatelliteDish from '@lucide/svelte/icons/satellite-dish';
import Package from '@lucide/svelte/icons/package';
import PackageOpen from '@lucide/svelte/icons/package-open';
import Container from '@lucide/svelte/icons/container';
import FileArchive from '@lucide/svelte/icons/file-archive';
import FileBox from '@lucide/svelte/icons/file-box';
import Send from '@lucide/svelte/icons/send';
import Database from '@lucide/svelte/icons/database';
import Search from '@lucide/svelte/icons/search';
import BadgeCheck from '@lucide/svelte/icons/badge-check';

export type IconComponent = typeof Globe;

export const TARGET_TYPE_ICONS: Record<TargetType, IconComponent> = {
	[TargetType.DOMAIN]: Globe,
	[TargetType.IP]: MapPin,
	[TargetType.IP_RANGE]: Network,
	[TargetType.ASN]: Building2,
	[TargetType.URL]: Link2,
	[TargetType.BINARY]: FileCode2,
	[TargetType.APK]: Smartphone
};

export const TARGET_TYPE_ICONS_COMPACT: Record<TargetType, IconComponent> = {
	...TARGET_TYPE_ICONS,
	[TargetType.IP_RANGE]: Hash
};

export function getTargetTypeIcon(type: TargetType, compact = false): IconComponent {
	const map = compact ? TARGET_TYPE_ICONS_COMPACT : TARGET_TYPE_ICONS;
	return map[type] ?? Globe;
}

export const LOOKUP_TYPE_ICONS: Record<string, IconComponent> = {
	DOMAIN: Globe,
	IP: Server,
	ASN: Network
};

export function getLookupTypeIcon(type: string): IconComponent {
	return LOOKUP_TYPE_ICONS[type] ?? Globe;
}

export const PROVIDER_ICONS: Record<string, IconComponent> = {
	globe: Globe,
	shield: Shield,
	radar: Radar,
	route: Route,
	'scan-search': ScanSearch,
	biohazard: Biohazard,
	'satellite-dish': SatelliteDish,
	github: Github,
	send: Send,
	database: Database,
	search: Search,
	'badge-check': BadgeCheck
};

export function getProviderIcon(icon: string): IconComponent {
	return PROVIDER_ICONS[icon] ?? Package;
}

// Exhaustive — TypeScript fails compilation if a new ArtifactKind lands
// without an entry here.
export const ARTIFACT_KIND_ICON: Record<ArtifactKind, IconComponent> = {
	elf: FileCode2,
	pe: FileBox,
	macho: FileCode2,
	macho_universal: FileCode2,
	dyld_cache: FileCode2,
	apk: Smartphone,
	npm_package: Package,
	pypi_package: PackageOpen,
	docker_image: Container,
	unknown: FileArchive
};

export function getArtifactKindIcon(kind: ArtifactKind): IconComponent {
	return ARTIFACT_KIND_ICON[kind] ?? Package;
}
