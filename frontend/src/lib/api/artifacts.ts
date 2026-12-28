import { api } from './client';
import type { ArtifactKind } from '$lib/types/artifact';

export interface ArtifactIngestResponse {
	binary_id: string;
	link_id: string;
	sha256: string;
	kind: ArtifactKind;
	arch: string;
	size_bytes: number;
	was_new_blob: boolean;
	was_new_link: boolean;
	link_count: number;
}

export interface RegistryPreview {
	coord: string;
	resolved_url: string;
	sha256: string;
	size_bytes: number;
	kind: ArtifactKind;
	declared_version: string;
	license: string;
	dependencies: string[];
	extras: Record<string, string>;
	scratch_token: string;
}

export interface ArtifactAlreadyExistsDetail {
	reason: 'artifact_exists';
	detail: string;
	existing: ArtifactIngestResponse;
}

export interface BinaryForTarget {
	id: string;
	sha256: string;
	kind: string;
	arch: string;
	original_filename: string;
	size_bytes: number;
	first_seen: string;
	last_seen: string;
}

export interface BinarySourceChip {
	kind: string;
	present: boolean;
	url: string | null;
	provider: string | null;
	confidence: string | null;
}

export const artifactsApi = {
	ingestUpload(target_id: string, file: File): Promise<ArtifactIngestResponse> {
		const fd = new FormData();
		fd.append('target_id', target_id);
		fd.append('file', file, file.name);
		return api.upload<ArtifactIngestResponse>('/artifacts/ingest/upload', fd);
	},

	ingestUrl(
		target_id: string,
		url: string,
		headers?: Record<string, string>
	): Promise<ArtifactIngestResponse> {
		return api.post<ArtifactIngestResponse>('/artifacts/ingest/url', {
			target_id,
			url,
			headers
		});
	},

	ingestLocalPath(
		target_id: string,
		local_path: string
	): Promise<ArtifactIngestResponse> {
		return api.post<ArtifactIngestResponse>('/artifacts/ingest/path', {
			target_id,
			local_path
		});
	},

	binariesForTarget(target_id: string): Promise<BinaryForTarget[]> {
		return api.get<BinaryForTarget[]>(`/artifacts/by-target/${target_id}`);
	},

	sourcesForBinary(sha256: string): Promise<BinarySourceChip[]> {
		return api.get<BinarySourceChip[]>(`/artifacts/binary/${sha256}/sources`);
	},

	previewRegistry(coord: string): Promise<RegistryPreview> {
		return api.post<RegistryPreview>('/artifacts/preview', { coord });
	},

	commitRegistry(
		scratch_token: string,
		target_id: string
	): Promise<ArtifactIngestResponse> {
		return api.post<ArtifactIngestResponse>('/artifacts/commit', {
			scratch_token,
			target_id
		});
	}
};
