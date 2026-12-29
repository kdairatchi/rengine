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
	// Populated only when ingest also created a standalone Target.
	target_id?: string | null;
	target_value?: string | null;
	target_type?: string | null;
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

// Lane 9: GET /artifacts/android/capabilities — one row per cap with a
// human-readable reason. UI uses this to grey out unsupported run modes
// BEFORE the operator kicks one off.
export type CapStatus = 'available' | 'unavailable';

export interface AndroidCapability {
	name: string;
	status: CapStatus;
	reason: string;
}

export interface AndroidCapabilityReport {
	capabilities: AndroidCapability[];
}

// Lane 5c + 9: GET /artifacts/android/scans — one row per dynamic-analysis run.
export interface AndroidScan {
	id: string;
	binary_id: string;
	state: 'queued' | 'running' | 'succeeded' | 'failed';
	runtime: string;
	project_id: string | null;
	frida_scripts: string[];
	test_plan: string | null;
	result_json: Record<string, unknown>;
	stderr_tail: string | null;
	exit_code: number | null;
	created_at: string;
	started_at: string | null;
	finished_at: string | null;
}

export interface QueueAndroidScanBody {
	runtime?: string;
	frida_scripts?: string[];
	test_plan?: string | null;
	project_id?: string | null;
}

export const artifactsApi = {
	ingestUpload(target_id: string, file: File): Promise<ArtifactIngestResponse> {
		const fd = new FormData();
		fd.append('target_id', target_id);
		fd.append('file', file, file.name);
		return api.upload<ArtifactIngestResponse>('/artifacts/ingest/upload', fd);
	},

	// Create a NEW standalone Target (type BINARY or APK, inferred from
	// file magic) and link the uploaded blob to it. Use when the operator
	// wants the artifact to show up in the targets list as a peer of
	// Domain/IP/URL targets.
	ingestUploadAsTarget(
		project_slug: string,
		file: File
	): Promise<ArtifactIngestResponse> {
		const fd = new FormData();
		fd.append('project_slug', project_slug);
		fd.append('file', file, file.name);
		return api.upload<ArtifactIngestResponse>(
			'/artifacts/ingest/upload/as-target',
			fd
		);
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

	rescan(sha256: string): Promise<{ queued: boolean; run_id: string | null }> {
		return api.post<{ queued: boolean; run_id: string | null }>(
			`/artifacts/binary/${sha256}/rescan`,
			{}
		);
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
	},

	androidCapabilities(): Promise<AndroidCapabilityReport> {
		return api.get<AndroidCapabilityReport>('/artifacts/android/capabilities');
	},

	listAndroidScans(limit = 25): Promise<AndroidScan[]> {
		return api.get<AndroidScan[]>(`/artifacts/android/scans?limit=${limit}`);
	},

	getAndroidScan(run_id: string): Promise<AndroidScan> {
		return api.get<AndroidScan>(`/artifacts/android/scans/${run_id}`);
	},

	queueAndroidScan(sha256: string, body: QueueAndroidScanBody): Promise<AndroidScan> {
		return api.post<AndroidScan>(`/artifacts/binary/${sha256}/android-scan`, body);
	}
};
