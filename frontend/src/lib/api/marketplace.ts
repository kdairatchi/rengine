import { api } from './client';

export interface Pack {
	id: string;
	slug: string;
	name: string;
	kind: string;
	state: string;
	description: string;
	source_url: string | null;
	version: string | null;
	refresh_cron: string | null;
	refresh_interval_sec: number | null;
	next_refresh_at: string | null;
	installed_at: string | null;
	last_refreshed_at: string | null;
	last_error: string | null;
	health_status?: string | null;
	health_message?: string | null;
	last_health_check_at?: string | null;
	credential_ref?: string | null;
}

/**
 * Input shape for POST /marketplace/packs. Exactly one of
 * `manifest_json`, `manifest_url`, or `discover_image` should be
 * set; the backend also accepts flat inline fields as overrides.
 */
export interface CreatePackIn {
	slug?: string;
	name?: string;
	kind?: string;
	description?: string;
	source_url?: string;
	version?: string;
	install_recipe?: string;
	install_timeout_sec?: number;
	credential_ref?: string | null;
	manifest_json?: Record<string, unknown>;
	manifest_url?: string;
	discover_image?: string;
	metadata?: Record<string, unknown>;
}

export interface PackDetail extends Pack {
	install_recipe: string | null;
	install_timeout_sec: number;
	last_install_log: string | null;
	metadata: Record<string, unknown>;
}

export interface DiscoveryCandidate {
	image: string;
	description: string;
	pull_count: number;
	star_count: number;
	is_official: boolean;
	suggested_slug: string;
	manifest_hint: Record<string, unknown>;
}

export interface PackRun {
	id: string;
	scan_id: string | null;
	capability_name: string;
	started_at: string;
	duration_ms: number;
	findings_count: number;
	exit_code: number | null;
	error: string | null;
	log_tail: string | null;
	cpu_pct_peak: number | null;
	rss_bytes_peak: number | null;
	container_name: string | null;
}

export interface PackEvent {
	id: string;
	pack_slug: string;
	event_type: string;
	from_state: string | null;
	to_state: string | null;
	actor: string | null;
	message: string | null;
	created_at: string;
}

export interface FleetSummary {
	total: number;
	by_state: Record<string, number>;
	by_health: Record<string, number>;
	by_kind: Record<string, number>;
}

export interface FleetMetric {
	capability_name: string;
	runs: number;
	avg_duration_ms: number;
	avg_cpu_pct_peak: number | null;
	cpu_samples: number;
	max_rss_bytes_peak: number;
	total_findings: number;
	error_rate: number;
}

export interface DeleteResult {
	slug: string;
	deleted_runs: number;
	deleted_children: number;
}

export const marketplaceApi = {
	listPacks(filters?: {
		kind?: string;
		state?: string;
		health?: string;
		search?: string;
	}): Promise<Pack[]> {
		const qs = new URLSearchParams();
		if (filters?.kind) qs.set('kind', filters.kind);
		if (filters?.state) qs.set('state', filters.state);
		if (filters?.health) qs.set('health', filters.health);
		if (filters?.search) qs.set('search', filters.search);
		const suffix = qs.toString() ? `?${qs.toString()}` : '';
		return api.get<Pack[]>(`/marketplace/packs${suffix}`);
	},

	getPack(slug: string): Promise<PackDetail> {
		return api.get<PackDetail>(`/marketplace/packs/${encodeURIComponent(slug)}`);
	},

	/** Register a new pack. Body carries exactly one of manifest_json / manifest_url /
	 *  discover_image, plus optional inline overrides. */
	createPack(body: CreatePackIn): Promise<Pack> {
		return api.post<Pack>('/marketplace/packs', body);
	},

	/** Assign (or clear, with null) an AiConnection as the pack's credential. */
	setCredential(slug: string, credential_ref: string | null): Promise<Pack> {
		return api.put<Pack>(
			`/marketplace/packs/${encodeURIComponent(slug)}/credential`,
			{ credential_ref }
		);
	},

	installPack(slug: string): Promise<{ slug: string; state: string; detail: string }> {
		return api.post(`/marketplace/packs/${encodeURIComponent(slug)}/install`, {});
	},

	disablePack(slug: string, disabled: boolean): Promise<Pack> {
		return api.post<Pack>(`/marketplace/packs/${encodeURIComponent(slug)}/disable`, {
			disabled
		});
	},

	schedulePack(slug: string, interval_sec: number | null): Promise<Pack> {
		return api.post<Pack>(`/marketplace/packs/${encodeURIComponent(slug)}/schedule`, {
			interval_sec
		});
	},

	deletePack(slug: string, cascade = true): Promise<DeleteResult> {
		const qs = cascade ? '' : '?cascade_children=false';
		return api.delete<DeleteResult>(
			`/marketplace/packs/${encodeURIComponent(slug)}${qs}`
		);
	},

	stopPack(slug: string): Promise<{ stopped: number }> {
		return api.post(`/marketplace/packs/${encodeURIComponent(slug)}/stop`, {});
	},

	stopAll(): Promise<{ stopped: number }> {
		return api.post(`/marketplace/packs/stop-all`, {});
	},

	discover(q: string, limit = 10): Promise<DiscoveryCandidate[]> {
		const qs = new URLSearchParams({ q, limit: String(limit) });
		return api.get<DiscoveryCandidate[]>(`/marketplace/discover?${qs}`);
	},

	latestTag(image: string): Promise<{ image: string; latest_tag: string | null }> {
		const qs = new URLSearchParams({ image });
		return api.get(`/marketplace/discover/tags?${qs}`);
	},

	syncSource(slug: string): Promise<{ added: string[]; updated: string[]; removed: string[] }> {
		return api.post(`/marketplace/sources/${encodeURIComponent(slug)}/sync`, {});
	},

	getHealth(slug: string): Promise<{
		health_status: string;
		health_message: string | null;
		last_health_check_at: string | null;
	}> {
		return api.get(`/marketplace/packs/${encodeURIComponent(slug)}/health`);
	},

	probeHealth(slug: string): Promise<Pack> {
		return api.post(`/marketplace/packs/${encodeURIComponent(slug)}/health`, {});
	},

	probeAll(): Promise<{ probed: number; healthy: number; degraded: number; unhealthy: number }> {
		return api.post(`/marketplace/health/probe-all`, {});
	},

	fleetSummary(): Promise<FleetSummary> {
		return api.get(`/marketplace/health`);
	},

	fleetMetrics(window_hours = 24): Promise<FleetMetric[]> {
		const qs = new URLSearchParams({ window_hours: String(window_hours) });
		return api.get<FleetMetric[]>(`/marketplace/metrics?${qs}`);
	},

	listRuns(slug: string, limit = 50): Promise<PackRun[]> {
		const qs = new URLSearchParams({ limit: String(limit) });
		return api.get<PackRun[]>(
			`/marketplace/packs/${encodeURIComponent(slug)}/runs?${qs}`
		);
	},

	listEvents(slug: string, limit = 100): Promise<PackEvent[]> {
		const qs = new URLSearchParams({ limit: String(limit) });
		return api.get<PackEvent[]>(
			`/marketplace/packs/${encodeURIComponent(slug)}/events?${qs}`
		);
	},

	listKinds(): Promise<Array<{ value: string; label: string }>> {
		return api.get(`/marketplace/kinds`);
	}
};
