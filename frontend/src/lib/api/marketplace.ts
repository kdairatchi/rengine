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
}

export interface PackDetail extends Pack {
	install_recipe: string | null;
	install_timeout_sec: number;
	last_install_log: string | null;
	metadata: Record<string, unknown>;
}

export const marketplaceApi = {
	listPacks(filters?: { kind?: string; state?: string }): Promise<Pack[]> {
		const qs = new URLSearchParams();
		if (filters?.kind) qs.set('kind', filters.kind);
		if (filters?.state) qs.set('state', filters.state);
		const suffix = qs.toString() ? `?${qs.toString()}` : '';
		return api.get<Pack[]>(`/marketplace/packs${suffix}`);
	},

	getPack(slug: string): Promise<PackDetail> {
		return api.get<PackDetail>(`/marketplace/packs/${encodeURIComponent(slug)}`);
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
	}
};
