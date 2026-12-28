import { api } from './client';
import type {
	AiCallPage,
	AiCatalog,
	AiConnection,
	AiConnectionCreate,
	AiConnectionUpdate,
	AiModelList,
	AiModelsRequest,
	AiOnboarding,
	AiOnboardingRead,
	AiSettingsUpdate,
	AiStatus,
	AiTestRequest,
	AiTestResult
} from '$lib/types/ai';

export interface LocalModel {
	id: string;
	size_bytes: number | null;
	parameter_size: string | null;
	context_length: number | null;
	loaded: boolean | null;
}

export interface LocalEndpoint {
	base_url: string;
	server_hint: string;
	models: LocalModel[];
	latency_ms: number | null;
	error: string | null;
}

export interface LocalDiscoverResult {
	endpoints: LocalEndpoint[];
	candidates_tried: string[];
}

export interface LocalTestResult {
	ok: boolean;
	latency_ms: number;
	reply: string | null;
	error: string | null;
}

export const aiApi = {
	calls(limit: number, before?: string): Promise<AiCallPage> {
		const query = new URLSearchParams({ limit: String(limit) });
		if (before) query.set('before', before);
		return api.get<AiCallPage>(`/ai/calls?${query}`);
	},

	status(): Promise<AiStatus> {
		return api.get<AiStatus>('/ai/status');
	},

	catalog(): Promise<AiCatalog> {
		return api.get<AiCatalog>('/ai/catalog');
	},

	update(body: AiSettingsUpdate): Promise<AiStatus> {
		return api.patch<AiStatus>('/ai/settings', body);
	},

	connections(): Promise<AiConnection[]> {
		return api.get<AiConnection[]>('/ai/connections');
	},

	createConnection(body: AiConnectionCreate): Promise<AiConnection> {
		return api.post<AiConnection>('/ai/connections', body);
	},

	updateConnection(id: string, body: AiConnectionUpdate): Promise<AiConnection> {
		return api.patch<AiConnection>(`/ai/connections/${encodeURIComponent(id)}`, body);
	},

	deleteConnection(id: string): Promise<void> {
		return api.delete<void>(`/ai/connections/${encodeURIComponent(id)}`);
	},

	useConnection(id: string): Promise<AiConnection> {
		return api.post<AiConnection>(`/ai/connections/${encodeURIComponent(id)}/use`);
	},

	testConnection(id: string): Promise<AiTestResult> {
		return api.post<AiTestResult>(`/ai/connections/${encodeURIComponent(id)}/test`);
	},

	models(body: AiModelsRequest): Promise<AiModelList> {
		return api.post<AiModelList>('/ai/models', body);
	},

	test(body: AiTestRequest): Promise<AiTestResult> {
		return api.post<AiTestResult>('/ai/test', body);
	},

	clearCache(): Promise<{ removed: number }> {
		return api.delete<{ removed: number }>('/ai/cache');
	},

	onboarding(): Promise<AiOnboardingRead> {
		return api.get<AiOnboardingRead>('/onboarding/ai');
	},

	saveOnboarding(body: AiOnboarding): Promise<AiOnboardingRead> {
		return api.put<AiOnboardingRead>('/onboarding/ai', body);
	},

	discoverLocal(): Promise<LocalDiscoverResult> {
		return api.get<LocalDiscoverResult>('/ai/local/discover');
	},

	probeLocal(base_url: string, api_key?: string | null): Promise<LocalEndpoint> {
		return api.post<LocalEndpoint>('/ai/local/probe', {
			base_url,
			...(api_key ? { api_key } : {})
		});
	},

	testLocalModel(
		base_url: string,
		model: string,
		api_key?: string | null
	): Promise<LocalTestResult> {
		return api.post<LocalTestResult>('/ai/local/test-model', {
			base_url,
			model,
			...(api_key ? { api_key } : {})
		});
	}
};
