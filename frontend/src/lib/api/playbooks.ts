import { api } from './client';

export interface PlaybookStep {
	kind: 'marketplace_install' | 'strix_source' | 'android_scan' | 'doctor';
	config: Record<string, unknown>;
}

export interface Playbook {
	id: string;
	project_id: string;
	slug: string;
	name: string;
	description: string;
	target_id: string | null;
	steps: Array<PlaybookStep & { idx: number; config: Record<string, unknown> }>;
	on_step_fail: 'continue' | 'abort';
	created_at: string;
	updated_at: string;
}

export interface PlaybookStepResult {
	idx: number;
	kind: string;
	config: Record<string, unknown>;
	state: 'queued' | 'running' | 'succeeded' | 'failed' | 'timeout' | 'skipped';
	ref_id: string | null;
	output: string | null;
	started_at: string | null;
	finished_at: string | null;
}

export interface PlaybookRun {
	id: string;
	playbook_id: string;
	project_id: string;
	target_id: string | null;
	state: 'queued' | 'running' | 'succeeded' | 'failed' | 'aborted';
	step_results: PlaybookStepResult[];
	last_error: string | null;
	started_at: string | null;
	finished_at: string | null;
	created_at: string;
	updated_at: string;
}

export interface PlaybookCreateInput {
	name: string;
	description?: string;
	slug?: string;
	target_id?: string | null;
	steps: PlaybookStep[];
	on_step_fail?: 'continue' | 'abort';
}

export const playbooksApi = {
	list(projectId: string): Promise<Playbook[]> {
		return api.get<Playbook[]>(`/playbooks?project_id=${encodeURIComponent(projectId)}`);
	},
	get(projectId: string, slug: string): Promise<Playbook> {
		return api.get<Playbook>(
			`/playbooks/${encodeURIComponent(slug)}?project_id=${encodeURIComponent(projectId)}`
		);
	},
	create(projectId: string, data: PlaybookCreateInput): Promise<Playbook> {
		return api.post<Playbook>(
			`/playbooks?project_id=${encodeURIComponent(projectId)}`,
			data
		);
	},
	update(
		projectId: string,
		slug: string,
		data: Partial<PlaybookCreateInput>
	): Promise<Playbook> {
		return api.patch<Playbook>(
			`/playbooks/${encodeURIComponent(slug)}?project_id=${encodeURIComponent(projectId)}`,
			data
		);
	},
	remove(projectId: string, slug: string): Promise<void> {
		return api.delete<void>(
			`/playbooks/${encodeURIComponent(slug)}?project_id=${encodeURIComponent(projectId)}`
		);
	},
	run(
		projectId: string,
		slug: string,
		body: { target_id?: string | null; context?: Record<string, unknown> } = {}
	): Promise<PlaybookRun> {
		return api.post<PlaybookRun>(
			`/playbooks/${encodeURIComponent(slug)}/run?project_id=${encodeURIComponent(projectId)}`,
			body
		);
	},
	listRuns(projectId: string, slug: string): Promise<PlaybookRun[]> {
		return api.get<PlaybookRun[]>(
			`/playbooks/${encodeURIComponent(slug)}/runs?project_id=${encodeURIComponent(projectId)}`
		);
	},
	getRun(runId: string): Promise<PlaybookRun> {
		return api.get<PlaybookRun>(`/playbook-runs/${encodeURIComponent(runId)}`);
	}
};
