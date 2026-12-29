<script lang="ts">
	import { Feature } from '$lib/config/features';
	import { may } from '$lib/utilities/features';
	import CircleCheck from '@lucide/svelte/icons/circle-check';
	import CircleX from '@lucide/svelte/icons/circle-x';
	import FileUp from '@lucide/svelte/icons/file-up';
	import Link2Icon from '@lucide/svelte/icons/link-2';
	import { Button } from '$lib/components/ui/button';
	import { Spinner } from '$lib/components/ui/spinner';
	import { Input } from '$lib/components/ui/input';
	import { Textarea } from '$lib/components/ui/textarea';
	import { Label } from '$lib/components/ui/label';
	import { Badge } from '$lib/components/ui/badge';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Tabs from '$lib/components/ui/tabs';
	import * as RadioGroup from '$lib/components/ui/radio-group';
	import * as Select from '$lib/components/ui/select';
	import Globe from '@lucide/svelte/icons/globe';
	import UnsavedChangesDialog from '$lib/components/unsaved-changes-dialog.svelte';
	import { DiscardGuard } from '$lib/utilities/discard-guard.svelte';
	import LoadingButton from '$lib/components/loading-button.svelte';
	import { Separator } from '$lib/components/ui/separator';
	import { ScrollArea } from '$lib/components/ui/scroll-area';
	import MultiSelectCombobox from '$lib/components/multi-select-combobox.svelte';
	import TagMultiSelect from '$lib/components/tag-multi-select.svelte';
	import QuickScanFields from '$lib/components/scans/quick-scan-fields.svelte';
	import { targetsStore } from '$lib/stores/targets.svelte';
	import { toolbox } from '$lib/stores/toolbox.svelte';
	import { ORG_DOMAINS_ICON as OrgIcon, ORG_DOMAINS_TOOL } from '$lib/config/toolbox';
	import { projectsStore } from '$lib/stores/projects.svelte';
	import { scansStore } from '$lib/stores/scans.svelte';
	import { targetsApi } from '$lib/api/targets';
	import { artifactsApi, type RegistryPreview } from '$lib/api/artifacts';
	import { TargetType, formatTargetType } from '$lib/types/target';
	import { getTargetTypeIcon } from '$lib/config/icons';
	import { ROUTES } from '$lib/config/routes';
	import { SELECT_NONE } from '$lib/constants';
	import { engineCatalogStore } from '$lib/stores/engine-catalog.svelte';
	import {
		quickScanPlan,
		rememberQuickScanChoice,
		type QuickScanSelection
	} from '$lib/utilities/quick-scan';
	import { goto } from '$app/navigation';
	import { toast } from 'svelte-sonner';
	import { untrack } from 'svelte';

	interface Props {
		open: boolean;
		initialValue?: string;
	}

	let { open = $bindable(), initialValue = '' }: Props = $props();

	let targetInput = $state<HTMLInputElement | null>(null);
	let targetValue = $state('');
	let displayName = $state('');
	let isValidating = $state(false);
	let validationResult = $state<{
		valid: boolean;
		target_type: TargetType | null;
		error: string | null;
		existing?: { id: string; value: string } | null;
	} | null>(null);
	let isSubmitting = $state(false);

	let seedText = $state('');
	let selectedOrganizations = $state<Array<{ id: string; label: string }>>([]);
	let selectedTags = $state<Array<{ id: string; label: string; color: string }>>([]);

	let scanAfterAdd = $state(false);
	let selection = $state<QuickScanSelection | null>(null);
	let contextId = $state(SELECT_NONE);
	let scanArmed = $state(false);
	let scanPending = $state(false);

	let validateTimeout: ReturnType<typeof setTimeout>;
	let validateSeq = 0;

	let seedLines = $derived(
		seedText
			.split(/[\s,]+/)
			.map((line) => line.trim())
			.filter(Boolean)
	);

	let TypeIcon = $derived(
		validationResult?.target_type ? getTargetTypeIcon(validationResult.target_type, true) : null
	);

	function validateValue(value: string) {
		clearTimeout(validateTimeout);
		const seq = ++validateSeq;

		if (!value.trim()) {
			validationResult = null;
			isValidating = false;
			return;
		}

		isValidating = true;
		validateTimeout = setTimeout(async () => {
			try {
				const projectSlug = projectsStore.activeProject?.slug;
				const [result] = await targetsApi.validateBatch([value], projectSlug);
				if (seq !== validateSeq) return;
				validationResult = result.target_id
					? {
							valid: false,
							target_type: result.target_type,
							error: 'Already a target in this project.',
							existing: { id: result.target_id, value: result.target_value || value.trim() }
						}
					: result;
			} catch {
				if (seq === validateSeq)
					validationResult = { valid: false, target_type: null, error: 'Target not validated' };
			} finally {
				if (seq === validateSeq) isValidating = false;
			}
		}, 400);
	}

	function handleTargetInput(e: Event) {
		const value = (e.target as HTMLInputElement).value;
		targetValue = value;
		validateValue(value);
	}

	function handleSelectOrganization(item: { id: string; label: string }) {
		selectedOrganizations = [...selectedOrganizations, item];
	}

	function handleRemoveOrganization(item: { id: string; label: string }) {
		selectedOrganizations = selectedOrganizations.filter((o) => o.id !== item.id);
	}

	async function handleCreateOrganization(name: string) {
		const projectSlug = projectsStore.activeProject?.slug;
		if (!projectSlug) return;

		const newOrg = await targetsStore.createOrganization(projectSlug, name);
		if (!newOrg) {
			toast.error('Organization not created');
			return;
		}
		selectedOrganizations = [...selectedOrganizations, { id: newOrg.id, label: newOrg.name }];
		toast.success(`Organization "${name}" created`);
	}

	function handleSelectTag(item: { id: string; label: string; color: string }) {
		selectedTags = [...selectedTags, item];
	}

	function handleRemoveTag(item: { id: string; label: string; color: string }) {
		selectedTags = selectedTags.filter((t) => t.id !== item.id);
	}

	async function handleCreateTag(name: string, color: string) {
		const projectSlug = projectsStore.activeProject?.slug;
		if (!projectSlug) return;

		const newTag = await targetsStore.createTag(projectSlug, name, color);
		if (!newTag) {
			toast.error('Tag not created');
			return;
		}
		selectedTags = [...selectedTags, { id: newTag.id, label: newTag.name, color: newTag.color }];
		toast.success(`Tag "${name}" created`);
	}

	async function handleSubmit(e?: Event) {
		e?.preventDefault();

		const project = projectsStore.activeProject;
		if (!project || !canSubmit) return;

		const wantsScan = scanArmed;
		const plan = selection;
		const context = contextId;

		isSubmitting = true;

		try {
			const result = await targetsStore.createTarget({
				target_value: targetValue.trim(),
				display_name: displayName.trim() || undefined,
				project_slug: project.slug,
				organization_names: selectedOrganizations.map((o) => o.label),
				tag_names: selectedTags.map((t) => t.label)
			});

			if (!result) {
				toast.error(targetsStore.error || 'Target not added');
				validateValue(targetValue);
				return;
			}

			if (seedLines.length > 0) {
				try {
					const stored = await targetsApi.writeSeeds(result.id, seedLines);
					if (stored.rejected.length > 0) {
						toast.warning(
							`${stored.rejected.length} of ${seedLines.length} seed assets not stored. ` +
								stored.rejected[0].reason
						);
					}
				} catch {
					toast.error('Target added. Seed assets not stored');
				}
			}

			if (!wantsScan) {
				toast.success('Target added');
				resetForm();
				open = false;
				return;
			}

			const presets = engineCatalogStore.presets;
			const scans = plan
				? await scansStore.launchScans(project.id, {
						...quickScanPlan(plan, presets),
						context_id: context === SELECT_NONE ? null : context,
						target_ids: [result.id]
					})
				: null;

			resetForm();
			open = false;

			if (scans && scans.length > 0) {
				if (plan) rememberQuickScanChoice(plan, context === SELECT_NONE ? null : context, presets);
				toast.success('Target added. Scan queued');
				goto(ROUTES.scan(scans[0].id));
			} else {
				toast.error(
					scansStore.error
						? `Target added. Scan not queued. ${scansStore.error}`
						: 'Target added. Scan not queued'
				);
			}
		} catch {
			toast.error('Target not added');
		} finally {
			isSubmitting = false;
		}
	}

	function findByOrganization() {
		const value = targetValue.trim();
		resetForm();
		open = false;
		toolbox.open({ value, tool: ORG_DOMAINS_TOOL, run: value.length > 0 });
	}

	function resetForm() {
		clearTimeout(validateTimeout);
		validateSeq++;
		targetValue = '';
		displayName = '';
		seedText = '';
		isValidating = false;
		validationResult = null;
		selectedOrganizations = [];
		selectedTags = [];
	}

	let isDirty = $derived(
		targetValue.trim().length > 0 ||
			displayName.trim().length > 0 ||
			seedText.trim().length > 0 ||
			selectedOrganizations.length > 0 ||
			selectedTags.length > 0
	);

	const guard = new DiscardGuard(
		() => isDirty,
		() => {
			resetForm();
			open = false;
		}
	);

	$effect(() => {
		const projectSlug = projectsStore.activeProject?.slug;
		if (open && projectSlug)
			untrack(() => {
				void targetsStore.fetchOrganizations(projectSlug);
				void targetsStore.fetchTags(projectSlug);
			});
	});

	let prefilled = false;
	$effect(() => {
		if (open) {
			if (initialValue && !prefilled) {
				prefilled = true;
				targetValue = initialValue;
				validateValue(initialValue);
			}
		} else {
			prefilled = false;
		}
	});

	let canSubmit = $derived(
		!!validationResult?.valid && !isSubmitting && !isValidating && !scanPending
	);

	// ---- Artifact tab (ticket 34 + 47-02b registry) ----
	type ArtifactMode = 'upload' | 'url' | 'registry';
	let activeTab = $state<'target' | 'artifact'>('target');
	let artifactMode = $state<ArtifactMode>('upload');
	let artifactFile = $state<File | null>(null);
	let artifactUrl = $state('');
	let artifactCoord = $state('');
	let artifactPreview = $state<RegistryPreview | null>(null);
	let artifactPreviewPending = $state(false);
	let artifactTargetId = $state<string>('');
	let artifactUploading = $state(false);
	let dragActive = $state(false);
	const MAX_UPLOAD_BYTES = 500 * 1024 * 1024;

	// Sentinel for the "new standalone target" option in the Attach-to
	// picker. Non-UUID value so the submit handler can branch on it.
	const STANDALONE_TARGET = '__standalone__';

	let artifactTargetOptions = $derived([
		{ value: STANDALONE_TARGET, label: 'Create as new target (binary / APK)' },
		...(targetsStore.targets ?? []).map((t) => ({
			value: t.id,
			label: t.display_name || t.target_value
		}))
	]);

	let artifactTargetLabel = $derived(
		artifactTargetOptions.find((o) => o.value === artifactTargetId)?.label ?? 'Select target'
	);

	let artifactError = $state<string | null>(null);

	let artifactCanSubmit = $derived(
		!artifactUploading &&
			!!artifactTargetId &&
			(artifactMode === 'upload'
				? !!artifactFile && artifactFile.size <= MAX_UPLOAD_BYTES
				: artifactMode === 'url'
					? artifactUrl.trim().length > 0
					: // registry: commit needs a resolved preview + target
						!!artifactPreview && !!artifactPreview.scratch_token)
	);

	let artifactPreviewCanRun = $derived(
		!artifactPreviewPending &&
			!artifactUploading &&
			artifactCoord.trim().length > 0
	);

	function humanBytes(n: number): string {
		if (n < 1024) return `${n} B`;
		if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
		if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
		return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
	}

	function handleFileDrop(e: DragEvent) {
		e.preventDefault();
		dragActive = false;
		const f = e.dataTransfer?.files?.[0];
		if (f) selectArtifactFile(f);
	}

	function selectArtifactFile(f: File) {
		artifactError = null;
		if (f.size > MAX_UPLOAD_BYTES) {
			artifactError = `File is larger than 500 MB (${humanBytes(f.size)}).`;
			artifactFile = null;
			return;
		}
		artifactFile = f;
	}

	function handleFilePick(e: Event) {
		const f = (e.target as HTMLInputElement).files?.[0];
		if (f) selectArtifactFile(f);
	}

	async function handleArtifactSubmit(e?: Event) {
		e?.preventDefault();
		if (!artifactCanSubmit) return;
		artifactUploading = true;
		artifactError = null;
		try {
			let result;
			const standalone = artifactTargetId === STANDALONE_TARGET;
			const projectSlug = projectsStore.activeProject?.slug;
			if (standalone && !projectSlug) {
				throw new Error('Select a project before uploading a standalone artifact');
			}
			if (artifactMode === 'upload' && artifactFile) {
				result = standalone
					? await artifactsApi.ingestUploadAsTarget(projectSlug!, artifactFile)
					: await artifactsApi.ingestUpload(artifactTargetId, artifactFile);
			} else if (artifactMode === 'url') {
				// URL + standalone not yet routed; fall back to attach-to-existing.
				// Standalone URL ingest is scoped in the ticket.
				if (standalone) {
					throw new Error(
						'URL + standalone ingest not wired yet — upload a file or attach to an existing target.'
					);
				}
				result = await artifactsApi.ingestUrl(artifactTargetId, artifactUrl.trim());
			} else {
				if (standalone) {
					throw new Error(
						'Registry + standalone ingest not wired yet — attach to an existing target.'
					);
				}
				result = await artifactsApi.commitRegistry(
					artifactPreview!.scratch_token,
					artifactTargetId
				);
			}
			toast.success(`Binary ingested · sha256 ${result.sha256.slice(0, 10)}…`);
			resetArtifactForm();
			open = false;
			// Jump to the target page — either the one just created or the
			// one we attached to.
			const navigateTo = result.target_id ?? artifactTargetId;
			goto(ROUTES.target(navigateTo));
		} catch (err) {
			const msg = err instanceof Error ? err.message : 'Upload failed';
			artifactError = msg;
			toast.error(msg);
		} finally {
			artifactUploading = false;
		}
	}

	async function handleRegistryPreview() {
		if (!artifactPreviewCanRun) return;
		artifactPreviewPending = true;
		artifactError = null;
		artifactPreview = null;
		try {
			artifactPreview = await artifactsApi.previewRegistry(artifactCoord.trim());
		} catch (err) {
			const msg = err instanceof Error ? err.message : 'Preview failed';
			artifactError = msg;
			toast.error(msg);
		} finally {
			artifactPreviewPending = false;
		}
	}

	function resetArtifactForm() {
		artifactFile = null;
		artifactUrl = '';
		artifactCoord = '';
		artifactPreview = null;
		artifactError = null;
		artifactMode = 'upload';
	}

	$effect(() => {
		// On open, fetch the project's targets so the operator can attach
		// an artifact to an existing DOMAIN/IP/URL target.
		const projectSlug = projectsStore.activeProject?.slug;
		if (open && projectSlug && activeTab === 'artifact') {
			untrack(() => {
				void targetsStore.fetchAll(projectSlug, 1, false);
			});
		}
	});
</script>

<Dialog.Root bind:open={() => open, (next) => (next ? (open = true) : guard.close())}>
	<Dialog.Content
		size="md"
		onOpenAutoFocus={(e) => {
			e.preventDefault();
			targetInput?.focus();
		}}
		class="grid h-[min(90vh,52rem)] grid-cols-[minmax(0,1fr)] grid-rows-[auto_minmax(0,1fr)] gap-0 overflow-hidden p-0"
	>
		<Dialog.Header class="border-b px-6 py-4">
			<Dialog.Title>Add target</Dialog.Title>
			<Dialog.Description>
				{activeTab === 'artifact'
					? 'Upload or fetch an executable or Android APK.'
					: 'Domain, IP address, CIDR range, URL or ASN.'}
			</Dialog.Description>
		</Dialog.Header>

		<Tabs.Root value={activeTab} onValueChange={(v) => (activeTab = v as 'target' | 'artifact')}>
			<div class="border-b px-6 pt-3">
				<Tabs.List class="w-full">
					<Tabs.Trigger value="target" class="flex-1 gap-2">
						<Globe class="size-4" aria-hidden="true" />
						Target
					</Tabs.Trigger>
					<Tabs.Trigger value="artifact" class="flex-1 gap-2">
						<FileUp class="size-4" aria-hidden="true" />
						Artifact
					</Tabs.Trigger>
				</Tabs.List>
			</div>

			<Tabs.Content value="target" class="mt-0">
		<form
			onsubmit={handleSubmit}
			class="grid min-h-0 grid-cols-[minmax(0,1fr)] grid-rows-[minmax(0,1fr)]"
		>
			<ScrollArea class="min-h-0">
				<div class="space-y-4 px-6 py-5">
					<div class="space-y-3">
						<Label for="target-value">
							<span
								>Target value<span class="ms-0.5 text-destructive" aria-hidden="true">*</span></span
							>
						</Label>
						<div class="relative">
							<Input
								id="target-value"
								type="text"
								aria-required="true"
								aria-invalid={validationResult && !validationResult.valid ? true : undefined}
								aria-describedby={validationResult?.error ? 'target-value-error' : undefined}
								bind:ref={targetInput}
								placeholder="example.com, 192.168.1.0/24, AS12345"
								value={targetValue}
								oninput={handleTargetInput}
								class="pr-10"
							/>
							<div class="absolute right-3 top-1/2 -translate-y-1/2">
								{#if isValidating}
									<Spinner class="h-4 w-4 text-muted-foreground" />
								{:else if validationResult?.valid}
									<CircleCheck class="h-4 w-4 text-success" />
								{:else if validationResult && !validationResult.valid}
									<CircleX class="h-4 w-4 text-destructive" />
								{/if}
							</div>
						</div>

						{#if validationResult}
							<div class="flex items-center gap-2 text-sm">
								{#if validationResult.valid && validationResult.target_type}
									<Badge variant="outline" class="gap-1.5 font-normal">
										{#if TypeIcon}
											<TypeIcon class="h-3 w-3" />
										{/if}
										{formatTargetType(validationResult.target_type)}
									</Badge>
								{:else if validationResult.error}
									<span id="target-value-error" role="alert" class="text-destructive">
										{validationResult.error}
										{#if validationResult.existing}
											<a
												href={ROUTES.target(validationResult.existing.id)}
												class="font-medium underline underline-offset-2 hover:text-destructive/80"
												onclick={() => {
													resetForm();
													open = false;
												}}>Open {validationResult.existing.value}</a
											>
										{/if}
									</span>
								{/if}
							</div>
						{/if}
					</div>

					<div class="space-y-3">
						<Label for="display-name">Display name</Label>
						<Input id="display-name" type="text" placeholder="Optional" bind:value={displayName} />
					</div>

					<div class="space-y-3">
						<Label for="target-seeds">Seed assets</Label>
						<Textarea
							id="target-seeds"
							rows={4}
							placeholder="www.example.com"
							bind:value={seedText}
							class="font-mono text-xs"
						/>
						<p class="text-2xs text-muted-foreground">
							One host name, address or URL per line. Every scan of this target starts from them.
						</p>
					</div>

					<div class="space-y-3">
						<Label>Organizations</Label>
						<MultiSelectCombobox
							items={targetsStore.organizationItems}
							selected={selectedOrganizations}
							onSelect={handleSelectOrganization}
							onRemove={handleRemoveOrganization}
							onCreate={handleCreateOrganization}
							placeholder="Search or create organizations"
							emptyText="No organizations"
						/>
					</div>

					<div class="space-y-3">
						<Label>Tags</Label>
						<TagMultiSelect
							items={targetsStore.tagItems}
							selected={selectedTags}
							onSelect={handleSelectTag}
							onRemove={handleRemoveTag}
							onCreate={handleCreateTag}
							placeholder="Search or create tags"
						/>
					</div>
				</div>
			</ScrollArea>

			{#if may(Feature.SCANS)}
				<Separator />

				<QuickScanFields
					id="add-target-scan"
					title="Scan after adding"
					fallbackNote="The target is added without a scan."
					bind:enabled={scanAfterAdd}
					bind:selection
					bind:contextId
					bind:armed={scanArmed}
					bind:pending={scanPending}
					disabled={isSubmitting}
				/>
			{/if}

			<div class="flex flex-wrap items-center justify-end gap-2 border-t bg-card px-6 py-4">
				{#if may(Feature.TOOLBOX)}
					<Button
						type="button"
						variant="ghost"
						class="mr-auto text-muted-foreground"
						onclick={findByOrganization}
						disabled={isSubmitting}
					>
						<OrgIcon class="size-4" />
						Domains by organization
					</Button>
				{/if}
				<Button
					type="button"
					variant="outline"
					onclick={() => guard.close()}
					disabled={isSubmitting}
				>
					Cancel
				</Button>
				<LoadingButton
					type="submit"
					loading={isSubmitting}
					loadingLabel={scanArmed ? 'Queuing' : 'Adding'}
					disabled={!canSubmit}
				>
					{scanArmed ? 'Add & scan' : 'Add target'}
				</LoadingButton>
			</div>
		</form>
			</Tabs.Content>

			<Tabs.Content value="artifact" class="mt-0">
				<form
					onsubmit={handleArtifactSubmit}
					class="grid min-h-0 grid-cols-[minmax(0,1fr)] grid-rows-[minmax(0,1fr)_auto]"
				>
					<ScrollArea class="min-h-0">
						<div class="space-y-5 px-6 py-5">
							<div class="space-y-3">
								<Label>Attach to target</Label>
								<Select.Root
									type="single"
									value={artifactTargetId}
									onValueChange={(v) => (artifactTargetId = v)}
								>
									<Select.Trigger>{artifactTargetLabel}</Select.Trigger>
									<Select.Content>
										{#each artifactTargetOptions as opt (opt.value)}
											<Select.Item value={opt.value}>{opt.label}</Select.Item>
										{/each}
									</Select.Content>
								</Select.Root>
								<p class="text-xs text-muted-foreground">
									Pick an existing target, or create this binary / APK as its own target peer.
								</p>
							</div>

							<div class="space-y-3">
								<Label>Source</Label>
								<RadioGroup.Root
									value={artifactMode}
									onValueChange={(v) => (artifactMode = v as ArtifactMode)}
									class="grid grid-cols-3 gap-2"
								>
									<Label
										class="flex cursor-pointer items-center gap-2 rounded-md border bg-card p-3 hover:bg-accent/40"
									>
										<RadioGroup.Item value="upload" />
										<FileUp class="size-4" aria-hidden="true" />
										<span class="text-sm">Upload file</span>
									</Label>
									<Label
										class="flex cursor-pointer items-center gap-2 rounded-md border bg-card p-3 hover:bg-accent/40"
									>
										<RadioGroup.Item value="url" />
										<Link2Icon class="size-4" aria-hidden="true" />
										<span class="text-sm">Fetch URL</span>
									</Label>
									<Label
										class="flex cursor-pointer items-center gap-2 rounded-md border bg-card p-3 hover:bg-accent/40"
									>
										<RadioGroup.Item value="registry" />
										<Link2Icon class="size-4" aria-hidden="true" />
										<span class="text-sm">Registry</span>
									</Label>
								</RadioGroup.Root>
							</div>

							{#if artifactMode === 'upload'}
								<div class="space-y-3">
									<Label for="artifact-file">File</Label>
									<label
										for="artifact-file"
										class="flex cursor-pointer flex-col items-center justify-center rounded-md border-2 border-dashed px-4 py-8 text-center transition-colors {dragActive
											? 'border-primary bg-accent/40'
											: 'border-muted-foreground/30 hover:border-muted-foreground/60'}"
										ondragenter={(e) => {
											e.preventDefault();
											dragActive = true;
										}}
										ondragover={(e) => e.preventDefault()}
										ondragleave={() => (dragActive = false)}
										ondrop={handleFileDrop}
									>
										<input
											id="artifact-file"
											type="file"
											class="sr-only"
											accept=".apk,.ipa,.exe,.dmg,application/octet-stream"
											onchange={handleFilePick}
										/>
										{#if artifactFile}
											<FileUp class="mb-2 size-6 text-muted-foreground" aria-hidden="true" />
											<span class="text-sm font-medium">{artifactFile.name}</span>
											<span class="mt-1 text-xs text-muted-foreground">
												{humanBytes(artifactFile.size)}
											</span>
										{:else}
											<FileUp class="mb-2 size-6 text-muted-foreground" aria-hidden="true" />
											<span class="text-sm text-muted-foreground">
												Drop a binary or APK, or click to pick one.
											</span>
											<span class="mt-1 text-2xs text-muted-foreground">
												Max 500 MB · ELF, PE, Mach-O, APK
											</span>
										{/if}
									</label>
								</div>
							{:else if artifactMode === 'url'}
								<div class="space-y-3">
									<Label for="artifact-url">URL</Label>
									<Input
										id="artifact-url"
										type="text"
										placeholder="https://example.com/app-release.apk"
										bind:value={artifactUrl}
									/>
									<p class="text-2xs text-muted-foreground">
										Private IPs and metadata endpoints are rejected server-side.
									</p>
								</div>
							{:else}
								<div class="space-y-3">
									<Label for="artifact-coord">Package coord (PURL)</Label>
									<div class="flex gap-2">
										<Input
											id="artifact-coord"
											type="text"
											placeholder="npm:lodash@4.17.21 · pypi:django@4.2.0 · docker:nginx@1.25"
											bind:value={artifactCoord}
											disabled={artifactPreviewPending || artifactUploading}
										/>
										<Button
											type="button"
											variant="outline"
											onclick={handleRegistryPreview}
											disabled={!artifactPreviewCanRun}
										>
											{artifactPreviewPending ? 'Resolving…' : 'Preview'}
										</Button>
									</div>
									<p class="text-2xs text-muted-foreground">
										Resolves against the allowed registries (npm, PyPI, Docker Hub).
										Commit lands the content-addressed blob only after you review the metadata.
									</p>

									{#if artifactPreview}
										<div class="rounded-md border bg-card p-3 text-sm">
											<div class="mb-2 flex items-center justify-between">
												<span class="font-medium">{artifactPreview.coord}</span>
												<span class="text-2xs text-muted-foreground">
													{humanBytes(artifactPreview.size_bytes)}
												</span>
											</div>
											<dl class="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-2xs text-muted-foreground">
												<dt>sha256</dt>
												<dd class="truncate font-mono text-foreground">
													{artifactPreview.sha256}
												</dd>
												<dt>kind</dt>
												<dd class="text-foreground">{artifactPreview.kind}</dd>
												<dt>version</dt>
												<dd class="text-foreground">{artifactPreview.declared_version || '—'}</dd>
												{#if artifactPreview.license}
													<dt>license</dt>
													<dd class="text-foreground">{artifactPreview.license}</dd>
												{/if}
												<dt>resolved</dt>
												<dd class="truncate text-foreground">{artifactPreview.resolved_url}</dd>
												{#if artifactPreview.dependencies.length > 0}
													<dt>deps</dt>
													<dd class="text-foreground">
														{artifactPreview.dependencies.length} declared
													</dd>
												{/if}
											</dl>
										</div>
									{/if}
								</div>
							{/if}

							{#if artifactError}
								<div role="alert" class="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm text-destructive">
									{artifactError}
								</div>
							{/if}
						</div>
					</ScrollArea>

					<div class="flex flex-wrap items-center justify-end gap-2 border-t bg-card px-6 py-4">
						<Button
							type="button"
							variant="outline"
							onclick={() => {
								resetArtifactForm();
								open = false;
							}}
							disabled={artifactUploading}
						>
							Cancel
						</Button>
						<LoadingButton
							type="submit"
							loading={artifactUploading}
							loadingLabel="Uploading"
							disabled={!artifactCanSubmit}
						>
							Ingest
						</LoadingButton>
					</div>
				</form>
			</Tabs.Content>
		</Tabs.Root>
	</Dialog.Content>
</Dialog.Root>

<UnsavedChangesDialog
	open={guard.asking}
	onOpenChange={(next) => (guard.asking = next)}
	onConfirm={guard.discard}
/>
