# Fork Map — rengine-fork

Stock extension points in yogeshojha/rengine's `kda/main` branch,
mapped as of **2026-12-28**. The companion machine-readable form is
`.fork-map.json` next to this file; the parent workspace's
`hooks/fork_sidecar_guard.py` reads it to block new sidecar files
under guarded paths.

## Rule

If you want to add a capability, find the stock extension point below
and extend it. One enum value, one tuple entry, one subclass in an
auto-discovered directory. No new base classes. No parallel
registries. If stock doesn't have an extension point you need, land
one small isolated ticket that adds it, THEN build against it.

## How dispatch runs

```
          scan start
             │
             ▼
   ┌──────────────────────┐
   │ stages/base.py       │   each Stage subclass runs in a declared
   │ Stage(ABC).run()     │   dependency order (declared via depends_on)
   └──────────────────────┘
             │
   ┌─────────┼──────────────────────────────────────────┐
   │         │                                          │
   ▼         ▼                                          ▼
 recon    depth stages                           analysis stages
 (asset_seed, host_discovery, subdomain,  (vulnerability_scan, dast_scan,
  http_probe, url_discovery, port_scan,    secret_mining, ip_enrichment,
  service_fingerprint, ...)                artifact_analysis, ...)
```

For the **vulnerability_scan** and **dast_scan** stages the inner
pattern is Scanner subclasses auto-discovered from
`stages/<stage>/scanners/`. For every other stage the pattern is
imperative — the stage's `run()` method calls `tools/<name>/client.py`
wrappers directly and routes their output through an inventory writer.

## Extension points

### Vulnerability scanners (produce `Vulnerability` rows)

| Where | What |
|---|---|
| Base class | `stages/vulnerability_scan/scanners/base.py::VulnScanner` |
| Enum | `shared/definitions/vulnerabilities.py::Scanner` (add your value here) |
| Labels | `shared/definitions/vulnerabilities.py::SCANNER_LABELS` (add label) |
| CENSUS tuple | `CENSUS_SCANNERS` (what runs on the vulnerability_scan stage) |
| DAST tuple | `DAST_SCANNERS` (what runs on the dast_scan stage) |
| Artifact tuple | `ARTIFACT_SCANNERS` (planned for package scanners — 47-01d) |
| Auto-discovery | `shared/plugins.classes_in_modules` scans the scanners/ dir |
| Finding writer | `shared/services/vuln_inventory` — the only place `Vulnerability` rows are written |
| New files go in | `stages/<stage>/scanners/<name>.py` |
| Example | `stages/dast_scan/scanners/dalfox.py` |

### URL providers (produce `Endpoint` rows during url_discovery)

| Where | What |
|---|---|
| Registry | `stages/url_discovery/providers/__init__.py::URL_PROVIDERS` |
| New files go in | `stages/url_discovery/providers/<name>.py` |
| Called from | `stages/url_discovery/stage.py` fans out in parallel |

### Secret mining sources (produce `SecretSignal` via mine_scan)

| Where | What |
|---|---|
| Base | `shared/services/secret_mining/corpora.py::Corpus` |
| Registry | `shared/services/secret_mining/corpora.py::CORPORA` |
| New sources go in | same file — append a Corpus entry, don't fork a new file |
| Source keys | `shared/definitions/secrets.STAGE_SOURCES` tuple drives which run |

### Artifact providers (produce `ArtifactFinding` via artifact_analysis)

| Where | What |
|---|---|
| Base class | `shared/services/artifact_ingest/base.py::ArtifactProvider` |
| Registry | `stages/artifact_analysis/providers/__init__.py::ARTIFACT_PROVIDERS` |
| New files go in | `stages/artifact_analysis/providers/<name>.py` |
| Note | this is a parallel surface to VulnScanner — package scanners that should write `Vulnerability` rows (not ArtifactFindings) go through VulnScanner instead. See 47-01d for unification. |

### API keys

| Where | What |
|---|---|
| Service | `shared/services/api_key/sync_api_key.py::SyncAPIKeyService` |
| Async | `shared/services/api_key/async_api_key.py::APIKeyService` |
| Enum | `shared/enums/api_key.py::APIProvider` |
| Read via | `SyncAPIKeyService(session).get_key_for_provider(APIProvider.X)` |
| Never | fall back to env vars, invent a new service, or hold keys in config |

### Wordlists + gf patterns + nuclei tags (operator-managed collections)

| Where | What |
|---|---|
| Model | `shared/models/wordlist.py::Wordlist` |
| Service | `shared/services/wordlists.py` (read_words, upload, list) |
| Admin UI | existing Settings → Wordlists screen |
| For gf patterns | extend Wordlist with `kind` column (`word_list` / `gf_pattern` / `nuclei_tag`) — 48-gf. Reuses stock upload/list/delete. No new admin surface. |

### Custom nuclei templates

| Where | What |
|---|---|
| Model | `shared/models/vuln_template.py::VulnTemplate` with `origin='custom'` |
| Service | `shared/services/vuln_templates.py` |
| Selection on scan | `VulnerabilityScanConfig.custom_templates: list[str]` |

### Content discovery + IP enrichment (imperative stages)

These stages don't have a scanner ABC. They import tool clients
directly and call them from `run()`.

| Pattern | Reference |
|---|---|
| Tool client | `tools/ffuf/client.py::FfufClient` |
| Call site | `stages/content_discovery/stage.py` |
| Add a new tool | `tools/<name>/client.py` + call from the stage's run() |

### Package registry ingest (preview-first)

| Where | What |
|---|---|
| Services | `shared/services/package_registry/` (PURL, resolve, allowlist, metadata, scratch, preview, http_fetch) |
| Routes | `api/app/api/v1/artifacts.py::POST /artifacts/preview` and `/artifacts/commit` |
| Content-addressed blob writer | `api/app/services/artifact.py::ArtifactService.ingest_local_path` |
| Add a new coord type | extend `purl.py` + `resolve.py` + `allowlist.py` + add `ArtifactKind` enum value |

## Known sidecars (to remove)

_None open._ The historical offender was
`shared/definitions/artifacts.py::SCANNERS_BY_KIND`, a parallel to
`Scanner` enum + `CENSUS_SCANNERS` with zero prod readers. Removed in
47-01d (commit `d1dd384`).

## Overriding the guard

The hook blocks every new file under a guarded path. If the file is
genuinely a novel concept (not a parallel registry for an existing
stock surface), the agent appends `[sidecar-ok: <one-line reason>]`
anywhere in the file's content and the hook passes. Use sparingly —
every use of the escape hatch lands in the commit as an audit trail.
