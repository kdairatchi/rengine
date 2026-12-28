# AI provider packs

How to install the AI-driven scanners in this fork. Each one runs
through the stock `MarketplacePack` lifecycle — add it, install it,
assign a credential, and it joins the scanner fleet.

## Fabric (runner)

Based on the official image the Fabric project ships:
`kayvan/fabric:latest` (Docker Hub) / `ghcr.io/ksylvan/fabric`.

### Install

1. Add the pack. One POST with the inline manifest:

   ```bash
   curl -X POST http://your.rengine/api/v1/marketplace/packs \
     -H "Authorization: Bearer <session>" \
     -H "Content-Type: application/json" \
     --data @fabric-summarize.manifest.json
   ```

   Lands in state `available`.

2. Assign one of your existing AI connections (the ones you added
   under Settings → AI). Copy its UUID and PUT it on the pack:

   ```bash
   curl -X PUT http://your.rengine/api/v1/marketplace/packs/ai.fabric.summarize/credential \
     -H "Content-Type: application/json" \
     --data '{"credential_ref": "<AiConnection.id>"}'
   ```

3. Install — pulls `kayvan/fabric:latest`:

   ```bash
   curl -X POST http://your.rengine/api/v1/marketplace/packs/ai.fabric.summarize/install
   ```

4. Rescan any uploaded blob. Fabric runs `-p summarize` against the
   blob text piped on stdin. Output lands as one finding with
   `category=ai.pattern.summarize`.

### Which pattern to run

Two options.

**Hand-pick one pattern.** Clone one row of the manifest per pattern
you want available, change `slug` and `metadata.fabric_pattern`.
Common ones: `summarize`, `extract_insights`, `analyze_logs`,
`find_hidden_message`, `create_security_report`.

**Sync every pattern automatically.** Install the
`fabric-patterns.manifest.json` TEMPLATE_SOURCE pack instead. It
clones `danielmiessler/fabric`, walks `patterns/*/system.md`, and
auto-registers one AI_PROVIDER child pack per pattern. New
patterns appear as the upstream repo adds them; removed patterns go
OUTDATED on the next sync. Install flow:

```bash
# 1) Register the source pack.
curl -X POST http://your.rengine/api/v1/marketplace/packs \
  -H "Content-Type: application/json" \
  --data @fabric-patterns.manifest.json

# 2) Install it — clones the Fabric repo into the pack's cache dir.
curl -X POST http://your.rengine/api/v1/marketplace/packs/ai.fabric.patterns/install

# 3) Trigger the first sync — upserts one AI_PROVIDER row per pattern.
curl -X POST http://your.rengine/api/v1/marketplace/packs/ai.fabric.patterns/sync

# 4) Assign a credential to the patterns you want to run (or to the
#    source pack and let the sync propagate — not yet wired).
curl -X PUT http://your.rengine/api/v1/marketplace/packs/ai.fabric.patterns.summarize/credential \
  --data '{"credential_ref": "<AiConnection.id>"}'
```

The first 8 added child packs auto-dispatch for install (which is
a `docker pull kayvan/fabric:latest` — idempotent after the first
one, so pulling 8 in a burst is effectively one real pull plus 7
fast no-ops). The remaining patterns land AVAILABLE; install them
manually or in bulk via the UI's "install all" affordance.

### Which AI backend

The pack maps your `AiConnection.provider` to Fabric's vendor name:

| AiConnection.provider | Fabric vendor |
|-----------------------|---------------|
| `openai`              | OpenAI        |
| `anthropic`           | Anthropic     |
| `google`              | Google        |
| `openai_compatible`   | OpenAI (via `OPENAI_API_BASE`) |

LM Studio and Ollama sit behind `openai_compatible` with a `base_url`
pointing at the local server.

## Vulnhuntr (runner)

Based on the official Dockerfile the Vulnhuntr repo ships
(`FROM python:3.10-bookworm` with `ENTRYPOINT ["vulnhuntr"]`).
No published Docker Hub image, so install builds from the git ref.

### Install

```bash
curl -X POST http://your.rengine/api/v1/marketplace/packs \
  -H "Content-Type: application/json" \
  --data @vulnhuntr.manifest.json

curl -X PUT http://your.rengine/api/v1/marketplace/packs/ai.vulnhuntr/credential \
  --data '{"credential_ref": "<AiConnection.id>"}'

# Builds rengine-vulnhuntr:latest from protectai/vulnhuntr@main — ~5 min
curl -X POST http://your.rengine/api/v1/marketplace/packs/ai.vulnhuntr/install
```

### What it does

- Accepts NPM_PACKAGE, PYPI_PACKAGE, and UNKNOWN blobs.
- Extracts the tarball to a tempdir (tarfile `filter="data"` for safety,
  entry count capped at `vulnhuntr_max_files`, default 2000).
- `docker run --rm -i --read-only --memory 2g --cpus 2.0
  -e <PROVIDER_KEY>=... -v <extracted>:/src:ro
  rengine-vulnhuntr:latest -r /src -l <claude|gpt|ollama>`
- Parses the labeled-text `print_readable` output from
  `vulnhuntr.__main__`: one Response block per analysis becomes one
  finding, tagged with the Response's `vulnerability_types` (LFI /
  RCE / SSRF / AFO / SQLI / XSS / IDOR) and `confidence_score`.
- Severity maps from confidence: 8+ → high, 5–7 → medium,
  3–4 → low, 0–2 → info.
- Fingerprint = `sha256(capability|blob|sorted(vuln_types)|analysis[:64])[:16]`
  so re-running on the same blob doesn't dupe.
- Exit 124 (our timeout) still parses whatever finished printing
  before the kill — Vulnhuntr emits records incrementally, so a
  timed-out run on a huge repo still yields partial findings.

### Cost controls

Vulnhuntr's own README warns:

> This tool has the potential to rack up hefty bills as it tries to
> fit as much code in the LLMs context window as possible.

Three pre-invoke budgets enforce spend ceilings. All three are
checked BEFORE any `docker run` or LLM call. A breach logs and
returns zero findings; the pack moves on and the reason surfaces in
the install log.

| Knob                              | Default | What it caps                          |
|-----------------------------------|---------|---------------------------------------|
| `vulnhuntr_max_files`             | 300     | file count after extract              |
| `vulnhuntr_max_loc`               | 15000   | non-blank Python LoC under /src       |
| `vulnhuntr_strict_entry_points`   | false   | refuses full-repo runs without `-a`   |
| `vulnhuntr_include_globs`         | `null`  | restrict scan to files matching ANY   |
| `vulnhuntr_exclude_globs`         | `null`  | drop files matching ANY (defaults when `null`) |
| `vulnhuntr_min_confidence`        | 6       | drop findings below this score (0-10) |

Raising either `max_files` or `max_loc` is explicit opt-in to more
spend. Setting `vulnhuntr_strict_entry_points: true` + a specific
`vulnhuntr_analyze` subpath follows the Vulnhuntr README's
recommendation and gives the tightest cost control — "Give
Vulnhuntr specific files that handle remote user input and scan
them individually."

### File filtering (include / exclude globs)

The include and exclude lists are applied BEFORE the LoC count and
BEFORE any LLM call. Files that fail the filter are deleted from
the extracted tree so Vulnhuntr's own walker never sees them.

`vulnhuntr_exclude_globs: null` uses safe defaults that skip
tests, `.venv`/`venv`, `node_modules`, `__pycache__`, `.git`,
`build`/`dist`, `*.egg-info`, `migrations`, `alembic/versions`,
`vendor`, `third_party`, and generated protobuf stubs. Pass
`[]` to opt out of defaults and scan everything.

Glob syntax matches Python's `Path.match`:

| Glob                      | Matches                                       |
|---------------------------|-----------------------------------------------|
| `**/tests/**`             | any `tests/` folder nested under any parent   |
| `tests/**`                | top-level `tests/`                            |
| `**/test_*.py`            | pytest-style test files anywhere              |
| `app/api/**/*.py`         | the `app/api/` subtree only                   |
| `**/handlers/*.py`        | `handlers/` directly containing .py files     |

Focus a scan on just auth + handler files:

```json
"vulnhuntr_include_globs": ["**/auth/**/*.py", "**/handlers/**/*.py"],
"vulnhuntr_exclude_globs": ["**/test_*.py", "**/migrations/**"]
```

### `.vulnhuntrignore` (project-authored exclusions)

If the extracted source root contains a `.vulnhuntrignore` file,
its globs are merged into the effective exclude list after the
pack's defaults. Same format as `.gitignore` / `.semgrepignore`:
one glob per line, `#` comments, blanks skipped.

```
# project-declared known-FP paths
src/legacy/**
src/vendored/*.py
# Historical files that confuse the LLM
scripts/pre-refactor-*.py
```

Letting the project declare its own ignore list keeps suppressions
auditable in version control, right next to the code they cover.

### Confidence floor

Vulnhuntr emits a `confidence_score` (0-10) with every finding.
`vulnhuntr_min_confidence` (default 6) drops findings below that
score before they reach the rengine UI — reducing LLM speculation
that an operator would close as noise anyway. Set to 0 to disable
the filter and see everything the model emitted.

### Provider mapping

| AiConnection.provider | Vulnhuntr flag | Env var          |
|-----------------------|---------------|-------------------|
| `anthropic`           | `claude`      | `ANTHROPIC_API_KEY` |
| `openai`              | `gpt`         | `OPENAI_API_KEY`  |
| `openai_compatible`   | `gpt`         | `OPENAI_API_KEY`  |

## Strix

**Already in the fork** as a first-class service (`StrixRunService` +
`strix_run` table + `/artifacts/{sha}/strix` route). A later ticket
exposes the existing service through a marketplace row so it joins
the install/schedule/health UX the other packs share.

## What the provider actually does

- Blob content piped on stdin (`-i`), capped at 128 KB (prevents a
  100 MB blob from DoSing the subprocess pipe).
- `docker run --rm --name rengine-scan--<slug>--<nonce>` so
  `/stop-all` reaches these containers.
- Config dir mounted read-only at `/home/appuser/.config/fabric`.
  Credential is written into a scratch `.env` there and torn down
  with the TemporaryDirectory.
- `--memory 512m --cpus 1.0 --tmpfs /tmp:size=16m` — predictable
  resource bounds so Fabric doesn't blow out a worker box.
- Stdout trimmed to the last 32 KB in the finding. Full output is
  not persisted.
- Fingerprint = `sha256(capability|pattern|blob_sha256)[:16]` so
  re-running the same pattern on the same blob doesn't dupe.

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| Install transitions to `failed` | Check `last_error` on the pack. Common cause: `docker` not on PATH on the Celery worker. |
| Run returns `credential_ref … has no decryptable key` | The connection row has no stored key. Re-save it under Settings → AI. |
| Run returns `exit 1` from Fabric | Check `last_error` — Fabric is strict about model names. The `AiConnection.model` must be one Fabric lists via `--listvendors`. |
| Runs never start | Rescan path only reaches installed packs. `GET /marketplace/packs/<slug>` to confirm `state=installed`, `health=healthy`. |
