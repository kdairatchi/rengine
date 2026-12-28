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

## Vulnhuntr

**Not yet packaged.** Vulnhuntr doesn't ship an official Docker image —
the README gives a build command only. A follow-up ticket wraps that
build step in `install_recipe` and parses the labeled-text output.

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
