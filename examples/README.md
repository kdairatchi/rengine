# Scanner marketplace examples

## `container_scanner_manifest.json`

Manifest for a single DOCKER_IMAGE pack. POST to
`/api/v1/marketplace/packs` with:

```json
{
  "slug": "example.container.yarascan",
  "name": "YaraScan",
  "kind": "docker_image",
  "metadata_json": <contents of this file>
}
```

Lifecycle: AVAILABLE → install_recipe pulls image → INSTALLED →
`container_loader` picks it up and includes it in every scan.

## `template-source/example-scanner.manifest.json`

One leaf of a TEMPLATE_SOURCE catalog. Drop files named
`*.manifest.json` anywhere in your catalog repo. Point a
TEMPLATE_SOURCE pack at the repo (git URL in `install_recipe`),
and each refresh tick re-clones the repo + upserts child
DOCKER_IMAGE rows + dispatches `docker pull` for new entries.

## Safety envelope

Both forms enforce `--rm --network=none --read-only
--user 65534:65534` and respect `memory` / `cpus` caps. Override a
default only when the scanner genuinely needs it (most don't).
