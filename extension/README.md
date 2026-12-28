# reNgine Browser Extension

Manifest V3 Chrome/Firefox extension. Captures in-scope HTTP requests
from the operator's real browser and streams them into the paired
reNgine instance, with a live findings overlay for each page.

## Install (dev — load unpacked)

Chrome / Chromium / Edge / Brave:
1. Go to `chrome://extensions`.
2. Enable **Developer mode** (top right).
3. Click **Load unpacked**, pick this `extension/` folder.

Firefox (temporary install):
1. Go to `about:debugging#/runtime/this-firefox`.
2. **Load Temporary Add-on**, pick `manifest.json`.

## Pair

Click the toolbar icon. Enter your reNgine URL (`https://host`, no trailing path)
and a **Connector token** created in reNgine's Connectors page
(**Settings → Integrations → New browser extension connector**).

The extension validates by calling `GET /api/v1/connectors/targets`.
Then pick the target you're working on. Scope streams from
`GET /api/v1/connectors/scope`.

## What ships

- **Scope-gated capture** — only requests matching the live scope stream.
- **Client-side dedup** — `sha256(method|url|body)` cached per session.
- **Live findings overlay** — floating badge in the top-right of every
  page shows what reNgine already knows about this host (findings, triage).
- **Pause / resume** from the popup.

Backed by the existing `/connectors/*` API — no new server endpoints for v0.

## v0 scope (what is NOT here yet)

Deferred to ticket 32b+:
- Auth-flow recorder (needs ticket 14)
- Right-click rea/zword capability launcher (needs ticket 11)
- Caido pass-through mode
- Response body capture (v0 streams request metadata only)
- Icon assets — Chrome uses the default icon for v0

## Build a release zip

```bash
cd extension && zip -r ../binaries/rengine-browser-ext-0.1.0.zip . -x "*.DS_Store"
```

The connector catalog serves it via `GET /api/v1/connectors/client/browser_extension`.
