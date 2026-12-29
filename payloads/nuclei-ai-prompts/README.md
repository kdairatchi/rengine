# Nuclei AI prompts (lifted from gotr00t0day/exp0s3d)

Curated vuln-class-specific prompts for `nuclei -ai <prompt>` (Project Discovery's
PDCP-powered AI template mode). Lifted from the exp0s3d project rather than
wrapping that tool, since exp0s3d itself is just a `subprocess.run(nuclei …)`
wrapper and would dupe the fork's existing NucleiScanner.

**To wire these into the fork's NucleiScanner:** add an optional `ai_prompt`
field to `stages/vulnerability_scan/config.py::VulnerabilityScanConfig` that
picks one of these files; append `-ai "$(cat payloads/nuclei-ai-prompts/<file>)"`
to the nuclei invocation. Needs a PDCP API key configured in nuclei's auth
(see https://cloud.projectdiscovery.io).

Source: https://github.com/gotr00t0day/exp0s3d (prompts/ dir)
