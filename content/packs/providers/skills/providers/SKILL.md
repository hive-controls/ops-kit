---
name: providers
description: Inspect configured LLM and API providers, pricing, limits, and connection snippets via ops_providers.
---

# Providers

Quickly look up endpoint URLs, protocols, context/output limits, pricing, secret reference names, and paste-ready client snippets from your `providers.yaml` catalog.

## Procedure
1. **Discover (`ops_providers` action=`list`):** Filter optionally by `capability` (`chat`, `assign`, `decide`, `search`) or `tier` (`xhigh`..`xlow`).
2. **Inspect (`ops_providers` action=`get`):** Retrieve full provider metadata and model roster for a named provider.
3. **Wire Client (`ops_providers` action=`snippet`):** Generate paste-ready snippets for `curl`, `opencode`, `codex`, `claude`, `sdk-python`, or `sdk-ts`. Never request, print, or inline plaintext API keys; reference only `$ENV_VAR` or `secret_ref` labels.
