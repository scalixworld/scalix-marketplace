## Listing summary

- **Kind:** `mcp` / `skill` / `rule` / `subagent`
- **Listing ID:**
- **Source / Homepage URL:**
- **Affiliation:** `Vendor / Maintainer` or `Community member`
- **Summary of change:**

## Checklist

- [ ] `id` matches `^[a-z0-9][a-z0-9-]{0,63}$` and matches the folder or file stem.
- [ ] External contributions use `trust: community` or `trust: verified` (never `trust: official`).
- [ ] Zero hardcoded credentials, API keys, or bearer tokens (env-var names and `$ENV_VAR` references only).
- [ ] HTTP MCP `serverUrl` uses a public `https://` endpoint; stdio MCP `command` is a bare executable name.
- [ ] Copy is factual and concise (no hardcoded tool counts, no marketing hype, no em dashes).
- [ ] Ran `pnpm run generate && pnpm test && pnpm run check` locally and included updated `dist/listings/` output.

## Publisher Attestation

- [ ] **Authority & rights:** I am authorized to submit this listing (or submitting a public `community` listing) and have rights to the submitted name, description, and `icon_url`.
- [ ] **License & terms:** I license this catalog entry under the repository's MIT License and agree to the [Scalix Terms](https://scalix.world/terms), including Scalix's right to demote or remove listings for security, abuse, or downtime.
- [ ] **Safety & billing disclosure:** This listing contains no hidden prompt injection or unauthorized data exfiltration, and any paid usage or credit consumption is disclosed in the description.
