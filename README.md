# Scalix Marketplace

[![Catalog CI](https://github.com/scalixworld/scalix-marketplace/actions/workflows/build-catalog.yml/badge.svg)](https://github.com/scalixworld/scalix-marketplace/actions/workflows/build-catalog.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Live Directory](https://img.shields.io/badge/Directory-scalix.world%2Fmarketplace-7c3aed.svg)](https://scalix.world/marketplace)

The open, Git-backed catalog of MCP servers, skills, rules, and subagents for **Scalix Coder**, **Scalix IDE**, and **Scalix Editor**.

Every approved listing is compiled into static JSON and served directly from [Scalix Cloud](https://scalix.world/marketplace):

- `https://scalix.world/agent-catalog/listings` (catalog index)
- `https://scalix.world/agent-catalog/listings/<id>` (listing detail)

## List your MCP server or skill in 3 steps

Building an MCP server, skill, rule, or subagent? You do not need an account, form, or separate portal to get listed:

1. **Add your listing file** (`mcps/<id>/MCP.yaml`, `skills/<id>/SKILL.md`, `rules/<id>.md`, or `subagents/<id>.md`). Including a square HTTPS `icon_url` helps your card look sharp in the editor.
2. **Generate and verify locally:**
   ```bash
   pnpm install
   pnpm run generate && pnpm test && pnpm run check
   ```
3. **Open a pull request against `main`** and check the 3 boxes under **Publisher Attestation** in the PR template.

As soon as you open the PR, `scalix-review-bot` posts a **Marketplace Review Scorecard** directly on your PR. It checks your schema, security/SSRF rules, live MCP `initialize` handshake (including OAuth 2.1 discovery on `401`), `homepage_url` and `icon_url` reachability, and attestation checkboxes. If anything needs a quick tweak, fix it (or check a missed box) and the Scorecard updates automatically before a maintainer merges.

See [CONTRIBUTING.md](./CONTRIBUTING.md) for the full schema reference and examples.

> **Building a remote MCP server?** Need HTTPS hosting? You can deploy on [Scalix Run](https://scalix.world/run). Upgrading from static API keys to OAuth? The [Scalix Auth SDK](https://docs.scalix.world/sdks/auth-ts) implements industry-standard [OAuth 2.1 / OIDC](https://docs.scalix.world/auth/oauth) so you can add compliant MCP authentication faster without building an auth layer from scratch.

## Repository layout

| Path | What it holds |
|---|---|
| `mcps/<id>/MCP.yaml` | MCP server listings (`http` Streamable HTTP or `stdio` transport) |
| `skills/<id>/SKILL.md` | Skill listings (+ optional `references/`, `scripts/`, `examples/`, `assets/` up to 10 files / 1 MB) |
| `rules/<id>.md` | Rule listings (installed to `.scalix/rules/<id>.md`) |
| `subagents/<id>.md` | Subagent listings (installed to `.scalix/agents/<id>.md`) |
| `dist/listings/` | Generated static JSON (committed so hosting needs no build step) |
| `bin/generate-catalog.ts` | Compiles and validates source files into `dist/listings/*.json` |
| `bin/review-pr.ts` | Automated PR Scorecard (`scalix-review-bot`): schema, security, live MCP/asset probes, and attestation |
| `scripts/sync-skills.mjs` | Syncs flagship Scalix skills from `scalixworld/scalix-cloud-mcp` |

## Security model

Every listing is delivered directly to developer workspaces, so both CI and the Scalix clients enforce the same strict checks:

- **Safe IDs:** `id` must match `^[a-z0-9][a-z0-9-]{0,63}$`, equal the folder/file stem, and be unique across all four kinds.
- **Public HTTPS only:** `serverUrl`, `homepage_url`, and `icon_url` must use `https://` on public hosts. Loopback, RFC1918, link-local, metadata, `.local`, `.internal`, and private DNS/redirect targets are rejected.
- **Safe stdio commands:** `command` must be a bare executable name (no paths or shell metacharacters), `npx` packages must pin an exact SemVer version, and clients ask for user confirmation before spawning stdio servers.
- **No secrets in Git:** Environment variables are declared by name only (`SCALIX_API_KEY`). Credential-shaped strings fail validation; `Bearer $ENV_VAR` is the only allowed token reference.
- **Trust tiers:** `official` (Scalix-maintained), `verified` (vendor-operated and maintainer-verified), and `community` (open submissions). External PRs cannot claim `trust: official`.

## JSON format

`dist/listings/index.json`:

```json
{
  "generated_at": "2026-12-23T00:00:00Z",
  "count": 49,
  "listings": [
    {
      "id": "scalix-cloud",
      "kind": "mcp",
      "name": "Scalix Cloud",
      "summary": "Provisions and manages Scalix Cloud resources ...",
      "author": "Scalix World",
      "trust": "official",
      "install_count": 0,
      "version": "1.6.4",
      "featured": true,
      "categories": ["cloud", "development"],
      "tags": ["scalix", "cloud", "postgres", "sandboxes", "functions", "ai"],
      "surfaces": ["coder", "ide", "editor"]
    }
  ]
}
```

Each `dist/listings/<id>.json` adds `description`, `homepage_url`, `icon_url`, and the install `payload` (camelCase fields matching the client `mcp-services.json` format).

## License & Ownership

Catalog definitions and generator tooling in this repository are open-sourced under the MIT License (see [LICENSE](./LICENSE)). **Scalix Cloud**, **Scalix Coder**, **Scalix IDE**, and **Scalix Editor** are proprietary, closed-source products owned by **Scalix World Pvt Ltd** (India).

© 2026 Scalix World Pvt Ltd · [Terms](https://scalix.world/terms) · [Privacy](https://scalix.world/privacy) · [Security](https://scalix.world/security)

<sub>Building with MCP? Star this repo to help other developers discover the catalog.</sub>
