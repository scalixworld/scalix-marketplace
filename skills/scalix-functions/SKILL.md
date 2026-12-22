---
name: scalix-functions
description: Deploy and invoke serverless functions on Scalix Cloud across Node
  and Python runtimes, source or container-image deploys, invocation, and
  scaling behaviour. Use when the user wants to deploy a function, API endpoint,
  or webhook handler on Scalix, or asks about Scalix Functions runtimes and cold
  starts.
metadata:
  title: Scalix Functions
  summary: "Deploy and invoke serverless Node and Python functions or container images on Scalix Cloud."
  author: Scalix World
  version: 1.6.4
  trust: official
  categories:
    - development
  tags:
    - scalix
    - functions
  surfaces:
    - coder
    - ide
    - editor
  homepage_url: https://scalix.world/mcp
  icon_url: https://scalix.world/scalix-logo.svg
  source:
    repository: scalixworld/scalix-cloud-mcp
---

# Scalix Functions

Serverless functions that scale to zero when idle. A cold start provisions an isolated environment, so the first invocation after idle is meaningfully slower than a warm one — for latency-sensitive endpoints, keep the function warm with regular traffic.

## Runtimes — the rule that prevents wasted work

Supported runtimes are **`node` and `python` only**. Do not attempt to deploy Go, Rust, Ruby, or anything else as a function runtime — for other languages, package a container image instead (`--image`).

## Write a handler

```typescript
// handler.ts
export default async function handler(req: Request) {
  const body = await req.json();
  return new Response(JSON.stringify({ result: body.x + body.y }), {
    headers: { "Content-Type": "application/json" },
  });
}
```

## Deploy

`fn deploy` requires either `--source <path>` or `--image <image>`:

```bash
scalix-cloud fn deploy api --source ./api --runtime node    # from source
scalix-cloud fn deploy api --image registry/img:v1          # from a container image
```

## Web apps need the HTTPS handler

A function in the default `handler` mode runs the platform runner per request and answers with the invoke envelope — no browser can load it. For a web app, deploy the raw HTTPS handler instead: the function URL proxies the request straight to your app's own server, which must bind `0.0.0.0:$PORT` (the image's ENTRYPOINT is the app).

```bash
scalix-cloud fn deploy web --image registry/web:v1 --runtime node --mode http
```

Over MCP the same choice is `invocation_mode: "http"` on `scalix_fn_deploy` (default `handler`), with `http_trigger` (default `true`) controlling whether the public URL `https://{name}.fn.{domain}` is published at all. Image boots are gated on the node (`SCALIX_RUN_OCI_ENABLED`); if a node has them disabled it answers so instead of failing silently.

## Invoke and manage

```bash
scalix-cloud fn list
scalix-cloud fn invoke api --data '{"x": 1, "y": 2}'
scalix-cloud fn delete <function-id>
```

The same operations exist over REST (`POST https://api.scalix.world/v1/functions`) and as MCP tools — prefer MCP tools when this plugin's server is connected.

Full reference: https://docs.scalix.world/functions
