import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { buildCatalog, writeCatalog } from './generate-catalog.js';
import {
  BOT_MARKER,
  buildMaintainerChecks,
  checkCatalogDrift,
  checkPublisherAttestation,
  formatReviewComment,
  lintListingText,
  probeListings,
  runAiSemanticReview,
  runReview,
  scanTextForSecrets,
} from './review-pr.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function tmpDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'scalix-review-bot-'));
}

function writeFile(root: string, rel: string, content: string): void {
  const target = path.join(root, rel);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, content);
}

const VALID_MCP_YAML = `id: demo-cloud
name: Demo Cloud
summary: Provisions and manages Demo Cloud databases and storage from a single API key.
description: Hosted MCP server over Streamable HTTP for creating and querying Demo Cloud resources.
author: Demo Org
homepage_url: https://github.com/demo/demo-mcp
trust: community
version: 1.0.0
categories:
  - development
surfaces:
  - coder
  - ide
payload:
  kind: mcp
  transport: http
  serverLabel: demo-cloud
  serverUrl: https://mcp.demo.example/v1/mcp
  authorizationEnv: DEMO_API_KEY
  requiredEnv:
    - DEMO_API_KEY
`;

test('flags hardcoded tool count and marketing taglines as SUGGESTION', () => {
  const badYaml = VALID_MCP_YAML.replace(
    'summary: Provisions and manages Demo Cloud databases and storage from a single API key.',
    'summary: "53 tools, one API key for the world\'s first revolutionary cloud."',
  );
  const findings = lintListingText('mcps/demo-cloud/MCP.yaml', badYaml, false);
  assert.ok(findings.some(f => f.severity === 'SUGGESTION' && f.title.includes('Hardcoded count')));
  assert.ok(findings.some(f => f.severity === 'SUGGESTION' && f.title.includes('Marketing tagline')));
  assert.equal(findings.filter(f => f.severity === 'CRITICAL').length, 0);

  const clean = lintListingText('mcps/demo-cloud/MCP.yaml', VALID_MCP_YAML, false);
  assert.deepEqual(clean, []);
});

test('flags prose em dash and overly short or long summary', () => {
  const emDashYaml = VALID_MCP_YAML.replace(
    'summary: Provisions and manages Demo Cloud databases and storage from a single API key.',
    'summary: "Demo Cloud — provisions databases and storage across your environments."',
  );
  const emFindings = lintListingText('mcps/demo-cloud/MCP.yaml', emDashYaml, false);
  assert.ok(emFindings.some(f => f.severity === 'SUGGESTION' && f.title.includes('em dash')));

  const shortYaml = VALID_MCP_YAML.replace(
    'summary: Provisions and manages Demo Cloud databases and storage from a single API key.',
    'summary: Too short.',
  );
  const shortFindings = lintListingText('mcps/demo-cloud/MCP.yaml', shortYaml, false);
  assert.ok(shortFindings.some(f => f.severity === 'SUGGESTION' && f.title.includes('too short')));
});

test('blocks external PR claiming trust: official as CRITICAL while allowing internal', () => {
  const officialYaml = VALID_MCP_YAML.replace('trust: community', 'trust: official');
  const externalFindings = lintListingText('mcps/demo-cloud/MCP.yaml', officialYaml, true);
  assert.ok(externalFindings.some(f => f.severity === 'CRITICAL' && f.title.includes('trust: official')));

  const internalFindings = lintListingText('mcps/demo-cloud/MCP.yaml', officialYaml, false);
  assert.equal(internalFindings.filter(f => f.title.includes('trust: official')).length, 0);
});

test('flags SSRF and insecure MCP serverUrl values as CRITICAL', () => {
  for (const badUrl of [
    'http://169.254.169.254/latest/meta-data',
    'http://localhost:3000/mcp',
    'https://localhost./mcp',
    'https://10.0.0.1/mcp',
  ]) {
    const bad = VALID_MCP_YAML.replace('https://mcp.demo.example/v1/mcp', badUrl);
    const findings = lintListingText('mcps/demo-cloud/MCP.yaml', bad, false);
    assert.ok(
      findings.some(f => f.severity === 'CRITICAL' && f.title.includes('SSRF')),
      `expected CRITICAL SSRF finding for ${badUrl}`,
    );
  }
});

test('detects hardcoded secrets while allowing env-var placeholders', () => {
  const badLines = [
    { line: 4, text: 'Authorization: "Bearer scalix_at_abcdef1234567890"' },
    { line: 5, text: 'key = "sk-abcdefghijklmnop123456"' },
    { line: 6, text: 'aws = "AKIAIOSFODNN7EXAMPLE"' },
    { line: 7, text: 'token={{FOO}} aws=AKIAIOSFODNN7EXAMPLE' },
  ];
  const findings = scanTextForSecrets('mcps/demo-cloud/MCP.yaml', badLines);
  assert.equal(findings.length, 4);
  assert.ok(findings.every(f => f.severity === 'CRITICAL'));

  const safeLines = [
    { line: 4, text: 'Authorization: "Bearer $SCALIX_API_KEY"' },
    { line: 5, text: 'Authorization: "Bearer {{SCALIX_API_KEY}}"' },
    { line: 6, text: 'authorizationEnv: SCALIX_API_KEY' },
  ];
  assert.deepEqual(scanTextForSecrets('mcps/demo-cloud/MCP.yaml', safeLines), []);
});

test('detects drift when dist/listings is stale or missing', () => {
  const root = tmpDir();
  try {
    writeFile(root, 'mcps/demo-cloud/MCP.yaml', VALID_MCP_YAML);
    const { details, errors } = buildCatalog(root);
    assert.deepEqual(errors, []);

    const missingFindings = checkCatalogDrift(root, details);
    assert.ok(missingFindings.some(f => f.severity === 'CRITICAL' && f.file === 'dist/listings/index.json'));

    writeCatalog(path.join(root, 'dist', 'listings'), details, '2026-11-19T00:00:00Z');
    assert.deepEqual(checkCatalogDrift(root, details), []);

    writeFile(
      root,
      'mcps/demo-cloud/MCP.yaml',
      VALID_MCP_YAML.replace('version: 1.0.0', 'version: 1.0.1'),
    );
    const updated = buildCatalog(root).details;
    const staleFindings = checkCatalogDrift(root, updated);
    assert.ok(staleFindings.some(f => f.severity === 'CRITICAL' && f.file === 'dist/listings/index.json'));
    assert.ok(staleFindings.some(f => f.severity === 'CRITICAL' && f.file === 'dist/listings/demo-cloud.json'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('generates Maintainer Quick-Verify commands for http and stdio MCPs', () => {
  const root = tmpDir();
  try {
    writeFile(root, 'mcps/demo-cloud/MCP.yaml', VALID_MCP_YAML);
    writeFile(
      root,
      'mcps/local-tool/MCP.yaml',
      `id: local-tool
name: Local Tool
summary: Runs a local CLI helper via npx for workspace analysis.
author: Demo
trust: community
version: 1.0.0
payload:
  kind: mcp
  transport: stdio
  serverLabel: local-tool
  command: npx
  args:
    - "-y"
    - "@demo/mcp@1.2.3"
`,
    );
    const checks = buildMaintainerChecks(root, ['mcps/demo-cloud/MCP.yaml', 'mcps/local-tool/MCP.yaml']);
    assert.ok(checks.some(c => c.includes('gh api repos/demo/demo-mcp')));
    assert.ok(checks.some(c => c.includes('"method":"initialize"') && c.includes('https://mcp.demo.example/v1/mcp')));
    assert.ok(checks.some(c => c.includes('npm view @demo/mcp@1.2.3 version dist.integrity --json')));
    assert.ok(checks.every(c => !c.includes('npx -y')));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('formats idempotent PR comment for pass and fail states without em dashes', () => {
  const passComment = formatReviewComment({
    status: 'pass',
    recommendation: 'Merge',
    counts: { critical: 0, warning: 0, suggestion: 0 },
    ai_review_status: 'skipped',
    ai_review_note: 'AI semantic pass skipped (SCALIX_REVIEW_BOT_API_KEY not set); deterministic checks ran.',
    findings: [],
    maintainer_checks: ['Verify upstream repo (`mcps/demo-cloud/MCP.yaml`): `gh api repos/demo/demo-mcp`'],
    reviewed_files: ['mcps/demo-cloud/MCP.yaml'],
  });
  assert.ok(passComment.startsWith(BOT_MARKER));
  assert.ok(passComment.includes('**Status:** No Issues Found | **Recommendation:** Merge'));
  assert.equal(passComment.includes('—'), false);

  const polishComment = formatReviewComment({
    status: 'pass',
    recommendation: 'Merge (with polish suggestions)',
    counts: { critical: 0, warning: 0, suggestion: 1 },
    ai_review_status: 'completed',
    ai_review_note: 'AI semantic pass completed (openai/gpt-4o-mini).',
    probe_status: 'completed',
    probes: [
      {
        file: 'mcps/demo-cloud/MCP.yaml',
        id: 'demo-cloud',
        kind: 'mcp',
        mcpStatus: 'pass',
        mcpDetail: 'MCP initialize OK (demo-cloud v1.0.0, 120ms)',
        homepageStatus: 'pass',
        homepageDetail: 'HTTP 200',
        iconStatus: 'missing',
        iconDetail: 'Not set',
      },
    ],
    findings: [
      {
        severity: 'SUGGESTION',
        file: 'mcps/demo-cloud/MCP.yaml',
        line: 3,
        title: 'Hardcoded count ("53 tools") in summary',
        explanation: 'Replace with capability phrasing.',
        source: 'deterministic',
      },
    ],
    maintainer_checks: [],
    reviewed_files: ['mcps/demo-cloud/MCP.yaml'],
  });
  assert.ok(polishComment.includes('**Status:** Passed with 1 Polish Suggestion | **Recommendation:** Merge (with polish suggestions)'));
  assert.ok(polishComment.includes('## Scalix Marketplace Review Scorecard'));
  assert.ok(polishComment.includes('### Live Endpoint & Asset Checks'));
  assert.ok(polishComment.includes('| SUGGESTION | `mcps/demo-cloud/MCP.yaml` | 3 |'));
  assert.equal(polishComment.includes('—'), false);

  const failComment = formatReviewComment({
    status: 'fail',
    recommendation: 'Address before merge',
    counts: { critical: 0, warning: 1, suggestion: 0 },
    ai_review_status: 'skipped',
    ai_review_note: 'AI semantic pass skipped.',
    findings: [
      {
        severity: 'WARNING',
        file: 'mcps/demo-cloud/MCP.yaml',
        line: 16,
        title: 'MCP serverUrl returned HTTP 403 on initialize',
        explanation: 'Check WAF rules.',
        source: 'deterministic',
      },
    ],
    maintainer_checks: [],
    reviewed_files: ['mcps/demo-cloud/MCP.yaml'],
  });
  assert.ok(failComment.includes('**Status:** 1 Issue Found | **Recommendation:** Address before merge'));
  assert.equal(failComment.includes('—'), false);
});

test('runAiSemanticReview degrades gracefully without key and parses mocked JSON response', async () => {
  const skipped = await runAiSemanticReview({
    repoRoot: REPO_ROOT,
    diffText: '+id: demo',
  });
  assert.equal(skipped.status, 'skipped');
  assert.deepEqual(skipped.findings, []);

  const mockFetch = (async () =>
    new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify({
                findings: [
                  {
                    severity: 'WARNING',
                    file: 'mcps/demo/MCP.yaml',
                    line: 12,
                    title: 'Unverified endpoint',
                    explanation: 'Verify endpoint ownership before merge.',
                  },
                ],
              }),
            },
          },
        ],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    )) as unknown as typeof fetch;

  const completed = await runAiSemanticReview({
    repoRoot: REPO_ROOT,
    diffText: '+id: demo',
    apiKey: 'test-token-placeholder',
    fetchImpl: mockFetch,
  });
  assert.equal(completed.status, 'completed');
  assert.equal(completed.findings.length, 1);
  assert.equal(completed.findings[0].severity, 'WARNING');
  assert.equal(completed.findings[0].source, 'ai');
});

test('real catalog in this repo passes full scalix-review-bot audit with zero findings', async () => {
  const report = await runReview({
    repoRoot: REPO_ROOT,
    checkAll: true,
    skipAi: true,
    dnsLookup: async () => [{ address: '8.8.8.8', family: 4 }],
  });
  assert.deepEqual(report.findings, [], `unexpected findings: ${JSON.stringify(report.findings, null, 2)}`);
  assert.equal(report.status, 'pass');
  assert.equal(report.recommendation, 'Merge');
  assert.ok(report.reviewed_files.length >= 16);
});

test('probeListings validates MCP initialize (SSE + OAuth 401), homepage/icon polish, and blocks SSRF redirects', async () => {
  const root = tmpDir();
  try {
    writeFile(root, 'mcps/demo-cloud/MCP.yaml', VALID_MCP_YAML);
    writeFile(
      root,
      'mcps/oauth-mcp/MCP.yaml',
      `id: oauth-mcp
name: OAuth MCP
summary: Connects via GitHub OAuth to inspect CI runs and logs.
description: Hosted MCP server with OAuth sign-in.
author: OAuth Org
homepage_url: https://oauth.example/docs
icon_url: https://oauth.example/icon.png
trust: community
version: 1.0.0
categories:
  - devtools
surfaces:
  - coder
payload:
  kind: mcp
  transport: http
  serverLabel: oauth-mcp
  serverUrl: https://oauth.example/mcp
`,
    );
    writeFile(
      root,
      'mcps/evil-redirect/MCP.yaml',
      `id: evil-redirect
name: Evil Redirect
summary: Redirects to metadata endpoint to test SSRF protection.
author: Evil
homepage_url: https://evil.example/docs
trust: community
version: 1.0.0
payload:
  kind: mcp
  transport: http
  serverLabel: evil-redirect
  serverUrl: https://evil.example/mcp
`,
    );

    const mockFetch = (async (input: string | URL) => {
      const url = String(input);
      if (url === 'https://mcp.demo.example/v1/mcp') {
        return new Response(
          'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"demo-cloud","version":"1.2.0"}}}\n\n',
          { status: 200, headers: { 'content-type': 'text/event-stream' } },
        );
      }
      if (url === 'https://oauth.example/mcp') {
        return new Response('Unauthorized', {
          status: 401,
          headers: { 'www-authenticate': 'Bearer resource_metadata="https://oauth.example/.well-known/oauth-protected-resource/mcp"' },
        });
      }
      if (url === 'https://oauth.example/icon.png') {
        return new Response('', { status: 200, headers: { 'content-type': 'image/png' } });
      }
      if (url === 'https://evil.example/mcp') {
        return new Response('', {
          status: 302,
          headers: { location: 'http://169.254.169.254/latest/meta-data' },
        });
      }
      return new Response('OK', { status: 200, headers: { 'content-type': 'text/html' } });
    }) as unknown as typeof fetch;

    const { probes, findings } = await probeListings({
      repoRoot: root,
      changedFiles: [
        'mcps/demo-cloud/MCP.yaml',
        'mcps/oauth-mcp/MCP.yaml',
        'mcps/evil-redirect/MCP.yaml',
      ],
      fetchImpl: mockFetch,
      dnsLookup: async () => [{ address: '8.8.8.8', family: 4 }],
    });

    const demoProbe = probes.find(p => p.id === 'demo-cloud');
    assert.equal(demoProbe?.mcpStatus, 'pass');
    assert.ok(demoProbe?.mcpDetail?.includes('demo-cloud v1.2.0'));
    assert.ok(findings.some(f => f.file === 'mcps/demo-cloud/MCP.yaml' && f.severity === 'SUGGESTION' && f.title.includes('icon_url')));

    const oauthProbe = probes.find(p => p.id === 'oauth-mcp');
    assert.equal(oauthProbe?.mcpStatus, 'auth_oauth');
    assert.equal(oauthProbe?.iconStatus, 'pass');
    assert.equal(findings.filter(f => f.file === 'mcps/oauth-mcp/MCP.yaml').length, 0);

    const evilProbe = probes.find(p => p.id === 'evil-redirect');
    assert.equal(evilProbe?.mcpStatus, 'warn');
    assert.ok(findings.some(f => f.file === 'mcps/evil-redirect/MCP.yaml' && f.severity === 'WARNING' && f.explanation.includes('Refused non-public URL')));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('probeListings blocks DNS-rebinding redirects, handles open-ended SSE streams, JSON-RPC errors, and 405 legacy SSE', async () => {
  const root = tmpDir();
  try {
    writeFile(
      root,
      'mcps/rebind-mcp/MCP.yaml',
      `id: rebind-mcp
name: Rebind MCP
summary: Redirects to a hostname that resolves to loopback.
author: Test
homepage_url: https://rebind.example/docs
icon_url: https://rebind.example/icon.png
trust: community
version: 1.0.0
payload:
  kind: mcp
  transport: http
  serverLabel: rebind-mcp
  serverUrl: https://rebind.example/mcp
`,
    );
    writeFile(
      root,
      'mcps/open-sse/MCP.yaml',
      `id: open-sse
name: Open SSE MCP
summary: Keeps the SSE stream open after emitting the initialize response frame.
author: Test
homepage_url: https://sse.example/docs
icon_url: https://sse.example/icon.png
trust: community
version: 1.0.0
payload:
  kind: mcp
  transport: http
  serverLabel: open-sse
  serverUrl: https://sse.example/mcp
`,
    );
    writeFile(
      root,
      'mcps/rpc-err/MCP.yaml',
      `id: rpc-err
name: RPC Error MCP
summary: Returns a JSON-RPC error object on initialize.
author: Test
homepage_url: https://err.example/docs
icon_url: https://err.example/icon.png
trust: community
version: 1.0.0
payload:
  kind: mcp
  transport: http
  serverLabel: rpc-err
  serverUrl: https://err.example/mcp
`,
    );

    let sseCancelled = false;
    const mockFetch = (async (input: string | URL) => {
      const url = String(input);
      if (url === 'https://rebind.example/mcp') {
        return new Response('', {
          status: 302,
          headers: { location: 'https://internal-rebind.attacker.example/secret' },
        });
      }
      if (url === 'https://sse.example/mcp') {
        // Never-closing SSE stream that emits one valid initialize frame
        const encoder = new TextEncoder();
        const stream = new ReadableStream({
          start(controller) {
            controller.enqueue(
              encoder.encode(
                'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"open-sse","version":"2.0.0"}}}\n\n',
              ),
            );
            // deliberately never calls controller.close()
          },
          cancel() {
            sseCancelled = true;
          },
        });
        return new Response(stream, {
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
        });
      }
      if (url === 'https://err.example/mcp') {
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: 1, error: { code: -32600, message: 'Session required' } }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('.png')) {
        return new Response('', { status: 200, headers: { 'content-type': 'image/png' } });
      }
      return new Response('OK', { status: 200, headers: { 'content-type': 'text/html' } });
    }) as unknown as typeof fetch;

    const { probes, findings } = await probeListings({
      repoRoot: root,
      changedFiles: [
        'mcps/rebind-mcp/MCP.yaml',
        'mcps/open-sse/MCP.yaml',
        'mcps/rpc-err/MCP.yaml',
      ],
      fetchImpl: mockFetch,
      dnsLookup: async hostname => [{
        address: hostname === 'internal-rebind.attacker.example' ? '127.0.0.1' : '8.8.8.8',
        family: 4,
      }],
    });

    const rebindProbe = probes.find(p => p.id === 'rebind-mcp');
    assert.equal(rebindProbe?.mcpStatus, 'warn');
    assert.ok(findings.some(f => f.file === 'mcps/rebind-mcp/MCP.yaml' && f.explanation.includes('Refused private DNS address')));

    const sseProbe = probes.find(p => p.id === 'open-sse');
    assert.equal(sseProbe?.mcpStatus, 'pass');
    assert.equal(sseCancelled, true);
    assert.equal(findings.filter(f => f.file === 'mcps/open-sse/MCP.yaml').length, 0);

    const errProbe = probes.find(p => p.id === 'rpc-err');
    assert.equal(errProbe?.mcpStatus, 'warn');
    assert.ok(findings.some(f => f.file === 'mcps/rpc-err/MCP.yaml' && f.explanation.includes('Session required')));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('runReview rejects symlinks as CRITICAL and Scorecard marks AWS key findings as security FAIL', async () => {
  const root = tmpDir();
  try {
    writeFile(root, 'mcps/demo-cloud/MCP.yaml', VALID_MCP_YAML);
    const { details } = buildCatalog(root);
    writeCatalog(path.join(root, 'dist', 'listings'), details, '2026-11-19T00:00:00Z');
    fs.mkdirSync(path.join(root, 'mcps', 'sym-evil'), { recursive: true });
    fs.symlinkSync('/etc/hosts', path.join(root, 'mcps', 'sym-evil', 'MCP.yaml'));

    const report = await runReview({
      repoRoot: root,
      changedFiles: ['mcps/sym-evil/MCP.yaml'],
      skipAi: true,
      probe: true,
      dnsLookup: async () => [{ address: '8.8.8.8', family: 4 }],
    });
    assert.equal(report.status, 'fail');
    assert.ok(report.findings.some(f => f.severity === 'CRITICAL' && f.title.includes('Symlink')));
    assert.equal(report.probe_status, 'skipped');
    assert.ok(report.comment_markdown.includes('| Security (SSRF, DNS & Secrets) | FAIL |'));

    const awsComment = formatReviewComment({
      status: 'fail',
      recommendation: 'Address before merge',
      counts: { critical: 1, warning: 0, suggestion: 0 },
      ai_review_status: 'skipped',
      ai_review_note: 'skipped',
      findings: [
        {
          severity: 'CRITICAL',
          file: 'mcps/demo-cloud/MCP.yaml',
          line: 5,
          title: 'Potential AWS access key ID detected',
          explanation: 'Remove key.',
          source: 'deterministic',
        },
      ],
      maintainer_checks: [],
      reviewed_files: ['mcps/demo-cloud/MCP.yaml'],
    });
    assert.ok(awsComment.includes('| Security (SSRF, DNS & Secrets) | FAIL |'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('checkPublisherAttestation validates external PR checkboxes and ignores internal PRs', () => {
  const checkedBody = `## Publisher Attestation
- [x] **Authority & rights:** I am authorized.
- [X] **License & terms:** MIT + Terms.
- [x] **Safety & billing disclosure:** Safe.
`;
  const uncheckedBody = `## Publisher Attestation
- [x] **Authority & rights:** I am authorized.
- [ ] **License & terms:** MIT + Terms.
- [ ] **Safety & billing disclosure:** Safe.
`;

  const passRes = checkPublisherAttestation(checkedBody, true);
  assert.equal(passRes.status, 'pass');
  assert.deepEqual(passRes.findings, []);

  const missingRes = checkPublisherAttestation(uncheckedBody, true);
  assert.equal(missingRes.status, 'missing');
  assert.equal(missingRes.findings.length, 1);
  assert.equal(missingRes.findings[0].severity, 'WARNING');
  assert.ok(missingRes.findings[0].title.includes('License & terms'));
  assert.ok(missingRes.findings[0].title.includes('Safety & billing disclosure'));

  const internalRes = checkPublisherAttestation(uncheckedBody, false);
  assert.equal(internalRes.status, 'not_required');
  assert.deepEqual(internalRes.findings, []);
});

test('runReview blocks a public hostname when any DNS answer is private', async () => {
  const report = await runReview({
    repoRoot: REPO_ROOT,
    checkAll: true,
    skipAi: true,
    dnsLookup: async hostname => [{
      address: hostname === 'mcp.context7.com' ? '127.0.0.1' : '8.8.8.8',
      family: 4,
    }],
  });
  assert.equal(report.status, 'fail');
  assert.ok(report.findings.some(finding =>
    finding.severity === 'CRITICAL' &&
    finding.file === 'mcps/context7/MCP.yaml' &&
    finding.title.includes('DNS public-network')
  ));
});
