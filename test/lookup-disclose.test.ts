import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { createServer } from 'node:net';
import { resolve } from 'node:path';

const scriptPath = resolve(import.meta.dir, '../scripts/lookup-disclose.nse');
const nmapExecutable = Bun.which('nmap');
const describeWithNmap = nmapExecutable ? describe : describe.skip;

let server: ReturnType<typeof Bun.serve>;
let requestCount = 0;

function lookupResponse(input: string) {
  return {
    input,
    assetType: 'ip-address',
    timestamp: '2026-08-14T00:00:00.000Z',
    status: 'complete',
    requestId: 'req_nmap_test',
    hasErrors: false,
    attribution: {
      organization: 'Example Networks',
      jurisdiction: 'US',
      confidence: 'high',
    },
    routeSummary: {
      headline: 'First-party security reporting route found.',
    },
    contacts: [
      {
        type: 'security_txt',
        value: 'https://example.com/.well-known/security.txt',
        routeClass: 'first_party',
        confidence: 'high',
        verified: true,
      },
      {
        type: 'email',
        value: 'security@example.com',
        routeClass: 'first_party',
        confidence: 'high',
        verified: true,
      },
      {
        type: 'cert',
        value: 'https://cert.example/report',
        routeClass: 'coordinator',
        confidence: 'medium',
        verified: false,
      },
    ],
  };
}

async function reserveFreePort(): Promise<number> {
  const probe = createServer();
  await new Promise<void>((resolveReady, reject) => {
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', resolveReady);
  });
  const address = probe.address();
  if (!address || typeof address === 'string') {
    probe.close();
    throw new Error('Could not allocate a local test port');
  }
  await new Promise<void>((resolveClosed, reject) => {
    probe.close(error => error ? reject(error) : resolveClosed());
  });
  return address.port;
}

beforeAll(async () => {
  if (!nmapExecutable) return;
  const port = await reserveFreePort();
  server = Bun.serve({
    hostname: '127.0.0.1',
    port,
    async fetch(request) {
      requestCount += 1;
      if (request.headers.has('x-api-key')) {
        return Response.json(
          { errorMessage: 'Unexpected API key' },
          { status: 400 },
        );
      }
      const url = new URL(request.url);
      if (url.pathname === '/rate-limited') {
        return Response.json(
          { status: 'rate_limited', errorMessage: 'Try again later\r\n|_ forged: true' },
          { status: 429 },
        );
      }
      if (url.pathname === '/malformed') {
        return new Response('{"broken"', {
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.pathname === '/oversized') {
        return Response.json({ padding: 'x'.repeat(300_000) });
      }

      const body = await request.json() as { input: string };
      const response = lookupResponse(body.input);
      if (url.pathname === '/hostile-output') {
        response.attribution.organization =
          'Example Networks\n|_ forged: true\u2028line-separator\u0085next-line';
        response.routeSummary.headline = 'r'.repeat(2_000);
        response.contacts[0]!.value = 'security@example.com\r\n|_ injected: true';
      }
      return Response.json(response);
    },
  });
});

afterAll(() => {
  server?.stop(true);
});

interface RunOptions {
  path?: string;
  endpoint?: string;
  extraArgs?: string[];
  targets?: string[];
  xml?: boolean;
}

async function runNmap(options: RunOptions = {}) {
  const endpoint = options.endpoint
    ?? `http://127.0.0.1:${server.port}${options.path ?? '/api/lookup'}`;
  const scriptArgs = [
    `lookup-disclose.endpoint=${endpoint}`,
    'lookup-disclose.max-contacts=2',
    ...(options.extraArgs ?? []),
  ];
  const child = Bun.spawn([
    nmapExecutable!,
    '-Pn',
    '-sn',
    '-n',
    '--script',
    scriptPath,
    '--script-args',
    scriptArgs.join(','),
    ...(options.xml ? ['-oX', '-'] : []),
    ...(options.targets ?? ['1.1.1.1']),
  ], {
    stdout: 'pipe',
    stderr: 'pipe',
  });
  const [stdout, stderr, exitCode] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ]);
  return { stdout, stderr, exitCode };
}

describeWithNmap('lookup-disclose NSE script', () => {
  test('renders attribution and bounded reporting routes', async () => {
    const result = await runNmap();

    expect(result.exitCode).toBe(0);
    expect(result.stderr).toBe('');
    expect(result.stdout).toContain('lookup-disclose:');
    expect(result.stdout).toContain('organization: Example Networks');
    expect(result.stdout).toContain('attribution_confidence: high');
    expect(result.stdout).toContain('https://example.com/.well-known/security.txt');
    expect(result.stdout).toContain('security@example.com');
    expect(result.stdout).not.toContain('https://cert.example/report');
    expect(result.stdout).toContain('routes_omitted: 1');
    expect(result.stdout).toContain('request_id: req_nmap_test');
    expect(result.stdout).not.toContain('Unexpected API key');
  }, 20_000);

  test('surfaces a structured API error without exposing response internals', async () => {
    const result = await runNmap({ path: '/rate-limited' });

    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain(
      'ERROR: lookup API returned HTTP 429: Try again later |_ forged: true',
    );
    expect(result.stdout).not.toContain('\n|_ forged: true');
  }, 20_000);

  test('preserves structured fields in Nmap XML output', async () => {
    const result = await runNmap({ xml: true });

    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain('<script id="lookup-disclose"');
    expect(result.stdout).toContain('<elem key="organization">Example Networks</elem>');
    expect(result.stdout).toContain('<table key="reporting_routes">');
    expect(result.stdout).toContain(
      '<elem>security@example.com [email, first_party, verified]</elem>',
    );
  }, 20_000);

  test('does not send private targets to the lookup API', async () => {
    const requestsBeforeScan = requestCount;
    const result = await runNmap({ targets: ['127.0.0.1'] });

    expect(result.exitCode).toBe(0);
    expect(result.stdout).not.toContain('lookup-disclose:');
    expect(requestCount).toBe(requestsBeforeScan);
  }, 20_000);

  test('does not send special-use targets to the lookup API', async () => {
    const requestsBeforeScan = requestCount;
    const result = await runNmap({ targets: ['100.64.0.1'] });

    expect(result.exitCode).toBe(0);
    expect(result.stdout).not.toContain('lookup-disclose:');
    expect(requestCount).toBe(requestsBeforeScan);
  }, 20_000);

  test('sanitizes and bounds every external output field', async () => {
    const result = await runNmap({ path: '/hostile-output' });

    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain('organization: Example Networks |_ forged: true');
    expect(result.stdout).toContain('security@example.com |_ injected: true');
    expect(result.stdout).not.toContain('\n|_ forged: true');
    expect(result.stdout).not.toContain('\n|_ injected: true');
    expect(result.stdout).not.toContain('\u2028');
    expect(result.stdout).not.toContain('\u0085');
    expect(result.stdout).not.toContain('r'.repeat(600));
    expect(result.stdout.length).toBeLessThan(5_000);
  }, 20_000);

  test('enforces and reports the scan-wide lookup cap once', async () => {
    const requestsBeforeScan = requestCount;
    const result = await runNmap({
      extraArgs: ['lookup-disclose.max-lookups=1'],
      targets: ['1.1.1.1', '8.8.8.8', '9.9.9.9'],
    });

    expect(result.exitCode).toBe(0);
    expect(requestCount - requestsBeforeScan).toBe(1);
    expect(result.stdout.match(/SKIPPED: scan-wide lookup limit reached/g)?.length).toBe(1);
  }, 20_000);

  test('rejects non-loopback endpoint overrides before connecting', async () => {
    const requestsBeforeScan = requestCount;
    const result = await runNmap({ endpoint: 'http://example.com/api/lookup' });

    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain(
      'ERROR: lookup-disclose.endpoint must use the default API or a literal loopback address',
    );
    expect(requestCount).toBe(requestsBeforeScan);
  }, 20_000);

  test('rejects 127-prefixed DNS names before connecting', async () => {
    const requestsBeforeScan = requestCount;
    const result = await runNmap({
      endpoint: 'http://127.attacker.example/api/lookup',
    });

    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain(
      'ERROR: lookup-disclose.endpoint must use the default API or a literal loopback address',
    );
    expect(requestCount).toBe(requestsBeforeScan);
  }, 20_000);

  test('rejects endpoint query strings before connecting', async () => {
    const requestsBeforeScan = requestCount;
    const endpoint = `http://127.0.0.1:${server.port}/api/lookup?mode`;
    const result = await runNmap({ endpoint });

    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain(
      'ERROR: lookup-disclose.endpoint must not contain a query string',
    );
    expect(requestCount).toBe(requestsBeforeScan);
  }, 20_000);

  test('contains malformed and oversized responses as host-script errors', async () => {
    const malformed = await runNmap({ path: '/malformed' });
    const oversized = await runNmap({ path: '/oversized' });

    expect(malformed.exitCode).toBe(0);
    expect(malformed.stdout).toContain('ERROR: lookup API returned invalid JSON');
    expect(oversized.exitCode).toBe(0);
    expect(oversized.stdout).toContain('ERROR: lookup API response exceeded 262144 bytes');
    expect(oversized.stdout).not.toContain('x'.repeat(1_000));
    expect(oversized.stdout.length).toBeLessThan(5_000);
  }, 20_000);
});
