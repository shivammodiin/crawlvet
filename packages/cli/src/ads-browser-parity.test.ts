import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { analyzeAdsTxt } from '@crawlvet/checker';
import { describe, expect, it } from 'vitest';
import { type CliIo, runCli } from './cli.ts';
import { decodeTextBuffer } from './read-text-safe.ts';

// Execute the shipped asset, not a copy of its parser. Defer UI initialization;
// no DOM implementation, network, or browser dependency is provided to the VM.
const browserAnalyze: typeof analyzeAdsTxt = runInNewContext(
  `${readFileSync(new URL('../../../site/assets/ads-tool.js', import.meta.url), 'utf8')}\nanalyzeAdsTxt;`,
  { TextEncoder, document: { readyState: 'loading', addEventListener() {} } },
);
const seller = 'exchange.example, account-42, DIRECT, cert-a';
const limit = 128 * 1024;

function commonResult(text: string) {
  const result = browserAnalyze(text);
  if (!result.ok) return result;
  // validSellerLines is a browser-only config-builder output, not CLI analysis.
  return {
    ok: result.ok,
    direct: result.direct,
    reseller: result.reseller,
    directives: result.directives,
    problems: result.problems,
    issues: result.issues,
  };
}

async function cliAnalysis(text: string) {
  let stdout = '';
  let stderr = '';
  const unexpected = async (): Promise<never> => {
    throw new Error('Unexpected I/O in offline ads parity fixture');
  };
  const io: CliIo = {
    stdout: (value) => {
      stdout += value;
    },
    stderr: (value) => {
      stderr += value;
    },
    env: {},
    isTty: false,
    readStdin: async () => text,
    readFile: unexpected,
    writeFile: unexpected,
    readDir: unexpected,
    fetchText: unexpected,
  };
  const code = await runCli(['ads', '-', '--format', 'json', '--no-color'], { io });
  return { code, stdout, stderr };
}

// IAB ads.txt 1.1 sections 3.2, 3.4 and 3.5.1:
// https://iabtechlab.com/wp-content/uploads/2022/04/Ads.txt-1.1.pdf
// These are structural-lint fixtures, not seller authorization or ISO/PSL lookups.
const fixtures = [
  {
    name: 'uppercase owner and global/regional manager declarations',
    text: [
      'OWNERDOMAIN=publisher.example',
      'MANAGERDOMAIN=manager.example',
      'MANAGERDOMAIN=regional.test, US',
      'MANAGERDOMAIN=regional.test, IN',
      seller,
    ].join('\n'),
    expected: { direct: 1, reseller: 0, directives: 4, problems: 0 },
  },
  {
    name: 'BOM, mixed CRLF/CR/LF, whitespace and trailing comments',
    text:
      `\uFEFFOWNERDOMAIN=publisher.example # owner\r\n# comment\r${seller} # seller\n` +
      'other.test, account-84, reseller # optional certificate omitted\r\n',
    expected: { direct: 1, reseller: 1, directives: 1, problems: 0 },
  },
  {
    name: 'certificate variants and conflicting relationship reference the first record',
    text: [
      seller,
      'EXCHANGE.EXAMPLE, account-42, direct, CERT-A',
      'exchange.example, account-42, DIRECT, cert-b',
      'exchange.example, account-42, RESELLER, cert-b',
    ].join('\n'),
    expected: {
      direct: 1,
      reseller: 0,
      directives: 0,
      problems: 3,
      issues: [
        {
          line: 2,
          message:
            'Duplicate seller record compared with line 1. Confirm with the advertising system.',
        },
        {
          line: 3,
          message:
            'Different certificate compared with line 1. Confirm with the advertising system.',
        },
        {
          line: 4,
          message:
            'Conflicting relationship compared with line 1. Confirm with the advertising system.',
        },
      ],
    },
  },
  {
    name: 'malformed records and directives do not count as usable sellers',
    text: [
      seller,
      'OWNERDOMAIN=https://publisher.example',
      'SUBDOMAIN=',
      'UNKNOWN=value',
      'other.test, account-84, MAYBE',
      'other.test, account-84, DIRECT,',
      'other.test, account-84, DIRECT, cert-b, extra',
    ].join('\n'),
    expected: { direct: 1, reseller: 0, directives: 3, problems: 6 },
  },
  {
    name: 'issue display cap preserves total problem count',
    text: [seller, ...Array.from({ length: 105 }, () => 'SUBDOMAIN=')].join('\n'),
    expected: { direct: 1, reseller: 0, directives: 105, problems: 105 },
  },
  {
    name: '2500 logical lines including trailing empty line',
    text: `${seller}${'\n'.repeat(2499)}`,
    expected: { direct: 1, reseller: 0, directives: 0, problems: 0 },
  },
  {
    name: 'decoded text exactly at the UTF-8 byte limit after BOM removal',
    text: `\uFEFF${seller}\n#${'a'.repeat(limit - seller.length - 2)}`,
    expected: { direct: 1, reseller: 0, directives: 0, problems: 0 },
  },
];

describe('ads CLI/browser structural parity (offline)', () => {
  it.each(['utf8', 'utf16le', 'utf16be'])('matches decoded %s BOM input', async (encoding) => {
    const text = `OWNERDOMAIN=publisher.example\r\n${seller}\r\n`;
    const bytes = Buffer.from(`\uFEFF${text}`, encoding === 'utf8' ? 'utf8' : 'utf16le');
    if (encoding === 'utf16be') bytes.swap16();
    const decoded = decodeTextBuffer(bytes);
    expect(decoded).toBe(text);
    const browser = commonResult(text);
    expect(browser).toMatchObject({ ok: true, direct: 1, directives: 1, problems: 0 });
    const cli = await cliAnalysis(decoded);
    expect(cli.code).toBe(0);
    expect(cli.stderr).toBe('');
    expect(JSON.parse(cli.stdout)).toEqual(browser);
  });
  it.each(fixtures)('$name', async ({ text, expected }) => {
    const browser = commonResult(text);
    expect(browser).toMatchObject({ ok: true, ...expected });
    expect(browser).toEqual(analyzeAdsTxt(text.replace(/^\uFEFF/, '')));
    const cli = await cliAnalysis(text);
    expect(cli.code).toBe(0);
    expect(cli.stderr).toBe('');
    expect(JSON.parse(cli.stdout)).toEqual(browser);
    if (browser.ok) expect(browser.issues).toHaveLength(Math.min(browser.problems, 100));
  });

  it.each([
    ['2501 lines', `${seller}${'\n'.repeat(2500)}`, '2,500 lines'],
    ['NUL', `${seller}\u0000`, 'plain text'],
    [
      'UTF-8 byte overflow with fewer UTF-16 code units',
      `#${'\u00e9'.repeat(limit / 2)}`,
      '128 KiB',
    ],
    ['ASCII byte overflow', `#${'a'.repeat(limit)}`, '128 KiB'],
    // The browser API receives decoded strings, not files. Incorrectly reading
    // UTF-16 as UTF-8 retains NULs; this is not the CLI BOM-aware decoder.
    [
      'UTF-16LE bytes misdecoded as UTF-8',
      Buffer.from(`\uFEFF${seller}`, 'utf16le').toString('utf8'),
      'plain text',
    ],
  ])('rejects %s without partial analysis', async (_name, text, reason) => {
    const browser = commonResult(text);
    expect(browser).toEqual(analyzeAdsTxt(text));
    expect(browser.ok).toBe(false);
    if (browser.ok) throw new Error('Expected rejected input');
    expect(browser.reason).toContain(reason);
    const cli = await cliAnalysis(text);
    expect(cli.code).toBe(1);
    expect(cli.stdout).toBe('');
    expect(cli.stderr).toContain(browser.reason);
  });
});
