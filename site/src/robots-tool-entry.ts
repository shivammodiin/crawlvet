/**
 * Browser-only /robots-txt-checker/ controller.
 * Imports `analyzeRobotsTxt` directly from `@crawlvet/checker` so the browser debugger
 * stays 100% identical to the CLI & MCP engine (including AdsBot-Google / Mediapartners-Google
 * special-case wildcard ignore and exact winning-rule line traces).
 * Zero network calls, zero browser storage, zero cookies, pure DOM only.
 */

import {
  analyzeRobotsTxt,
  normalizeRobotsPath,
  type RobotsDecisionReason,
  type RobotsDecisionTrace,
} from '../../packages/checker/src/parsers/robots-txt-analysis.ts';

const SEARCH_AD_BOTS = new Set(['Googlebot', 'AdsBot-Google', 'Mediapartners-Google']);

const BOT_GROUPS = [
  {
    key: 'search_ad',
    label: 'Search & Ad',
    bots: ['Googlebot', 'AdsBot-Google', 'Mediapartners-Google'],
  },
  {
    key: 'ai_search',
    label: 'AI Search',
    bots: ['OAI-SearchBot', 'ChatGPT-User', 'PerplexityBot'],
  },
  {
    key: 'ai_training',
    label: 'AI Training',
    bots: ['Google-Extended', 'GPTBot', 'ClaudeBot', 'CCBot'],
  },
] as const;

interface RobotsPreset {
  readonly id: string;
  readonly label: string;
  readonly content: string;
  readonly paths: string;
}

const PRESETS: readonly RobotsPreset[] = [
  {
    id: 'allow-search-block-ai',
    label: 'Allow Search / Block AI Training',
    paths: '/, /blog, /pricing, /api',
    content: [
      '# Allow search & AI search; block AI training crawlers',
      'User-agent: *',
      'Allow: /',
      'Disallow: /api/',
      'Disallow: /search',
      '',
      'User-agent: Googlebot',
      'Allow: /',
      'Disallow: /api/',
      '',
      'User-agent: OAI-SearchBot',
      'Allow: /',
      '',
      'User-agent: ChatGPT-User',
      'Allow: /',
      '',
      'User-agent: PerplexityBot',
      'Allow: /',
      '',
      'User-agent: Google-Extended',
      'Disallow: /',
      '',
      'User-agent: GPTBot',
      'Disallow: /',
      '',
      'User-agent: ClaudeBot',
      'Disallow: /',
      '',
      'User-agent: CCBot',
      'Disallow: /',
      '',
      'Sitemap: https://example.com/sitemap.xml',
    ].join('\n'),
  },
  {
    id: 'open-all',
    label: 'Open to All',
    paths: '/, /blog, /docs, /pricing',
    content: [
      '# Open policy — all search, ad, and AI crawlers allowed',
      'User-agent: *',
      'Allow: /',
      '',
      'Sitemap: https://example.com/sitemap.xml',
    ].join('\n'),
  },
  {
    id: 'strict-publisher',
    label: 'Strict Publisher',
    paths: '/, /articles, /wp-admin/, /api',
    content: [
      '# Strict publisher policy — keep search & ad bots open, block training & admin paths',
      'User-agent: *',
      'Allow: /',
      'Disallow: /wp-admin/',
      'Disallow: /api/',
      'Disallow: /preview/',
      '',
      'User-agent: AdsBot-Google',
      'Allow: /',
      '',
      'User-agent: Mediapartners-Google',
      'Allow: /',
      '',
      'User-agent: OAI-SearchBot',
      'Allow: /',
      '',
      'User-agent: ChatGPT-User',
      'Allow: /',
      '',
      'User-agent: PerplexityBot',
      'Disallow: /',
      '',
      'User-agent: Google-Extended',
      'Disallow: /',
      '',
      'User-agent: GPTBot',
      'Disallow: /',
      '',
      'User-agent: ClaudeBot',
      'Disallow: /',
      '',
      'User-agent: CCBot',
      'Disallow: /',
      '',
      'Sitemap: https://publisher.example.com/sitemap.xml',
    ].join('\n'),
  },
  {
    id: 'staging-disallow-trap',
    label: 'Staging Disallow Trap',
    paths: '/, /blog, /pricing, /api',
    content: [
      '# Common staging accident copied to production',
      '# Check #3 warns when Googlebot is blocked on /.',
      '# Note: AdsBot-Google and Mediapartners-Google ignore User-agent: * unless explicitly named.',
      'User-agent: *',
      'Disallow: /',
    ].join('\n'),
  },
];

function makeEl<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function selectTextareaLine(textarea: HTMLTextAreaElement, lineNumber: number): void {
  const lines = textarea.value.split('\n');
  const clamped = Math.max(1, Math.min(lineNumber, lines.length));
  let start = 0;
  for (let i = 0; i < clamped - 1; i += 1) {
    start += (lines[i]?.length ?? 0) + 1;
  }
  const end = start + (lines[clamped - 1]?.length ?? 0);
  textarea.focus();
  textarea.setSelectionRange(start, end);
  const style = window.getComputedStyle(textarea);
  const lineHeight = Number.parseFloat(style.lineHeight) || 20;
  textarea.scrollTop = Math.max(0, (clamped - 4) * lineHeight);
}

function shortenPattern(pattern: string): string {
  if (pattern.length <= 14) return pattern;
  return `${pattern.slice(0, 12)}…`;
}

function describeReason(reason: RobotsDecisionReason, bot: string): string {
  switch (reason) {
    case 'matched_rule':
      return 'Longest matching directive in the effective group determined the verdict.';
    case 'tie_break_allow_wins':
      return 'Allow and Disallow tied on longest pattern length; RFC 9309 tie-break favors Allow.';
    case 'special_bot_ignores_wildcard':
      return `${bot} ignores User-agent: * per Google special-case rules unless explicitly named; allowed by default.`;
    case 'default_allow_no_matching_rule':
      return 'Group matched, but no rule matched this path; allowed by default.';
    case 'default_allow_no_matching_group':
      return 'No matching User-agent group found; allowed by default.';
  }
}

function cellRuleBadge(trace: RobotsDecisionTrace): string {
  if (trace.winningRule) {
    return `L${trace.winningRule.line} · ${shortenPattern(trace.winningRule.pattern)}`;
  }
  if (trace.reason === 'special_bot_ignores_wildcard') {
    return 'Ignores *';
  }
  return 'Default';
}

function buildConfigSnippet(
  bots: readonly { readonly bot: string; readonly allowedHome: boolean | null }[],
): string {
  const robotsMap: Record<string, 'allow' | 'disallow'> = {};
  for (const entry of bots) {
    robotsMap[entry.bot] = entry.allowedHome === false ? 'disallow' : 'allow';
  }
  return JSON.stringify(
    {
      expect: {
        robots: robotsMap,
      },
    },
    null,
    2,
  );
}

function buildTextReport(
  columns: readonly string[],
  groupsCount: number,
  sitemaps: readonly string[],
  warnings: readonly string[],
  traceMap: ReadonlyMap<string, RobotsDecisionTrace>,
): string {
  const lines: string[] = [];
  lines.push('CrawlVet robots.txt 10-bot matrix (local browser debugger)');
  lines.push(`Paths: ${columns.join(', ')}`);
  lines.push(
    `Groups: ${groupsCount} | Sitemaps: ${sitemaps.length} | Warnings: ${warnings.length}`,
  );
  for (const group of BOT_GROUPS) {
    lines.push('');
    lines.push(`[${group.label}]`);
    for (const bot of group.bots) {
      const parts = columns.map((path) => {
        const trace = traceMap.get(`${bot}\0${path}`);
        const verdict = trace?.allowed === false ? 'block' : 'allow';
        const ruleNote = trace?.winningRule
          ? ` (L${trace.winningRule.line} ${trace.winningRule.directive}: ${trace.winningRule.pattern})`
          : trace?.reason === 'special_bot_ignores_wildcard'
            ? ' (ignores *)'
            : '';
        return `${path} ${verdict}${ruleNote}`;
      });
      lines.push(`- ${bot}: ${parts.join(' | ')}`);
    }
  }
  if (sitemaps.length > 0) {
    lines.push('');
    lines.push(`Sitemaps: ${sitemaps.join(', ')}`);
  }
  if (warnings.length > 0) {
    lines.push('');
    lines.push(`Warnings (${warnings.length}): ${warnings.join(' ')}`);
  }
  return lines.join('\n');
}

function initRobotsTool(): void {
  const input = document.getElementById('robots-input') as HTMLTextAreaElement | null;
  const pathsInput = document.getElementById('robots-paths') as HTMLInputElement | null;
  const runButton = document.getElementById('robots-run') as HTMLButtonElement | null;
  const resetButton = document.getElementById('robots-reset-sample') as HTMLButtonElement | null;
  const presetButtons = [...document.querySelectorAll<HTMLButtonElement>('[data-robots-preset]')];
  const resultsContainer = document.getElementById('robots-results');
  const reportOut = document.getElementById('robots-report-out') as HTMLTextAreaElement | null;
  const configOut = document.getElementById('robots-config-out') as HTMLTextAreaElement | null;
  const configBuilderHref = resultsContainer?.dataset.configBuilderHref ?? '../config-builder/';

  if (!input || !pathsInput || !runButton || !resultsContainer) return;

  let activePresetId: string = PRESETS[0]?.id ?? '';
  let selectedCellKey = 'Googlebot\0/';

  const syncPresetButtons = (): void => {
    for (const btn of presetButtons) {
      btn.setAttribute(
        'aria-pressed',
        btn.dataset.robotsPreset === activePresetId ? 'true' : 'false',
      );
    }
  };

  const applyPreset = (presetId: string): void => {
    const preset = PRESETS.find((p) => p.id === presetId) ?? PRESETS[0];
    if (!preset) return;
    activePresetId = preset.id;
    input.value = preset.content;
    pathsInput.value = preset.paths;
    selectedCellKey = 'Googlebot\0/';
    syncPresetButtons();
    run();
  };

  const showError = (message: string): void => {
    resultsContainer.replaceChildren();
    const panel = makeEl('div', 'callout compare-callout-warn');
    panel.append(
      makeEl('strong', undefined, 'Could not analyze robots.txt. '),
      document.createTextNode(message),
    );
    resultsContainer.append(panel);
    if (reportOut) reportOut.value = '';
    if (configOut) configOut.value = '';
  };

  const run = (): void => {
    const rawPaths = pathsInput.value
      .split(/[\n,]+/)
      .map((part) => normalizeRobotsPath(part))
      .filter((path): path is string => path !== null);
    const columns: string[] = [];
    for (const path of ['/', ...rawPaths]) {
      if (!columns.includes(path)) columns.push(path);
    }

    const analysis = analyzeRobotsTxt(input.value, columns);
    if (!analysis.ok) {
      showError(analysis.reason);
      return;
    }

    const traceMap = new Map<string, RobotsDecisionTrace>();
    for (const trace of analysis.traces) {
      traceMap.set(`${trace.bot}\0${trace.path}`, trace);
    }

    if (!traceMap.has(selectedCellKey)) {
      selectedCellKey = `Googlebot\0${columns[0] ?? '/'}`;
    }

    resultsContainer.replaceChildren();

    const head = makeEl('div', 'result-head');
    head.setAttribute('data-copy-wrap', '');
    head.append(makeEl('strong', undefined, 'Simulation results'));

    const actions = makeEl('div', 'tool-actions');
    actions.style.margin = '0';

    const copyReportBtn = makeEl('button', 'btn btn-small', 'Copy Markdown / Slack report');
    copyReportBtn.type = 'button';
    copyReportBtn.setAttribute('data-copy-target', '#robots-report-out');

    const copyConfigBtn = makeEl(
      'button',
      'btn btn-small',
      'Copy as crawlvet.config.json expect.robots',
    );
    copyConfigBtn.type = 'button';
    copyConfigBtn.setAttribute('data-copy-target', '#robots-config-out');

    const copyStatus = makeEl('span', 'copy-status');
    copyStatus.setAttribute('role', 'status');
    copyStatus.setAttribute('aria-live', 'polite');

    actions.append(copyReportBtn, copyConfigBtn, copyStatus);
    head.append(actions);
    resultsContainer.append(head);

    const stats = makeEl('div', 'stat-grid');
    const statData: readonly [string, string][] = [
      [String(analysis.groups.length), 'User-agent groups'],
      [String(analysis.sitemaps.length), 'Sitemap declarations'],
      [String(analysis.warnings.length), 'Warnings'],
      [String(columns.length), 'Paths tested'],
    ];
    for (const [value, label] of statData) {
      const stat = makeEl('div', 'stat');
      stat.append(makeEl('span', 'stat-value', value), makeEl('span', 'stat-label', label));
      stats.append(stat);
    }
    resultsContainer.append(stats);

    const blockedSearchBots = analysis.bots.filter(
      (entry) =>
        SEARCH_AD_BOTS.has(entry.bot) && traceMap.get(`${entry.bot}\0/`)?.allowed === false,
    );
    if (blockedSearchBots.length > 0) {
      const warnCallout = makeEl('div', 'callout compare-callout-warn');
      warnCallout.setAttribute('role', 'alert');
      const names = blockedSearchBots.map((b) => b.bot).join(', ');
      warnCallout.append(
        makeEl('strong', undefined, 'Check #3 (robots-access) WARN: '),
        document.createTextNode(
          `${names} is blocked on /. Search & Ad crawlers drive check #3 verdicts. Note that AdsBot-Google and Mediapartners-Google ignore User-agent: * unless named in their own group.`,
        ),
      );
      resultsContainer.append(warnCallout);
    }

    if (analysis.warnings.length > 0) {
      const warnList = makeEl('ul', 'warning-list');
      for (const warning of analysis.warnings) {
        warnList.append(makeEl('li', undefined, warning));
      }
      resultsContainer.append(warnList);
    }

    if (analysis.sitemaps.length > 0) {
      const sites = makeEl('p', 'small muted');
      sites.style.marginTop = '0.6rem';
      sites.textContent = `Sitemaps: ${analysis.sitemaps.join(', ')}`;
      resultsContainer.append(sites);
    }

    const inspector = makeEl('div', 'rule-inspector');
    inspector.setAttribute('role', 'region');
    inspector.setAttribute('aria-label', 'Winning Rule Inspector');
    inspector.setAttribute('aria-live', 'polite');
    inspector.setAttribute('aria-atomic', 'true');

    const renderInspector = (key: string): void => {
      const trace = traceMap.get(key);
      if (!trace) return;
      inspector.replaceChildren();
      const top = makeEl('div', 'rule-inspector-head');
      top.append(
        makeEl('strong', undefined, 'Winning Rule Inspector · '),
        makeEl('code', undefined, trace.bot),
        document.createTextNode(' on '),
        makeEl('code', undefined, trace.path),
        document.createTextNode(' '),
        makeEl(
          'span',
          `pill ${trace.allowed ? 'pill-ok' : 'pill-danger'}`,
          trace.allowed ? 'ALLOW' : 'BLOCK',
        ),
      );

      const detail = makeEl('p', 'small rule-inspector-detail');
      const groupPart =
        trace.matchedGroup !== null
          ? `Group: User-agent: ${trace.matchedGroup}${trace.matchedGroupLine ? ` (line ${trace.matchedGroupLine})` : ''}`
          : 'Group: none matched';
      const rulePart = trace.winningRule
        ? `Winning rule: ${trace.winningRule.directive}: ${trace.winningRule.pattern} (line ${trace.winningRule.line})`
        : 'Winning rule: none (default allow)';
      detail.textContent = `${groupPart} · ${rulePart}. ${describeReason(trace.reason, trace.bot)}`;

      inspector.append(top, detail);

      const jumpLine = trace.winningRule?.line ?? trace.matchedGroupLine;
      if (jumpLine !== null) {
        const jumpBtn = makeEl('button', 'btn btn-small', `Jump to line ${jumpLine}`);
        jumpBtn.type = 'button';
        jumpBtn.addEventListener('click', () => {
          selectTextareaLine(input, jumpLine);
        });
        inspector.append(jumpBtn);
      }
    };

    resultsContainer.append(inspector);

    const allCellButtons: HTMLButtonElement[] = [];

    for (const group of BOT_GROUPS) {
      const groupEl = makeEl('div', 'bot-group');
      groupEl.append(makeEl('h3', undefined, group.label));
      const header = makeEl('div', 'bot-row');
      header.style.setProperty('--paths', String(columns.length));
      header.append(makeEl('span', 'bot-header bot-name', 'Bot'));
      for (const path of columns) {
        header.append(makeEl('span', 'bot-header', path === '/' ? 'Home /' : path));
      }
      groupEl.append(header);

      for (const botName of group.bots) {
        const row = makeEl('div', 'bot-row');
        row.style.setProperty('--paths', String(columns.length));
        row.append(makeEl('span', 'bot-name', botName));

        for (const path of columns) {
          const cellKey = `${botName}\0${path}`;
          const trace = traceMap.get(cellKey);
          const allowed = trace?.allowed !== false;
          const badge = trace ? cellRuleBadge(trace) : 'Default';

          const btn = makeEl(
            'button',
            `bot-cell bot-cell-btn ${allowed ? 'decision-allow' : 'decision-block'}`,
          );
          btn.type = 'button';
          btn.dataset.cellKey = cellKey;
          btn.setAttribute('aria-pressed', cellKey === selectedCellKey ? 'true' : 'false');
          btn.setAttribute(
            'aria-label',
            `${botName} ${path}: ${allowed ? 'Allow' : 'Block'} (${badge})`,
          );
          btn.append(
            makeEl('span', 'bot-cell-verdict', allowed ? 'Allow' : 'Block'),
            makeEl('span', 'bot-cell-rule', badge),
          );

          btn.addEventListener('click', () => {
            selectedCellKey = cellKey;
            for (const other of allCellButtons) {
              other.setAttribute('aria-pressed', other === btn ? 'true' : 'false');
            }
            renderInspector(cellKey);
          });

          allCellButtons.push(btn);
          row.append(btn);
        }
        groupEl.append(row);
      }
      resultsContainer.append(groupEl);
    }

    renderInspector(selectedCellKey);

    const configSnippet = buildConfigSnippet(analysis.bots);
    if (configOut) configOut.value = configSnippet;
    if (reportOut) {
      reportOut.value = buildTextReport(
        columns,
        analysis.groups.length,
        analysis.sitemaps,
        analysis.warnings,
        traceMap,
      );
    }

    const configDetails = makeEl('details', 'config-snippet-details');
    const summary = makeEl('summary', undefined, 'Preview crawlvet.config.json expect.robots JSON');
    const pre = makeEl('pre');
    pre.append(makeEl('code', undefined, configSnippet));
    const builderNote = makeEl('p', 'small muted');
    builderNote.style.marginTop = '0.5rem';
    builderNote.append(document.createTextNode('Need full CI YAML + validation? '));
    const builderLink = makeEl('a', undefined, 'Open Config & CI Builder →');
    builderLink.href = configBuilderHref;
    builderNote.append(builderLink);
    configDetails.append(summary, pre, builderNote);
    resultsContainer.append(configDetails);
  };

  let debounceTimer: number | null = null;
  const runNow = (): void => {
    if (debounceTimer !== null) {
      window.clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    run();
  };
  const scheduleRun = (): void => {
    if (debounceTimer !== null) window.clearTimeout(debounceTimer);
    debounceTimer = window.setTimeout(() => {
      debounceTimer = null;
      run();
    }, 120);
  };

  for (const btn of presetButtons) {
    btn.addEventListener('click', () => {
      const presetId = btn.dataset.robotsPreset;
      if (presetId) applyPreset(presetId);
    });
  }

  runButton.addEventListener('click', runNow);
  input.addEventListener('input', () => {
    activePresetId = '';
    syncPresetButtons();
    scheduleRun();
  });
  pathsInput.addEventListener('input', scheduleRun);
  if (resetButton) {
    resetButton.addEventListener('click', () => {
      applyPreset(PRESETS[0]?.id ?? 'allow-search-block-ai');
    });
  }

  applyPreset(PRESETS[0]?.id ?? 'allow-search-block-ai');
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initRobotsTool);
} else {
  initRobotsTool();
}
