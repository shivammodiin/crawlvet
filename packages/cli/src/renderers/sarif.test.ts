import { CHECK_REGISTRY, type CheckStatus, checkDomainLabel } from '@crawlvet/core';
import { getPlaybook } from '@crawlvet/playbooks';
import { describe, expect, it } from 'vitest';
import {
  type CliCheckResult,
  type CliReport,
  type CliStatus,
  normalizeReport,
} from '../normalize.ts';
import {
  buildSarifRules,
  renderSarif,
  renderSarifString,
  SARIF_SCHEMA_URI,
  SARIF_VERSION,
} from './sarif.ts';

function makeResults(statuses: Partial<Record<number, CheckStatus>>): CliCheckResult[] {
  return CHECK_REGISTRY.map((definition) => {
    const status: CliStatus = statuses[definition.id] ?? 'PASS';
    const result: CliCheckResult = {
      id: definition.id,
      key: definition.key,
      title: definition.title,
      domain: checkDomainLabel(definition.id),
      domainCode: definition.domain,
      status,
      evidence: `Evidence for ${definition.key} (${status})`,
    };
    if (status === 'UNKNOWN') {
      return { ...result, reason: 'waf' };
    }
    return result;
  });
}

function makeNormalizedReport(
  statuses: Partial<Record<number, CheckStatus>> = {},
  target = 'https://example.com',
): CliReport {
  return {
    checkSetVersion: 'v3',
    target,
    requestedProfile: 'auto',
    effectiveProfile: 'saas',
    results: makeResults(statuses),
    bots: [],
    requestsUsed: 5,
    maxRequests: 10,
  };
}

describe('SARIF 2.1.0 renderer', () => {
  it('emits the exact schema, version and driver metadata', () => {
    const log = renderSarif(makeNormalizedReport());
    expect(log.$schema).toBe('https://json.schemastore.org/sarif-2.1.0.json');
    expect(log.$schema).toBe(SARIF_SCHEMA_URI);
    expect(log.version).toBe('2.1.0');
    expect(log.version).toBe(SARIF_VERSION);
    const run = log.runs[0];
    expect(run).toBeDefined();
    expect(run?.tool.driver.name).toBe('crawlvet');
    expect(run?.tool.driver.version).toBe('1.0.0');
    expect(run?.tool.driver.informationUri).toBe('https://github.com/shivammodiin/crawlvet');
    expect(run?.invocations[0]?.executionSuccessful).toBe(true);
  });

  it('declares all 20 checks as rules with CV001..CV020 ids and playbook help', () => {
    const log = renderSarif(makeNormalizedReport());
    const rules = log.runs[0]?.tool.driver.rules ?? [];
    expect(rules).toHaveLength(20);
    expect(rules.map((rule) => rule.id)).toEqual(
      Array.from({ length: 20 }, (_, index) => `CV${String(index + 1).padStart(3, '0')}`),
    );
    for (const [index, rule] of rules.entries()) {
      const definition = CHECK_REGISTRY[index];
      expect(definition).toBeDefined();
      if (definition === undefined) {
        continue;
      }
      expect(rule.id).toBe(`CV${String(definition.id).padStart(3, '0')}`);
      expect(rule.name).toBe(definition.key);
      expect(rule.shortDescription.text).toBe(definition.title);
      expect(rule.fullDescription.text.length).toBeGreaterThan(0);
      expect(rule.helpUri).toBe(
        `https://github.com/shivammodiin/crawlvet/blob/main/docs/checks.md#${definition.key}`,
      );
      const playbook = getPlaybook(definition.id);
      if (playbook === undefined) {
        throw new Error(`Missing playbook for ${rule.id}`);
      }
      const { text, markdown } = rule.help;
      const platforms = { generic: 'Generic', wordpress: 'WordPress', cloudflare: 'Cloudflare' };
      const plainSteps = playbook.steps.map(
        (step, i) => `${i + 1}. [${platforms[step.platform]}] ${step.text}`,
      );
      const markdownSteps = playbook.steps.map(
        (step, i) => `${i + 1}. **${platforms[step.platform]}:** ${step.text}`,
      );
      expect(text, rule.id).toContain(`Steps:\n${plainSteps.join('\n')}\n\n`);
      expect(text, rule.id).toContain(`\n\nExpected signal: ${playbook.expectedSignal}\n\n`);
      expect(text, rule.id).toContain(
        `\n\nRe-check window: T+${playbook.verificationDays} days\n\n`,
      );
      expect(text, rule.id).toContain(`\n\nRollback: ${playbook.rollback}`);

      expect(markdown, rule.id).toContain(`## ${playbook.title}\n`);
      expect(markdown, rule.id).toContain(`### Steps\n${markdownSteps.join('\n')}\n\n`);
      expect(markdown, rule.id).toContain(
        `\n\n### Expected signal\n${playbook.expectedSignal}\n\n`,
      );
      expect(markdown, rule.id).toContain(
        `- **Re-check window:** T+${playbook.verificationDays}\n`,
      );
      expect(markdown, rule.id).toContain(`\n\n### Rollback\n${playbook.rollback}`);
      expect(rule.properties.checkId).toBe(definition.id);
    }
  });

  it('maps FAIL to error and WARN to warning, and excludes PASS/NOT_APPLICABLE/UNKNOWN', () => {
    const report = makeNormalizedReport({
      3: 'FAIL',
      10: 'WARN',
      6: 'UNKNOWN',
      12: 'NOT_APPLICABLE',
      20: 'WARN',
    });
    const log = renderSarif(report);
    const run = log.runs[0];
    const results = run?.results ?? [];
    expect(results.map((result) => result.ruleId)).toEqual(['CV003', 'CV010', 'CV020']);
    const byRule = new Map(results.map((result) => [result.ruleId, result]));
    expect(byRule.get('CV003')?.level).toBe('error');
    expect(byRule.get('CV010')?.level).toBe('warning');
    expect(byRule.get('CV020')?.level).toBe('warning');
    expect(byRule.has('CV006')).toBe(false);
    expect(byRule.has('CV012')).toBe(false);
    expect(byRule.has('CV001')).toBe(false);
    for (const result of results) {
      expect(result.level).not.toBe('none');
      expect(result.message.text.length).toBeGreaterThan(0);
      expect(result.locations[0]?.physicalLocation.artifactLocation.uri).toBe(
        'https://example.com',
      );
      expect(result.ruleIndex).toBeGreaterThanOrEqual(0);
      expect(result.ruleIndex).toBeLessThan(20);
    }
    const ruleIds = run?.tool.driver.rules ?? [];
    const errorResult = byRule.get('CV003');
    if (errorResult !== undefined) {
      expect(ruleIds[errorResult.ruleIndex]?.id).toBe('CV003');
    }
  });

  it('attaches a coverage summary with unknownCount on invocations and run', () => {
    const report = makeNormalizedReport({
      3: 'FAIL',
      10: 'WARN',
      6: 'UNKNOWN',
      12: 'NOT_APPLICABLE',
    });
    const log = renderSarif(report);
    const invocation = log.runs[0]?.invocations[0];
    expect(invocation?.executionSuccessful).toBe(true);
    const summary = invocation?.properties.coverageSummary;
    expect(summary).toBeDefined();
    expect(summary?.unknownCount).toBe(1);
    expect(summary?.failCount).toBe(1);
    expect(summary?.warnCount).toBe(1);
    expect(summary?.notApplicableCount).toBe(1);
    expect(summary?.passCount).toBe(16);
    expect(summary?.observedCount).toBe(18);
    expect(summary?.checkCount).toBe(20);
    expect(summary?.requestsUsed).toBe(5);
    expect(summary?.maxRequests).toBe(10);
    expect(log.runs[0]?.properties.coverageSummary.unknownCount).toBe(1);
  });

  it('never emits UNKNOWN as an error result', () => {
    const report = makeNormalizedReport({ 6: 'UNKNOWN', 3: 'FAIL' });
    const log = renderSarif(report);
    const results = log.runs[0]?.results ?? [];
    expect(results).toHaveLength(1);
    expect(results[0]?.ruleId).toBe('CV003');
    expect(results.some((result) => result.ruleId === 'CV006')).toBe(false);
  });

  it('falls back to index.html when the target is empty and stays JSON serializable', () => {
    const log = renderSarif(makeNormalizedReport({ 3: 'FAIL' }, ''));
    expect(log.runs[0]?.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe(
      'index.html',
    );

    const text = renderSarifString(makeNormalizedReport({ 3: 'FAIL' }));
    const parsed = JSON.parse(text) as { version: string; runs: unknown[] };
    expect(parsed.version).toBe('2.1.0');
    expect(parsed.runs).toHaveLength(1);
    expect(text.endsWith('\n')).toBe(true);
  });

  it('buildSarifRules is deterministic', () => {
    const first = buildSarifRules();
    const second = buildSarifRules();
    expect(first).toEqual(second);
    expect(first).toHaveLength(20);
  });

  it('normalizes a raw v3 CheckReport fixture before rendering', () => {
    const raw = {
      schemaVersion: '3',
      checkSetVersion: 'v3',
      target: 'https://example.org',
      profile: 'auto',
      effectiveProfile: 'publisher',
      requestsUsed: 3,
      maxRequests: 10,
      results: CHECK_REGISTRY.map((definition) => ({
        id: definition.id,
        key: definition.key,
        title: definition.title,
        status: definition.id === 16 ? 'FAIL' : 'PASS',
        evidence: [`line one for ${definition.key}`, 'line two'],
      })),
      robots: { fetched: true, bots: [] },
    };
    const report = normalizeReport(raw);
    const log = renderSarif(report);
    const results = log.runs[0]?.results ?? [];
    expect(results).toHaveLength(1);
    expect(results[0]?.ruleId).toBe('CV016');
    expect(results[0]?.level).toBe('error');
    expect(results[0]?.message.text).toContain('line one for ads-txt-hygiene; line two');
    expect(log.runs[0]?.invocations[0]?.properties.coverageSummary.effectiveProfile).toBe(
      'publisher',
    );
  });

  it('strips control chars and rejects unsafe schemes in location URI', () => {
    const cases: [string, string][] = [
      ['javascript:alert(1)', 'index.html'],
      ['java\nscript:alert(1)', 'index.html'],
      ['data:text/html,<script>', 'index.html'],
      ['//evil.example/path', 'index.html'],
      ['https://example.com/\r\npage\u0000', 'https://example.com/page'],
      ['site/index.html', 'site/index.html'],
    ];
    for (const [target, expected] of cases) {
      const log = renderSarif(makeNormalizedReport({ 3: 'FAIL' }, target));
      expect(
        log.runs[0]?.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri,
        JSON.stringify(target),
      ).toBe(expected);
    }
  });
});
