// Run with: node --test ui/rules_test.js
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, templateBody, items, SHARED, settle, jsonResponse } = require('./pagekit.js');

// A suppression for a check name nothing uses is saved but matches nothing;
// the server says so and the page must pass that on, not report plain success.
test('a suppression for an unknown check shows the server warning', async () => {
    const page = loadPage(templateBody('rules'), SHARED.concat(['rules.js']));
    page.respond('/api/v1/suppressions', 200, items([])); // the page's initial list
    const toasts = [];
    page.window.CSM.toast = (message, kind) => toasts.push({ message, kind });
    page.document.getElementById('suppress-check').value = 'webshel';
    page.document.getElementById('suppress-all-paths').checked = true;
    page.document.getElementById('suppression-form').dispatchEvent(new page.window.Event('submit'));
    await settle();
    const warning = 'No known check is named webshel; the rule matches nothing until a finding with that check appears.';
    page.respond('/api/v1/suppressions', 200, { ok: true, id: 'x', warning });
    await settle();
    assert.ok(toasts.some(t => t.kind === 'warning' && t.message.includes(warning)), JSON.stringify(toasts));
});

test('the rules list distinguishes mail holds from redirect evidence', async () => {
    const page = loadPage(templateBody('rules'), SHARED.concat(['rules.js']));
    page.respond('/api/v1/suppressions', 200, items([
        { check: 'email_spam_outbreak' },
        { check: 'email_filter_exfil' },
        { check: 'email_mailbox_compromise', path_pattern: 'alice@example.com' }
    ]));
    await settle();
    const warnings = page.document.querySelectorAll('#suppressions-content .text-warning');
    assert.equal(warnings.length, 2);
    assert.match(warnings[0].textContent, /outgoing mail holds/i);
    assert.match(warnings[1].textContent, /redirect.*evidence/i);
});

test('a failed suppression list load offers a retry', async () => {
    const page = loadPage(templateBody('rules'), SHARED.concat(['rules.js']));
    page.respond('/api/v1/suppressions', 500, { error: 'boom' });
    await settle();
    const host = page.document.getElementById('suppressions-content');
    const retry = host.querySelector('.csm-retry-btn');
    assert.ok(retry, 'no retry: ' + host.textContent);
    retry.click();
    await settle();
    page.respond('/api/v1/suppressions', 200, items([]));
    await settle();
    assert.match(host.textContent, /No suppression rules configured/);
});

test('a partly failed rule reload refreshes the counters', async () => {
    const page = loadPage(templateBody('rules'), SHARED.concat(['rules.js']));
    page.window.CSM.confirm = () => Promise.resolve();
    page.window.CSM.toast = () => {};
    await settle();
    const statusLoads = () => page.requests.filter(r => r.url.includes('/api/v1/rules/status')).length;
    const before = statusLoads();
    const btn = page.document.getElementById('btn-reload');
    btn.click();
    await settle();
    assert.ok(btn.querySelector('.spinner-border'), 'no spinner while reloading');
    assert.equal(btn.querySelector('.ti-loader'), null);
    page.respond('/api/v1/rules/reload', 500, { error: 'YARA reload: x', errors: ['YARA reload: x'], yaml_rules: 5, yara_rules: 0 });
    await settle();
    assert.ok(statusLoads() > before, 'status not reloaded after a partial reload');
    assert.equal(btn.disabled, false);
});

test('the test alert button shows a spinner while sending', async () => {
    const page = loadPage(templateBody('rules'), SHARED.concat(['rules.js']));
    page.window.CSM.toast = () => {};
    const btn = page.document.getElementById('btn-test-alert');
    btn.click();
    assert.ok(btn.querySelector('.spinner-border'), 'no spinner while sending');
    assert.equal(btn.querySelector('.ti-loader'), null);
});

test('Import State is reachable from the keyboard', () => {
    const page = loadPage(templateBody('rules'), SHARED.concat(['rules.js']));
    const input = page.document.getElementById('import-file');
    assert.equal(input.classList.contains('d-none'), false, 'display:none drops the input from the tab order');
    assert.ok(input.classList.contains('visually-hidden'));
});

test('import warns before applying whole mail checks and lets the operator cancel', async () => {
    const bundle = { suppressions: [
        { check: 'email_cloud_relay_abuse', path_pattern: '*' },
        { check: 'email_compromised_account', path_pattern: 'alice@example.com' },
        { check: 'email_spam_outbreak' },
        { check: 'email_filter_exfil', path_pattern: '' }
    ] };
    class Reader {
        readAsText() { this.onload({ target: { result: JSON.stringify(bundle) } }); }
    }
    const page = loadPage(templateBody('rules'), SHARED.concat(['rules.js']), { globals: { FileReader: Reader } });
    const input = page.document.getElementById('import-file');
    Object.defineProperty(input, 'files', { value: [{ name: 'state.json' }] });
    const warnings = [], toasts = [];
    page.window.CSM.toast = message => toasts.push(message);
    page.window.CSM.confirm = message => {
        warnings.push(message);
        return warnings.length === 1 ? Promise.reject(page.window.CSM.cancelError()) : Promise.resolve();
    };
    input.dispatchEvent(new page.window.Event('change'));
    await settle();
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /every mailbox/);
    assert.match(warnings[0], /email_spam_outbreak/);
    assert.match(warnings[0], /email_filter_exfil/);
    assert.doesNotMatch(warnings[0], /email_cloud_relay_abuse|email_compromised_account/);
    assert.equal(page.pending('/api/v1/import').length, 0);
    assert.equal(input.disabled, false);
    assert.deepEqual(toasts, []);

    input.dispatchEvent(new page.window.Event('change'));
    await settle();
    assert.equal(warnings.length, 2);
    const req = page.respond('/api/v1/import', 200, { ok: true, imported: 4, skipped: 0 });
    assert.deepEqual(req.body, bundle);
    await settle();
    assert.equal(input.disabled, false);
});

// A reload that leaves no rule files replaces the table body with a notice.
// The table built for the earlier list must not bring its files back when the
// operator then searches or filters.
test('searching after the rule files are gone keeps the empty notice', async () => {
    const page = loadPage(templateBody('rules'), SHARED.concat(['rules.js']));
    page.window.CSM.confirm = () => Promise.resolve();
    page.window.CSM.toast = () => {};
    page.respond('/api/v1/rules/list', 200, items([{ name: 'old-webshell.yml', type: 'yaml', size: 10 }]));
    await settle();
    const tbody = page.document.getElementById('rules-tbody');
    assert.match(tbody.textContent, /old-webshell\.yml/);
    page.document.getElementById('btn-reload').click();
    await settle();
    page.respond('/api/v1/rules/reload', 200, { yaml_rules: 0, yara_rules: 0 });
    await settle();
    page.respond('/api/v1/rules/list', 200, items([]));
    await settle();
    assert.match(tbody.textContent, /No rule files found/);

    const header = page.document.querySelector('#rules-table th');
    assert.equal(header.hasAttribute('aria-sort'), false);
    assert.equal(header.hasAttribute('tabindex'), false);
    assert.equal(header.title, '');
    assert.equal(page.document.getElementById('rule-files-count').textContent, '');
    const search = page.document.getElementById('rule-files-search');
    search.value = 'web';
    search.dispatchEvent(new page.window.Event('input'));
    await new Promise(r => setTimeout(r, 350));
    const type = page.document.getElementById('rule-files-type-filter');
    type.value = 'yaml';
    type.dispatchEvent(new page.window.Event('change'));
    await settle();
    assert.doesNotMatch(tbody.textContent, /old-webshell/);
    assert.match(tbody.textContent, /No rule files found/);
});

for (const status of [200, 500]) {
    test('an older list response keeps the newest empty list, HTTP ' + status, async () => {
        const page = loadPage(templateBody('rules'), SHARED.concat(['rules.js']));
        const first = page.pending('/api/v1/rules/list')[0];
        first.settled = true;
        page.window.dispatchEvent(new page.window.Event('csm:refresh-now'));
        await settle();
        page.respond('/api/v1/rules/list', 200, items([]));
        await settle();
        first.resolve(jsonResponse(status, items([{ name: 'superseded.yml', type: 'yaml' }])));
        await settle();
        const host = page.document.getElementById('rules-tbody');
        assert.equal(host.querySelector('.csm-load-error'), null);
        assert.match(host.textContent, /No rule files found/);
    });
}

test('retrying a failed file list keeps retired rows and counts off screen', async () => {
    const page = loadPage(templateBody('rules'), SHARED.concat(['rules.js']));
    page.respond('/api/v1/rules/list', 200, items([{ name: 'superseded.yml', type: 'yaml' }]));
    await settle();
    page.window.dispatchEvent(new page.window.Event('csm:refresh-now'));
    await settle();
    page.respond('/api/v1/rules/list', 503, { error: 'unavailable' });
    await settle();
    const host = page.document.getElementById('rules-tbody');
    host.querySelector('.csm-retry-btn').click();
    assert.doesNotMatch(host.textContent, /superseded/);
    assert.equal(page.document.getElementById('rule-files-count').textContent, '');
});
