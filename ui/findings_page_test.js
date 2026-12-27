// Run with: node --test ui/findings_page_test.js
// The Findings page keeps the operator's place across in-place refreshes,
// shows the page size the table uses, says what a detail panel's history
// covers, and reports why bulk fixes failed.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, templateBody, SHARED, settle } = require('./pagekit.js');

function finding(check, message, extra) {
    return Object.assign({
        key: check + ':' + message, severity: 'HIGH', check, message,
        first_seen: '2026-09-22T10:00:00Z', last_seen: '2026-09-22T10:00:00Z'
    }, extra || {});
}

function list(findings) {
    return {
        items: findings, total: findings.length,
        check_types: Array.from(new Set(findings.map(f => f.check))), accounts: []
    };
}

async function findingsPage(findings, options = {}) {
    const page = loadPage(templateBody('findings'), SHARED.concat(['findings.js']), Object.assign({
        url: 'https://csm.example.test' + (options.path || '/findings')
    }, options.load || {}));
    page.toasts = [];
    page.window.CSM.toast = (message, kind) => page.toasts.push({ message, kind });
    page.window.CSM.confirm = () => Promise.resolve();
    page.respond('/api/v1/findings/enriched', 200, list(findings));
    await settle();
    return page;
}

function currentPage(page) {
    const btn = page.document.querySelector('#findings-table-controls button.btn-primary');
    return btn ? btn.textContent : '';
}

test('a refresh after an action keeps the page when the URL carries a filter', async () => {
    const shells = Array.from({ length: 30 }, (_, i) => finding('webshell', 'file ' + i));
    const page = await findingsPage(shells.concat([finding('perf_load', 'load')]), { path: '/findings?check=webshell' });
    assert.equal(page.document.getElementById('check-filter').value, 'webshell');
    page.document.querySelector('#findings-table-controls [data-page="2"]').click();
    assert.equal(currentPage(page), '2');
    const row = Array.from(page.document.querySelectorAll('.finding-row')).find(r => r.style.display !== 'none');
    row.querySelector('.dismiss-btn').click();
    await settle();
    page.respond('/api/v1/dismiss', 200, { count: 1 });
    await settle();
    page.respond('/api/v1/findings/enriched', 200, list(shells.slice(1)));
    await settle();
    assert.equal(page.document.getElementById('check-filter').value, 'webshell');
    assert.equal(currentPage(page), '2', 'the refresh went back to page 1');
});

test('the page-size select shows the page size the table restored', async () => {
    const rows = Array.from({ length: 3 }, (_, i) => finding('webshell', 'file ' + i));
    for (const perPage of [100, 0]) {
        const page = await findingsPage(rows, { load: { storage: { 'csm-findings-table': JSON.stringify({ perPage }) } } });
        assert.equal(page.document.getElementById('per-page').value, String(perPage));
    }
});

test('grouping never saves the all-rows page size as the operator choice', async () => {
    const rows = Array.from({ length: 3 }, (_, i) => finding('webshell', 'file ' + i));
    const page = await findingsPage(rows, { load: { storage: { 'csm-findings-table': JSON.stringify({ perPage: 50 }) } } });
    page.document.querySelector('[data-group-mode="check"]').click();
    const header = Array.from(page.document.querySelectorAll('#findings-table thead th')).find(th => th.textContent.trim() === 'Check');
    header.click();
    const stored = () => page.window.localStorage.getItem('csm-findings-table');
    assert.equal(JSON.parse(stored()).perPage, 50, 'grouping dropped or replaced the saved page size');
    page.document.querySelector('[data-group-mode="none"]').click();
    assert.equal(JSON.parse(stored()).perPage, 50);
    assert.equal(page.document.getElementById('per-page').value, '50');
});

test('a reload after a grouped sort restores the operator page size', async () => {
    const rows = Array.from({ length: 3 }, (_, i) => finding('webshell', 'file ' + i));
    const first = await findingsPage(rows, { path: '/findings?group=check', load: { storage: { 'csm-findings-table': JSON.stringify({ perPage: 50 }) } } });
    const header = Array.from(first.document.querySelectorAll('#findings-table thead th')).find(th => th.textContent.trim() === 'Check');
    header.click();
    const stored = first.window.localStorage.getItem('csm-findings-table');
    first.document.querySelector('[data-group-mode="none"]').click();
    assert.equal(first.document.getElementById('per-page').value, '50', 'ungrouping a ?group= page lost the size');
    const page = await findingsPage(rows, { load: { storage: { 'csm-findings-table': stored } } });
    assert.equal(page.document.getElementById('per-page').value, '50');
});

test('the finding detail asks for the finding by key and says history is per check', async () => {
    const f = finding('webshell', 'shell', { key: 'webshell:shell:abc123' });
    const page = await findingsPage([f]);
    page.document.querySelector('.finding-row').cells[3].click();
    const req = page.pending('/api/v1/finding-detail')[0];
    assert.ok(req, 'no detail request');
    assert.equal(new URL(req.url, 'https://csm.example.test').searchParams.get('key'), 'webshell:shell:abc123');
    page.respond('/api/v1/finding-detail', 200, {
        actions: [{ action: 'fix', target: 'webshell', timestamp: '2026-09-22T10:00:00Z' }],
        related: [{ check: 'webshell', message: 'other' }, { check: 'webshell', message: 'shell' }]
    });
    await settle();
    const body = page.window.CSM.detailPanel.element().textContent;
    assert.doesNotMatch(body, /Actions taken|Historical occurrences|this finding/);
    assert.match(body, /Recent actions on webshell findings \(1\)/);
    assert.match(body, /Recent webshell findings in history: 2/);
});

test('the finding detail says when more history exists', async () => {
    const page = await findingsPage([finding('webshell', 'shell')]);
    page.document.querySelector('.finding-row').cells[3].click();
    page.respond('/api/v1/finding-detail', 200, { actions: [], related: [{ check: 'webshell', message: 'shell' }], related_truncated: true });
    await settle();
    assert.match(page.window.CSM.detailPanel.element().textContent, /Recent webshell findings in history: 1 or more/);
});

test('a detail with no actions says the history is per check', async () => {
    const page = await findingsPage([finding('webshell', 'shell')]);
    page.document.querySelector('.finding-row').cells[3].click();
    page.respond('/api/v1/finding-detail', 200, { actions: [], related: [] });
    await settle();
    assert.match(page.window.CSM.detailPanel.element().textContent, /No recorded actions for webshell findings\./);
});

function selectAll(page) {
    page.document.querySelectorAll('.finding-row .row-checkbox').forEach(cb => {
        cb.checked = true;
        cb.dispatchEvent(new page.window.Event('change', { bubbles: true }));
    });
}

test('a partly failed bulk fix warns and says why', async () => {
    const page = await findingsPage([
        finding('webshell', 'a', { has_fix: true }), finding('webshell', 'b', { has_fix: true })
    ]);
    selectAll(page);
    page.document.getElementById('bulk-fix-btn').click();
    await settle();
    page.respond('/api/v1/fix-bulk', 200, { total: 2, succeeded: 1, failed: 1, results: [
        { check: 'webshell', ok: true }, { check: 'webshell', ok: false, error: 'file changed since the scan' }
    ] });
    await settle();
    const toast = page.toasts.find(t => /Fixed 1 of 2/.test(t.message));
    assert.ok(toast, JSON.stringify(page.toasts));
    assert.equal(toast.kind, 'warning');
    assert.match(toast.message, /webshell: file changed since the scan/);
});

test('a bulk fix that applied nothing says why', async () => {
    const page = await findingsPage([finding('webshell', 'a', { has_fix: true })]);
    selectAll(page);
    page.document.getElementById('bulk-fix-btn').click();
    await settle();
    page.respond('/api/v1/fix-bulk', 422, { error: 'No fix applied', total: 1, succeeded: 0, failed: 1, results: [
        { check: 'webshell', ok: false, error: 'permission denied' }
    ] });
    await settle();
    const toast = page.toasts.find(t => t.kind === 'error');
    assert.ok(toast, JSON.stringify(page.toasts));
    assert.match(toast.message, /No fix applied/);
    assert.match(toast.message, /webshell: permission denied/);
});

test('the findings severity cell uses the shared badge', async () => {
    const page = await findingsPage([finding('webshell', 'a', { severity: 'CRITICAL' })]);
    const badge = page.document.querySelector('.finding-row .badge-critical');
    assert.ok(badge, 'no critical badge');
    assert.match(badge.getAttribute('title') || '', /Critical/);
    assert.equal(badge.textContent, 'CRITICAL');
});

test('an account scan waits for the server instead of the default request timeout', async () => {
    const page = await findingsPage([]);
    const post = page.window.CSM.post;
    let opts;
    page.window.CSM.post = (url, body, options) => { if (url === '/api/v1/scan-account') opts = options; return post(url, body, options); };
    page.document.getElementById('scan-account').value = 'alice';
    page.document.getElementById('scan-form').dispatchEvent(new page.window.Event('submit', { cancelable: true }));
    await settle();
    assert.ok(page.pending('/api/v1/scan-account').length, 'no scan request');
    assert.ok(opts && (opts.timeoutMs === 0 || opts.timeoutMs >= 600000), 'scan request keeps the 30s timeout');
});

test('a fix waits for the server instead of the default request timeout', async () => {
    const page = await findingsPage([finding('phishing_directory', 'a', { has_fix: true })]);
    const post = page.window.CSM.post;
    const opts = {};
    page.window.CSM.post = (url, body, options) => { opts[url] = options; return post(url, body, options); };
    page.document.querySelector('.fix-btn').click();
    selectAll(page);
    page.document.getElementById('bulk-fix-btn').click();
    await settle();
    for (const url of ['/api/v1/fix', '/api/v1/fix-bulk']) {
        assert.ok(page.pending(url).length, 'no request to ' + url);
        assert.ok(opts[url] && opts[url].timeoutMs === 0, url + ' keeps the 30s timeout');
    }
});

const STAYS = 'https://csm.example.test/findings';

async function scanAccount(answer, account = 'alice') {
    const page = await findingsPage([]);
    page.document.getElementById('scan-account').value = account;
    page.document.getElementById('scan-form').dispatchEvent(new page.window.Event('submit', { cancelable: true }));
    await settle();
    page.respond('/api/v1/scan-account', 200, Object.assign({ ok: true, account, elapsed_seconds: 125.4 }, answer));
    await settle();
    return { text: page.document.getElementById('scan-status').textContent, href: page.window.location.href };
}

test('an account scan on a host without a panel does not call the account clean', async () => {
    const gap = 'CSM could not resolve every web server site.';
    assert.deepEqual(await scanAccount({ count: 0, listed: 0 }), { text: 'The scan of alice found nothing (2m 5s).', href: STAYS });
    assert.deepEqual(await scanAccount({ count: 0, listed: 0, site_gap: gap }), { text: 'The scan of alice found nothing (2m 5s). ' + gap, href: STAYS });
});

test('an account scan says when the list does not show its findings', async () => {
    const gap = 'CSM could not resolve every web server site.';
    assert.deepEqual(await scanAccount({ count: 1, listed: 0 }),
        { text: 'The scan of alice found 1 problem (2m 5s). The Findings list shows 0 of 1. For a new full report, run csm scan alice --full --wait.', href: STAYS });
    assert.deepEqual(await scanAccount({ count: 3, listed: 1, site_gap: gap }),
        { text: 'The scan of alice found 3 problems (2m 5s). The Findings list shows 1 of 3. For a new full report, run csm scan alice --full --wait. ' + gap, href: STAYS });
    assert.deepEqual(await scanAccount({ count: 2, listed: 2, site_gap: gap }),
        { text: 'The scan of alice found 2 problems (2m 5s). The Findings list shows 2 of 2. ' + gap, href: STAYS });
});

test('a skipped directory stays visible even when the findings are listed', async () => {
    const incomplete = 'CSM could not read the plugins directory';
    const result = await scanAccount({ count: 1, listed: 1, incomplete });
    assert.equal(result.href, STAYS);
    assert.match(result.text, /[Ii]ncomplete/);
    assert.ok(result.text.includes(incomplete));
});

test('the scan form never suggests a command that treats the account as an option', async () => {
    const result = await scanAccount({ count: 1, listed: 0 }, '--all');
    assert.equal(result.href, STAYS);
    assert.doesNotMatch(result.text, /csm scan --all/);
    assert.match(result.text, /scan jobs API/);
});

test('an account scan opens the list that shows its findings', async () => {
    assert.equal((await scanAccount({ count: 2, listed: 2 })).href, '/findings?account=alice');
    assert.equal((await scanAccount({ count: 2 })).href, '/findings?account=alice');
});

test('a grouped view keeps a newly chosen page size, including All', async () => {
    for (const size of ['50', '0']) {
        const page = await findingsPage([finding('webshell', 'one')], { path: '/findings?group=check&perPage=' + size });
        const select = page.document.getElementById('per-page');
        page.document.querySelector('[data-group-mode="none"]').click();
        assert.equal(page.window.CSM._tableInstances.find(t => t.table.id === 'findings-table').perPage, Number(size));
        assert.equal(select.value, size);
        assert.equal(JSON.parse(page.window.localStorage.getItem('csm-findings-table')).perPage, Number(size));
    }
});

test('refreshing a searched page keeps its page after search listeners settle', async () => {
    const rows = Array.from({ length: 30 }, (_, i) => finding('webshell', 'file ' + i));
    const page = await findingsPage(rows, { path: '/findings?search=file' });
    await new Promise(r => setTimeout(r, 350));
    page.document.querySelector('#findings-table-controls [data-page="2"]').click();
    page.document.querySelector('.finding-row .dismiss-btn').click();
    await settle();
    page.respond('/api/v1/dismiss', 200, { count: 1 });
    await settle();
    page.respond('/api/v1/findings/enriched', 200, list(rows));
    await new Promise(r => setTimeout(r, 350));
    assert.equal(currentPage(page), '2');
});

test('opening a Findings view clears search and filters absent from its URL', async () => {
    const stored = { search: 'stale', filters: { 'account-filter': 'alice', 'check-filter': 'absent' } };
    const page = await findingsPage([finding('webshell', 'found')], {
        path: '/findings?check=webshell', load: { storage: { 'csm-findings-table': JSON.stringify(stored) } }
    });
    assert.equal(page.document.getElementById('findings-search').value, '');
    assert.equal(page.document.getElementById('account-filter').value, '');
    assert.equal(page.document.querySelector('.finding-row').style.display, '');
});

test('a Findings refresh keeps search text typed while the request was pending', async () => {
    const rows = Array.from({ length: 30 }, (_, i) => finding('webshell', 'file ' + i));
    const page = await findingsPage(rows);
    page.document.querySelector('#findings-table-controls [data-page="2"]').click();
    page.document.querySelector('.finding-row .dismiss-btn').click();
    await settle();
    page.respond('/api/v1/dismiss', 200, { count: 1 });
    await settle();
    const search = page.document.getElementById('findings-search');
    search.value = 'file';
    search.dispatchEvent(new page.window.Event('input'));
    page.respond('/api/v1/findings/enriched', 200, list(rows));
    await settle();
    assert.equal(search.value, 'file');
    assert.equal(currentPage(page), '1');
});
