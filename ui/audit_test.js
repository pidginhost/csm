// Run with: node --test ui/audit_test.js
// The Audit Log says how many entries it loaded, says when the server
// returned only the newest ones, and shows times in the operator's zone.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, templateBody, items, SHARED, settle } = require('./pagekit.js');

const ENTRY = { timestamp: '2026-11-20T08:14:03Z', action: 'block_ip', target: '203.0.113.41', details: 'manual' };

async function auditPage(list, extra) {
    const page = loadPage(templateBody('audit'), SHARED.concat(['audit.js']));
    page.respond('/api/v1/audit', 200, items(list, extra));
    await settle();
    return page;
}

test('the audit log shows how many entries it loaded', async () => {
    const page = await auditPage([ENTRY, ENTRY]);
    assert.equal(page.document.getElementById('audit-count').textContent, '(2)');
    assert.equal(page.document.querySelector('.csm-truncation-note'), null);
});

test('a capped audit log says older entries are not loaded', async () => {
    const page = await auditPage([ENTRY], { truncated: true });
    assert.equal(page.document.getElementById('audit-count').textContent, '(1+)');
    const note = page.document.querySelector('#audit-content .csm-truncation-note');
    assert.ok(note, 'no truncation note');
    assert.match(note.textContent, /newest 1 audit entries; older entries are not loaded/);
});

test('the audit time tooltip uses the date preference', async () => {
    const page = await auditPage([ENTRY]);
    const span = page.document.querySelector('#audit-table [data-time-ago]');
    assert.equal(span.getAttribute('title'), page.window.CSM.fmtDate(ENTRY.timestamp));
    assert.notEqual(span.getAttribute('title'), ENTRY.timestamp);
});

test('the export holds every entry that matches the filters, on all pages', async () => {
    const list = Array.from({ length: 60 }, (_, i) => Object.assign({}, ENTRY, {
        target: '203.0.113.' + i, action: i < 40 ? 'block_ip' : 'dismiss'
    }));
    const page = await auditPage(list);
    let rows;
    page.window.CSM.exportTable = r => { rows = r; };
    const link = page.document.querySelector('[data-export]');
    link.click();
    assert.equal(rows.length, 60);
    assert.equal(rows[0].time, ENTRY.timestamp);
    const filter = page.document.getElementById('audit-action-filter');
    filter.value = 'block_ip';
    filter.dispatchEvent(new page.window.Event('change', { bubbles: true }));
    link.click();
    assert.deepEqual([...new Set(rows.map(r => r.action))], ['block_ip']);
    assert.equal(rows.length, 40);
});

test('the export of an empty audit log has no rows', async () => {
    const page = await auditPage([]);
    let rows;
    page.window.CSM.exportTable = r => { rows = r; };
    page.document.querySelector('[data-export]').click();
    assert.equal(rows.length, 0);
});
