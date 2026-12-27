// Run with: node --test ui/account_test.js
// The account page tabs work as a tab list: one tab in the Tab order, and
// the arrow keys, Home and End move between them.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, templateBody, SHARED, settle } = require('./pagekit.js');

function key(page, target, k) {
    const ev = new page.window.Event('keydown', { bubbles: true, cancelable: true });
    ev.key = k;
    target.dispatchEvent(ev);
    return ev;
}

test('account tabs move with the arrow keys and keep one tab stop', async () => {
    const page = loadPage(templateBody('account'), SHARED.concat(['account.js']), { url: 'https://csm.example.test/account?name=alice' });
    page.respond('/api/v1/account', 200, { findings: [], quarantined: [], history: [] });
    await settle();
    const tabs = Array.from(page.document.querySelectorAll('#account-tabs [role="tab"]'));
    assert.deepEqual(tabs.map(t => t.getAttribute('tabindex')), ['0', '-1', '-1']);
    tabs[0].focus();
    assert.equal(key(page, tabs[0], 'ArrowRight').defaultPrevented, true);
    assert.equal(page.document.activeElement, tabs[1]);
    assert.equal(tabs[1].getAttribute('aria-selected'), 'true');
    assert.deepEqual(tabs.map(t => t.getAttribute('tabindex')), ['-1', '0', '-1']);
    key(page, tabs[1], 'End');
    assert.equal(page.document.activeElement, tabs[2]);
    key(page, tabs[2], 'ArrowRight');
    assert.equal(page.document.activeElement, tabs[0]);
    key(page, tabs[0], 'ArrowLeft');
    assert.equal(page.document.activeElement, tabs[2]);
    key(page, tabs[2], 'Home');
    assert.equal(page.document.activeElement, tabs[0]);
});

test('the history tab says when older entries exist', async () => {
    const row = { severity: 'CRITICAL', check: 'webshell', message: 'Found it', timestamp: '2026-09-22T10:00:00Z' };
    for (const truncated of [true, false]) {
        const page = loadPage(templateBody('account'), SHARED.concat(['account.js']), { url: 'https://csm.example.test/account?name=alice' });
        page.respond('/api/v1/account', 200, { findings: [], quarantined: [], history: [row], history_truncated: truncated });
        await settle();
        page.document.querySelector('#account-tabs [data-tab="history"]').click();
        await settle();
        const body = page.document.body.textContent;
        assert.match(body, /Found it/);
        assert.equal(/Only the newest 1 entries are listed/.test(body), truncated);
    }
});
