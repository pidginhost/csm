// Run with: node --test ui/modsec-rules_test.js
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, templateBody, SHARED, settle } = require('./pagekit.js');

const RULES = { configured: true, total: 2, active: 1, items: [
    { id: 9900112, description: 'enumeration', action: 'deny', status_code: 403, phase: 2, enabled: true, escalate: true },
    { id: 9900113, description: 'brute force', action: 'deny', status_code: 403, phase: 2, enabled: false, escalate: false }
] };

function rulesPage(url) {
    const page = loadPage(templateBody('modsec-rules'), SHARED.concat(['modsec-rules.js']),
        url ? { url: 'https://csm.example.test' + url } : {});
    page.window.CSM.toast = () => {};
    return page;
}

async function answerRules(page, body) {
    page.respond('/api/v1/modsec/rules/escalation', 200, { items: [9900113], total: 1 });
    page.respond('/api/v1/modsec/rules', 200, body || RULES);
    await settle();
}

function visibleRuleIDs(page) {
    return page.document.querySelectorAll('#modsec-rules-tbody tr[data-id]')
        .filter(r => r.style.display !== 'none').map(r => r.getAttribute('data-id'));
}

test('the ?rule= link from a block narrows the rules table to that rule', async () => {
    const page = rulesPage('/modsec/rules?rule=9900112');
    await answerRules(page);
    assert.deepEqual(visibleRuleIDs(page), ['9900112']);
    assert.equal(page.document.getElementById('rules-search').value, '9900112');
    // A refresh rebuilds the table from saved state; it must keep the link.
    page.window.CSM.refresh.manual();
    await settle();
    await answerRules(page);
    assert.deepEqual(visibleRuleIDs(page), ['9900112'], 'refresh dropped the linked search');
    assert.equal(page.document.getElementById('rules-search').value, '9900112');
});

test('a failed rules load offers a retry and is visible after a refresh', async () => {
    const page = rulesPage();
    page.respond('/api/v1/modsec/rules/escalation', 200, { items: [], total: 0 });
    page.respond('/api/v1/modsec/rules', 500, { error: 'boom' });
    await settle();
    const loading = page.document.getElementById('modsec-rules-loading');
    assert.ok(loading.querySelector('.csm-retry-btn'), 'no retry on the first load');
    loading.querySelector('.csm-retry-btn').click();
    await settle();
    page.respond('/api/v1/modsec/rules', 200, RULES);
    await settle();
    assert.equal(loading.querySelector('.csm-retry-btn'), null, 'error left after a good load');
    page.window.CSM.refresh.manual();
    await settle();
    page.respond('/api/v1/modsec/rules/escalation', 200, { items: [], total: 0 });
    page.respond('/api/v1/modsec/rules', 500, { error: 'boom' });
    await settle();
    assert.equal(loading.classList.contains('d-none'), false, 'reload error is hidden');
    assert.ok(loading.querySelector('.csm-retry-btn'), 'no retry after a failed reload');
});

test('sorting the rules by Enabled or Escalate orders the rows', async () => {
    const page = rulesPage();
    await answerRules(page);
    const headers = page.document.querySelectorAll('#modsec-rules-table thead th');
    headers[0].click();
    assert.deepEqual(visibleRuleIDs(page), ['9900113', '9900112'], 'Enabled sort did nothing');
    headers[6].click();
    headers[6].click();
    assert.deepEqual(visibleRuleIDs(page), ['9900112', '9900113'], 'Escalate sort did nothing');
    // A staged toggle sorts by its new state.
    const toggle = page.document.querySelector('.enable-toggle[data-id="9900113"]');
    toggle.checked = true;
    toggle.dispatchEvent(new page.window.Event('change'));
    assert.equal(toggle.closest('td').getAttribute('data-sort'), '1');
});

test('a saved link with a legacy number finds the current rule', async () => {
    const page = rulesPage('/modsec/rules?rule=900112');
    await answerRules(page);
    assert.deepEqual(visibleRuleIDs(page), ['9900112']);
    assert.equal(page.document.getElementById('rules-search').value, '9900112');
});

test('Apply sends only the rules switched on this page', async () => {
    const page = rulesPage();
    await answerRules(page);
    page.window.CSM.confirm = () => Promise.resolve();
    for (const id of ['9900112', '9900113']) {
        const toggle = page.document.querySelector('.enable-toggle[data-id="' + id + '"]');
        toggle.checked = !toggle.checked;
        toggle.dispatchEvent(new page.window.Event('change', { bubbles: true }));
    }
    page.document.getElementById('btn-apply').click();
    await settle();
    const post = page.requests.find(r => r.method === 'POST' && r.url.includes('/rules/apply'));
    assert.deepEqual(post.body, { disable: [9900112], enable: [9900113] });
});
