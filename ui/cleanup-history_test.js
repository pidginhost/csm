// Run with: node --test ui/cleanup-history_test.js
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, templateBody, items, SHARED, settle, jsonResponse } = require('./pagekit.js');

function tablesFor(page, id) {
    return page.run("CSM._tableInstances.filter(function (t) { return t.opts.tableId === '" + id + "'; }).length");
}

// The search box outlives the list it filters. Once the backups are gone, the
// table built over them must stop listening to it.
test('a backup list that empties retires its table', async () => {
    const page = loadPage(templateBody('cleanup-history'), SHARED.concat(['cleanup-history.js']));
    page.respond('/api/v1/db-object-backups', 200, items([{ key: 'k1', table: 'wp_options', body_bytes: 12 }]));
    await settle();
    assert.equal(tablesFor(page, 'cleanup-db-table'), 1);
    page.window.dispatchEvent(new page.window.Event('csm:refresh-now'));
    await settle();
    page.respond('/api/v1/db-object-backups', 200, items([]));
    await settle();
    assert.match(page.document.getElementById('cleanup-db-content').textContent, /No DB object backups/);
    assert.equal(tablesFor(page, 'cleanup-db-table'), 0);
});

test('a failed backup reload retires the table it replaced', async () => {
    const page = loadPage(templateBody('cleanup-history'), SHARED.concat(['cleanup-history.js']));
    page.respond('/api/v1/db-object-backups', 200, items([{ key: 'k1', table: 'wp_options', body_bytes: 12 }]));
    await settle();
    page.window.dispatchEvent(new page.window.Event('csm:refresh-now'));
    await settle();
    page.respond('/api/v1/db-object-backups', 500, { error: 'boom' });
    await settle();
    assert.ok(page.document.querySelector('#cleanup-db-content .csm-retry-btn'), 'no retry offered');
    assert.equal(tablesFor(page, 'cleanup-db-table'), 0);
    page.document.querySelector('#cleanup-db-content .csm-retry-btn').click();
    assert.equal(page.document.querySelector('.cleanup-db-restore'), null);
    assert.doesNotMatch(page.document.getElementById('cleanup-db-title').textContent, /\(1\)/);
});

for (const status of [200, 500]) {
    test('an older list response keeps the newest empty list, HTTP ' + status, async () => {
        const page = loadPage(templateBody('cleanup-history'), SHARED.concat(['cleanup-history.js']));
        const first = page.pending('/api/v1/db-object-backups')[0];
        first.settled = true;
        page.window.dispatchEvent(new page.window.Event('csm:refresh-now'));
        await settle();
        page.respond('/api/v1/db-object-backups', 200, items([]));
        await settle();
        first.resolve(jsonResponse(status, items([{ key: 'k1', name: 'superseded' }])));
        await settle();
        const host = page.document.getElementById('cleanup-db-content');
        assert.equal(host.querySelector('.csm-load-error'), null);
        assert.match(host.textContent, /No DB object backups/);
    });
}
