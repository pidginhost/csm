// Run with: node --test ui/cleanup-history_test.js
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, templateBody, items, SHARED, settle } = require('./pagekit.js');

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
});
