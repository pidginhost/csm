// Run with: node --test ui/quarantine_test.js
// The Quarantine page is the one list of file backups: quarantined files and
// pre-clean backups, with their type and live state. Cleanup History used to
// list the same files a second time; it now keeps the DB object backups and
// points here.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, templateBody, items, SHARED, settle } = require('./pagekit.js');

function file(id, extra) {
    return Object.assign({
        id, original_path: '/home/alice/public_html/' + id + '.php', size: 10,
        quarantined_at: '2026-09-22T10:00:00Z', reason: 'YARA rule match: x', kind: 'quarantine', live_state: 'original_missing'
    }, extra || {});
}

async function quarantinePage(files) {
    const page = loadPage(templateBody('quarantine'), SHARED.concat(['quarantine.js']));
    page.window.CSM.confirm = () => Promise.resolve();
    page.respond('/api/v1/quarantine', 200, items(files));
    await settle();
    return page;
}

function tick(page, el) {
    el.checked = !el.checked;
    el.dispatchEvent(new page.window.Event('change'));
}

function row(page, id) {
    return page.document.querySelector('.q-cb[data-id="' + id + '"]').closest('tr');
}

test('Quarantine shows each file backup with its type and live state', async () => {
    const page = await quarantinePage([
        file('a', { kind: 'pre_clean', live_state: 'live_differs' }),
        file('b')
    ]);
    assert.match(row(page, 'a').textContent, /Pre-clean backup/);
    assert.match(row(page, 'a').textContent, /Live differs/);
    assert.match(row(page, 'b').textContent, /Quarantine/);
    assert.match(row(page, 'b').textContent, /Original missing/);
});

test('Quarantine filters by type', async () => {
    const page = await quarantinePage([file('a', { kind: 'pre_clean' }), file('b')]);
    const filter = page.document.getElementById('quarantine-kind-filter');
    assert.ok(filter, 'no type filter');
    filter.value = 'pre_clean';
    filter.dispatchEvent(new page.window.Event('change'));
    await settle();
    assert.equal(row(page, 'a').offsetParent !== null, true);
    assert.equal(row(page, 'b').offsetParent, null, 'a quarantined file shows under pre-clean backups');
});

test('Quarantine sorts backups by instant including fractional seconds', async () => {
    const page = await quarantinePage([
        file('later', { quarantined_at: '2026-09-22T10:00:00.5Z' }),
        file('earlier', { quarantined_at: '2026-09-22T10:00:00Z' })
    ]);
    const table = page.window.CSM._tableInstances.find(t => t.opts.tableId === 'quarantine-table');
    table.sortColumn = 4;
    table.sortAsc = true;
    table.applySort();
    table.render();
    const ids = page.document.querySelectorAll('#quarantine-table tbody .q-cb').map(cb => cb.getAttribute('data-id'));
    assert.deepEqual(ids, ['earlier', 'later']);
    page.window.CSM.initTimeAgo();
    assert.equal(row(page, 'earlier').children[4].textContent, page.window.CSM.fmtDate('2026-09-22T10:00:00Z'));
});

test('Quarantine keeps a row restore from racing a batched delete', async () => {
    const page = await quarantinePage([file('a'), file('b')]);
    tick(page, page.document.getElementById('q-select-all'));
    page.document.getElementById('bulk-delete-btn').click();
    await settle();
    assert.equal(page.pending('/api/v1/quarantine/bulk-delete').length, 1);
    const restore = row(page, 'a').querySelector('.restore-btn');
    assert.equal(restore.disabled, true, 'row restore open during the delete');
    restore.click();
    await settle();
    assert.equal(page.pending('/api/v1/quarantine-restore').length, 0, 'a restore raced the delete');
    page.respond('/api/v1/quarantine/bulk-delete', 200, { count: 2 });
    await settle();
    assert.equal(page.document.querySelector('.restore-btn').disabled, true, 'unlocked before the list reloaded');
    page.respond('/api/v1/quarantine', 200, items([file('c')]));
    await settle();
    assert.equal(page.document.querySelector('.restore-btn').disabled, false);
});

test('Quarantine select-all and bulk delete never reach rows a filter hides', async () => {
    const page = await quarantinePage([file('a'), file('b'), file('c', { original_path: '/home/bob/c.php' })]);
    const search = page.document.getElementById('quarantine-search');
    search.value = 'alice';
    search.dispatchEvent(new page.window.Event('input'));
    await new Promise(r => setTimeout(r, 400));
    await settle();
    const selectAll = page.document.getElementById('q-select-all');
    selectAll.checked = true;
    selectAll.dispatchEvent(new page.window.Event('change'));
    // A row a later filter hid while it was checked is not acted on either.
    page.document.querySelector('.q-cb[data-id="c"]').checked = true;
    page.document.getElementById('bulk-delete-btn').click();
    await settle();
    const req = page.pending('/api/v1/quarantine/bulk-delete');
    assert.equal(req.length, 1);
    assert.deepEqual(Array.from(req[0].body.ids), ['a', 'b']);
});

test('Quarantine selection controls follow paging', async () => {
    const files = Array.from({ length: 30 }, (_, i) => file('f' + String(i).padStart(2, '0')));
    const page = await quarantinePage(files);
    const selectAll = page.document.getElementById('q-select-all');
    selectAll.checked = true;
    selectAll.dispatchEvent(new page.window.Event('change'));
    const del = page.document.getElementById('bulk-delete-btn');
    assert.equal(del.disabled, false);
    assert.equal(del.textContent, 'Delete 25 file(s)');
    const next = page.document.querySelector('#quarantine-table-controls [data-page="2"], #quarantine-table-controls .page-link[aria-label="Next"]');
    assert.ok(next, 'no pager');
    next.click();
    await settle();
    assert.equal(selectAll.checked, false, 'select-all stays checked for rows the page no longer shows');
    assert.equal(del.disabled, true, 'bulk delete offered for rows the page no longer shows');
});

test('Quarantine bulk buttons show progress and keep their icons', async () => {
    const page = await quarantinePage([file('a')]);
    tick(page, page.document.querySelector('.q-cb'));
    const del = page.document.getElementById('bulk-delete-btn');
    const before = del.innerHTML;
    del.click();
    await settle();
    assert.match(del.textContent, /Deleting/);
    assert.ok(del.querySelector('i.ti'), 'the busy label dropped the icon');
    page.respond('/api/v1/quarantine/bulk-delete', 200, { count: 1 });
    await settle();
    page.respond('/api/v1/quarantine', 200, items([file('b')]));
    await settle();
    assert.doesNotMatch(del.textContent, /Deleting/);
    assert.ok(del.querySelector('i.ti'));
    assert.notEqual(before, '');
});

test('Quarantine Refresh waits for a restore or delete to finish', async () => {
    const page = await quarantinePage([file('a')]);
    tick(page, page.document.querySelector('.q-cb'));
    page.document.getElementById('bulk-delete-btn').click();
    await settle();
    page.window.CSM.refresh.manual();
    await settle();
    assert.equal(page.pending('/api/v1/quarantine').filter(r => !r.url.includes('bulk')).length, 0,
        'Refresh reloaded the list under a running delete');
});

test('Quarantine preview states the size of a whole file', async () => {
    const page = await quarantinePage([file('a')]);
    let info;
    page.window.CSM.filePreview = (path, i) => { info = i; };
    row(page, 'a').querySelector('.view-btn').click();
    page.respond('/api/v1/quarantine-preview', 200, { preview: 'x', total_size: 2048, truncated: false });
    await settle();
    assert.equal(info, page.window.CSM.formatSize(2048));
});

test('Cleanup History lists DB object backups and sends file backups to Quarantine', async () => {
    const page = loadPage(templateBody('cleanup-history'), SHARED.concat(['cleanup-history.js']));
    await settle();
    assert.equal(page.pending('/api/v1/quarantine').length, 0, 'Cleanup History still loads the file list');
    assert.ok(page.pending('/api/v1/db-object-backups').length > 0);
    assert.ok(page.document.querySelector('a[href="/quarantine"]'), 'no way to the file backups');
});

// The server names the account for every account root, not only /home.
test('Quarantine filters by an entry account field outside /home', async () => {
    const page = await quarantinePage([
        file('a', { original_path: '/var/www/vhosts/bob/httpdocs/a.php', account: 'bob' }),
        file('b')
    ]);
    const filter = page.document.getElementById('quarantine-account-filter');
    assert.deepEqual(Array.from(filter.options).map(o => o.value), ['', 'alice', 'bob']);
    assert.equal(row(page, 'a').getAttribute('data-account'), 'bob');
});

test('Quarantine restore waits for the server and names lost attributes', async () => {
    const page = await quarantinePage([file('a')]);
    const post = page.window.CSM.post;
    const opts = [], toasts = [];
    page.window.CSM.post = (url, body, options) => { opts.push(options); return post(url, body, options); };
    page.window.CSM.toast = (message, kind) => toasts.push({ message, kind });
    row(page, 'a').querySelector('.restore-btn').click();
    await settle();
    page.respond('/api/v1/quarantine-restore', 200, { path: '/home/alice/x', not_kept: 'extended attributes on 1 entries' });
    await settle();
    assert.deepEqual(toasts, [{ message: 'Restored: /home/alice/x. Not kept: extended attributes on 1 entries', kind: 'warning' }]);
    page.respond('/api/v1/quarantine', 200, items([file('a')]));
    await settle();
    tick(page, page.document.querySelector('.q-cb'));
    page.document.getElementById('bulk-restore-btn').click();
    await settle();
    assert.deepEqual(opts.map(o => o && o.timeoutMs), [0, 0], 'a restore keeps the 30s timeout');
});

test('Quarantine restore asks as a dangerous action', async () => {
    const page = await quarantinePage([file('a'), file('b')]);
    const asked = [];
    page.window.CSM.confirm = (message, opts) => { asked.push(opts || {}); return Promise.reject(page.window.CSM.cancelError()); };
    row(page, 'a').querySelector('.restore-btn').click();
    tick(page, page.document.getElementById('q-select-all'));
    page.document.getElementById('bulk-restore-btn').click();
    await settle();
    assert.deepEqual(asked.map(o => ({ ...o })), [{ danger: true, okLabel: 'Restore' }, { danger: true, okLabel: 'Restore' }]);
});

test('Quarantine row actions carry the same icons as Cleanup History', async () => {
    const page = await quarantinePage([file('a')]);
    assert.ok(row(page, 'a').querySelector('.view-btn i.ti-eye'));
    assert.ok(row(page, 'a').querySelector('.restore-btn i.ti-restore'));
});

test('Cleanup History preview failure shows one error', async () => {
    const page = loadPage(templateBody('cleanup-history'), SHARED.concat(['cleanup-history.js']));
    const toasts = [];
    page.window.CSM.toast = (message, type) => toasts.push([message, type]);
    page.respond('/api/v1/db-object-backups', 200, items([{ key: 'k1', account: 'alice', schema: 'db', kind: 'trigger', name: 't', dropped_at: '2026-09-22T10:00:00Z' }]));
    await settle();
    page.document.querySelector('.cleanup-db-view').click();
    await settle();
    page.respond('/api/v1/db-object-backup-preview', 404, { error: 'backup not found' });
    await settle();
    assert.deepEqual(toasts, [['Preview failed: backup not found', 'error']]);
});

test('Quarantine bulk restore names each loss beside the restored path', async () => {
    const page = await quarantinePage([file('a'), file('b')]);
    const toasts = [];
    page.window.CSM.toast = (message, kind) => toasts.push({ message, kind });
    tick(page, page.document.getElementById('q-select-all'));
    page.document.getElementById('bulk-restore-btn').click();
    await settle();
    page.respond('/api/v1/quarantine-restore', 200, { path: '/home/alice/a', not_kept: 'extended attributes on 1 entries' });
    await settle();
    page.respond('/api/v1/quarantine-restore', 200, { path: '/home/alice/b' });
    await settle();
    assert.deepEqual(toasts, [
        { message: 'Restored: /home/alice/a. Not kept: extended attributes on 1 entries', kind: 'warning' },
        { message: 'Restored 2 of 2 file(s)', kind: 'warning' }
    ]);
});
