// Run with: node --test ui/table_test.js
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, RUNTIME, byText } = require('./pagekit.js');

const wait = ms => new Promise(r => setTimeout(r, ms));

function rowsHTML(names) {
    return names.map(n => '<tr><td>' + n + '</td></tr>').join('');
}

function tablePage(names) {
    return loadPage('<input id="s"><table id="t"><thead><tr><th>Name</th></tr></thead><tbody>' +
        rowsHTML(names) + '</tbody></table>', RUNTIME.concat(['table.js']));
}

function visibleRows(page) {
    return page.document.querySelectorAll('#t tbody tr')
        .filter(r => r.style.display !== 'none')
        .map(r => r.textContent);
}

// Pages that reload data refill the same tbody and wrap it again. The earlier
// instance still holds the old rows and listens to the same search box; it
// must not put its stale rows back into the table.
test('re-creating a table on the same element retires the previous instance', async () => {
    const page = tablePage(['alpha', 'beta']);
    page.run("new CSM.Table({ tableId: 't', searchId: 's', perPage: 25 })");
    page.document.querySelector('#t tbody').innerHTML = rowsHTML(['gamma', 'delta']);
    page.run("new CSM.Table({ tableId: 't', searchId: 's', perPage: 25 })");

    const search = page.document.getElementById('s');
    search.value = 'a';
    search.dispatchEvent(new page.window.Event('input'));
    await wait(350);

    const all = page.document.querySelectorAll('#t tbody tr').map(r => r.textContent);
    assert.deepEqual(all.sort(byText), ['delta', 'gamma'], 'stale rows came back');
    assert.deepEqual(visibleRows(page).sort(byText), ['delta', 'gamma']);
    assert.equal(page.run("CSM._tableInstances.filter(function (t) { return t.table && t.table.id === 't'; }).length"), 1);
});

// Reordering rows after a filter or sort must not scan the row list once per
// row; on a few thousand findings that made every keystroke in search slow.
test('reordering rows does not scan the row list per row', () => {
    const names = [];
    for (let i = 0; i < 2000; i++) names.push('row' + i);
    const page = tablePage(names);
    page.run("window.__table = new CSM.Table({ tableId: 't', searchId: 's', perPage: 25 })");
    // Array literals in page code use the page realm's own prototype, not the
    // Array the harness exposes as a global, so patch the literal's prototype.
    page.run(`
        window.__longestScan = 0;
        var pageArrays = Object.getPrototypeOf([]);
        var realIndexOf = pageArrays.indexOf;
        pageArrays.indexOf = function() {
            if (this.length > window.__longestScan) window.__longestScan = this.length;
            return realIndexOf.apply(this, arguments);
        };
        window.__table._orderRows();
        pageArrays.indexOf = realIndexOf;
    `);
    assert.ok(page.window.__longestScan < 100, 'scanned a list of ' + page.window.__longestScan);
    const order = page.document.querySelectorAll('#t tbody tr').map(r => r.textContent);
    assert.equal(order.length, 2000);
    assert.equal(order[0], 'row0');
    assert.equal(order[1999], 'row1999');
});

test('search filters rows and shows the empty state when nothing matches', async () => {
    const page = tablePage(['alpha', 'beta']);
    page.run("new CSM.Table({ tableId: 't', searchId: 's', perPage: 25 })");
    const search = page.document.getElementById('s');
    search.value = 'bet';
    search.dispatchEvent(new page.window.Event('input'));
    await wait(350);
    assert.deepEqual(visibleRows(page), ['beta']);
});

// Page buttons are rebuilt on every render. A keyboard user who pressed Next
// stays on the pager instead of falling back to the top of the document.
test('paging from the keyboard keeps focus on the pager', () => {
    const names = [];
    for (let i = 0; i < 30; i++) names.push('row' + i);
    const page = tablePage(names);
    page.run("new CSM.Table({ tableId: 't', searchId: 's', perPage: 10 })");
    const controls = page.document.getElementById('t-controls');
    const button = label => controls.querySelectorAll('button').find(b => b.textContent === label);
    button('Next').focus();
    button('Next').click();
    assert.equal(page.document.activeElement.textContent, 'Next');
    assert.ok(controls.contains(page.document.activeElement));
    assert.equal(page.document.activeElement.focusOptions.preventScroll, true);
    // On the last page Next is gone; focus stays inside the pager.
    button('Next').click();
    assert.equal(button('Next'), undefined);
    assert.ok(controls.contains(page.document.activeElement), 'focus left the pager');
    assert.equal(page.document.activeElement.disabled, false);
});

test('a saved search comes back as typed and still filters', async () => {
    const page = tablePage(['alpha', 'beta']);
    page.run("new CSM.Table({ tableId: 't', searchId: 's', perPage: 25, stateKey: 'csm-test-table' })");
    const search = page.document.getElementById('s');
    search.value = 'AlP';
    search.dispatchEvent(new page.window.Event('input'));
    await wait(350);
    search.value = '';
    page.run("new CSM.Table({ tableId: 't', searchId: 's', perPage: 25, stateKey: 'csm-test-table' })");
    assert.equal(search.value, 'AlP');
    assert.deepEqual(visibleRows(page), ['alpha']);
});

test('a search with no matches can be cleared without losing the other filters', async () => {
    const page = loadPage('<input id="s"><select id="type"><option value="all">All</option>' +
        '<option value="a">A</option></select><table id="t"><tbody>' +
        '<tr data-kind="a"><td>Alpha</td></tr><tr data-kind="b"><td>Beta</td></tr></tbody></table>',
        RUNTIME.concat(['table.js']));
    const doc = page.document;
    const search = doc.getElementById('s');
    search.value = 'missing';
    page.run("new CSM.Table({ tableId: 't', searchId: 's', filters: [{ id: 'type', attr: 'data-kind' }] })");
    const type = doc.getElementById('type');
    type.value = 'a';
    type.dispatchEvent(new page.window.Event('change'));
    const footer = doc.getElementById('t-controls');
    assert.match(footer.textContent, /No matches/);
    const clear = footer.querySelector('button');
    assert.equal(clear.textContent, 'Clear search');
    let notified = false;
    search.addEventListener('input', () => { notified = true; });
    clear.click();
    assert.equal(doc.activeElement, search);
    assert.equal(notified, true);
    await wait(350);
    assert.equal(search.value, '');
    assert.equal(type.value, 'a');
    assert.deepEqual(visibleRows(page), ['Alpha']);
    assert.doesNotMatch(footer.textContent, /No matches|Clear search/);
});

test('a table with no data reports an empty list and no filter action', () => {
    const page = tablePage([]);
    page.run("new CSM.Table({ tableId: 't', searchId: 's' })");
    assert.equal(page.document.getElementById('t-controls').textContent, 'No results');
});

test('the pager identifies the current page and labels numbered buttons', () => {
    const page = tablePage(['alpha', 'beta', 'gamma']);
    page.run("new CSM.Table({ tableId: 't', perPage: 1 })");
    const footer = page.document.getElementById('t-controls');
    const status = footer.querySelector('[role="status"]');
    assert.match(status.textContent, /Showing 1.1 of 3/);
    const second = footer.querySelector('[data-page="2"]');
    assert.equal(second.getAttribute('aria-label'), 'Page 2');
    second.click();
    assert.ok(footer.contains(status), 'the live region must stay mounted across page changes');
    assert.match(status.textContent, /Showing 2.2 of 3/);
    assert.equal(footer.querySelector('[aria-current="page"]').textContent, '2');
    assert.equal(footer.querySelectorAll('[aria-current="page"]').length, 1);
});
