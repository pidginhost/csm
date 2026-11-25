// Run with: node --test ui/views_test.js
// Saved views: applying one opens the page with the view's filters, and the
// topbar dropdown only mounts on pages that keep their filters in the URL.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, items, SHARED, settle } = require('./pagekit.js');

const AT = '2026-09-22T10:00:00Z';

function viewsPage(url, body) {
    return loadPage(body || '<div data-csm-saved-views="findings"></div>', SHARED.concat(['views.js']), { url });
}

test('applying a view loads the page with its filters', async () => {
    const page = viewsPage('https://csm.example.test/findings?search=old');
    page.respond('/api/v1/prefs/views?page=findings', 200,
        items([{ name: 'webshells', page: 'findings', params: { check: 'webshell', severity: '2' }, updated: AT }]));
    await settle();
    page.document.querySelector('[title="Apply view"]').click();
    assert.deepEqual(page.window.location.assigned, ['/findings?check=webshell&severity=2']);
});

test('applying a view with no filters clears the query string', async () => {
    const page = viewsPage('https://csm.example.test/findings?search=old');
    page.respond('/api/v1/prefs/views?page=findings', 200, items([{ name: 'all', page: 'findings', params: {}, updated: AT }]));
    await settle();
    page.document.querySelector('[title="Apply view"]').click();
    assert.deepEqual(page.window.location.assigned, ['/findings']);
});

for (const name of ['modsec', 'modsec-rules']) {
    test('the topbar views dropdown does not mount on ' + name, () => {
        const page = loadPage('<div id="csm-saved-views-host" class="d-none" data-csm-saved-views-auto="1"></div>', SHARED);
        page.document.body.setAttribute('data-csm-page', name);
        page.load('views.js');
        assert.equal(page.pending('/api/v1/prefs/views').length, 0);
        assert.equal(page.document.getElementById('csm-saved-views-host').classList.contains('d-none'), true);
    });
}

test('the topbar views dropdown mounts on findings', () => {
    const page = loadPage('<div id="csm-saved-views-host" class="d-none" data-csm-saved-views-auto="1"></div>', SHARED);
    page.document.body.setAttribute('data-csm-page', 'findings');
    page.load('views.js');
    assert.equal(page.pending('/api/v1/prefs/views?page=findings').length, 1);
});
