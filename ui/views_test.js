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

function errorToasts(page) {
    return Array.from(page.document.querySelectorAll('#csm-toasts .alert.csm-toast--error')).map(t => t.textContent);
}

test('a refused save shows one toast with the reason', async () => {
    const page = viewsPage('https://csm.example.test/findings?check=webshell',
        '<div id="csm-toasts"></div><div data-csm-saved-views="findings"></div>');
    page.respond('/api/v1/prefs/views?page=findings', 200, items([]));
    await settle();
    page.window.CSM.prompt = () => Promise.resolve('mine');
    Array.from(page.document.querySelectorAll('button')).find(b => /Save current/.test(b.textContent)).click();
    await settle();
    page.respond('/api/v1/prefs/views', 400, { error: 'Saved view limit reached' });
    await settle(6);
    const shown = errorToasts(page);
    assert.equal(shown.length, 1, 'toasts: ' + JSON.stringify(shown));
    assert.match(shown[0], /Could not save view: Saved view limit reached/);
});

test('a refused delete shows one toast with the reason', async () => {
    const page = viewsPage('https://csm.example.test/findings',
        '<div id="csm-toasts"></div><div data-csm-saved-views="findings"></div>');
    page.respond('/api/v1/prefs/views?page=findings', 200, items([{ name: 'mine', page: 'findings', params: {}, updated: AT }]));
    await settle();
    page.window.CSM.confirm = () => Promise.resolve();
    page.document.querySelector('[aria-label="Delete view"]').click();
    await settle();
    page.respond('/api/v1/prefs/views', 500, { error: 'store unavailable' });
    await settle(6);
    const shown = errorToasts(page);
    assert.equal(shown.length, 1, 'toasts: ' + JSON.stringify(shown));
    assert.match(shown[0], /Could not delete view: store unavailable/);
});

test('saved views that did not load are not shown as none, and Retry loads them', async () => {
    const page = viewsPage('https://csm.example.test/findings');
    const host = page.document.querySelector('[data-csm-saved-views]');
    page.respond('/api/v1/prefs/views?page=findings', 500, { error: 'store unavailable' });
    await settle(6);
    assert.doesNotMatch(host.textContent, /No saved views yet/);
    assert.match(host.textContent, /Could not load saved views: store unavailable/);
    Array.from(host.querySelectorAll('button')).find(b => b.textContent === 'Retry').click();
    await settle();
    page.respond('/api/v1/prefs/views?page=findings', 200, items([{ name: 'mine', page: 'findings', params: {}, updated: AT }]));
    await settle(6);
    assert.match(host.textContent, /mine/);
    assert.doesNotMatch(host.textContent, /Could not load/);
});

test('a view saved while the list does not load is reported as saved', async () => {
    const page = viewsPage('https://csm.example.test/findings',
        '<div id="csm-toasts"></div><div data-csm-saved-views="findings"></div>');
    page.respond('/api/v1/prefs/views?page=findings', 500, { error: 'store unavailable' });
    await settle(6);
    page.window.CSM.prompt = () => Promise.resolve('mine');
    Array.from(page.document.querySelectorAll('button')).find(b => /Save current/.test(b.textContent)).click();
    await settle();
    page.respond('/api/v1/prefs/views', 200, { ok: true });
    await settle();
    page.respond('/api/v1/prefs/views?page=findings', 500, { error: 'store unavailable' });
    await settle(6);
    assert.deepEqual(errorToasts(page), []);
    assert.match(page.document.querySelector('[data-csm-saved-views]').textContent, /Could not load saved views/);
});
