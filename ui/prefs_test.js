// Run with: node --test ui/prefs_test.js
const assert = require('node:assert/strict');
const { test } = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const { loadPage, settle, RUNTIME, SHARED } = require('./pagekit.js');

const CACHE = 'csm-prefs';

// Pages render as soon as their data arrives, which can be before the
// server copy of the preferences does. The last known copy is applied
// before any page script runs, so dates are formatted in the operator's
// zone from the first render.
test('the last known preferences apply before the server answers', () => {
    const page = loadPage('', RUNTIME.concat(['prefs.js']), {
        storage: { [CACHE]: JSON.stringify({ timezone: 'UTC', density: 'compact' }) }
    });
    assert.equal(page.pending('/api/v1/prefs/user').length, 1, 'server copy still loading');
    assert.equal(page.window.CSM.prefs.get().timezone, 'UTC');
    assert.equal(page.document.documentElement.getAttribute('data-csm-density'), 'compact');
});

test('a server copy that changes the time zone reloads the page once', async () => {
    const page = loadPage('', RUNTIME.concat(['prefs.js']), {
        storage: { [CACHE]: JSON.stringify({ timezone: 'local' }) }
    });
    page.respond('/api/v1/prefs/user', 200, { timezone: 'UTC' });
    await settle();
    assert.equal(page.window.location.reloads, 1);
    assert.equal(JSON.parse(page.window.localStorage.getItem(CACHE)).timezone, 'UTC');
});

test('a server copy that matches what rendered does not reload', async () => {
    const page = loadPage('', RUNTIME.concat(['prefs.js']), {
        storage: { [CACHE]: JSON.stringify({ timezone: 'UTC' }) }
    });
    page.respond('/api/v1/prefs/user', 200, { timezone: 'UTC', density: 'compact' });
    await settle();
    assert.equal(page.window.location.reloads, 0);
    assert.equal(page.document.documentElement.getAttribute('data-csm-density'), 'compact', 'non-date prefs apply live');
});

test('when the browser cannot store preferences the page never reload-loops', async () => {
    const page = loadPage('', RUNTIME.concat(['prefs.js']));
    page.window.localStorage.setItem = () => { throw new Error('QuotaExceededError'); };
    page.respond('/api/v1/prefs/user', 200, { timezone: 'UTC' });
    await settle();
    assert.equal(page.window.location.reloads, 0);
    assert.equal(page.window.CSM.prefs.get().timezone, 'UTC', 'still applied for new renders');
});

test('saving a new time zone re-renders the page; other changes apply live', async () => {
    const page = loadPage('', RUNTIME.concat(['prefs.js']));
    page.respond('/api/v1/prefs/user', 200, { timezone: 'local' });
    await settle();
    const held = page.window.CSM.prefs.get();

    const density = page.window.CSM.prefs.save({ density: 'compact' });
    page.respond('/api/v1/prefs/user', 200, { timezone: 'local', density: 'compact' });
    await density;
    assert.equal(page.window.location.reloads, 0);

    const zone = page.window.CSM.prefs.save({ timezone: 'Europe/Bucharest' });
    page.respond('/api/v1/prefs/user', 200, { timezone: 'Europe/Bucharest' });
    await zone;
    assert.equal(page.window.location.reloads, 1);
    assert.equal(held, page.window.CSM.prefs.get(), 'a held copy of the preferences misses saves');
    assert.equal(held.timezone, 'Europe/Bucharest');
    assert.equal(JSON.parse(page.window.localStorage.getItem(CACHE)).timezone, 'Europe/Bucharest');
});

test('a failed server read keeps the last known preferences', async () => {
    const page = loadPage('', RUNTIME.concat(['prefs.js']), {
        storage: { [CACHE]: JSON.stringify({ timezone: 'UTC' }) }
    });
    page.respond('/api/v1/prefs/user', 500, { error: 'Store error' });
    await settle();
    assert.equal(page.window.CSM.prefs.get().timezone, 'UTC');
    assert.equal(page.window.location.reloads, 0);
});

test('a stale cached auto-refresh off follows the server back on', async () => {
    const page = loadPage('', RUNTIME.concat(['prefs.js']), {
        storage: { [CACHE]: JSON.stringify({ auto_refresh: 'off' }) }
    });
    assert.equal(page.window.CSM.refresh.enabled, false);
    page.respond('/api/v1/prefs/user', 200, { auto_refresh: 'on' });
    await settle();
    assert.equal(page.window.CSM.refresh.enabled, true);
});

test('a corrupt cache is ignored', () => {
    const page = loadPage('', RUNTIME.concat(['prefs.js']), { storage: { [CACHE]: '{not json' } });
    assert.equal(page.window.CSM.prefs.get().timezone, 'local');
});

test('saving a zone only reloads if the cache can be read back', async () => {
    for (const failWrite of [true, false]) {
        const page = loadPage('', RUNTIME.concat(['prefs.js']));
        page.respond('/api/v1/prefs/user', 200, { timezone: 'local' });
        await settle();
        const held = page.window.CSM.prefs.get();
        page.window.localStorage.setItem = () => {
            if (failWrite) throw new Error('QuotaExceededError');
        };
        const saved = page.window.CSM.prefs.save({ timezone: 'UTC' });
        page.respond('/api/v1/prefs/user', 200, { timezone: 'UTC' });
        await saved;
        assert.equal(page.window.location.reloads, 0);
        assert.equal(page.window.CSM.prefs.get().timezone, 'UTC');
        assert.equal(held, page.window.CSM.prefs.get());
    }
});

// The preferences modal as layout.html ships it.
function prefsModal() {
    const layout = fs.readFileSync(path.join(__dirname, 'templates', 'layout.html'), 'utf8');
    const start = layout.indexOf('<div class="modal fade" id="csm-prefs-modal"');
    return layout.slice(start, layout.indexOf('<script', start));
}

test('a refused preferences save shows one toast with the reason', async () => {
    const page = loadPage('<button id="csm-prefs-open"></button><div id="csm-toasts"></div>' + prefsModal(),
        SHARED.concat(['layout.js']));
    page.respond('/api/v1/prefs/user', 200, { timezone: 'local' });
    await settle();
    page.document.getElementById('csm-prefs-form').dispatchEvent(new page.window.Event('submit', { cancelable: true }));
    page.respond('/api/v1/prefs/user', 400, { error: 'unknown timezone' });
    await settle(6);
    const shown = Array.from(page.document.querySelectorAll('#csm-toasts .alert.csm-toast--error')).map(t => t.textContent);
    assert.equal(shown.length, 1, 'toasts: ' + JSON.stringify(shown));
    assert.match(shown[0], /Could not save preferences: unknown timezone/);
    assert.equal(page.document.getElementById('csm-prefs-save').disabled, false);
});
