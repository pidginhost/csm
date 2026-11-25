// Run with: node --test ui/shortcuts_test.js
// Global keyboard shortcuts: '/' focuses the search box the operator can
// see, and the g chords open the pages their help text names.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, SHARED } = require('./pagekit.js');

function key(page, k) {
    const ev = new page.window.Event('keydown', { bubbles: true, cancelable: true });
    ev.key = k;
    page.document.body.dispatchEvent(ev);
    return ev;
}

test('/ focuses the visible search box, not one in a hidden tab', () => {
    const page = loadPage(
        '<div class="tab-pane d-none"><input id="findings-search"></div>' +
        '<div class="tab-pane"><input id="history-search"></div>',
        SHARED.concat(['shortcuts.js']));
    const ev = key(page, '/');
    assert.equal(page.document.activeElement.id, 'history-search');
    assert.equal(ev.defaultPrevented, true);
});

test('/ with no visible search box leaves the key alone', () => {
    const page = loadPage('<section hidden><input id="blocked-search"></section>', SHARED.concat(['shortcuts.js']));
    const ev = key(page, '/');
    assert.equal(page.document.activeElement, page.document.body);
    assert.equal(ev.defaultPrevented, false);
});

test('g b opens the blocked IP list', () => {
    const page = loadPage('', SHARED.concat(['shortcuts.js']));
    key(page, 'g');
    key(page, 'b');
    assert.equal(page.window.location.href, '/firewall?view=blocks');
});
