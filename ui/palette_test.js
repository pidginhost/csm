// Run with: node --test ui/palette_test.js
// The Ctrl/Cmd-K palette: it stays shut while a dialog or the detail panel
// owns the keyboard, and screen readers hear the selected entry.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, SHARED, settle } = require('./pagekit.js');

const NAV = '<nav id="csm-nav">' +
    ['Dashboard', 'Findings', 'Firewall'].map(n =>
        '<div data-csm-route><a class="nav-link" href="/' + n.toLowerCase() + '"><span class="nav-link-title">' + n + '</span></a></div>').join('') +
    '</nav>';

function palettePage() {
    return loadPage(NAV, SHARED.concat(['palette.js']));
}

function key(page, k, opts) {
    const ev = new page.window.Event('keydown', { bubbles: true, cancelable: true });
    ev.key = k;
    Object.assign(ev, opts || {});
    (page.document.activeElement || page.document.body).dispatchEvent(ev);
    return ev;
}

test('Ctrl-K does not open the palette over the detail panel', async () => {
    const page = palettePage();
    page.window.CSM.detailPanel.open({ title: 'x', bodyHTML: '<button id="inside">in</button>' });
    await settle();
    key(page, 'k', { ctrlKey: true });
    assert.equal(page.window.CSM.palette.isVisible(), false);
});

test('Ctrl-K opens the palette when nothing else owns the keyboard', () => {
    const page = palettePage();
    key(page, 'k', { ctrlKey: true });
    assert.equal(page.window.CSM.palette.isVisible(), true);
});

test('the palette input announces the selected entry', async () => {
    const page = palettePage();
    key(page, 'k', { ctrlKey: true });
    await settle();
    const input = page.document.querySelector('.csm-palette__input');
    assert.equal(input.getAttribute('role'), 'combobox');
    const rows = page.document.querySelectorAll('.csm-palette__row');
    assert.ok(rows.length >= 2);
    assert.equal(input.getAttribute('aria-activedescendant'), rows[0].id);
    key(page, 'ArrowDown');
    assert.ok(rows[1].id);
    assert.equal(input.getAttribute('aria-activedescendant'), rows[1].id);
    input.value = 'zzzz-no-such-page';
    input.dispatchEvent(new page.window.Event('input'));
    assert.equal(input.hasAttribute('aria-activedescendant'), false);
    key(page, 'Escape');
    assert.equal(input.hasAttribute('aria-activedescendant'), false);
});
