// Run with: node --test ui/detailpanel_test.js
// A click outside the detail panel closes it, except on the toasts and the
// undo banner that float above it.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, SHARED } = require('./pagekit.js');

const tick = () => new Promise(r => setTimeout(r, 5));

async function openPanel() {
    const page = loadPage('<div id="csm-toasts"></div><div id="csm-undo-banner"><button id="undo">Undo</button></div>' +
        '<main id="csm-main"><p id="outside">page</p></main>', SHARED);
    page.window.CSM.detailPanel.open({ title: 'x', bodyHTML: '<p>detail</p>' });
    await tick();
    return page;
}

function mousedown(page, el) {
    el.dispatchEvent(new page.window.Event('mousedown', { bubbles: true, cancelable: true }));
}

const isOpen = page => page.document.querySelector('.offcanvas.show') !== null;

test('closing a toast leaves the detail panel open', async () => {
    const page = await openPanel();
    page.window.CSM.toast('Action failed', 'error');
    mousedown(page, page.document.querySelector('#csm-toasts .btn-close'));
    assert.equal(isOpen(page), true);
});

test('clicking the undo banner leaves the detail panel open', async () => {
    const page = await openPanel();
    mousedown(page, page.document.getElementById('undo'));
    assert.equal(isOpen(page), true);
});

test('clicking the page behind closes the detail panel', async () => {
    const page = await openPanel();
    assert.equal(isOpen(page), true);
    mousedown(page, page.document.getElementById('outside'));
    assert.equal(isOpen(page), false);
});
