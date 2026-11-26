// Run with: node --test ui/copy_test.js
// Click-to-copy cells copy their value and show "Copied!" for a moment. A
// second click while that shows (a double-click) must not copy the label.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, SHARED, settle } = require('./pagekit.js');

test('a double-click copies the value and the cell shows it again', async () => {
    const page = loadPage('<span class="csm-copy" id="ip">203.0.113.5</span>', SHARED);
    const writes = [];
    page.window.navigator.clipboard.writeText = text => { writes.push(text); return Promise.resolve(); };
    const timers = [];
    page.window.setTimeout = fn => { timers.push(fn); return timers.length; };
    const cell = page.document.getElementById('ip');
    cell.click();
    await settle();
    assert.equal(cell.textContent, 'Copied!');
    cell.click();
    await settle();
    timers.splice(0).forEach(fn => fn());
    assert.ok(writes.length >= 1);
    assert.ok(writes.every(w => w === '203.0.113.5'), 'copied: ' + JSON.stringify(writes));
    assert.equal(cell.textContent, '203.0.113.5');
});
