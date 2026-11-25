// Run with: node --test ui/printmeta_test.js
// The printed footer stamps the time in the zone the operator picked for
// every other date on the page.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, SHARED } = require('./pagekit.js');

test('the print stamp follows the timestamp preference', () => {
    const page = loadPage('', ['theme-init.js'].concat(SHARED, ['layout.js']),
        { storage: { 'csm-prefs': JSON.stringify({ timezone: 'UTC' }) } });
    page.window.dispatchEvent(new page.window.Event('beforeprint'));
    assert.match(page.document.body.getAttribute('data-csm-print-at'), /^\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC$/);
});
