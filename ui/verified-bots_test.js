// Run with: node --test ui/verified-bots_test.js
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, templateBody, items, SHARED, settle } = require('./pagekit.js');

test('every verified bot field is named by its label', async () => {
    const page = loadPage(templateBody('verified-bots'), SHARED.concat(['verified-bots.js']));
    page.respond('/api/v1/verified-bots', 200, items([
        { name: 'examplebot', ua_substrings: ['examplebot'] },
        { name: 'otherbot', ip_ranges: ['203.0.113.0/24'] }
    ], { etag: 'e1' }));
    await settle();
    const rows = page.document.querySelectorAll('.vbots-row');
    assert.equal(rows.length, 2);
    const ids = new Set();
    rows.forEach(row => {
        const labels = row.querySelectorAll('label.form-label');
        assert.equal(labels.length, 4);
        labels.forEach(label => {
            const id = label.getAttribute('for');
            assert.ok(id, 'label "' + label.textContent + '" names no control');
            const control = page.document.getElementById(id);
            assert.ok(control && row.contains(control), 'label "' + label.textContent + '" points outside its row');
            assert.ok(!ids.has(id), 'duplicate id ' + id);
            ids.add(id);
        });
    });
});
