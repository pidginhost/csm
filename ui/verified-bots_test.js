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

async function editedBots() {
    const page = loadPage(templateBody('verified-bots'), SHARED.concat(['verified-bots.js']));
    page.toasts = [];
    page.window.CSM.toast = (message, type) => page.toasts.push([message, type]);
    page.respond('/api/v1/verified-bots', 200, items([{ name: 'examplebot', ua_substrings: ['examplebot'] }], { etag: 'e1' }));
    await settle();
    page.document.querySelector('.vb-name').value = 'renamedbot';
    page.document.getElementById('vbots-save').click();
    await settle();
    return page;
}

const lastPost = page => page.requests.filter(r => r.method === 'POST').at(-1);

for (const [name, stored, warned] of [
    ['another setting', 'examplebot', false],
    ['the bot list', 'otherbot', true]
]) {
    test('a save made stale by a change to ' + name + ' keeps the edited list', async () => {
        const page = await editedBots();
        page.respond('/api/v1/verified-bots/apply', 412, { error: 'config changed on disk, reload' });
        await settle();
        page.respond('/api/v1/verified-bots', 200, items([{ name: stored, ua_substrings: ['examplebot'] }], { etag: 'e2' }));
        await settle();
        assert.equal(page.document.querySelector('.vb-name').value, 'renamedbot');
        assert.equal(page.toasts.some(t => /replaces/.test(t[0])), warned, JSON.stringify(page.toasts));
        page.document.getElementById('vbots-save').click();
        await settle();
        assert.equal(lastPost(page).headers['If-Match'], 'e2');
        assert.equal(lastPost(page).body.bots[0].name, 'renamedbot');
    });
}

test('a save refused over conf.d keeps the edited list and shows the reason', async () => {
    const page = await editedBots();
    const before = page.requests.length;
    page.respond('/api/v1/verified-bots/apply', 412, { error: 'Files in conf.d changed. Run csm rehash.', code: 'confd_changed' });
    await settle();
    assert.equal(page.requests.length, before, 'the list was read again');
    assert.equal(page.document.querySelector('.vb-name').value, 'renamedbot');
    assert.ok(page.toasts.some(t => t[1] === 'error' && /csm rehash/.test(t[0])), JSON.stringify(page.toasts));
});
