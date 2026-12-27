// Run with: node --test ui/lookup_race_test.js
// The firewall lookup shows the address asked for last, whatever order the
// answers arrive in: its buttons act on the address it shows.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, templateBody, SHARED, settle } = require('./pagekit.js');

async function lookupPage() {
    const page = loadPage(templateBody('firewall'), SHARED.concat(['firewall.js']));
    await settle();
    page.look = async ip => {
        page.document.getElementById('lookup-ip').value = ip;
        page.document.getElementById('lookup-form').dispatchEvent(new page.window.Event('submit'));
        await settle();
    };
    page.answer = async (ip, status, body) => {
        page.respond('/api/v1/geoip?ip=' + ip, 200, {});
        page.respond('/api/v1/firewall/check?ip=' + ip, status, body);
        await settle();
    };
    page.shown = () => page.document.querySelector('#lookup-result .fw-lookup-target').textContent;
    return page;
}

for (const [name, status, body] of [['answer', 200, {}], ['error', 500, { error: 'boom' }]]) {
    test('a late ' + name + ' for an earlier address does not replace the newer lookup', async () => {
        const page = await lookupPage();
        await page.look('203.0.113.1');
        await page.look('203.0.113.2');
        await page.answer('203.0.113.2', 200, { permanent: 'manual' });
        await page.answer('203.0.113.1', status, body);
        assert.equal(page.shown(), '203.0.113.2');
        assert.equal(page.document.querySelector('#lookup-result .csm-load-error'), null);
        assert.equal(page.document.querySelector('.lookup-whitelist-btn').getAttribute('data-ip'), '203.0.113.2');
    });
}

test('an action that ends after a newer lookup does not bring its address back', async () => {
    const page = await lookupPage();
    page.window.CSM.confirm = () => Promise.resolve();
    await page.look('203.0.113.1');
    await page.answer('203.0.113.1', 200, {});
    page.document.querySelector('.lookup-allow-btn').click();
    await settle();
    await page.look('203.0.113.2');
    await page.answer('203.0.113.2', 200, {});
    page.respond('/api/v1/threat/temp-whitelist-ip', 200, { ok: true, actions: [] });
    await settle();
    assert.equal(page.shown(), '203.0.113.2');
    assert.equal(page.pending('/api/v1/firewall/check?ip=203.0.113.1').length, 0);
});
