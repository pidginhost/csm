// Run with: node --test ui/undo_test.js
// The undo banner after a bulk action: its countdown, its button after a
// failed undo, and the reason a failed undo reports.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, SHARED, settle } = require('./pagekit.js');

async function undoPage() {
    const page = loadPage('<div id="csm-toasts"></div>', SHARED.concat(['undo.js']));
    page.respond('/api/v1/undo/pending', 404, { error: 'none' });
    await settle();
    return page;
}

function banner(page) {
    const b = page.document.getElementById('csm-undo-banner');
    return {
        el: b,
        label: b.querySelector('.csm-undo-banner__label').textContent,
        timer: b.querySelector('.csm-undo-banner__timer'),
        undo: b.querySelector('.csm-undo-banner__undo')
    };
}

function errorToasts(page) {
    return Array.from(page.document.querySelectorAll('#csm-toasts .alert.csm-toast--error')).map(t => t.textContent);
}

test('a banner resumed after a reload does not promise 30 seconds', async () => {
    const page = await undoPage();
    page.window.CSM.undo.offer({ token: 't1', label: 'Unblocked 12 IPs', expiresInMs: 6000 });
    const b = banner(page);
    assert.doesNotMatch(b.label, /30 seconds/);
    assert.match(b.label, /^Unblocked 12 IPs\. Undo\?$/);
    assert.equal(b.timer.textContent, '(6s)');
    page.window.CSM.undo.hide();
});

test('the countdown is not read out every second', async () => {
    const page = await undoPage();
    page.window.CSM.undo.offer({ token: 't1', label: 'Dismissed 1 finding' });
    assert.equal(banner(page).timer.getAttribute('aria-hidden'), 'true');
    page.window.CSM.undo.hide();
});

test('after a failed undo the next banner can undo again', async () => {
    const page = await undoPage();
    page.window.CSM.undo.offer({ token: 't1', label: 'Dismissed 1 finding' });
    banner(page).undo.click();
    page.respond('/api/v1/undo/run', 410, { error: 'expired' });
    await settle(6);
    assert.deepEqual(errorToasts(page), ['Undo window expired']);
    page.window.CSM.undo.offer({ token: 't2', label: 'Dismissed 1 finding' });
    const b = banner(page);
    assert.equal(b.undo.disabled, false);
    assert.equal(b.undo.textContent, 'Undo');
    page.window.CSM.undo.hide();
});

test('a failed undo reports the server reason once', async () => {
    const page = await undoPage();
    page.window.CSM.undo.offer({ token: 't1', label: 'Unblocked 2 IPs' });
    banner(page).undo.click();
    page.respond('/api/v1/undo/run', 500, { error: 're-block 203.0.113.5: table busy' });
    await settle(6);
    const shown = errorToasts(page);
    assert.equal(shown.length, 1, 'toasts: ' + JSON.stringify(shown));
    assert.match(shown[0], /Undo failed: re-block 203\.0\.113\.5: table busy/);
});

test('undo waits for a slow batch and reports a late audit beside a genuine error', async () => {
    const page = await undoPage();
    const request = page.window.CSM.request;
    let opts;
    page.window.CSM.request = (url, options) => { opts = options; return request(url, options); };
    page.window.CSM.undo.offer({ token: 't1', label: 'Blocked an IP' });
    banner(page).undo.click();
    const warning = 'applied; some audit records are still pending';
    page.respond('/api/v1/undo/run', 500, { error: 'firewall changed but threat records left alone', warning });
    await settle(6);
    const shown = errorToasts(page);
    assert.equal(shown.length, 1);
    assert.match(shown[0], /firewall changed but threat records left alone/);
    assert.ok(shown[0].includes(warning));
    assert.ok(opts && (opts.timeoutMs === 0 || opts.timeoutMs >= 300000));
});

test('a pending audit is separate from addresses that were not undone', async () => {
    const warning = 'applied; some audit records are still pending';
    const run = await undoReply({ ok: true, count: 2, warnings: [], warning });
    assert.deepEqual(toasts(run.page, 'warning'), ['Whitelisted 2 IPs undone (2 items); ' + warning]);
    assert.deepEqual(errorToasts(run.page), []);
    assert.equal(run.reloads(), 0);
    assert.equal(run.refreshes(), 1);
});

function toasts(page, type) {
    return Array.from(page.document.querySelectorAll('#csm-toasts .alert.csm-toast--' + type)).map(t => t.textContent);
}

async function undoReply(reply) {
    const page = await undoPage();
    let reloads = 0, refreshes = 0;
    page.window.location.reload = () => { reloads++; };
    page.window.addEventListener('csm:refresh-now', () => { refreshes++; });
    page.window.CSM.undo.offer({ token: 't1', label: 'Whitelisted 2 IPs' });
    banner(page).undo.click();
    page.respond('/api/v1/undo/run', 200, reply);
    await settle(6);
    await new Promise(r => setTimeout(r, 700));
    return { page, reloads: () => reloads, refreshes: () => refreshes };
}

test('a partial undo names what is left and keeps the message on screen', async () => {
    const run = await undoReply({ ok: true, count: 1, warnings: ['203.0.113.5: table busy'] });
    const errors = errorToasts(run.page);
    assert.equal(errors.length, 1, JSON.stringify(errors));
    assert.match(errors[0], /203\.0\.113\.5: table busy/);
    assert.deepEqual(toasts(run.page, 'success'), []);
    assert.equal(run.reloads(), 0, 'a reload wipes the message');
    assert.equal(run.refreshes(), 1);
});

test('an undo that changed nothing is not shown as a success', async () => {
    const run = await undoReply({ ok: true, count: 0, warnings: [] });
    assert.deepEqual(toasts(run.page, 'success'), []);
    assert.equal(toasts(run.page, 'info').length, 1);
});

test('a full undo reports its count and reloads', async () => {
    const run = await undoReply({ ok: true, count: 2, warnings: [] });
    assert.deepEqual(toasts(run.page, 'success'), ['Whitelisted 2 IPs undone (2 items)']);
    assert.equal(run.reloads(), 1);
});
