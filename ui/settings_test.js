// Run with: node --test ui/settings_test.js
// Settings shows what the server says about a save, keeps fields the
// operator did not touch out of the change set, and keeps the firewall
// rollback confirmable across the restart it triggers.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, templateBody, SHARED, settle } = require('./pagekit.js');

const FUTURE = new Date(Date.now() + 5 * 60000).toISOString();

const SECTIONS = { sections: [
    { id: 'alerts', title: 'Alerts', group: 'Core' },
    { id: 'firewall', title: 'Firewall', group: 'Core' }
], groups: ['Core'] };

const ALERTS = {
    etag: 'e1',
    section: { id: 'alerts', title: 'Alerts', fields: [
        { yaml_path: 'alerts.enabled', label: 'Enabled', type: 'bool' },
        { yaml_path: 'webhook.type', label: 'Webhook type', type: 'enum', options: ['slack', 'discord', 'generic', 'phpanel'] }
    ] },
    values: { alerts: { enabled: false }, webhook: { type: '' } }
};

const FIREWALL = {
    etag: 'f1',
    section: { id: 'firewall', title: 'Firewall', fields: [
        { yaml_path: 'firewall.enabled', label: 'Enabled', type: 'bool' }
    ] },
    values: { firewall: { enabled: false } }
};

async function settingsPage(section, rollback, globals) {
    const page = loadPage(templateBody('settings'), SHARED.concat(['settings.js']),
        { url: 'https://csm.example.test/settings?section=' + section, globals });
    page.toasts = [];
    page.window.CSM.toast = (message, type) => page.toasts.push([message, type]);
    page.window.CSM.confirm = () => Promise.resolve();
    page.window.CSM.prompt = () => Promise.resolve('5');
    page.document.dispatchEvent(new page.window.Event('DOMContentLoaded'));
    page.respond('/api/v1/settings', 200, SECTIONS);
    await settle();
    page.respond('/api/v1/settings/' + section, 200, section === 'firewall' ? FIREWALL : ALERTS);
    page.respond('/api/v1/settings/firewall/rollback', 200, rollback || { pending: false });
    await settle();
    return page;
}

function toggle(page, id) {
    const el = page.document.getElementById(id);
    el.checked = !el.checked;
    el.dispatchEvent(new page.window.Event('change', { bubbles: true }));
}

function post(page, url) {
    return page.requests.filter(r => r.method === 'POST' && r.url.includes(url)).at(-1);
}

// A section reply the page cannot read is a failed load: the panel says so
// and offers Retry instead of going blank.
test('an unreadable section reply shows the load error with Retry', async () => {
    const page = loadPage(templateBody('settings'), SHARED.concat(['settings.js']),
        { url: 'https://csm.example.test/settings?section=alerts' });
    page.document.dispatchEvent(new page.window.Event('DOMContentLoaded'));
    page.respond('/api/v1/settings', 200, SECTIONS);
    await settle();
    page.respond('/api/v1/settings/alerts', 200, { etag: 'e1', values: {} });
    page.respond('/api/v1/settings/firewall/rollback', 200, { pending: false });
    await settle();
    const panel = page.document.getElementById('settings-panel');
    const retry = panel.querySelector('.csm-retry-btn');
    assert.ok(retry, 'no Retry: ' + panel.innerHTML.slice(0, 200));
    assert.match(panel.textContent, /Failed to load this settings section/);
    retry.click();
    await settle();
    page.respond('/api/v1/settings/alerts', 200, ALERTS);
    await settle();
    assert.ok(page.document.getElementById('f_alerts_enabled'), 'Retry did not load the section');
});

for (const [label, invalid] of [
    ['wrong section', { ...ALERTS, section: FIREWALL.section }],
    ['missing fields', { ...ALERTS, section: { id: 'alerts' } }],
    ['missing values', { ...ALERTS, values: null }],
    ['missing version', { ...ALERTS, etag: '' }]
]) {
    test('Settings refuses to edit a reply with ' + label, async () => {
        const page = await settingsPage('alerts');
        page.window.dispatchEvent(new page.window.Event('csm:refresh-now'));
        await settle();
        page.respond('/api/v1/settings/alerts', 200, invalid);
        await settle();
        assert.ok(page.document.querySelector('#settings-panel .csm-retry-btn'));
        assert.equal(page.document.getElementById('settings-save'), null);
    });
}

test('Refresh retries the selected section after its request fails', async () => {
    const page = await settingsPage('alerts');
    page.document.querySelector('[data-section="firewall"]').click();
    await settle();
    page.fail('/api/v1/settings/firewall');
    await settle();
    assert.ok(page.document.querySelector('#settings-panel .csm-retry-btn'));
    page.window.CSM.refresh.manual();
    await settle();
    assert.equal(page.pending('/api/v1/settings/alerts').length, 0);
    page.respond('/api/v1/settings/firewall', 200, FIREWALL);
    await settle();
    assert.ok(page.document.getElementById('f_firewall_enabled'));
});

test('an enum value outside the options is kept and never sent unless changed', async () => {
    const page = await settingsPage('alerts');
    const select = page.document.getElementById('f_webhook_type');
    assert.equal(select.value, '');
    toggle(page, 'f_alerts_enabled');
    page.document.getElementById('settings-save').click();
    await settle();
    assert.deepEqual(post(page, '/api/v1/settings/alerts').body, { changes: { 'alerts.enabled': true } });
});

// The page shows where a value comes from when csm.yaml does not decide it.
test('a value from a drop-in names its source, and an unset switch its default', async () => {
    const page = await settingsPage('alerts');
    page.window.dispatchEvent(new page.window.Event('csm:refresh-now'));
    await settle();
    const triState = path => ({ yaml_path: path, label: path, type: 'bool', nullable: true });
    page.respond('/api/v1/settings/alerts', 200, {
        etag: 'e2',
        section: { id: 'alerts', title: 'Alerts', fields: [triState('dry_run'), triState('suspend'),
            { yaml_path: 'enabled', label: 'Enabled', type: 'bool' },
            { yaml_path: 'names', label: 'Names', type: '[]string' }] },
        values: { dry_run: false, suspend: null, enabled: true, names: ['a'] },
        drop_in_fields: ['dry_run', 'enabled', 'names']
    });
    await settle();
    const field = id => page.document.getElementById(id).closest('.settings-field');
    const shown = id => {
        const select = page.document.getElementById(id);
        return Array.from(select.children).find(option => option.value === select.value).textContent;
    };
    assert.equal(shown('f_dry_run'), 'Disabled');
    assert.equal(shown('f_suspend'), 'Default (enabled)');
    for (const id of ['f_dry_run', 'f_enabled']) {
        assert.match(field(id).textContent, /Set by a drop-in file in conf\.d\. Change it there\./);
    }
    assert.match(field('f_names').textContent, /A drop-in file in conf\.d adds entries to this list\./);
    assert.doesNotMatch(field('f_suspend').textContent, /conf\.d/);
});

test('save shows the server warnings', async () => {
    const page = await settingsPage('alerts');
    toggle(page, 'f_alerts_enabled');
    page.document.getElementById('settings-save').click();
    await settle();
    page.respond('/api/v1/settings/alerts', 200, { new_etag: 'e2', warnings: [{ field: 'alerts', message: 'no alert method enabled' }] });
    await settle();
    assert.ok(page.toasts.some(t => t[1] === 'warning' && t[0] === 'alerts: no alert method enabled'), JSON.stringify(page.toasts));
});

test('a save that changed no running setting is not reported as applied', async () => {
    const page = await settingsPage('alerts');
    toggle(page, 'f_alerts_enabled');
    page.document.getElementById('settings-save').click();
    await settle();
    page.respond('/api/v1/settings/alerts', 200, { new_etag: 'e2', applied: [], warnings: [{ field: 'alerts.enabled', message: 'a drop-in file sets this value' }] });
    await settle();
    assert.ok(page.toasts.some(t => /drop-in file/.test(t[0])), JSON.stringify(page.toasts));
    assert.ok(!page.toasts.some(t => t[1] === 'success' || /Applied live/.test(t[0])), JSON.stringify(page.toasts));
});

test('tentative apply shows the server error and warnings, then waits for the new daemon', async () => {
    const page = await settingsPage('firewall');
    toggle(page, 'f_firewall_enabled');
    page.document.getElementById('settings-tentative-apply').click();
    await settle();
    page.respond('/api/v1/status', 200, { started_at_token: 'old' });
    await settle();
    page.respond('/api/v1/settings/firewall/tentative-apply', 500, { error: 'stage rollback: disk full' });
    await settle();
    assert.deepEqual(page.toasts.at(-1), ['stage rollback: disk full', 'error']);

    page.document.getElementById('settings-tentative-apply').click();
    await settle();
    page.respond('/api/v1/status', 200, { started_at_token: 'old' });
    await settle();
    page.respond('/api/v1/settings/firewall/tentative-apply', 200, {
        new_etag: 'f2', pending_restart: true,
        rollback: { pending: true, expires_at: FUTURE },
        warnings: [{ field: 'tcp_in', message: 'port 9443 is not open' }]
    });
    await settle();
    assert.ok(page.toasts.some(t => t[1] === 'warning' && /9443/.test(t[0])), JSON.stringify(page.toasts));
    // The old daemon still answers before it restarts; no banner yet.
    page.respond('/api/v1/status', 200, { started_at_token: 'old' });
    await settle();
    assert.equal(page.document.getElementById('rollback-remaining'), null, 'banner shown by the old daemon');
    assert.match(page.document.getElementById('settings-banner').textContent, /Restarting/);
});

const RESTART_POLL = () => new Promise(r => setTimeout(r, 1100));

async function tentativeApply(page) {
    toggle(page, 'f_firewall_enabled');
    page.document.getElementById('settings-tentative-apply').click();
    await settle();
    page.respond('/api/v1/status', 200, { started_at_token: 'old' });
    await settle();
    page.respond('/api/v1/settings/firewall/tentative-apply', 200, {
        new_etag: 'f2', pending_restart: true,
        rollback: { pending: true, expires_at: FUTURE },
        warnings: [{ field: 'tcp_in', message: 'port 9443 is not open' }]
    });
    await settle();
    page.respond('/api/v1/status', 200, { started_at_token: 'old' });
    await page.waitForRequest('/api/v1/status');
}

test('tentative apply offers Confirm once the restarted daemon answers, with the warnings', async () => {
    const page = await settingsPage('firewall');
    await tentativeApply(page);
    let reloads = 0;
    page.window.location.reload = () => { reloads++; };
    page.respond('/api/v1/status', 200, { started_at_token: 'new' });
    await settle();
    assert.equal(reloads, 1);
    const next = await settingsPage('firewall', { pending: true, expires_at: FUTURE },
        { sessionStorage: page.window.sessionStorage });
    assert.ok(confirmButton(next), 'no Confirm banner after the restart');
    assert.match(next.document.getElementById('settings-banner').textContent, /tcp_in: port 9443 is not open/);
});

test('tentative apply warnings survive the sign-in the restart forces', async () => {
    const page = await settingsPage('firewall');
    await tentativeApply(page);
    page.respond('/api/v1/status', 401, { error: 'unauthorized' });
    await settle();
    assert.deepEqual(page.window.location.assigned, ['/login']);

    const next = await settingsPage('firewall', { pending: true, expires_at: FUTURE },
        { sessionStorage: page.window.sessionStorage });
    assert.ok(next.document.getElementById('rollback-remaining'), 'no Confirm banner after sign-in');
    assert.match(next.document.getElementById('settings-banner').textContent, /tcp_in: port 9443 is not open/);

    // Once nothing is pending the warnings are stale.
    await settingsPage('firewall', { pending: false }, { sessionStorage: page.window.sessionStorage });
    const later = await settingsPage('firewall', { pending: true, expires_at: FUTURE },
        { sessionStorage: page.window.sessionStorage });
    assert.doesNotMatch(later.document.getElementById('settings-banner').textContent, /9443/);
});

test('cancelling a section change keeps the edits and stays silent', async () => {
    const page = await settingsPage('alerts');
    toggle(page, 'f_alerts_enabled');
    let asked = 0;
    page.window.CSM.confirm = () => { asked++; return Promise.reject(page.window.CSM.cancelError()); };
    const before = page.requests.length;
    page.document.querySelector('[data-section="firewall"]').click();
    await settle();
    assert.equal(asked, 1);
    assert.equal(page.requests.length, before);
    assert.equal(page.document.getElementById('f_alerts_enabled').checked, true);
    assert.deepEqual(page.toasts, []);
});

test('the tentative apply question says the restart signs everyone out', async () => {
    const page = await settingsPage('firewall');
    let asked = '';
    page.window.CSM.confirm = (message) => { asked = message; return Promise.reject(page.window.CSM.cancelError()); };
    toggle(page, 'f_firewall_enabled');
    page.document.getElementById('settings-tentative-apply').click();
    await settle();
    assert.match(asked, /sign in again/i);
    assert.match(asked, /Settings/);
});

function confirmButton(page) {
    return Array.from(page.document.querySelectorAll('#settings-banner button')).find(b => /Confirm/.test(b.textContent));
}

test('a confirm after the session ended goes to sign in without an unhandled rejection', async () => {
    const page = await settingsPage('firewall', { pending: true, expires_at: FUTURE });
    const rejections = [];
    const onRejection = (e) => rejections.push(e);
    process.on('unhandledRejection', onRejection);
    try {
        confirmButton(page).click();
        await settle();
        page.respond('/api/v1/settings/firewall/confirm', 401, { error: 'unauthorized' });
        await settle(6);
    } finally {
        process.off('unhandledRejection', onRejection);
    }
    assert.deepEqual(page.window.location.assigned, ['/login']);
    assert.deepEqual(rejections, []);
});

test('confirm shows the server reason and network failures', async () => {
    const page = await settingsPage('firewall', { pending: true, expires_at: FUTURE });
    confirmButton(page).click();
    confirmButton(page).click();
    await settle();
    assert.equal(page.pending('/api/v1/settings/firewall/confirm').length, 1, 'confirm sent twice');
    page.respond('/api/v1/settings/firewall/confirm', 409, { error: 'no pending rollback' });
    await settle();
    assert.deepEqual(page.toasts.at(-1), ['no pending rollback', 'error']);
    confirmButton(page).click();
    await settle();
    page.fail('/api/v1/settings/firewall/confirm');
    await settle();
    assert.equal(page.toasts.at(-1)[1], 'error');
    assert.match(page.toasts.at(-1)[0], /Confirm failed: Failed to fetch/);
});

test('revert shows the server reason', async () => {
    const page = await settingsPage('firewall', { pending: true, expires_at: FUTURE });
    Array.from(page.document.querySelectorAll('#settings-banner button')).find(b => /Revert/.test(b.textContent)).click();
    await settle();
    page.respond('/api/v1/settings/firewall/revert', 409, { error: 'no pending rollback' });
    await settle();
    assert.deepEqual(page.toasts.at(-1), ['no pending rollback', 'error']);
});

test('an unverified restart does not offer Confirm on the old daemon', async () => {
    let now = Date.now();
    class Clock extends Date { static now() { return now; } }
    const page = await settingsPage('firewall', null, { Date: Clock });
    await tentativeApply(page);
    now += 61000;
    page.respond('/api/v1/status', 200, { started_at_token: 'old' });
    await RESTART_POLL();
    assert.match(page.document.getElementById('settings-banner').textContent, /Restart not confirmed/);
    assert.equal(confirmButton(page), undefined);
});

test('warnings from an earlier rollback do not describe a later apply', async () => {
    const first = await settingsPage('firewall');
    await tentativeApply(first);
    const next = await settingsPage('firewall', { pending: true, expires_at: new Date(Date.parse(FUTURE) + 120000).toISOString() },
        { sessionStorage: first.window.sessionStorage });
    assert.ok(confirmButton(next));
    assert.doesNotMatch(next.document.getElementById('settings-banner').textContent, /port 9443/);
});

test('a verified restart rereads rollback state before offering Confirm', async () => {
    const page = await settingsPage('firewall');
    await tentativeApply(page);
    let reloads = 0;
    page.window.location.reload = () => { reloads++; };
    page.respond('/api/v1/status', 200, { started_at_token: 'new' });
    await settle();
    assert.equal(reloads, 1);
    const current = await settingsPage('firewall', { pending: false }, { sessionStorage: page.window.sessionStorage });
    assert.equal(confirmButton(current), undefined);
});

const MIXED = values => ({
    etag: values.etag,
    section: { id: 'alerts', title: 'Alerts', yaml_path: 'alerts', fields: [
        { yaml_path: 'enabled', label: 'Enabled', type: 'bool' },
        { yaml_path: 'max_per_hour', label: 'Max per hour', type: 'int' },
        { yaml_path: 'hosts', label: 'Hosts', type: '[]string' },
        { yaml_path: 'webhook.type', label: 'Webhook type', type: 'enum', options: ['slack', 'discord'] },
        { yaml_path: 'webhook.key', label: 'Webhook key', type: 'string', secret: true }
    ] },
    values: { enabled: false, max_per_hour: values.max, hosts: values.hosts, webhook: { type: 'slack', key: '***REDACTED***' } }
});

async function editedMixedPage() {
    const page = await settingsPage('alerts');
    page.document.querySelector('.settings-nav-link[data-section="alerts"]').click();
    await settle();
    page.respond('/api/v1/settings/alerts', 200, MIXED({ etag: 'e1', max: 10, hosts: ['a'] }));
    await settle();
    toggle(page, 'f_enabled');
    const set = (id, value) => {
        const el = page.document.getElementById(id);
        el.value = value;
        el.dispatchEvent(new page.window.Event('input', { bubbles: true }));
    };
    set('f_hosts', 'a\nb');
    set('f_webhook_key', 'dummy-entered-key');
    page.document.getElementById('settings-save').click();
    await settle();
    return page;
}

const EDITS = { enabled: true, hosts: ['a', 'b'], 'webhook.key': 'dummy-entered-key' };

// Another tab saved first: the page takes the new values and ETag and keeps
// what the operator typed, so a second Save sends only that.
test('a stale save keeps the edits on top of the current values', async () => {
    const page = await editedMixedPage();
    page.respond('/api/v1/settings/alerts', 412, { error: 'config changed on disk, reload' });
    await settle();
    page.respond('/api/v1/settings/alerts', 200, MIXED({ etag: 'e2', max: 20, hosts: ['a', 'c'] }));
    await settle();
    assert.equal(page.document.getElementById('f_max_per_hour').value, '20');
    assert.ok(page.toasts.some(t => /edits are kept/i.test(t[0]) && /Hosts/.test(t[0]) && !/Max per hour|Enabled/.test(t[0])), JSON.stringify(page.toasts));
    page.document.getElementById('settings-save').click();
    await settle();
    const sent = post(page, '/api/v1/settings/alerts');
    assert.equal(sent.headers['If-Match'], 'e2');
    assert.deepEqual(sent.body.changes, EDITS);
});

test('edits stay when the current values cannot be read after a stale save', async () => {
    const page = await editedMixedPage();
    page.respond('/api/v1/settings/alerts', 412, { error: 'config changed on disk, reload' });
    await settle();
    page.respond('/api/v1/settings/alerts', 500, { error: 'disk gone' });
    await settle();
    assert.equal(page.document.getElementById('f_hosts').value, 'a\nb');
    assert.ok(page.toasts.some(t => t[1] === 'error' && /disk gone/.test(t[0])), JSON.stringify(page.toasts));
    assert.ok(!page.document.getElementById('settings-save').disabled);
});

// Reading the section again cannot help here: the drop-in directory has to be
// accepted on the server first.
test('a save refused over conf.d keeps the form and shows the reason', async () => {
    const page = await editedMixedPage();
    const before = page.requests.length;
    page.respond('/api/v1/settings/alerts', 412, { error: 'Files in conf.d changed. Run csm rehash.', code: 'confd_changed' });
    await settle();
    assert.equal(page.requests.length, before, 'the section was read again');
    assert.equal(page.document.getElementById('f_hosts').value, 'a\nb');
    assert.ok(page.toasts.some(t => t[1] === 'error' && /csm rehash/.test(t[0])), JSON.stringify(page.toasts));
});

test('a tentative apply refused as stale keeps the edits', async () => {
    const page = await settingsPage('firewall');
    toggle(page, 'f_firewall_enabled');
    page.document.getElementById('settings-tentative-apply').click();
    await settle();
    page.respond('/api/v1/status', 200, { started_at_token: 'old' });
    await settle();
    page.respond('/api/v1/settings/firewall/tentative-apply', 412, { error: 'config changed on disk, reload' });
    await settle();
    page.respond('/api/v1/settings/firewall', 200, Object.assign({}, FIREWALL, { etag: 'f2' }));
    await settle();
    assert.equal(page.document.getElementById('f_firewall_enabled').checked, true);
    assert.ok(page.toasts.some(t => /edits are kept/i.test(t[0])), JSON.stringify(page.toasts));
});

for (const [section, other, button] of [
    ['alerts', 'firewall', 'settings-save'],
    ['firewall', 'alerts', 'settings-tentative-apply']
]) {
    test(button + ' keeps the section until the request finishes', async () => {
        const page = await settingsPage(section);
        toggle(page, 'f_' + section + '_enabled');
        page.document.getElementById(button).click();
        await settle();
        const link = page.document.querySelector('[data-section="' + other + '"]');
        link.click();
        await settle();
        assert.equal(page.pending('/api/v1/settings/' + other).length, 0);
        if (section === 'firewall') {
            page.respond('/api/v1/status', 200, { started_at_token: 'old' });
            await settle();
        }
        page.respond('/api/v1/settings/' + section, 412, {});
        await settle();
        page.respond('/api/v1/settings/' + section, 200, section === 'firewall' ? FIREWALL : ALERTS);
        await settle();
        assert.equal(page.document.getElementById('f_' + section + '_enabled').checked, true);
        link.click();
        await settle();
        assert.equal(page.pending('/api/v1/settings/' + other).length, 1);
    });
}

test('drop-in hints distinguish resets and show the right file for read-only fields', async () => {
    const page = await settingsPage('alerts');
    page.window.dispatchEvent(new page.window.Event('csm:refresh-now'));
    await settle();
    page.respond('/api/v1/settings/alerts', 200, {
        etag: 'e2',
        section: { id: 'alerts', title: 'Alerts', fields: [
            { yaml_path: 'names', label: 'Names', type: '[]string' },
            { yaml_path: 'path', label: 'Path', type: 'string', file_only: true }
        ] },
        values: { names: [], path: '/example' },
        drop_in_fields: ['names', 'path'], drop_in_resets: ['names']
    });
    await settle();
    const field = id => page.document.getElementById(id).closest('.settings-field').textContent;
    assert.doesNotMatch(field('f_path'), /Set in csm\.yaml/);
    assert.match(field('f_path'), /conf\.d/);
    assert.equal(page.document.getElementById('f_path').readOnly, true);
    assert.match(field('f_names'), /reset.*conf\.d/i);
    assert.doesNotMatch(field('f_names'), /adds entries/);
});
