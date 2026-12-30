// Run with: node --test ui/firewall_actions_test.js
// Firewall page actions report what happened, and its lists sort, filter
// and export what the operator sees.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, templateBody, items, SHARED, settle } = require('./pagekit.js');

const SUBNET_WARNING = 'still dropped by blocked subnet 203.0.113.0/24; unblock that subnet to restore access';

function firewallPage(url) {
    const page = loadPage(templateBody('firewall'), SHARED.concat(['firewall.js']),
        { url: url || 'https://csm.example.test/firewall?view=blocks' });
    const toasts = [];
    page.window.CSM.toast = (message, kind) => toasts.push({ message, kind });
    page.window.CSM.confirm = () => Promise.resolve();
    return { page, toasts };
}

async function blocksPage(blocked) {
    const ctx = firewallPage();
    await settle();
    ctx.page.respond('/api/v1/blocked-ips', 200, items(blocked));
    await settle();
    return ctx;
}

async function inspectPage(check) {
    const ctx = firewallPage('https://csm.example.test/firewall?ip=203.0.113.9');
    await settle();
    ctx.page.respond('/api/v1/firewall/check?ip=203.0.113.9', 200,
        Object.assign({ success: true, ip: '203.0.113.9', permanent: null, temporary: null, cphulk: false }, check));
    ctx.page.respond('/api/v1/geoip?ip=203.0.113.9', 200, {});
    await settle();
    return ctx;
}

const blockedIPs = page => Array.from(page.document.querySelectorAll('#blocked-table tbody tr'))
    .filter(row => row.style.display !== 'none')
    .map(row => row.querySelector('.fw-blocked-cb').getAttribute('data-ip'));

test('unban shows a pending audit alongside a retained subnet', async () => {
    const { page, toasts } = await inspectPage({ cphulk: true });
    page.document.querySelector('.lookup-unban-btn').click();
    await settle();
    const warning = 'applied; its audit record is still pending';
    page.respond('/api/v1/firewall/unban', 200, { ok: true, warning, subnet_kept: '203.0.113.0/24' });
    await settle();
    assert.deepEqual(toasts, [{
        message: 'Removed lockouts for 203.0.113.9; ' + warning + '; still dropped by blocked subnet 203.0.113.0/24, unblock that subnet to restore access',
        kind: 'warning'
    }]);
});

test('a permanent whitelist shows the covering subnet warning', async () => {
    const { page, toasts } = await blocksPage([{ ip: '203.0.113.9', reason: 'r', source: 'web_ui' }]);
    page.document.querySelector('.fw-whitelist-btn').click();
    await settle();
    page.respond('/api/v1/threat/whitelist-ip', 200, { actions: [], warning: SUBNET_WARNING });
    await settle();
    assert.equal(toasts.length, 1, JSON.stringify(toasts));
    assert.equal(toasts[0].kind, 'warning');
    assert.match(toasts[0].message, /IP whitelisted; still dropped by blocked subnet 203\.0\.113\.0\/24/);
});

test('clear shows a late audit on the Inspect panel', async () => {
    const { page, toasts } = await inspectPage({ permanent: 'scanner' });
    page.document.querySelector('.lookup-clear-btn').click();
    await settle();
    const warning = 'applied; its audit record is still pending';
    page.respond('/api/v1/threat/clear-ip', 200, { ok: true, warning });
    await settle();
    assert.deepEqual(toasts, [{ message: 'Threat state cleared; ' + warning, kind: 'warning' }]);
});

// A release can spend 30s in cPHulk after its firewall change is live.
for (const [button, endpoint] of [
    ['.fw-unblock-btn', 'unblock-ip'],
    ['.fw-clear-btn', 'threat/clear-ip'],
    ['.fw-temp-whitelist-btn', 'threat/temp-whitelist-ip'],
    ['.fw-whitelist-btn', 'threat/whitelist-ip'],
    ['.lookup-unban-btn', 'firewall/unban']
]) {
    test(endpoint + ' waits for cPHulk before reporting the audit warning', async () => {
        const { page, toasts } = button === '.lookup-unban-btn' ? await inspectPage({ cphulk: true }) :
            await blocksPage([{ ip: '203.0.113.9', source: 'cli' }]);
        const post = page.window.CSM.post;
        let opts;
        page.window.CSM.post = (url, body, options) => { opts = options; return post(url, body, options); };
        page.document.querySelector(button).click();
        await settle();
        const warning = 'applied; its audit record is still pending';
        page.respond('/api/v1/' + endpoint, 200, { ok: true, warning });
        await settle();
        assert.equal(toasts.length, 1);
        assert.equal(toasts[0].kind, 'warning');
        assert.ok(toasts[0].message.includes(warning));
        assert.ok(opts && (opts.timeoutMs === 0 || opts.timeoutMs >= 60000));
    });
}

test('a bulk unblock waits for the batch and combines partial results with one audit warning', async () => {
    const { page, toasts } = await blocksPage(['192.0.2.1', '192.0.2.2'].map(ip => ({ ip, source: 'cli' })));
    const all = page.document.getElementById('select-all-blocked');
    all.checked = true;
    all.dispatchEvent(new page.window.Event('change'));
    const post = page.window.CSM.post;
    let opts;
    page.window.CSM.post = (url, body, options) => { opts = options; return post(url, body, options); };
    page.document.getElementById('blocked-bulk-unblock-btn').click();
    await settle();
    const warning = 'applied; some audit records are still pending';
    page.respond('/api/v1/unblock-bulk', 200, { succeeded: 1, total: 2, warning });
    await settle();
    assert.equal(toasts.length, 1, JSON.stringify(toasts));
    assert.equal(toasts[0].kind, 'warning');
    assert.match(toasts[0].message, /Unblocked 1 of 2/);
    assert.ok(toasts[0].message.includes(warning));
    assert.ok(opts && (opts.timeoutMs === 0 || opts.timeoutMs >= 300000));
});

test('a whitelist without a warning succeeds', async () => {
    const { page, toasts } = await blocksPage([{ ip: '203.0.113.9', reason: 'r', source: 'web_ui' }]);
    page.document.querySelector('.fw-whitelist-btn').click();
    await settle();
    page.respond('/api/v1/threat/whitelist-ip', 200, { actions: [] });
    await settle();
    assert.deepEqual(toasts, [{ message: 'IP whitelisted', kind: 'success' }]);
});

async function submitBlock(target, reply) {
    const { page, toasts } = firewallPage();
    await settle();
    page.document.getElementById('block-target').value = target;
    page.document.getElementById('block-form').dispatchEvent(new page.window.Event('submit', { cancelable: true }));
    await settle();
    page.respond(target.includes('/') ? '/api/v1/firewall/deny-subnet' : '/api/v1/block-ip', 200, reply);
    await settle();
    return toasts;
}

test('the block form shows the Cloudflare coverage warning', async () => {
    const toasts = await submitBlock('192.0.2.50', { ip: '192.0.2.50', warning: 'Cloudflare edges still reach 80/443' });
    assert.equal(toasts.length, 1, JSON.stringify(toasts));
    assert.equal(toasts[0].kind, 'warning');
    assert.match(toasts[0].message, /Blocked 192\.0\.2\.50; Cloudflare edges/);
});

test('the block form confirms a block', async () => {
    assert.deepEqual(await submitBlock('192.0.2.51', { ip: '192.0.2.51' }), [{ message: 'Blocked 192.0.2.51', kind: 'success' }]);
    assert.deepEqual(await submitBlock('192.0.2.0/24', { cidr: '192.0.2.0/24' }), [{ message: 'Blocked 192.0.2.0/24', kind: 'success' }]);
});

test('unblock, subnet removal and a new allow rule confirm success', async () => {
    const { page, toasts } = await blocksPage([{ ip: '192.0.2.60', reason: 'r', source: 'web_ui' }]);
    page.document.querySelector('.fw-unblock-btn').click();
    await settle();
    page.respond('/api/v1/unblock-ip', 200, { ok: true });
    await settle();

    page.respond('/api/v1/firewall/subnets', 200, items([{ cidr: '198.51.100.0/24', reason: 'r', source: 'web_ui' }]));
    await settle();
    page.document.querySelector('.remove-subnet-btn').click();
    await settle();
    page.respond('/api/v1/firewall/remove-subnet', 200, { ok: true });
    await settle();

    page.document.getElementById('trust-ip').value = '192.0.2.61';
    page.document.getElementById('trust-form').dispatchEvent(new page.window.Event('submit', { cancelable: true }));
    await settle();
    page.respond('/api/v1/firewall/allow-ip', 200, { ok: true });
    await settle();

    assert.deepEqual(toasts, [
        { message: 'Unblocked 192.0.2.60', kind: 'success' },
        { message: 'Subnet block removed', kind: 'success' },
        { message: 'Allow rule added', kind: 'success' }
    ]);
});

test('a cancelled block or unblock sends nothing and shows no error', async () => {
    const { page, toasts } = await blocksPage([{ ip: '192.0.2.62', reason: 'r', source: 'web_ui' }]);
    page.window.CSM.confirm = () => Promise.reject(page.window.CSM.cancelError());
    const before = page.requests.length;
    page.document.querySelector('.fw-unblock-btn').click();
    page.document.getElementById('block-target').value = '192.0.2.63';
    page.document.getElementById('block-form').dispatchEvent(new page.window.Event('submit', { cancelable: true }));
    await settle();
    assert.equal(page.requests.length, before);
    assert.deepEqual(toasts, []);
});

for (const [btn, endpoint] of [['.lookup-whitelist-btn', '/api/v1/threat/whitelist-ip'], ['.lookup-allow-btn', '/api/v1/threat/temp-whitelist-ip']]) {
    test('the Inspect panel re-checks the address after ' + btn, async () => {
        const { page } = await inspectPage({ permanent: 'scanner' });
        page.document.querySelector('#lookup-result ' + btn).click();
        await settle();
        page.respond(endpoint, 200, { actions: [] });
        await settle();
        assert.equal(page.pending('/api/v1/firewall/check?ip=203.0.113.9').length, 1);
    });
}

test('a failed Inspect shows the reason and a Retry', async () => {
    const { page, toasts } = firewallPage('https://csm.example.test/firewall?ip=203.0.113.9');
    await settle();
    page.respond('/api/v1/firewall/check?ip=203.0.113.9', 500, { error: 'Firewall state unavailable' });
    page.respond('/api/v1/geoip?ip=203.0.113.9', 200, {});
    await settle();
    const result = page.document.getElementById('lookup-result');
    assert.match(result.textContent, /Failed to inspect 203\.0\.113\.9/);
    assert.match(result.textContent, /Firewall state unavailable/);
    assert.equal(toasts.length, 0, 'the panel shows the reason; a toast would repeat it');
    result.querySelector('.csm-retry-btn').click();
    assert.equal(page.pending('/api/v1/firewall/check?ip=203.0.113.9').length, 1);
});

test('Clear filters refetches the audit log without the old search', async () => {
    const { page } = firewallPage('https://csm.example.test/firewall?ip=203.0.113.9');
    await settle();
    const audit = page.pending('/api/v1/firewall/audit');
    assert.deepEqual(audit.map(r => r.url), ['/api/v1/firewall/audit?limit=50', '/api/v1/firewall/audit?limit=50&search=203.0.113.9']);
    // The lookup's own load answers first; the older unfiltered load must not replace it.
    page.respond('search=203.0.113.9', 200, items([{ action: 'block', ip: '203.0.113.9', timestamp: '2026-09-22T10:00:00Z' }]));
    await settle();
    page.respond('/api/v1/firewall/audit?limit=50', 200, items([{ action: 'block', ip: '198.51.100.7', timestamp: '2026-09-22T10:00:00Z' }]));
    await settle();
    assert.match(page.document.getElementById('fw-audit-content').textContent, /203\.0\.113\.9/);
    assert.doesNotMatch(page.document.getElementById('fw-audit-content').textContent, /198\.51\.100\.7/);

    page.document.getElementById('audit-reset-btn').click();
    await settle();
    assert.deepEqual(page.pending('/api/v1/firewall/audit').map(r => r.url), ['/api/v1/firewall/audit?limit=50']);
    page.respond('/api/v1/firewall/audit', 200, items([{ action: 'block', ip: '198.51.100.7', timestamp: '2026-09-22T10:00:00Z' }]));
    await settle();
    await new Promise(r => setTimeout(r, 350));
    assert.equal(page.pending('/api/v1/firewall/audit').length, 0, 'rendering must not start another load');
    assert.match(page.document.getElementById('fw-audit-content').textContent, /198\.51\.100\.7/);
});

test('changing the audit action filter asks the server for that action', async () => {
    const { page } = firewallPage();
    await settle();
    page.respond('/api/v1/firewall/audit', 200, items([]));
    await settle();
    const action = page.document.getElementById('fw-audit-action-filter');
    action.value = Array.from(action.options).map(o => o.value).find(v => v !== 'all');
    action.dispatchEvent(new page.window.Event('change'));
    assert.deepEqual(page.pending('/api/v1/firewall/audit').map(r => r.url), ['/api/v1/firewall/audit?limit=50&action=' + action.value]);
});

// The server already applied the typed search, so every row it returns
// stays visible even when the raw value it matched is shown reworded.
test('audit rows the server matched stay visible', async () => {
    const { page } = firewallPage();
    await settle();
    page.respond('/api/v1/firewall/audit', 200, items([]));
    await settle();
    const search = page.document.getElementById('fw-audit-search');
    search.value = 'deny_subnet';
    search.dispatchEvent(new page.window.Event('input'));
    await page.waitForRequest('search=deny_subnet');
    page.respond('search=deny_subnet', 200, items([{ action: 'deny_subnet', ip: '203.0.113.0/24', source: 'web_ui', timestamp: '2026-09-22T10:00:00Z' }]));
    await new Promise(r => setTimeout(r, 350));
    const rows = Array.from(page.document.querySelectorAll('#firewall-audit-table tbody tr'))
        .filter(row => row.style.display !== 'none');
    assert.equal(rows.length, 1);
    assert.match(rows[0].textContent, /203\.0\.113\.0\/24/);
});

test('Blocked IPs export follows the table filters', async () => {
    const { page } = await blocksPage([
        { ip: '192.0.2.1', reason: 'r', source: 'auto_response', expires_at: '2026-09-30T00:00:00Z' },
        { ip: '192.0.2.2', reason: 'r', source: 'web_ui' },
        { ip: '192.0.2.3', reason: 'r', source: 'auto_response' }
    ]);
    let exported;
    page.window.CSM.exportTable = rows => { exported = Array.from(rows, r => r.ip); };
    page.document.querySelector('[data-export="csv"]').click();
    assert.deepEqual(exported, ['192.0.2.1', '192.0.2.2', '192.0.2.3']);
    for (const [id, value] of [['blocked-lifetime-filter', 'permanent'], ['blocked-source-filter', 'auto_response']]) {
        const el = page.document.getElementById(id);
        el.value = value;
        el.dispatchEvent(new page.window.Event('change'));
    }
    await settle();
    page.document.querySelector('[data-export="csv"]').click();
    assert.deepEqual(exported, ['192.0.2.3']);
});

test('Expires sorts by expiry with permanent blocks last', async () => {
    const now = Date.now();
    const at = ms => new Date(now + ms).toISOString();
    const { page } = await blocksPage([
        { ip: '192.0.2.12', reason: 'r', source: 'web_ui', expires_at: at(12 * 3600e3) },
        { ip: '192.0.2.99', reason: 'r', source: 'web_ui' },
        { ip: '192.0.2.45', reason: 'r', source: 'web_ui', expires_at: at(45 * 60e3) },
        { ip: '192.0.2.48', reason: 'r', source: 'web_ui', expires_at: at(2 * 86400e3) }
    ]);
    const header = Array.from(page.document.querySelectorAll('#blocked-table th')).find(th => th.textContent === 'Expires');
    header.click();
    assert.deepEqual(blockedIPs(page), ['192.0.2.45', '192.0.2.12', '192.0.2.48', '192.0.2.99']);

    page.respond('/api/v1/firewall/subnets', 200, items([
        { cidr: '198.51.100.0/24', reason: 'r', expires_at: at(12 * 3600e3) },
        { cidr: '203.0.113.0/24', reason: 'r' },
        { cidr: '192.0.2.0/24', reason: 'r', expires_at: at(45 * 60e3) }
    ]));
    await settle();
    const subnetHeader = Array.from(page.document.querySelectorAll('#subnets-table th')).find(th => th.textContent === 'Expires');
    subnetHeader.click();
    const cidrs = Array.from(page.document.querySelectorAll('#subnets-table tbody tr'))
        .filter(row => row.style.display !== 'none').map(row => row.querySelector('code').textContent);
    assert.deepEqual(cidrs, ['192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24']);
});

test('cancelling a flush stays silent while a wrong token reports the mismatch', async () => {
    const { page, toasts } = firewallPage();
    await settle();
    const flush = page.document.getElementById('flush-blocked-btn');
    let answer = null, prompts = 0;
    page.window.prompt = () => { prompts++; return answer; };
    flush.click();
    await settle();
    assert.deepEqual(toasts, []);
    answer = 'wrong';
    flush.click();
    await settle();
    assert.equal(prompts, 2);
    assert.equal(page.pending('/api/v1/firewall/flush').length, 0);
    assert.deepEqual(toasts, [{ message: 'Confirmation token did not match', kind: 'error' }]);
});

test('the flush prompt asks for the danger styling', async () => {
    const { page } = firewallPage();
    await settle();
    const prompts = [];
    page.window.CSM.prompt = (message, value, opts) => { prompts.push(JSON.stringify(opts)); return Promise.resolve('FLUSH'); };
    page.document.getElementById('flush-blocked-btn').click();
    await settle();
    assert.deepEqual(prompts, [JSON.stringify({ danger: true, okLabel: 'Flush' })]);
    assert.equal(page.pending('/api/v1/firewall/flush').length, 1);
});

// The configuration summary is two tables of setting and value. Each value
// row is headed by its setting so a screen reader names the value it reads.
test('the configuration summary heads each value with its setting', async () => {
    const { page } = firewallPage('https://csm.example.test/firewall');
    await settle();
    page.respond('/api/v1/firewall/status', 200, {
        enabled: true, tcp_in: [22, 443], tcp_out: [], udp_in: [53], udp_out: [], restricted_tcp: [],
        passive_ftp: [30000, 30100], infra_ips: ['198.51.100.10'], conn_rate_limit: 30, conn_limit: 0,
        deny_ip_limit: 200, country_block: ['XX'], dyndns_hosts: [], port_flood_rules: 2
    });
    await settle();
    const rows = id => Array.from(page.document.querySelectorAll('#' + id + ' tr')).map(tr => {
        const head = tr.querySelector('th');
        return [head && head.getAttribute('scope'), head && head.textContent.trim(), tr.querySelector('td').textContent.trim()];
    });
    assert.deepEqual(rows('fw-config-table'), [
        ['row', 'TCP In', '22, 443'], ['row', 'TCP Out', 'none'], ['row', 'UDP In', '53'], ['row', 'UDP Out', 'none'],
        ['row', 'Restricted TCP', 'none'], ['row', 'Passive FTP', '30000-30100'], ['row', 'Infra IPs', '198.51.100.10']
    ]);
    assert.deepEqual(rows('fw-config-table2'), [
        ['row', 'Conn rate', '30/min per IP'], ['row', 'Conn limit', 'disabled'], ['row', 'Deny limit', '200'],
        ['row', 'Country block', 'XX'], ['row', 'DynDNS allow', 'none'], ['row', 'Port flood rules', '2']
    ]);
});

for (const [name, warning, want] of [
    ['a plain unblock reports success', undefined,
        { message: 'Unblocked 203.0.113.5', kind: 'success' }],
    ['unblock warns when a blocked subnet still drops the address', SUBNET_WARNING,
        { message: 'Unblocked 203.0.113.5; ' + SUBNET_WARNING, kind: 'warning' }],
]) {
    test(name, async () => {
        const { page, toasts } = await blocksPage([{ ip: '203.0.113.5', reason: 'scanner', source: 'cli' }]);
        page.document.querySelector('.fw-unblock-btn').click();
        await settle();
        page.respond('/api/v1/unblock-ip', 200, { ok: true, ip: '203.0.113.5', warning });
        await settle();
        assert.deepEqual(toasts, [want]);
    });
}
