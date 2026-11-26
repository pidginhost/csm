// Run with: node --test ui/modsec_test.js
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, templateBody, items, SHARED, settle } = require('./pagekit.js');

const AT = '2026-09-22T10:00:00Z';

function block(ip, rule, extra) {
    return Object.assign({ ip, rule_id: rule, description: 'd', hits: 1, last_seen: AT, first_seen: AT,
        top_uris: [], sample_events: [], escalated: false }, extra || {});
}

function modsecPage() {
    const page = loadPage(templateBody('modsec'), SHARED.concat(['modsec.js']));
    const opened = [];
    page.window.CSM.detailPanel.open = o => opened.push(o);
    page.opened = opened;
    return page;
}

async function answerBlocks(page, list, extra) {
    page.respond('/api/v1/modsec/blocks', 200, items(list, extra));
    await settle();
}

function openRow(page, ip) {
    const row = page.document.querySelector('tr[data-csm-modsec-ip="' + ip + '"]');
    row.querySelector('code').dispatchEvent(new page.window.Event('click', { bubbles: true }));
    return page.opened[page.opened.length - 1];
}

test('the block detail links to the rule page only for CSM rules', async () => {
    const page = modsecPage();
    await answerBlocks(page, [block('192.0.2.1', '900112'), block('192.0.2.2', '942100'), block('192.0.2.3', '', { hits: 0, escalated: true })]);
    assert.match(openRow(page, '192.0.2.1').footerHTML, /href="\/modsec\/rules\?rule=900112"/);
    assert.doesNotMatch(openRow(page, '192.0.2.2').footerHTML, /modsec\/rules/);
    assert.doesNotMatch(openRow(page, '192.0.2.3').footerHTML, /modsec\/rules/);
});

test('the header Refresh reloads the blocked IPs, not only the status strip', async () => {
    const page = modsecPage();
    let reloads = 0;
    page.window.location.reload = () => { reloads++; };
    await answerBlocks(page, [block('192.0.2.1', '900112')]);
    const before = page.requests.filter(r => r.url.includes('/api/v1/modsec/blocks')).length;
    page.window.CSM.refresh.manual();
    await settle();
    assert.equal(reloads, 0);
    assert.ok(page.requests.filter(r => r.url.includes('/api/v1/modsec/blocks')).length > before, 'blocks not reloaded');
});

test('the page refresh button reloads the blocks and the stats', async () => {
    const page = modsecPage();
    await answerBlocks(page, [block('192.0.2.1', '900112')]);
    const count = u => page.requests.filter(r => r.url.includes(u)).length;
    const blocks = count('/api/v1/modsec/blocks'), stats = count('/api/v1/modsec/stats');
    page.document.getElementById('modsec-refresh').click();
    await settle();
    assert.ok(count('/api/v1/modsec/blocks') > blocks);
    assert.ok(count('/api/v1/modsec/stats') > stats);
});

test('filtering the blocked IPs to nothing drops the old table footer and search', async () => {
    const page = modsecPage();
    const list = [];
    for (let i = 1; i <= 30; i++) list.push(block('192.0.2.' + i, '900112'));
    await answerBlocks(page, list);
    assert.ok(page.document.getElementById('modsec-table-controls'), 'no footer to start with');
    const status = page.document.getElementById('modsec-status-filter');
    status.value = 'escalated';
    status.dispatchEvent(new page.window.Event('change'));
    assert.equal(page.document.getElementById('modsec-table-controls'), null, 'old footer left behind');
    const search = page.document.getElementById('modsec-search');
    search.value = '192';
    search.dispatchEvent(new page.window.Event('input'));
    await new Promise(r => setTimeout(r, 350));
    assert.equal(page.document.getElementById('modsec-blocked-count').textContent, '0');
});

test('filtering the events to nothing drops the old table footer', async () => {
    const page = modsecPage();
    await answerBlocks(page, []);
    page.document.getElementById('modsec-tab-events').dispatchEvent(new page.window.Event('shown.bs.tab'));
    const list = [];
    for (let i = 1; i <= 30; i++) list.push({ time: AT, ip: '192.0.2.' + i, country: i === 1 ? 'NL' : '', rule_id: '900112', hostname: 'a.example.com', uri: '/', severity: 'HIGH' });
    page.respond('/api/v1/modsec/events', 200, items(list));
    await settle();
    assert.ok(page.document.getElementById('events-table-controls'), 'no footer to start with');
    const country = page.document.getElementById('events-country-filter');
    country.innerHTML += '<option value="DE">DE</option>';
    country.value = 'DE';
    country.dispatchEvent(new page.window.Event('change'));
    assert.equal(page.document.getElementById('events-table-controls'), null, 'old footer left behind');
});

test('capped blocks and events say the list is incomplete', async () => {
    const page = modsecPage();
    await answerBlocks(page, [block('192.0.2.1', '900112')], { truncated: true });
    assert.ok(page.document.querySelector('#modsec-content .csm-truncation-note'), 'no note on capped blocks');
    page.document.getElementById('modsec-tab-events').dispatchEvent(new page.window.Event('shown.bs.tab'));
    page.respond('/api/v1/modsec/events', 200, items([{ time: AT, ip: '192.0.2.1', rule_id: '900112', hostname: 'a.example.com', uri: '/', severity: 'HIGH' }], { truncated: true }));
    await settle();
    assert.ok(page.document.querySelector('#modsec-events .csm-truncation-note'), 'no note on capped events');
});

test('event severities use the shared badge with its tooltip', async () => {
    const page = modsecPage();
    await answerBlocks(page, [block('192.0.2.1', '900112', { sample_events: [{ time: AT, rule_id: '900112', severity: 'HIGH' }] })]);
    assert.match(openRow(page, '192.0.2.1').bodyHTML, /<span class="badge badge-high" title="/);
    page.document.getElementById('modsec-tab-events').dispatchEvent(new page.window.Event('shown.bs.tab'));
    page.respond('/api/v1/modsec/events', 200, items([{ time: AT, ip: '192.0.2.1', rule_id: '900112', hostname: 'a.example.com', uri: '/', severity: 'HIGH' }]));
    await settle();
    const badge = page.document.querySelector('#events-table .badge-high');
    assert.ok(badge && badge.getAttribute('title'), 'event badge has no tooltip');
});

test('the status pills count addresses, not address and rule pairs', async () => {
    const page = modsecPage();
    await answerBlocks(page, [
        block('192.0.2.1', '900112', { escalated: true }), block('192.0.2.1', '900113', { escalated: true }),
        block('192.0.2.1', '900114', { escalated: true }), block('192.0.2.2', '900112'), block('192.0.2.2', '900113'),
        block('192.0.2.3', '900123', { denied: false }), block('192.0.2.4', '900112', { escalated: true })
    ]);
    assert.equal(page.document.getElementById('modsec-escalated-pill').textContent, '2 IPs escalated');
    // 192.0.2.3 only matched a pass rule, so it is not a WAF deny.
    assert.equal(page.document.getElementById('modsec-deny-pill').textContent, '1 IP WAF only');
});

test('a rule match that was not denied is not labelled a deny', async () => {
    const page = modsecPage();
    await answerBlocks(page, [block('192.0.2.1', '900123', { denied: false }), block('192.0.2.2', '900112', { denied: true })]);
    const status = ip => page.document.querySelector('tr[data-csm-modsec-ip="' + ip + '"] td[data-label="Status"]').textContent;
    assert.equal(status('192.0.2.1'), 'WAF match (not denied)');
    assert.equal(status('192.0.2.2'), 'WAF deny only');
    const filter = page.document.getElementById('modsec-status-filter');
    filter.value = 'match';
    filter.dispatchEvent(new page.window.Event('change'));
    assert.equal(page.document.querySelectorAll('tr[data-csm-modsec-ip]').length, 1);
    assert.ok(page.document.querySelector('tr[data-csm-modsec-ip="192.0.2.1"]'));
});
