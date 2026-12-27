// Run with: node --test ui/incident_page_test.js
// The Incidents page loads each tab it shows, keeps lists in step with the
// filter that asked for them, says when a timeline is capped and labels
// incidents the same way on every tab.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, templateBody, items, SHARED, settle } = require('./pagekit.js');

function incidentPage(url) {
    return loadPage(templateBody('incident'), SHARED.concat(['incident.js']),
        { url: url || 'https://csm.example.test/incident' });
}

function incident(id, extra) {
    return Object.assign({ id, status: 'open', severity: 'HIGH', kind: 'web_attack', account: 'jdoe',
        updated_at: '2026-09-22T10:00:00Z', findings: [], timeline: [] }, extra || {});
}

function key(page, target, k) {
    const ev = new page.window.Event('keydown', { bubbles: true, cancelable: true });
    ev.key = k;
    target.dispatchEvent(ev);
    return ev;
}

test('Correlated loads when the page opened on a timeline deep link', async () => {
    const page = incidentPage('https://csm.example.test/incident?ip=203.0.113.5');
    await settle();
    assert.equal(page.pending('/api/v1/incidents?').length, 0);
    page.respond('/api/v1/incident?', 200, items([]));
    page.document.getElementById('incidents-tab').click();
    await settle();
    assert.equal(page.pending('/api/v1/incidents?').length, 1, 'the Correlated tab stayed blank');
    page.respond('/api/v1/incidents?', 200, items([incident('inc_a')], { offset: 0 }));
    await settle();
    page.document.getElementById('timeline-tab').click();
    page.document.getElementById('incidents-tab').click();
    await settle();
    assert.equal(page.pending('/api/v1/incidents?').length, 0, 'a loaded list is fetched again on every tab switch');
});

test('a capped timeline says so', async () => {
    const page = incidentPage('https://csm.example.test/incident?ip=203.0.113.5');
    await settle();
    const events = Array.from({ length: 200 }, (_, i) => ({ timestamp: '2026-09-22T10:00:00Z', type: 'finding', severity: 'HIGH', summary: 'event ' + i }));
    page.respond('/api/v1/incident?', 200, { items: events, total: 500, truncated: true });
    await settle();
    const content = page.document.getElementById('incident-content');
    assert.ok(content.querySelector('.csm-truncation-note'), 'no truncation note');
    assert.match(content.textContent, /200 of 500 events/);
});

test('timeline action rows use a styled badge', async () => {
    const page = incidentPage('https://csm.example.test/incident?account=jdoe');
    await settle();
    page.respond('/api/v1/incident?', 200, items([{ timestamp: '2026-09-22T10:00:00Z', type: 'action', summary: 'block: 203.0.113.5' }]));
    await settle();
    const content = page.document.getElementById('incident-content');
    assert.equal(content.querySelector('.badge-info'), null, 'badge-info has no style');
    assert.ok(content.querySelector('.badge-secondary'));
});

test('empty lists use the shared empty state', async () => {
    const page = incidentPage('https://csm.example.test/incident?account=jdoe');
    await settle();
    page.respond('/api/v1/incident?', 200, items([]));
    await settle();
    assert.ok(page.document.querySelector('#incident-content .csm-empty'), 'timeline empty state is plain text');
    page.document.getElementById('incidents-tab').click();
    await settle();
    page.respond('/api/v1/incidents?', 200, items([], { offset: 0 }));
    await settle();
    assert.ok(page.document.querySelector('#incidents-content .csm-empty'), 'incident list empty state is plain text');
});

test('the time range buttons report which one is selected', async () => {
    const page = incidentPage();
    await settle();
    const btns = Array.from(page.document.querySelectorAll('.incident-hours-btn'));
    btns[0].click();
    assert.deepEqual(btns.map(b => b.getAttribute('aria-pressed')), ['true', 'false', 'false', 'false']);
});

test('a slower earlier list response does not replace a newer one', async () => {
    const page = incidentPage();
    await settle();
    const filter = page.document.getElementById('incident-status-filter');
    filter.value = 'resolved';
    filter.dispatchEvent(new page.window.Event('change'));
    page.respond('status=resolved', 200, items([incident('inc_new', { status: 'resolved' })], { offset: 0 }));
    await settle();
    page.respond('status=active', 200, items([incident('inc_old')], { offset: 0 }));
    await settle();
    const ids = Array.from(page.document.querySelectorAll('#incidents-content tr[data-incident-id]')).map(r => r.getAttribute('data-incident-id'));
    assert.deepEqual(ids, ['inc_new']);

    page.document.getElementById('grouped-tab').click();
    const kind = page.document.getElementById('grouped-kind-filter');
    kind.value = 'web_attack';
    kind.dispatchEvent(new page.window.Event('change'));
    const group = (source) => ({ source_kind: 'ip', source, kind: 'web_attack', severity_max: 'HIGH', incident_count: 1, open_count: 1 });
    page.respond('kind=web_attack', 200, items([group('203.0.113.7')], { scanned_incidents: 1 }));
    await settle();
    page.respond('/api/v1/incidents/groups?', 200, items([group('203.0.113.8')], { scanned_incidents: 1 }));
    await settle();
    const text = page.document.getElementById('grouped-content').textContent;
    assert.match(text, /203\.0\.113\.7/);
    assert.doesNotMatch(text, /203\.0\.113\.8/);
});

test('closing an incident drops its link and highlight', async () => {
    const page = incidentPage();
    await settle();
    page.respond('/api/v1/incidents?', 200, items([incident('inc_a')], { offset: 0 }));
    await settle();
    page.document.querySelector('tr[data-incident-id="inc_a"]').click();
    await settle();
    assert.equal(page.window.location.hash, '#inc_a');
    page.respond('/api/v1/incidents/inc_a', 200, incident('inc_a'));
    await settle();
    page.window.CSM.detailPanel.close();
    await settle();
    assert.equal(page.window.location.hash, '');
    assert.equal(page.document.querySelector('#incidents-content tr.table-active'), null);
});

test('incident kind and severity read the same as elsewhere', async () => {
    const page = incidentPage();
    await settle();
    page.respond('/api/v1/incidents?', 200, items([incident('inc_a', { kind: 'mailbox_bruteforce', severity: 'CRITICAL' })], { offset: 0 }));
    await settle();
    const row = page.document.querySelector('tr[data-incident-id="inc_a"]');
    assert.match(row.textContent, /Mailbox brute force/);
    assert.ok(row.querySelector('.badge-critical[title]'), 'severity badge has no explanation');
    row.click();
    await settle();
    page.respond('/api/v1/incidents/inc_a', 200, incident('inc_a', { kind: 'mailbox_bruteforce' }));
    await settle();
    const panel = page.window.CSM.detailPanel.element();
    assert.equal(panel.querySelector('.csm-detail-panel__title').textContent, 'Mailbox brute force');
});

test('a timeline gap is not shown as a finding', async () => {
    const page = incidentPage();
    await settle();
    page.respond('/api/v1/incidents?', 200, items([incident('inc_a')], { offset: 0 }));
    await settle();
    page.document.querySelector('tr[data-incident-id="inc_a"]').click();
    await settle();
    page.respond('/api/v1/incidents/inc_a', 200, incident('inc_a', { timeline: [
        { kind: 'truncated', time: '2026-09-22T10:00:00Z', message: '12 events elided to cap incident size' }
    ] }));
    await settle();
    const body = page.window.CSM.detailPanel.element().querySelector('.csm-detail-panel__body');
    assert.match(body.textContent, /12 events elided/);
    assert.doesNotMatch(body.textContent, /Finding/);
    assert.doesNotMatch(body.textContent, /truncated/);
});

test('the tabs move with the arrow keys', async () => {
    const page = incidentPage();
    await settle();
    const tabs = Array.from(page.document.querySelectorAll('[role="tab"]'));
    assert.deepEqual(tabs.map(t => t.getAttribute('tabindex')), ['0', '-1', '-1']);
    tabs[0].focus();
    key(page, tabs[0], 'ArrowRight');
    assert.equal(page.document.activeElement, tabs[1]);
    assert.equal(tabs[1].getAttribute('aria-selected'), 'true');
    assert.deepEqual(tabs.map(t => t.getAttribute('tabindex')), ['-1', '0', '-1']);
    key(page, tabs[1], 'End');
    assert.equal(page.document.activeElement, tabs[2]);
    key(page, tabs[2], 'Home');
    assert.equal(page.document.activeElement, tabs[0]);
    key(page, tabs[0], 'ArrowLeft');
    assert.equal(page.document.activeElement, tabs[2]);
});

test('late detail replies cannot replace the selected incident or reopen a closed panel', async () => {
    const page = incidentPage();
    page.respond('/api/v1/incidents?', 200, items([incident('inc_a'), incident('inc_b')], { offset: 0 }));
    await settle();
    const click = id => page.document.querySelector('tr[data-incident-id="' + id + '"]').click();
    click('inc_a');
    click('inc_b');
    page.respond('/api/v1/incidents/inc_b', 200, incident('inc_b', { kind: 'host_takeover' }));
    await settle();
    page.fail('/api/v1/incidents/inc_a');
    await settle();
    const panel = page.window.CSM.detailPanel.element();
    assert.equal(panel.querySelector('.csm-detail-panel__title').textContent, 'Host takeover');
    click('inc_a');
    page.window.CSM.detailPanel.close();
    page.respond('/api/v1/incidents/inc_a', 200, incident('inc_a'));
    await settle();
    assert.equal(panel.classList.contains('show'), false);
    assert.equal(page.window.location.hash, '');
});

test('the timeline keeps the result for the selected time range', async () => {
    const page = incidentPage('https://192.0.2.1/incident?ip=192.0.2.7');
    const first = page.pending('/api/v1/incident?')[0];
    const button = page.document.querySelector('.incident-hours-btn:not(.active)');
    button.click();
    const latest = page.pending('/api/v1/incident?').at(-1);
    assert.notEqual(first.url, latest.url);
    page.respond(latest.url, 200, items([{ timestamp: '2026-09-22T10:00:00Z', type: 'finding', summary: 'current event' }]));
    await settle();
    page.fail(first.url);
    await settle();
    const content = page.document.getElementById('incident-content');
    assert.match(content.textContent, /current event/);
    assert.ok(!content.querySelector('.csm-load-error'));
});

test('a linked incident opens even if the list fails', async () => {
    const page = incidentPage('https://192.0.2.1/incident#inc_a');
    page.fail('/api/v1/incidents?');
    await settle();
    page.respond('/api/v1/incidents/inc_a', 200, incident('inc_a'));
    await settle();
    assert.match(page.window.CSM.detailPanel.element().textContent, /Web attack/);
    assert.ok(page.document.querySelector('#incidents-content .csm-load-error'));
});

test('changing the incident filter dismisses the pending detail and its link', async () => {
    const page = incidentPage();
    page.respond('/api/v1/incidents?', 200, items([incident('inc_a')], { offset: 0 }));
    await settle();
    page.document.querySelector('tr[data-incident-id="inc_a"]').click();
    const filter = page.document.getElementById('incident-status-filter');
    filter.value = 'resolved';
    filter.dispatchEvent(new page.window.Event('change'));
    page.respond('/api/v1/incidents/inc_a', 200, incident('inc_a'));
    await settle();
    assert.equal(page.window.location.hash, '');
    assert.equal(page.window.CSM.detailPanel.element().classList.contains('show'), false);
});

// The list is rebuilt on every load. A load that comes back empty, or fails,
// must not leave the table built over the previous list behind.
test('an incident list that empties or fails retires its table', async () => {
    const page = incidentPage();
    const tables = () => page.run("CSM._tableInstances.filter(function (t) { return t.opts.tableId === 'incidents-correlated-table'; }).length");
    const reload = async (status, body) => {
        page.window.dispatchEvent(new page.window.Event('csm:refresh-now'));
        await settle();
        page.respond('/api/v1/incidents?', status, body);
        await settle();
    };
    await settle();
    page.respond('/api/v1/incidents?', 200, items([incident('inc_a')], { offset: 0 }));
    await settle();
    assert.equal(tables(), 1);
    await reload(200, items([], { offset: 0 }));
    assert.ok(page.document.querySelector('#incidents-content .csm-empty'), 'no empty state');
    assert.equal(tables(), 0, 'an empty list kept the old table');
    await reload(200, items([incident('inc_b')], { offset: 0 }));
    assert.equal(tables(), 1);
    await reload(500, { error: 'boom' });
    assert.ok(page.document.querySelector('#incidents-content .csm-retry-btn'), 'no retry offered');
    assert.equal(tables(), 0, 'a failed load kept the old table');
});

test('changing the incident link after a list failure keeps its Retry button', async () => {
    const page = incidentPage();
    page.respond('/api/v1/incidents?', 200, items([incident('inc_a')], { offset: 0 }));
    await settle();
    page.window.dispatchEvent(new page.window.Event('csm:refresh-now'));
    await settle();
    page.fail('/api/v1/incidents?');
    await settle();
    page.window.location.hash = '#inc_a';
    page.window.dispatchEvent(new page.window.Event('hashchange'));
    await settle();
    assert.ok(page.document.querySelector('#incidents-content .csm-retry-btn'));
    assert.equal(page.document.getElementById('incidents-correlated-table'), null);
    assert.equal(page.pending('/api/v1/incidents/inc_a').length, 1);
});

async function openIncident(status, body) {
    const page = incidentPage('https://192.0.2.1/incident#inc_a');
    page.respond('/api/v1/incidents/inc_a', status, body);
    await settle();
    page.panel = page.window.CSM.detailPanel.element();
    return page;
}

test('an incident that did not load is not called missing', async () => {
    const page = await openIncident(500, { error: 'store unavailable' });
    assert.doesNotMatch(page.panel.textContent, /not found|compacted/);
    assert.match(page.panel.textContent, /Failed to load the incident/);
    assert.match(page.panel.textContent, /store unavailable/);
    page.panel.querySelector('.csm-retry-btn').click();
    await settle();
    page.respond('/api/v1/incidents/inc_a', 200, incident('inc_a'));
    await settle();
    assert.match(page.panel.textContent, /Web attack/);
});

test('an incident the server does not know is shown as not found', async () => {
    const page = await openIncident(404, { error: 'Incident not found' });
    assert.match(page.panel.textContent, /may have been compacted/);
    assert.ok(page.panel.querySelector('[data-incident-retry]'));
});
