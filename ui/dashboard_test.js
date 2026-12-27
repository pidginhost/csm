// Run with: node --test ui/dashboard_test.js
// The dashboard says when its data failed to load instead of showing an
// all-clear, labels what its numbers compare, and keeps working when the
// browser blocks site storage.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, templateBody, items, SHARED, settle, jsonResponse } = require('./pagekit.js');

function autoObject() {
    return new Proxy({}, { get(t, k) { if (typeof k === 'symbol') return t[k]; if (!(k in t)) t[k] = autoObject(); return t[k]; } });
}
const chart = function () { return { destroy() {}, update() {}, data: { datasets: [] }, options: {} }; };
chart.defaults = autoObject();

function dashboard(options = {}) {
    return loadPage(templateBody('dashboard'), SHARED.concat(['dashboard.js']),
        Object.assign({ globals: { Chart: chart } }, options));
}

// drive answers every pending request until the page stops asking. A
// request `fails` matches is answered 502; bodies maps a URL fragment to a
// reply.
async function drive(page, fails, bodies) {
    for (let round = 0; round < 8; round++) {
        const pending = page.requests.filter(r => !r.settled);
        if (pending.length === 0) break;
        for (const req of pending) {
            req.settled = true;
            if (fails(req.url)) {
                req.resolve(jsonResponse(502, { error: 'upstream down' }));
                continue;
            }
            const hit = Object.keys(bodies || {}).find(k => req.url.includes(k));
            req.resolve(jsonResponse(200, hit ? bodies[hit] : items([])));
        }
        await settle();
    }
}

const incidentsURL = u => u.includes('/api/v1/incidents?status=active');

test('a failed priority queue load shows the error, not an all-clear', async () => {
    const page = dashboard();
    await drive(page, incidentsURL, { '/api/v1/stats': { last_24h: { critical: 3, high: 4, warning: 0 } } });
    const queue = page.document.getElementById('priority-queue');
    assert.doesNotMatch(queue.textContent, /No urgent items/);
    const error = queue.querySelector('.csm-load-error');
    assert.ok(error, 'no load error in the queue: ' + queue.innerHTML.slice(0, 200));
    assert.match(error.textContent, /priority queue/i);
    assert.match(error.textContent, /upstream down/);
    assert.doesNotMatch(page.document.getElementById('dashboard-summary').textContent, /0 active incidents/,
        'the subtitle claims no incidents although they did not load');
    const before = page.requests.filter(r => incidentsURL(r.url)).length;
    error.querySelector('.csm-retry-btn').click();
    await settle();
    assert.ok(page.requests.filter(r => incidentsURL(r.url)).length > before, 'Retry did not load again');
    await drive(page, () => false, { '/api/v1/incidents?status=active': items([]) });
    assert.equal(queue.querySelector('.csm-load-error'), null, 'the error stayed after a good load');
    assert.match(queue.textContent, /No urgent items/);
});

test('a failed findings load also shows the queue error', async () => {
    const page = dashboard();
    await drive(page, u => u.includes('/api/v1/findings/enriched'), {});
    const queue = page.document.getElementById('priority-queue');
    assert.ok(queue.querySelector('.csm-load-error'), 'no load error in the queue');
    assert.doesNotMatch(queue.textContent, /No urgent items/);
});

test('queued items use the shared severity badge', async () => {
    const page = dashboard();
    await drive(page, () => false, {
        '/api/v1/incidents?status=active': items([{ id: 'inc_1', severity: 'CRITICAL', kind: 'web_attack', account: 'alice', findings: [] }])
    });
    const badge = page.document.querySelector('#priority-queue .badge-critical');
    assert.ok(badge, 'no critical badge');
    assert.match(badge.getAttribute('title') || '', /Critical/);
});

test('queued incidents use the same kind label as the Incidents page', async () => {
    const page = dashboard();
    await drive(page, () => false, {
        '/api/v1/incidents?status=active': items([
            { id: 'inc_1', severity: 'CRITICAL', kind: 'mailbox_bruteforce', account: 'alice', findings: [] },
            { id: 'inc_2', severity: 'HIGH', kind: 'some_new_kind', account: 'bob', findings: [] }
        ])
    });
    const text = page.document.getElementById('priority-queue').textContent;
    assert.match(text, /Mailbox brute force/);
    assert.match(text, /Some New Kind/);
    assert.doesNotMatch(text, /mailbox bruteforce/);
});

test('a failed Challenges or Components load shows the shared error with Retry', async () => {
    for (const spec of [
        { url: '/api/v1/challenge/stats', host: 'dash-challenge-summary', title: /challenge/i },
        { url: '/api/v1/components', host: 'components-matrix', title: /components/i }
    ]) {
        const page = dashboard();
        const fails = u => u.includes(spec.url);
        await drive(page, fails, {});
        const host = page.document.getElementById(spec.host);
        const error = host.querySelector('.csm-load-error');
        assert.ok(error, 'no shared error in #' + spec.host + ': ' + host.innerHTML.slice(0, 200));
        assert.match(error.textContent, spec.title);
        assert.match(error.textContent, /upstream down/);
        const before = page.requests.filter(r => fails(r.url)).length;
        error.querySelector('.csm-retry-btn').click();
        await settle();
        assert.ok(page.requests.filter(r => fails(r.url)).length > before, 'Retry did not load ' + spec.url + ' again');
    }
});

test('the 24h deltas say they compare calendar days', async () => {
    const page = dashboard();
    await drive(page, () => false, {
        '/api/v1/stats/trend': items([
            { date: '2026-09-21', critical: 40, high: 1, warning: 2 },
            { date: '2026-09-22', critical: 0, high: 1, warning: 5 }
        ])
    });
    const crit = page.document.getElementById('stat-critical-delta');
    assert.equal(crit.textContent, 'today 0 vs 40 yesterday');
    assert.ok(crit.classList.contains('down'));
    assert.equal(page.document.getElementById('stat-high-delta').textContent, 'today 1 vs 1 yesterday');
    assert.ok(page.document.getElementById('stat-high-delta').classList.contains('flat'));
    assert.ok(page.document.getElementById('stat-warning-delta').classList.contains('up'));
});

test('accounts at risk link only names the Account page can open', async () => {
    const page = dashboard();
    await drive(page, () => false, {
        '/api/v1/stats': { last_24h: { critical: 0, high: 0, warning: 0 }, accounts_at_risk: [
            { account: 'info@example.com', severity: 'HIGH', findings: 2 },
            { account: 'alice', severity: 'CRITICAL', findings: 1 }
        ] }
    });
    const box = page.document.getElementById('accounts-at-risk');
    const links = Array.from(box.querySelectorAll('a')).map(a => a.getAttribute('href'));
    assert.deepEqual(links, ['/account?name=alice']);
    assert.match(box.textContent, /info@example\.com/);
    const badge = box.querySelector('.badge-critical');
    assert.ok(badge && /Critical/.test(badge.getAttribute('title') || ''), 'accounts at risk do not use the shared severity badge');
});

test('the trend period buttons report which one is selected', async () => {
    const page = dashboard();
    await drive(page, () => false, {});
    const btns = Array.from(page.document.querySelectorAll('.trend-period-btn'));
    const pressed = () => btns.map(b => b.getAttribute('aria-pressed'));
    assert.deepEqual(pressed(), ['false', 'true', 'false']);
    btns[0].click();
    assert.deepEqual(pressed(), ['true', 'false', 'false']);
});

test('the dashboard loads when the browser blocks site storage', async () => {
    const blocked = () => { throw new Error('SecurityError: storage is blocked'); };
    const page = dashboard({ globals: { Chart: chart, localStorage: { getItem: blocked, setItem: blocked, removeItem: blocked } } });
    await settle();
    assert.ok(page.pending('/api/v1/stats/trend?days=30').length > 0, 'the trend chart did not load');
    assert.ok(page.pending('/api/v1/incidents?status=active').length > 0, 'the priority queue did not load');
    page.document.querySelector('.trend-period-btn[data-days="7"]').click();
    assert.ok(page.pending('/api/v1/stats/trend?days=7').length > 0, 'the period switch failed');
});

// A reply the queue cannot read is a failed load too: it must not leave the
// loading spinner up or throw out of the page.
test('an unreadable priority queue reply shows the error with Retry', async () => {
    const page = dashboard();
    await drive(page, () => false, { '/api/v1/incidents?status=active': null });
    const error = page.document.querySelector('#priority-queue .csm-load-error');
    assert.ok(error, 'no load error in the queue: ' + page.document.getElementById('priority-queue').innerHTML.slice(0, 200));
    assert.match(error.textContent, /priority queue/i);
    assert.ok(error.querySelector('.csm-retry-btn'), 'no Retry');
});

for (const [source, body] of [
    ['/api/v1/incidents?status=active', {}],
    ['/api/v1/findings/enriched', { items: 'unavailable' }],
    ['/api/v1/findings/enriched', items([{}])]
]) {
    test('malformed queue data offers Retry: ' + source + ' ' + JSON.stringify(body), async () => {
        const page = dashboard();
        await drive(page, () => false, { [source]: body });
        const queue = page.document.getElementById('priority-queue');
        assert.ok(queue.querySelector('.csm-retry-btn'));
        assert.doesNotMatch(queue.textContent, /No urgent items/);
    });
}

test('incomplete daily stats keep the last known dashboard summary', async () => {
    const page = dashboard();
    await drive(page, () => false, { '/api/v1/stats': { last_24h: { critical: 2, high: 3 } } });
    page.document.getElementById('priority-queue-refresh').click();
    await drive(page, () => false, { '/api/v1/stats': { last_24h: { critical: 1 } } });
    assert.match(page.document.getElementById('dashboard-summary').textContent, /2 critical.*3 high/);
    assert.match(page.document.getElementById('priority-queue').textContent, /No urgent items/);
});

test('a rejected desktop permission request leaves alerts off and reports the error', async () => {
    const Notification = { permission: 'default', requestPermission: () => Promise.reject(new Error('Permission unavailable')) };
    const toolbar = '<button id="notif-toggle"><i></i></button>';
    const page = loadPage(toolbar + templateBody('dashboard'), SHARED.concat(['dashboard.js']),
        { globals: { Chart: chart, Notification } });
    const toasts = [];
    page.window.CSM.toast = msg => toasts.push(msg);
    const toggle = page.document.getElementById('notif-toggle');
    toggle.click();
    await settle();
    assert.equal(toggle.getAttribute('aria-pressed'), 'false');
    assert.match(toasts.join(' '), /Permission unavailable/);
});

test('a late priority queue failure leaves the newest queue visible', async () => {
    const page = dashboard();
    const older = page.requests.find(r => incidentsURL(r.url));
    older.settled = true;
    page.document.getElementById('priority-queue-refresh').click();
    await drive(page, () => false, { '/api/v1/incidents?status=active': items([
        { id: 'inc_new', account: 'alice', kind: 'web_attack', severity: 'HIGH', findings: [] }
    ]) });
    older.resolve(jsonResponse(503, { error: 'load failed' }));
    await settle();
    const queue = page.document.getElementById('priority-queue');
    assert.ok(!queue.querySelector('.csm-load-error'));
    assert.match(queue.textContent, /alice/);
});

for (const late of [200, 500]) {
    test('a late ' + late + ' trend reply for another period is dropped', async () => {
        let trend;
        function Chart(canvas, cfg) {
            Object.assign(this, { data: cfg.data, options: cfg.options, update() {}, destroy() {} });
            if (canvas.id === 'trend-chart') trend = this;
        }
        Chart.defaults = autoObject();
        const page = dashboard({ globals: { Chart } });
        await settle();
        const days = n => items(Array.from({ length: n }, () => ({ date: '2026-11-20', critical: 1, high: 1, warning: 1, total: 3 })));
        for (const d of [90, 7]) {
            page.document.querySelector('.trend-period-btn[data-days="' + d + '"]').click();
            await settle();
        }
        page.respond('/api/v1/stats/trend?days=7', 200, days(7));
        await settle();
        page.respond('/api/v1/stats/trend?days=90', late, late === 200 ? days(90) : { error: 'timeout' });
        await settle();
        assert.equal(page.document.getElementById('trend-title').textContent, '7-Day Trend');
        assert.equal(trend.data.labels.length, 7);
        assert.equal(page.document.getElementById('trend-chart').parentElement.querySelector('.csm-load-error'), null);
    });
}
