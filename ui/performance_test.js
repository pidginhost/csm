// Run with: node --test ui/performance_test.js
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, templateBody, SHARED, settle } = require('./pagekit.js');

const logFinding = { severity: 1, check: 'perf_error_logs', message: 'Bloated error_log: /home/a/public_html/error_log', key: 'k1' };
const perfData = findings => ({ metrics: { cpu_cores: 2, load_avg: [0.1, 0.1, 0.1] }, findings });

function perfPage() {
    const page = loadPage(templateBody('performance'), SHARED.concat(['performance.js']));
    page.window.CSM.confirm = () => Promise.resolve();
    page.window.CSM.toast = () => {};
    return page;
}

async function answerPerformance(page, findings) {
    page.respond('/api/v1/performance', 200, perfData(findings));
    await settle();
}

function refresh(page) {
    page.window.CSM.refresh.manual();
}

function fixButtons(page) {
    return page.document.querySelectorAll('#perf-findings button').filter(b => /Empty log file/.test(b.textContent));
}

test('a fix in progress stays locked across the periodic re-render', async () => {
    const page = perfPage();
    await answerPerformance(page, [logFinding]);
    fixButtons(page)[0].click();
    await settle();
    assert.equal(page.pending('/api/v1/perf/fix-error-log').length, 1);

    refresh(page);
    await answerPerformance(page, [logFinding]);
    const rebuilt = fixButtons(page)[0];
    assert.equal(rebuilt.disabled, true, 'the re-rendered button forgot the running fix');
    rebuilt.click();
    await settle();
    assert.equal(page.pending('/api/v1/perf/fix-error-log').length, 1, 'a second fix was sent for the same finding');

    page.respond('/api/v1/perf/fix-error-log', 500, { error: 'permission denied' });
    await settle();
    assert.equal(fixButtons(page)[0].disabled, false, 'a failed fix must allow a retry');
});

test('the bulk menu is not rebuilt under the operator while nothing changed', async () => {
    const page = perfPage();
    await answerPerformance(page, [logFinding]);
    const menu = page.document.querySelector('#perf-bulk-actions .dropdown-menu');
    assert.ok(menu, 'no bulk menu');
    menu.classList.add('show');
    refresh(page);
    await answerPerformance(page, [logFinding]);
    const after = page.document.querySelector('#perf-bulk-actions .dropdown-menu');
    assert.equal(after, menu, 'the open menu was replaced');
    assert.ok(after.classList.contains('show'));
});

test('the bulk menu follows a change in what can be fixed', async () => {
    const page = perfPage();
    await answerPerformance(page, [logFinding]);
    refresh(page);
    await answerPerformance(page, []);
    assert.equal(page.document.querySelector('#perf-bulk-actions .dropdown-menu'), null);
});

test('bulk fixes follow new targets even when their count stays the same', async () => {
    const page = perfPage();
    await answerPerformance(page, [logFinding]);
    refresh(page);
    const next = { ...logFinding, message: 'Bloated error_log: /home/b/public_html/error_log', key: 'k2' };
    await answerPerformance(page, [next]);
    page.document.querySelector('#perf-bulk-actions .dropdown-item').click();
    await settle();
    const requests = page.pending('/api/v1/perf/fix-error-log');
    assert.equal(requests.length, 1);
    assert.deepEqual(requests[0].body, { path: '/home/b/public_html/error_log', key: 'k2' });
});

test('bulk and individual fixes cannot submit the same target concurrently', async () => {
    for (const bulkFirst of [true, false]) {
        const page = perfPage();
        await answerPerformance(page, [logFinding]);
        const bulk = () => page.document.querySelector('#perf-bulk-actions .dropdown-item').click();
        const single = () => fixButtons(page)[0].click();
        (bulkFirst ? bulk : single)();
        await settle();
        refresh(page);
        await answerPerformance(page, [logFinding]);
        (bulkFirst ? single : bulk)();
        await settle();
        assert.equal(page.pending('/api/v1/perf/fix-error-log').length, 1, 'bulkFirst=' + bulkFirst);
        page.respond('/api/v1/perf/fix-error-log', 500, { error: 'failed' });
        await settle();
        assert.equal(fixButtons(page)[0].disabled, false, 'failure must release the target');
    }
});

test('the Redis card says n/a when Redis could not be read, not an empty Redis', async () => {
    const card = async metrics => {
        const page = perfPage();
        page.respond('/api/v1/performance', 200, { metrics: { cpu_cores: 2, load_avg: [0.1, 0.1, 0.1], ...metrics }, findings: [] });
        await settle();
        return page.document.getElementById('stat-redis').textContent;
    };
    assert.equal(await card({ redis_mem_mb: null, redis_maxmem_mb: null, redis_keys: null }), 'n/a');
    assert.equal(await card({ redis_mem_mb: 0, redis_maxmem_mb: 0, redis_keys: 0 }), '0 MB / no limit');
    assert.equal(await card({ redis_mem_mb: 300, redis_maxmem_mb: 512, redis_keys: 9 }), '300 / 512 MB');
});

test('the Redis card clears stale colors during failure and recovery', async () => {
    const page = perfPage();
    const states = [
        { mem: 500, max: 512, keys: 9, text: '500 / 512 MB', color: 'text-danger' },
        { mem: null, max: null, keys: 9, text: 'n/a', color: '' },
        { mem: 3, max: 0, keys: null, text: '3 MB / no limit', color: '' },
        { mem: 300, max: 512, keys: 9, text: '300 / 512 MB', color: 'text-success' },
        { mem: 0, max: 0, keys: 0, text: '0 MB / no limit', color: '' }
    ];
    for (const [index, state] of states.entries()) {
        if (index > 0) refresh(page);
        page.respond('/api/v1/performance', 200, {
            metrics: {
                cpu_cores: 2, load_avg: [0.1, 0.1, 0.1],
                redis_mem_mb: state.mem, redis_maxmem_mb: state.max, redis_keys: state.keys
            },
            findings: []
        });
        await settle();
        const card = page.document.getElementById('stat-redis');
        assert.equal(card.textContent, state.text);
        assert.equal(card.className, 'h1 mb-0' + (state.color ? ' ' + state.color : ''));
    }
});

test('performance severities use the shared badge colours', async () => {
    const page = perfPage();
    await answerPerformance(page, [
        { severity: 'HIGH', check: 'perf_load', message: 'load', key: 'a' },
        { severity: 'WARNING', check: 'perf_memory', message: 'mem', key: 'b' }
    ]);
    const badges = page.document.querySelectorAll('#perf-findings .badge');
    assert.ok(badges[0].classList.contains('badge-high'), badges[0].className);
    assert.ok(badges[1].classList.contains('badge-warning'), badges[1].className);
    assert.ok(badges[0].getAttribute('title'), 'no severity tooltip');
});

test('the RAM bar turns yellow at the same point as the RAM figure', async () => {
    const page = perfPage();
    page.respond('/api/v1/performance', 200, { metrics: { cpu_cores: 2, load_avg: [0, 0, 0], mem_total_mb: 100, mem_used_mb: 72 }, findings: [] });
    await settle();
    assert.match(page.document.getElementById('stat-ram').className, /text-warning/);
    assert.match(page.document.getElementById('stat-ram-bar').className, /bg-warning/);
});

test('PHP consumer and RAM bars say what they measure', async () => {
    const page = perfPage();
    page.respond('/api/v1/performance', 200, { metrics: { cpu_cores: 2, load_avg: [0, 0, 0], mem_total_mb: 100, mem_used_mb: 10,
        top_php_users: [{ user: 'alice', count: 4 }] }, findings: [] });
    await settle();
    assert.equal(page.document.getElementById('stat-ram-bar').getAttribute('aria-label'), 'RAM used');
    const bar = page.document.querySelector('#php-consumers .progress-bar');
    assert.equal(bar.getAttribute('aria-label'), 'Share of PHP processes for alice');
    assert.doesNotMatch(page.document.getElementById('php-consumers').closest('table').querySelector('thead').textContent, /Actions/);
});

// The display_errors fix takes the config path from the finding details.
// Surrounding spaces are not part of the path, and details with no path offer
// no fix.
test('the display_errors fix reads the path from the details', async () => {
    const finding = (key, details) => ({ severity: 1, check: 'perf_wp_config', message: 'display_errors enabled in wp-config', key, details });
    const page = perfPage();
    await answerPerformance(page, [
        finding('d1', 'File:    /home/a/public_html/wp-config.php  , Value:   On'),
        finding('d2', 'File:   , Value: On'),
        finding('d3', 'File: /home/c/wp-config.php, Value: Off'),
        finding('d4', 'File: /home/a/site,old/php.ini, Value: On')
    ]);
    const buttons = page.document.querySelectorAll('#perf-findings button').filter(b => /Disable display_errors/.test(b.textContent));
    assert.equal(buttons.length, 2);
    for (const button of buttons) button.click();
    await settle();
    const sent = page.pending('/api/v1/perf/fix-display-errors');
    assert.deepEqual(sent.map(r => r.body.path), ['/home/a/public_html/wp-config.php', '/home/a/site,old/php.ini']);
});

test('a WP-Cron finding that needs a manual fix has no button', async () => {
    const cron = (path, manual) => ({ severity: 1, check: 'perf_wp_cron', message: 'WP-Cron not disabled', key: path, manual_fix: manual,
        details: 'File: ' + path + " - add define('DISABLE_WP_CRON', true); and use a real cron job instead" });
    const page = perfPage();
    await answerPerformance(page, [cron('/srv/shop/wp-config.php', true)]);
    const text = () => page.document.querySelector('#perf-findings').textContent;
    assert.match(text(), /srv\/shop/, 'the finding itself must stay');
    const buttons = () => page.document.querySelectorAll('button').filter(b => /Disable WP-Cron/.test(b.textContent));
    assert.equal(buttons().length, 0);
    assert.equal(page.document.querySelector('#perf-bulk-actions .dropdown-item'), null);

    refresh(page);
    const path = '/srv/shop, public/wp-config.php';
    await answerPerformance(page, [cron(path, true)]);
    let rows;
    page.window.CSM.exportTable = data => { rows = data; };
    page.document.querySelector('[data-export="json"]').click();
    assert.equal(rows[0].path, path);

    refresh(page);
    await answerPerformance(page, [cron('/home/a/public_html/wp-config.php', undefined)]);
    assert.ok(buttons().length > 0, 'the fix below a fix root must stay');
});
