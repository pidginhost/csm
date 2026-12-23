// Run with: node --test ui/findingfold_test.js
// Findings on the same file show as one row on the Findings page. Only the
// view folds: every count, selection, export and action still works on the
// separate findings.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const { loadPage, templateBody, SHARED, settle } = require('./pagekit.js');

const FILE = '/home/alice/public_html/x.php';

function finding(check, path, extra) {
    return Object.assign({
        key: check + ':' + path, severity: 'HIGH', check, message: check + ' hit', file_path: path,
        account: 'alice', first_seen: '2026-09-22T10:00:00Z', last_seen: '2026-09-22T10:00:00Z'
    }, extra || {});
}

// Three scheduled layers on one file, weakest first, around another file.
function layers() {
    return [
        finding('js_keylogger_dataflow', FILE, { severity: 'WARNING', first_seen: '2026-09-20T10:00:00Z' }),
        finding('webshell', '/home/bob/public_html/y.php', { account: 'bob' }),
        finding('yara_match_scheduled', FILE, { severity: 'CRITICAL', has_fix: true, has_verify: true, content_sha256: 'a'.repeat(64) }),
        finding('php_remote_taint', FILE, { has_verify: true, last_seen: '2026-09-23T10:00:00Z' })
    ];
}

function list(findings) {
    return {
        items: findings, total: findings.length, version: 'v1',
        check_types: Array.from(new Set(findings.map(f => f.check))),
        accounts: Array.from(new Set(findings.map(f => f.account)))
    };
}

async function open(findings, options = {}) {
    const page = loadPage(templateBody('findings'), SHARED.concat(['findings.js', 'shortcuts.js']),
        { url: 'https://csm.example.test' + (options.path || '/findings') });
    page.window.CSM.confirm = message => { page.confirmed = message; return Promise.resolve(); };
    page.respond('/api/v1/findings/enriched', 200, list(findings));
    await settle();
    return page;
}

async function refresh(page, findings) {
    page.document.getElementById('refresh-page-btn').click();
    await settle();
    page.respond('/api/v1/findings/enriched', 200, list(findings));
    await settle();
}

// The rows on screen: a fold row by its checks, a finding by its check.
function shown(page) {
    return Array.from(page.document.querySelectorAll('#findings-tbody tr')).filter(r => r.offsetParent !== null)
        .map(r => r.classList.contains('csm-group-header') ? '# ' + r.getAttribute('data-csm-group-key')
            : r.classList.contains('csm-fold-row') ? checks(r).join('+') : r.getAttribute('data-check'));
}
function checks(fold) { return Array.from(fold.cells[2].querySelectorAll('code'), c => c.textContent); }
function fold(page) { return page.document.querySelector('.csm-fold-row'); }
function toggle(page) { return fold(page).querySelector('button.csm-group-toggle'); }
function row(page, check) { return page.document.querySelector('.finding-row[data-check="' + check + '"]'); }
function summary(page) { return page.document.querySelector('#findings-table-controls [role="status"]').textContent; }
function selected(page) { return page.document.getElementById('selected-count').textContent; }
function change(page, el, value) {
    if (typeof value === 'boolean') el.checked = value;
    else el.value = value;
    el.dispatchEvent(new page.window.Event('change', { bubbles: true }));
}
async function search(page, text) {
    const el = page.document.getElementById('findings-search');
    el.value = text;
    el.dispatchEvent(new page.window.Event('input', { bubbles: true }));
    await new Promise(r => setTimeout(r, 400));
}
function press(page, target, key) {
    const ev = new page.window.Event('keydown', { bubbles: true, cancelable: true });
    ev.key = key;
    target.dispatchEvent(ev);
}

const ALL_LAYERS = 'yara_match_scheduled+php_remote_taint+js_keylogger_dataflow';

test('three layers on one file are one row with the strongest severity', async () => {
    const page = await open(layers());
    assert.deepEqual(shown(page), [ALL_LAYERS, 'webshell']);
    const lead = fold(page);
    assert.equal(lead.querySelector('.badge').textContent, 'CRITICAL');
    assert.equal(lead.cells[1].getAttribute('data-sort'), row(page, 'yara_match_scheduled').cells[1].getAttribute('data-sort'));
    assert.match(lead.cells[3].textContent, /3 findings/);
    assert.ok(lead.cells[3].textContent.includes(FILE));
    assert.equal(lead.cells[4].querySelector('[data-timestamp]').getAttribute('data-timestamp'), '2026-09-20T10:00:00Z');
    assert.equal(lead.cells[5].querySelector('[data-timestamp]').getAttribute('data-timestamp'), '2026-09-23T10:00:00Z');
});

test('counts name rows and findings apart', async () => {
    const page = await open(layers());
    assert.equal(page.document.getElementById('findings-count').textContent, '4 active');
    assert.equal(summary(page), 'Showing 1\u20132 of 2 rows, 4 findings');
    change(page, page.document.getElementById('account-filter'), 'alice');
    assert.equal(summary(page), 'Showing 1\u20131 of 1 row, 3 of 4 findings');
    change(page, page.document.getElementById('account-filter'), 'bob');
    assert.equal(summary(page), 'Showing 1\u20131 of 1 (4 total)');
});

test('the row opens to its findings, from the pointer and the keyboard', async () => {
    const page = await open(layers());
    const btn = toggle(page);
    assert.equal(btn.getAttribute('aria-expanded'), 'false');
    btn.click();
    assert.equal(btn.getAttribute('aria-expanded'), 'true');
    assert.deepEqual(shown(page), [ALL_LAYERS, 'yara_match_scheduled', 'php_remote_taint', 'js_keylogger_dataflow', 'webshell']);
    btn.click();
    assert.deepEqual(shown(page), [ALL_LAYERS, 'webshell']);
    // The browser turns Enter on the button into a click of its own.
    press(page, btn, 'Enter');
    assert.equal(btn.getAttribute('aria-expanded'), 'false');
    press(page, page.document.body, 'j');
    assert.equal(page.document.activeElement, fold(page));
    press(page, page.document.activeElement, 'Enter');
    assert.equal(btn.getAttribute('aria-expanded'), 'true');
    press(page, page.document.activeElement, 'o');
    assert.equal(btn.getAttribute('aria-expanded'), 'false');
    press(page, page.document.activeElement, 'o');
    press(page, page.document.activeElement, 'j');
    assert.equal(page.document.activeElement, row(page, 'yara_match_scheduled'));
    assert.equal(page.pending('/api/v1/finding-detail').length, 0, 'the file row is not a finding');
    press(page, page.document.activeElement, 'Enter');
    assert.equal(page.pending('/api/v1/finding-detail').length, 1);
});

test('Dismiss, Fix and Re-check act on the finding of their own layer', async () => {
    const page = await open(layers());
    toggle(page).click();
    row(page, 'php_remote_taint').querySelector('.dismiss-btn').click();
    row(page, 'yara_match_scheduled').querySelector('.fix-btn').click();
    row(page, 'php_remote_taint').querySelector('.verify-btn').click();
    await settle();
    assert.equal(page.pending('/api/v1/dismiss')[0].body.key, 'php_remote_taint:' + FILE);
    assert.equal(page.pending('/api/v1/fix')[0].body.key, 'yara_match_scheduled:' + FILE);
    assert.equal(page.pending('/api/v1/verify-finding')[0].body.key, 'php_remote_taint:' + FILE);
    for (const url of ['/api/v1/dismiss', '/api/v1/fix', '/api/v1/verify-finding']) {
        assert.equal(page.pending(url).length, 1, url);
    }
});

test('selecting the file row selects each finding on it', async () => {
    const page = await open(layers());
    const box = fold(page).querySelector('input');
    box.click();
    assert.equal(toggle(page).getAttribute('aria-expanded'), 'false', 'the checkbox opened the row');
    assert.equal(selected(page), '3');
    assert.equal(page.document.getElementById('select-all').indeterminate, true);
    assert.equal(page.document.getElementById('bulk-fix-btn').classList.contains('d-none'), false);
    page.document.getElementById('bulk-dismiss-btn').click();
    await settle();
    assert.match(page.confirmed, /^Dismiss 3 finding/);
    const body = page.pending('/api/v1/dismiss')[0].body;
    assert.deepEqual(body.keys, ['yara_match_scheduled:' + FILE, 'php_remote_taint:' + FILE, 'js_keylogger_dataflow:' + FILE]);
    assert.equal(body.contents['yara_match_scheduled:' + FILE], 'a'.repeat(64));
    toggle(page).click();
    change(page, row(page, 'php_remote_taint').querySelector('input'), false);
    toggle(page).click();
    assert.equal(selected(page), '2', 'closing the row changed the selection');
    assert.equal(box.checked, false);
    assert.equal(box.indeterminate, true);
    change(page, page.document.getElementById('select-all'), true);
    assert.equal(selected(page), '4');
    assert.equal(box.checked, true);
    page.document.getElementById('bulk-cancel-btn').click();
    assert.equal(box.checked, false);
    assert.equal(page.document.getElementById('findings-bulk-bar').hidden, true);
});

test('filters pick findings before they fold', async () => {
    const page = await open(layers());
    change(page, page.document.getElementById('check-filter'), 'yara_match_scheduled');
    assert.deepEqual(shown(page), ['yara_match_scheduled']);
    change(page, page.document.getElementById('check-filter'), 'all');
    // The path is on screen, so a search for it finds the row.
    await search(page, 'alice/public_html/x.php');
    assert.deepEqual(shown(page), [ALL_LAYERS]);
    await search(page, 'php_remote');
    assert.deepEqual(shown(page), ['php_remote_taint']);
});

test('a partly filtered file says so and never selects what the filter hides', async () => {
    const page = await open(layers());
    change(page, page.document.getElementById('select-all'), true);
    await search(page, 't hit'); // yara_match_scheduled ends in "d hit"
    assert.deepEqual(shown(page), ['php_remote_taint']);
    await search(page, 'ta');
    assert.deepEqual(shown(page), ['php_remote_taint+js_keylogger_dataflow']);
    assert.match(fold(page).cells[3].textContent, /2 of 3 findings/);
    assert.equal(fold(page).querySelector('.badge').textContent, 'HIGH');
    assert.equal(selected(page), '2');
    page.document.getElementById('bulk-dismiss-btn').click();
    await settle();
    assert.deepEqual(page.pending('/api/v1/dismiss')[0].body.keys, ['php_remote_taint:' + FILE, 'js_keylogger_dataflow:' + FILE]);
});

test('sorting and paging keep a file together and count it once', async () => {
    const many = Array.from({ length: 24 }, (_, i) => finding('webshell', '/home/bob/' + i + '.php'));
    const page = await open([finding('js_keylogger_dataflow', FILE, { severity: 'WARNING' })].concat(many,
        [finding('other', '/home/bob/z.php'), finding('yara_match_scheduled', FILE, { severity: 'CRITICAL' })]));
    assert.equal(summary(page), 'Showing 1\u201325 of 26 rows, 27 findings');
    assert.equal(shown(page).length, 25);
    assert.equal(shown(page)[0], 'yara_match_scheduled+js_keylogger_dataflow');
    toggle(page).click();
    const sev = page.document.querySelectorAll('#findings-table thead th')[1];
    sev.click(); // weakest first: the file ranks by its strongest finding
    assert.equal(shown(page).includes('yara_match_scheduled'), false);
    page.document.querySelector('#findings-table-controls [data-page="2"]').click();
    assert.deepEqual(shown(page), ['yara_match_scheduled+js_keylogger_dataflow', 'yara_match_scheduled', 'js_keylogger_dataflow']);
    page.document.querySelector('#findings-table-controls [data-page="1"]').click();
    assert.ok(shown(page).every(r => r === 'webshell' || r === 'other'), 'the file row stayed on screen');
    sev.click();
    assert.equal(shown(page)[0], 'yara_match_scheduled+js_keylogger_dataflow');
    assert.equal(page.document.querySelectorAll('.csm-fold-row').length, 1);
});

test('the account view folds and counts findings, the type view does not fold', async () => {
    const page = await open(layers());
    page.document.querySelector('[data-group-mode="account"]').click();
    assert.deepEqual(shown(page), ['# alice', ALL_LAYERS, '# bob', 'webshell']);
    const alice = page.document.querySelector('.csm-group-header[data-csm-group-key="alice"]');
    assert.match(alice.textContent, /\(3 findings\)/);
    change(page, page.document.getElementById('select-all'), true);
    assert.equal(selected(page), '4');
    alice.querySelector('button').click();
    assert.deepEqual(shown(page), ['# alice', '# bob', 'webshell']);
    assert.equal(selected(page), '1', 'a collapsed group still counts as selected');
    alice.querySelector('button').click();
    assert.deepEqual(shown(page), ['# alice', ALL_LAYERS, '# bob', 'webshell']);
    page.document.querySelector('[data-group-mode="check"]').click();
    assert.equal(fold(page), null);
    assert.deepEqual(shown(page).filter(r => r[0] !== '#').length, 4);
    page.document.querySelector('[data-group-mode="none"]').click();
    assert.deepEqual(shown(page), [ALL_LAYERS, 'webshell']);
});

test('a file with one unowned finding stays in its account group', async () => {
    const [a, , b] = layers();
    b.account = '';
    const page = await open([a, b]);
    page.document.querySelector('[data-group-mode="account"]').click();
    assert.deepEqual(shown(page), ['# alice', 'yara_match_scheduled+js_keylogger_dataflow']);
});

test('the export lists every finding of a closed row', async () => {
    const page = await open(layers());
    let rows;
    page.window.CSM.exportTable = data => { rows = data; };
    page.document.getElementById('export-csv').click();
    assert.deepEqual(Array.from(rows, r => r.check + ' ' + r.severity), [
        'yara_match_scheduled CRITICAL', 'php_remote_taint HIGH', 'js_keylogger_dataflow WARNING', 'webshell HIGH'
    ]);
});

test('a refresh keeps an open file open and unfolds the last finding', async () => {
    const page = await open(layers());
    toggle(page).click();
    await refresh(page, layers().slice(0, 3));
    assert.deepEqual(shown(page), ['yara_match_scheduled+js_keylogger_dataflow', 'yara_match_scheduled', 'js_keylogger_dataflow', 'webshell']);
    assert.equal(toggle(page).getAttribute('aria-expanded'), 'true');
    await refresh(page, layers().slice(0, 2));
    assert.deepEqual(shown(page), ['js_keylogger_dataflow', 'webshell']);
    assert.equal(fold(page), null);
});

test('a link to a folded finding opens that finding', async () => {
    const page = await open(layers(), { path: '/findings?key=' + encodeURIComponent('php_remote_taint:' + FILE) });
    const req = page.pending('/api/v1/finding-detail');
    assert.equal(req.length, 1);
    assert.equal(new URL(req[0].url, 'https://csm.example.test').searchParams.get('check'), 'php_remote_taint');
});

test('findings without a file never fold and a check seen twice is counted', async () => {
    const page = await open([
        finding('perf_load', '', { message: 'a' }), finding('perf_load', '', { message: 'b' }),
        finding('yara_match_scheduled', '__proto__', { key: '1' }), finding('yara_match_scheduled', '__proto__', { key: '2' })
    ]);
    assert.equal(page.document.querySelectorAll('.csm-fold-row').length, 1);
    assert.match(fold(page).cells[2].textContent, /^yara_match_scheduled \(2\)$/);
});

test('a hostile path stays text', async () => {
    const file = '/home/alice/"><img src=x onerror="alert(1)">.php';
    const page = await open([finding('webshell', file), finding('<b>x</b>', file)]);
    const lead = fold(page);
    assert.equal(page.document.querySelector('#findings-tbody img'), null);
    assert.equal(lead.querySelector('b'), null);
    assert.equal(lead.querySelector('input').getAttribute('aria-label'), 'Select 2 findings on ' + file);
    assert.ok(lead.cells[3].textContent.includes(file));
    assert.equal(lead.querySelectorAll('input').length, 1);
});

test('the stylesheet hides a closed finding on screen and prints it', () => {
    const css = fs.readFileSync(path.join(__dirname, 'static/css/csm.css'), 'utf8');
    assert.match(css, /^\.csm-fold-closed \{ display: none; \}$/m);
    assert.match(css, /^@media print \{ \.csm-fold-closed \{ display: table-row; \} \}$/m);
});

test('refresh keeps only the same selected findings across changes in a file row', async () => {
    const page = await open(layers());
    toggle(page).click();
    fold(page).querySelector('input').click();
    const [a, b, changed] = layers();
    changed.content_sha256 = 'b'.repeat(64);
    await refresh(page, [changed, b, finding('new_check', FILE), a]);
    assert.equal(toggle(page).getAttribute('aria-expanded'), 'true');
    assert.equal(selected(page), '1');
    assert.equal(fold(page).querySelector('input').indeterminate, true);
    assert.equal(page.document.getElementById('select-all').indeterminate, true);
    assert.equal(page.document.getElementById('bulk-fix-btn').classList.contains('d-none'), true);
    await refresh(page, [b, a]);
    assert.equal(row(page, a.check).querySelector('input').checked, true);
    page.document.getElementById('bulk-dismiss-btn').click();
    await settle();
    assert.deepEqual(page.pending('/api/v1/dismiss')[0].body.keys, [a.key]);
});

test('a keyboard user keeps focus and hears the file row state after refresh', async () => {
    const page = await open(layers());
    const before = fold(page);
    press(page, page.document.body, 'j');
    press(page, page.document.activeElement, ' ');
    assert.equal(fold(page).getAttribute('aria-expanded'), 'true');
    page.window.CSM.refresh.manual();
    await settle();
    page.respond('/api/v1/findings/enriched', 200, list(layers()));
    await settle();
    assert.notEqual(fold(page), before);
    assert.equal(page.document.activeElement === fold(page), true);
    press(page, page.document.activeElement, 'o');
    assert.equal(fold(page).getAttribute('aria-expanded'), 'false');
    assert.equal(toggle(page).getAttribute('aria-expanded'), 'false');
    for (const key of ['d', 'f']) press(page, page.document.activeElement, key);
    assert.equal(page.confirmed, undefined);
});

test('leaving the account input does not replace the file button being clicked', async () => {
    const page = await open(layers());
    const account = page.document.getElementById('account-filter');
    account.value = 'alice';
    account.dispatchEvent(new page.window.Event('input'));
    const button = toggle(page);
    account.dispatchEvent(new page.window.Event('change'));
    assert.equal(button.isConnected, true);
    button.click();
    assert.equal(toggle(page).getAttribute('aria-expanded'), 'true');
});

test('a file absent on refresh releases its open state', async () => {
    const page = await open(layers());
    toggle(page).click();
    await refresh(page, [layers()[1]]);
    await refresh(page, layers());
    assert.equal(toggle(page).getAttribute('aria-expanded'), 'false');
});

test('account folds never move a finding out of its collapsed account', async () => {
    const [a, b, c, d] = layers();
    d.account = 'bob';
    const page = await open([a, b, c, d], { path: '/findings?group=account' });
    page.document.querySelector('[data-csm-group-key="bob"] button').click();
    assert.deepEqual(shown(page), ['# alice', c.check + '+' + a.check, '# bob']);
    change(page, page.document.getElementById('select-all'), true);
    page.document.getElementById('bulk-dismiss-btn').click();
    await settle();
    assert.deepEqual(page.pending('/api/v1/dismiss')[0].body.keys, [c.key, a.key]);
    let rows;
    page.window.CSM.exportTable = data => { rows = data; };
    page.document.getElementById('export-json').click();
    assert.deepEqual(Array.from(rows, r => r.check), [c.check, a.check]);
});

test('account names are literal, including all and object property names', async () => {
    const [a, b, c, d] = layers();
    a.account = c.account = '__proto__';
    d.account = 'all';
    const page = await open([a, b, c, d], { path: '/findings?account=all' });
    assert.deepEqual(shown(page), [d.check]);
    change(page, page.document.getElementById('account-filter'), '');
    page.document.querySelector('[data-group-mode="account"]').click();
    assert.deepEqual(shown(page), ['# __proto__', c.check + '+' + a.check, '# all', d.check, '# bob', b.check]);
});

test('a check disappearing during refresh does not expose unrelated findings', async () => {
    const page = await open(layers(), { path: '/findings?check=webshell' });
    await refresh(page, layers().filter(f => f.check !== 'webshell'));
    assert.deepEqual(shown(page), []);
    assert.equal(page.document.getElementById('check-filter').value, 'webshell');
    assert.equal(summary(page), 'No matches (3 total)');
});

test('file identity and action attributes survive HTML parsing exactly', async () => {
    const path = '/home/alice/x\r"<tag>&.php';
    const message = 'one\r\ntwo"><input checked><b>three</b>';
    const a = finding('a', path, { message, has_fix: true });
    const page = await open([a, finding('b', path), finding('different', path.replace('\r', '\n'))]);
    assert.deepEqual(shown(page), ['a+b', 'different']);
    assert.equal(fold(page).querySelector('input').getAttribute('aria-label'), 'Select 2 findings on ' + path);
    assert.equal(row(page, 'a').querySelectorAll('input').length, 1);
    assert.equal(row(page, 'a').cells[3].textContent, message);
    fold(page).querySelector('input').click();
    page.document.getElementById('bulk-fix-btn').click();
    await settle();
    assert.deepEqual(page.pending('/api/v1/fix-bulk')[0].body, [
        { key: a.key, check: 'a', message, details: '', file_path: path }
    ]);
});

for (const [action, endpoint] of [['dismiss', 'dismiss'], ['fix', 'fix-bulk'], ['suppress', 'suppressions']]) {
    test('bulk ' + action + ' stops when the file is hidden during confirmation', async () => {
        const page = await open(layers(), { path: '/findings?group=account' });
        let confirm;
        page.window.CSM.confirm = () => new Promise(resolve => { confirm = resolve; });
        fold(page).querySelector('input').click();
        page.document.getElementById('bulk-' + action + '-btn').click();
        page.document.querySelector('[data-csm-group-key="alice"] button').click();
        assert.equal(selected(page), '0');
        confirm();
        await settle();
        assert.equal(page.pending('/api/v1/' + endpoint).length, 0);
    });
}

test('bulk suppress counts rules on one file and stops sending if the view changes', async () => {
    const page = await open(layers());
    fold(page).querySelector('input').click();
    page.document.getElementById('bulk-suppress-btn').click();
    await settle();
    assert.match(page.confirmed, /3 suppression rule/);
    change(page, page.document.getElementById('check-filter'), 'webshell');
    row(page, 'webshell').querySelector('input').click();
    page.respond('/api/v1/suppressions', 200, { ok: true });
    await settle();
    assert.equal(page.pending('/api/v1/suppressions').length, 0);
    assert.equal(selected(page), '1', 'the interrupted batch cleared a new selection');
});

test('bulk suppress refuses a rule covering a filtered sibling of the same check', async () => {
    const page = await open([
        finding('a', FILE, { key: 'a:1', message: 'match' }),
        finding('a', FILE, { key: 'a:2', message: 'excluded' }),
        finding('b', FILE, { message: 'match' })
    ], { path: '/findings?search=match' });
    fold(page).querySelector('input').click();
    page.document.getElementById('bulk-suppress-btn').click();
    await settle();
    assert.equal(page.confirmed, undefined);
    assert.equal(page.pending('/api/v1/suppressions').length, 0);
});

test('bulk suppress never silently trims the selected file name', async () => {
    const page = await open([finding('a', FILE + ' '), finding('b', FILE + ' '), finding('a', FILE)]);
    fold(page).querySelector('input').click();
    page.document.getElementById('bulk-suppress-btn').click();
    await settle();
    assert.equal(page.confirmed, undefined);
    assert.equal(page.pending('/api/v1/suppressions').length, 0);
});

test('printing includes all matching file rows and restores paging and bulk scope', async () => {
    const many = Array.from({ length: 25 }, (_, i) => finding('single', FILE + i));
    const page = await open(many.concat(layers()));
    change(page, page.document.getElementById('select-all'), true);
    assert.equal(selected(page), '25');
    page.document.querySelector('#findings-table-controls [data-page="2"]').click();
    fold(page).querySelector('input').click();
    assert.equal(selected(page), '3');
    page.window.CSM.printTables.prepare();
    assert.equal(shown(page).length, 27);
    assert.equal(row(page, 'php_remote_taint').style.display, '');
    page.window.CSM.printTables.restore();
    assert.deepEqual(shown(page), [ALL_LAYERS, 'webshell']);
    assert.equal(selected(page), '3');
    page.document.getElementById('bulk-dismiss-btn').click();
    await settle();
    assert.deepEqual(page.pending('/api/v1/dismiss')[0].body.keys, [layers()[2].key, layers()[3].key, layers()[0].key]);
});
