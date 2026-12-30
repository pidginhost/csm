// Run with: node --test ui/bulksuppress_test.js
// Findings can suppress a selection: one rule per selected file. Findings
// without a file are skipped, since their only rule would hide the whole
// check, which stays a deliberate single-finding choice.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, templateBody, SHARED, settle, byText } = require('./pagekit.js');

function finding(check, message, filePath, extra) {
    return {
        key: check + ':' + message, severity: 'HIGH', check, message, file_path: filePath,
        first_seen: '2026-09-22T10:00:00Z', last_seen: '2026-09-22T10:00:00Z', ...extra
    };
}

async function findingsPage(findings) {
    const page = loadPage(templateBody('findings'), SHARED.concat(['findings.js']));
    page.respond('/api/v1/findings/enriched', 200, {
        items: findings, check_types: [], accounts: [], total: findings.length
    });
    await settle();
    page.window.CSM.confirm = message => { page.confirmed = message; return Promise.resolve(); };
    page.toasts = [];
    page.window.CSM.toast = (message, kind) => page.toasts.push({ message, kind });
    return page;
}

function selectAll(page) {
    page.document.querySelectorAll('.row-checkbox').forEach(cb => {
        cb.checked = true;
        cb.dispatchEvent(new page.window.Event('change'));
    });
}

function clickSuppress(page) {
    const btn = page.document.getElementById('bulk-suppress-btn');
    assert.ok(btn, 'no bulk suppress button');
    btn.click();
}

test('bulk suppress creates one rule per selected file', async () => {
    const page = await findingsPage([
        finding('webshell', 'shell a', '/home/a/public_html/[x].php'),
        finding('webshell', 'shell b', '/home/b/public_html/b.php'),
        finding('perf_load', 'load high', '')
    ]);
    selectAll(page);
    clickSuppress(page);
    await settle();
    assert.match(page.confirmed, /2 /);
    assert.match(page.confirmed, /1 .*without a file/);
    const bodies = [];
    for (let i = 0; i < 2; i++) {
        const req = page.respond('/api/v1/suppressions', 200, { ok: true, id: 'r' + i });
        assert.equal(req.method, 'POST');
        bodies.push(req.body);
        await settle();
    }
    assert.equal(page.pending('/api/v1/suppressions').length, 0);
    const patterns = bodies.map(b => b.path_pattern).sort(byText);
    assert.deepEqual(patterns, ['/home/a/public_html/\\[x\\].php', '/home/b/public_html/b.php']);
    bodies.forEach(b => {
        assert.equal(b.check, 'webshell');
        assert.equal(b.all_paths, undefined, 'bulk suppress must never create a check-wide rule');
    });
    assert.ok(page.pending('/api/v1/findings/enriched').length >= 1, 'findings not refreshed');
    assert.ok(page.toasts.some(t => t.kind === 'success' && /2 /.test(t.message)), JSON.stringify(page.toasts));
});

test('bulk suppress sends nothing when no selected finding names a file', async () => {
    const page = await findingsPage([finding('perf_load', 'load high', '')]);
    selectAll(page);
    clickSuppress(page);
    await settle();
    assert.equal(page.pending('/api/v1/suppressions').length, 0);
    assert.equal(page.confirmed, undefined);
    assert.ok(page.toasts.some(t => t.kind === 'warning'), JSON.stringify(page.toasts));
});

test('bulk suppress stops at the first failure and says how many were saved', async () => {
    const page = await findingsPage([
        finding('webshell', 'shell a', '/home/a/a.php'),
        finding('webshell', 'shell b', '/home/b/b.php'),
        finding('webshell', 'shell c', '/home/c/c.php')
    ]);
    selectAll(page);
    clickSuppress(page);
    await settle();
    page.respond('/api/v1/suppressions', 200, { ok: true, id: 'r0' });
    await settle();
    page.respond('/api/v1/suppressions', 400, { error: 'invalid path_pattern' });
    await settle();
    assert.equal(page.pending('/api/v1/suppressions').length, 0, 'kept sending after a failure');
    assert.ok(page.toasts.some(t => t.kind === 'error' && /1 of 3/.test(t.message)), JSON.stringify(page.toasts));
});

test('bulk suppress refuses a selection over the limit before sending', async () => {
    const many = [];
    for (let i = 0; i < 101; i++) many.push(finding('webshell', 'shell ' + i, '/home/a/f' + i + '.php'));
    const page = await findingsPage(many);
    const perPage = page.document.getElementById('per-page');
    perPage.value = '0';
    perPage.dispatchEvent(new page.window.Event('change'));
    await settle();
    selectAll(page);
    clickSuppress(page);
    await settle();
    assert.equal(page.document.getElementById('selected-count').textContent, '101', 'not every row was selected');
    assert.equal(page.pending('/api/v1/suppressions').length, 0);
    assert.equal(page.confirmed, undefined);
    assert.ok(page.toasts.some(t => t.kind === 'error' && /limit is 100/.test(t.message)), JSON.stringify(page.toasts));
});

test('the same file selected twice gets one rule', async () => {
    const page = await findingsPage([
        finding('webshell', 'shell a', '/home/a/a.php'),
        finding('webshell', 'shell a again', '/home/a/a.php')
    ]);
    selectAll(page);
    clickSuppress(page);
    await settle();
    page.respond('/api/v1/suppressions', 200, { ok: true, id: 'r0' });
    await settle();
    assert.equal(page.pending('/api/v1/suppressions').length, 0);
});

test('bulk suppression opens one confirmation and unlocks after cancellation', async () => {
    const page = await findingsPage([finding('webshell', 'shell', '/home/a/x.php')]);
    selectAll(page);
    let reject, asks = 0;
    page.window.CSM.confirm = () => { asks++; return new Promise((_, no) => { reject = no; }); };
    clickSuppress(page);
    clickSuppress(page);
    assert.equal(asks, 1);
    reject(page.window.CSM.cancelError());
    await settle();
    clickSuppress(page);
    assert.equal(asks, 2);
    assert.equal(page.pending('/api/v1/suppressions').length, 0);
    reject(page.window.CSM.cancelError());
    await settle();
    assert.deepEqual(page.toasts, []);
});

// The server matches a finding about a process by its program alone. The path
// in the message is text the account wrote, and a rule for it hides nothing.
test('bulk suppress uses the program of a process finding and skips an unknown one', async () => {
    const page = await findingsPage([
        finding('suspicious_process', 'Suspicious cmdline pattern: /bin/bash -i', '', { program: '/usr/bin/bash' }),
        finding('suspicious_process', 'Process running from suspicious path: /tmp/x', '', { program: '' })
    ]);
    selectAll(page);
    clickSuppress(page);
    await settle();
    assert.match(page.confirmed, /every process/);
    assert.match(page.confirmed, /1 selected finding\(s\)/);
    const req = page.respond('/api/v1/suppressions', 200, { ok: true, id: 'r0' });
    await settle();
    assert.equal(req.body.path_pattern, '/usr/bin/bash');
    assert.equal(page.pending('/api/v1/suppressions').length, 0);
});

test('the Suppress button offers the program of a process finding', async () => {
    const page = await findingsPage([
        finding('suspicious_process', 'Suspicious cmdline pattern: /bin/bash -i', '', { program: '/usr/bin/bash' }),
        finding('suspicious_process', 'Process running from suspicious path: /tmp/x', '', { program: '' }),
        finding('webshell', 'YARA rule match: /home/a/x.php', '')
    ]);
    const seen = Array.from(page.document.querySelectorAll('.suppress-btn')).map(btn => {
        btn.click();
        return [page.document.getElementById('suppress-finding-pattern').value,
            page.document.getElementById('suppress-finding-program').textContent];
    });
    assert.deepEqual(seen.map(s => s[0]), ['/usr/bin/bash', '', '/home/a/x.php']);
    assert.match(seen[0][1], /every process/);
    assert.match(seen[1][1], /not known/);
    assert.equal(seen[2][1], '');
});

test('a process rule never defaults to a different name after form normalization', async () => {
    for (const program of ['/opt/worker ', '/opt/a\nb', '/opt/a\rb', '/opt/worker\u0085']) {
        const page = await findingsPage([
            finding('suspicious_process', 'Suspicious cmdline pattern: /bin/bash -i', '', { program })
        ]);
        page.document.querySelector('.suppress-btn').click();
        assert.equal(page.document.getElementById('suppress-finding-pattern').value, '');
        assert.equal(page.document.getElementById('suppress-finding-submit').disabled, true);
        assert.match(page.document.getElementById('suppress-finding-program').textContent, /exact/i);
        selectAll(page);
        clickSuppress(page);
        await settle();
        assert.equal(page.pending('/api/v1/suppressions').length, 0);
    }
});

test('a refresh drops a selection when the program changes under the same finding key', async () => {
    const row = finding('suspicious_process', 'worker', '', { program: '/opt/worker' });
    const other = finding('suspicious_process', 'other', '', { program: '/opt/other' });
    const page = await findingsPage([row, other]);
    selectAll(page);
    page.document.getElementById('refresh-page-btn').click();
    await settle();
    page.respond('/api/v1/findings/enriched', 200, {
        items: [{ ...row, program: '/usr/bin/bash' }, other], total: 2
    });
    await settle();
    assert.deepEqual(Array.from(page.document.querySelectorAll('.row-checkbox'), box => !!box.checked), [false, true]);
});

test('a refresh drops a selection when the mailbox changes under the same finding key', async () => {
    const row = finding('email_compromised_account', 'sending abuse', '', { mail_target: 'alice@example.com' });
    const page = await findingsPage([row]);
    selectAll(page);
    page.document.getElementById('refresh-page-btn').click();
    await settle();
    page.respond('/api/v1/findings/enriched', 200, {
        items: [{ ...row, mail_target: 'bob@example.com' }], total: 1
    });
    await settle();
    assert.equal(!!page.document.querySelector('.row-checkbox').checked, false);
});

test('bulk suppress refuses mail rules that cover an unselected finding', async () => {
    for (const [target, other, file, domain] of [
        ['Example.com', 'alice@example.com', '', 'example.com'],
        ['alice@example.com', 'Alice@EXAMPLE.com', '', 'EXAMPLE.com'],
        ['example.com', 'alice@example.com', '/home/alice/etc/filter', 'example.com'],
        ['example.com', '', '/home/alice/etc/filter', 'example.com'],
        ['alice@example.com', 'alice@example.com', '/home/alice/etc/filter', 'example.com']
    ]) {
        const page = await findingsPage([
            finding('email_filter_exfil', 'selected', '', { mail_target: target }),
            finding('email_filter_exfil', 'other', file, { mail_target: other, mail_domain: domain })
        ]);
        const box = Array.from(page.document.querySelectorAll('.row-checkbox')).find(cb => cb.closest('tr').dataset.message === 'selected');
        box.checked = true;
        box.dispatchEvent(new page.window.Event('change'));
        clickSuppress(page);
        await settle();
        assert.ok(page.toasts.some(t => t.kind === 'warning' && /unselected/.test(t.message)), target);
        assert.equal(page.confirmed, undefined);
        assert.equal(page.pending('/api/v1/suppressions').length, 0);
    }
});

test('bulk suppress keeps distinct domains and creates one literal rule per mailbox', async () => {
    const page = await findingsPage([
        finding('email_compromised_account', 'one', '', { mail_target: 'a*lice@EXAMPLE.COM' }),
        finding('email_compromised_account', 'two', '', { mail_target: 'A*lice@example.com' }),
        finding('email_compromised_account', 'other', '', { mail_target: 'alice@sub.example.com' })
    ]);
    page.document.querySelectorAll('.row-checkbox').forEach(box => {
        box.checked = box.closest('tr').dataset.message !== 'other';
        box.dispatchEvent(new page.window.Event('change'));
    });
    clickSuppress(page);
    await settle();
    assert.match(page.confirmed, /1 suppression rule/);
    assert.match(page.confirmed, /mailbox/);
    const req = page.respond('/api/v1/suppressions', 200, { ok: true, id: 'r0' });
    assert.equal(req.body.path_pattern.toLowerCase(), 'a\\*lice@example.com');
    assert.equal(req.body.all_paths, undefined);
    await settle();
    assert.equal(page.pending('/api/v1/suppressions').length, 0);
});
