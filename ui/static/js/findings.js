// CSM Findings page - Client-side rendered via /api/v1/findings/enriched

(function() {
'use strict';

// --- State ---
var findingsTable = null;
var _findingsLoadSeq = 0;
// Set by the grouping section. Every table render re-appends the filtered
// rows, so grouping is laid out again after each render, whatever caused it.
var _layoutFindingGroups = null;


// --- Fetch and render findings from enriched API ---
function loadFindings(options) {
    var seq = ++_findingsLoadSeq;
    CSM.get('/api/v1/findings/enriched', options)
        .then(function(data) {
            if (seq !== _findingsLoadSeq) return;
            if (data.error) throw new Error(data.error);
            renderFindings(data);
        })
        .catch(function(err) {
            if (seq !== _findingsLoadSeq) return;
            var loading = document.getElementById('findings-loading');
            if (loading) loading.classList.add('d-none');
            // The error goes above the table, so rows from an earlier load
            // stay readable.
            CSM.loadError(document.getElementById('findings-error'), function() {
                var retryLoading = document.getElementById('findings-loading');
                if (retryLoading) retryLoading.classList.remove('d-none');
                loadFindings();
            }, { title: 'Failed to load findings', error: err });
        });
}

// openLinkedFinding opens the finding named by ?key= once, after the first
// render. The table holds rows on every page, so a finding past the first
// page opens too.
var _linkedKeyHandled = false;
function openLinkedFinding() {
    if (_linkedKeyHandled) return;
    _linkedKeyHandled = true;
    var key = CSM.urlState.get('key');
    if (!key || !findingsTable) {
        if (key) linkedFindingGone();
        return;
    }
    var rows = findingsTable.allRows || [];
    for (var i = 0; i < rows.length; i++) {
        if (rows[i].row.getAttribute('data-key') === key) {
            toggleFindingDetail(rows[i].row);
            return;
        }
    }
    linkedFindingGone();
}

function linkedFindingGone() {
    CSM.urlState.set({ key: '' });
    CSM.toast('That finding is no longer active. The History tab keeps past findings.', 'info');
}

// A key can outlive a file replacement. Never carry a selection over to new
// content, or from the file checkbox to a finding that just arrived.
function findingIdentity(row) {
    return JSON.stringify([row.dataset.key, row.dataset.filepath, row.dataset.program, row.dataset.mailTarget, row.dataset.mailDomain, row.dataset.account, row.dataset.contentSha256]);
}

function rowFocusID(row) {
    return row.dataset.foldId || findingIdentity(row);
}

function rememberFindings() {
    var selected = new Set();
    document.querySelectorAll('.finding-row .row-checkbox:checked').forEach(function(cb) {
        selected.add(findingIdentity(cb.closest('tr')));
    });
    var active = document.activeElement;
    var row = active && active.closest('.finding-row, .csm-fold-row');
    return { selected: selected, focus: row && rowFocusID(row), control: row && active !== row ? active.className : '' };
}

function restoreFindingFocus(state) {
    if (!state.focus) return;
    var row = Array.from(document.querySelectorAll('.finding-row, .csm-fold-row')).find(function(r) {
        return rowFocusID(r) === state.focus && r.offsetParent !== null;
    });
    if (!row) return;
    var control = Array.from(row.querySelectorAll('button, input')).find(function(el) {
        return el.className === state.control;
    });
    (control || row).focus({ preventScroll: true });
}

function renderFindings(data) {
    var findings = data.items;
    var checkTypes = data.check_types || [];
    var accounts = data.accounts || [];
    var total = data.total || 0;

    // Hide loading spinner
    document.getElementById('findings-loading').classList.add('d-none');

    // Applying the URL filters below starts the table on page 1; a refresh
    // after an action goes back to the page the operator was on.
    var currentSearch = findingsTable ? document.getElementById('findings-search').value : null;
    var previousPage = findingsTable && currentSearch.toLowerCase() === findingsTable.searchText
        ? findingsTable.currentPage : 1;
    var state = rememberFindings();

    // renderFindings runs on first load and again after every in-place action
    // refresh, so it must be idempotent: drop the previous table (and its
    // listeners/controls), clear a prior error or a stale "new findings" banner,
    // and rebuild the filter option lists from scratch rather than appending.
    if (findingsTable) { findingsTable.destroy(); findingsTable = null; }
    CSM.clearLoadError(document.getElementById('findings-error'));
    var refreshBanner = document.getElementById('refresh-banner');
    if (refreshBanner) refreshBanner.classList.add('d-none');
    _folds = [];
    _foldByRow.clear();
    _files = indexFiles(findings);
    var tbody = document.getElementById('findings-tbody');

    // Update header count and severity badges
    var countEl = document.getElementById('findings-count');
    if (countEl) countEl.textContent = total + ' active';

    var badgesEl = document.getElementById('severity-badges');
    if (badgesEl) {
        var badgeHtml = '';
        if (data.critical_count) badgeHtml += '<span class="badge badge-critical">' + data.critical_count + ' critical</span> ';
        if (data.high_count) badgeHtml += '<span class="badge badge-high">' + data.high_count + ' high</span> ';
        if (data.warning_count) badgeHtml += '<span class="badge badge-warning">' + data.warning_count + ' warning</span> ';
        badgesEl.innerHTML = badgeHtml;
    }

    // Populate check type filter dropdown. Drop options past the static
    // "All Types" first entry so a re-render does not stack duplicates.
    var checkFilter = document.getElementById('check-filter');
    if (checkFilter) {
        while (checkFilter.options.length > 1) checkFilter.remove(1);
        // A refresh can remove the last match. Keep the requested filter
        // available rather than silently widening a bulk selection.
        var requested = CSM.urlState.get('check');
        if (requested && requested !== 'all' && !checkTypes.includes(requested)) checkTypes = checkTypes.concat(requested);
        for (var i = 0; i < checkTypes.length; i++) {
            var opt = document.createElement('option');
            opt.value = checkTypes[i];
            opt.textContent = checkTypes[i];
            checkFilter.appendChild(opt);
        }
    }

    // Populate account filter datalist (fully dynamic; clear before rebuild).
    var filterDl = document.getElementById('account-filter-list');
    if (filterDl) {
        filterDl.replaceChildren();
        for (var j = 0; j < accounts.length; j++) {
            var opt2 = document.createElement('option');
            opt2.value = accounts[j];
            filterDl.appendChild(opt2);
        }
    }

    // Start auto-refresh polling regardless of whether we have findings
    initAutoRefresh(data.version);

    if (findings.length === 0) {
        if (tbody) tbody.innerHTML = '';
        document.getElementById('findings-empty').classList.remove('d-none');
        document.getElementById('findings-table-wrap').classList.add('d-none');
        updateSelection();
        openLinkedFinding();
        return;
    }
    // Non-empty: a prior render may have shown the empty state.
    document.getElementById('findings-empty').classList.add('d-none');

    // Render table rows
    var html = '';
    for (var k = 0; k < findings.length; k++) {
        var f = findings[k];
        html += '<tr class="finding-row feed-item" tabindex="0"' +
            ' data-key="' + CSM.esc(f.key || (f.check + ':' + f.message)) + '"' +
            ' data-check="' + CSM.esc(f.check) + '"' +
            ' data-message="' + CSM.esc(f.message) + '"' +
            ' data-details="' + CSM.esc(f.details || '') + '"' +
            ' data-context="' + CSM.esc(f.context || '') + '"' +
            ' data-filepath="' + CSM.esc(f.file_path || '') + '"' +
            (f.program === undefined ? '' : ' data-program="' + CSM.esc(f.program) + '"') +
            ' data-mail-target="' + CSM.esc(f.mail_target || '') + '"' +
            ' data-mail-domain="' + CSM.esc(f.mail_domain || '') + '"' +
            ' data-content-sha256="' + CSM.esc(f.content_sha256 || '') + '"' +
            ' data-account="' + CSM.esc(f.account || '') + '"' +
            ' data-block-ip="' + CSM.esc(f.block_ip || '') + '"' +
            ' data-hasFix="' + (f.has_fix ? 'true' : 'false') + '"' +
            ' data-hasVerify="' + (f.has_verify ? 'true' : 'false') + '"' +
            ' data-fixdesc="' + CSM.esc(f.fix_desc || '') + '">' +
            '<td><input type="checkbox" class="form-check-input row-checkbox" aria-label="Select finding ' + CSM.attr(f.check + ': ' + f.message) + '"></td>' +
            '<td data-sort="' + CSM.severity(f.severity).rank + '">' + CSM.severityBadge(f.severity) + '</td>' +
            '<td><code>' + CSM.esc(f.check) + '</code></td>' +
            '<td class="text-secondary csm-break-all">' + CSM.esc(f.message) + '</td>' +
            '<td class="text-nowrap"><span class="font-monospace small" data-timestamp="' + CSM.esc(f.first_seen) + '">' + CSM.fmtDate(f.first_seen) + '</span></td>' +
            '<td class="text-nowrap"><span class="font-monospace small" data-timestamp="' + CSM.esc(f.last_seen) + '">' + CSM.fmtDate(f.last_seen) + '</span></td>' +
            '<td class="text-nowrap action-cell"></td>' +
            '</tr>';
    }
    // HTML normalizes literal CR and CRLF to LF, even inside attributes.
    // Those are different file names and finding keys on Linux.
    tbody.innerHTML = html.replace(/\r/g, '&#13;');

    // Show the table wrapper
    document.getElementById('findings-table-wrap').classList.remove('d-none');

    // Build action buttons for each row
    var rows = tbody.querySelectorAll('.finding-row');
    for (var r = 0; r < rows.length; r++) {
        if (state.selected.size && state.selected.has(findingIdentity(rows[r]))) {
            rows[r].querySelector('.row-checkbox').checked = true;
        }
        // The file is on screen when its findings are folded, so a search
        // has to find it even if no message names it.
        rows[r].setAttribute('data-search', rows[r].textContent + ' ' + rows[r].getAttribute('data-filepath'));
        buildActionButtons(rows[r]);
    }


    // Bind click-to-expand on rows; a focused row opens with Enter or Space.
    for (var rx = 0; rx < rows.length; rx++) {
        rows[rx].addEventListener('click', function(e) {
            if (e.target.closest('button') || e.target.closest('input')) return;
            toggleFindingDetail(this);
        });
        rows[rx].addEventListener('keydown', function(e) {
            if (e.target !== this || (e.key !== 'Enter' && e.key !== ' ')) return;
            e.preventDefault();
            toggleFindingDetail(this);
        });
    }

    // Initialize CSM.Table after rows are in the DOM
    findingsTable = new CSM.Table({
        tableId: 'findings-table',
        perPage: 25,
        search: true,
        searchId: 'findings-search',
        searchAttr: 'data-search',
        fold: foldFindings,
        foldNoun: 'findings',
        sortable: true,
        filters: [{ id: 'check-filter', attr: 'data-check' }],
        // This is a free-text account name. Only an empty value means all.
        rowFilter: function(row) {
            var account = this.filterValues['account-filter'];
            return !account || row.dataset.account === account;
        },
        perPageSelectId: 'per-page',
        stateKey: 'csm-findings-table',
        onRender: function() {
            if (_layoutFindingGroups) _layoutFindingGroups(this);
            updateSelection();
        }
    });
    // Restore filter state from URL params (after table init)
    restoreURLParams(currentSearch);
    if (currentSearch !== null && previousPage !== findingsTable.currentPage) {
        findingsTable.currentPage = previousPage;
        findingsTable.render();
        findingsTable._saveState();
    }
    restoreFindingFocus(state);
    openLinkedFinding();
}

// --- Same-file rows ---
// Several scan layers can flag one file. The list shows the file as one row
// that opens to its findings. Only the view folds: the findings keep their own
// rows, actions and checkboxes, and every count and export works on them.
var _folds = [];
var _foldByRow = new Map(); // finding row -> its fold
var _files = new Map();

// Keep open rows only while their paths are still present. Count all
// layers before filtering, including any from a different account.
function indexFiles(findings) {
    var files = new Map();
    findings.forEach(function(finding) {
        var path = finding.file_path;
        if (!path) return;
        var file = files.get(path);
        if (!file) {
            var previous = _files.get(path);
            file = { count: 0, owners: new Set(), open: previous ? previous.open : new Set() };
            files.set(path, file);
        }
        file.count++;
        if (finding.account) file.owners.add(finding.account);
    });
    return files;
}

// foldFindings runs after the filters, so a file row never stands for a
// finding the operator filtered out.
function foldFindings(items) {
    _folds = [];
    _foldByRow.clear();
    this.allRows.forEach(function(item) { item.row.classList.remove('csm-fold-member', 'csm-fold-closed'); });
    // The check type view puts each layer in its own group.
    var mode = document.getElementById('group-by').value;
    if (mode === 'check') return items;

    // Most files have one owner. Keep unassigned layers with that owner,
    // but never put one account's finding under another account's header.
    var matching = new Map();
    var out = [];
    items.forEach(function(item) {
        var path = item.row.dataset.filepath;
        var file = _files.get(path);
        if (!file || file.count === 1) { out.push(item); return; }
        var split = mode === 'account' && file.owners.size > 1;
        var id = JSON.stringify([path, split ? item.row.dataset.account : null]);
        if (!matching.has(id)) {
            matching.set(id, { path: path, index: out.length, members: [] });
            out.push(item);
        }
        matching.get(id).members.push(item);
    });
    matching.forEach(function(group, id) {
        if (group.members.length > 1) out[group.index] = foldFile(id, group.path, group.members);
    });
    return out;
}

// foldFile builds the row of one file from the cells of its findings.
function foldFile(id, path, items) {
    var file = _files.get(path);
    var total = file.count;
    function rank(item) { return Number(item.row.cells[1].getAttribute('data-sort')); }
    function time(item, col) { return CSM.parseTimestamp(item.row.cells[col].querySelector('[data-timestamp]').getAttribute('data-timestamp')); }
    var members = items.slice().sort(function(a, b) { return rank(b) - rank(a); });
    var first = members.reduce(function(a, b) { return time(b, 4) < time(a, 4) ? b : a; });
    var last = members.reduce(function(a, b) { return time(b, 5) > time(a, 5) ? b : a; });
    var owned = members.find(function(m) { return m.row.getAttribute('data-account'); });
    var checks = new Map();
    members.forEach(function(m) {
        var check = m.row.getAttribute('data-check');
        checks.set(check, (checks.get(check) || 0) + 1);
    });
    var checksHTML = Array.from(checks, function(entry) {
        return '<div><code>' + CSM.esc(entry[0]) + '</code>' + (entry[1] > 1 ? ' (' + entry[1] + ')' : '') + '</div>';
    }).join('');
    var count = (members.length < total ? members.length + ' of ' + total : total) + ' findings';

    var lead = document.createElement('tr');
    lead.className = 'csm-fold-row';
    lead.dataset.foldId = id;
    lead.tabIndex = -1; // j/k stop here; Tab reaches the button inside
    lead.setAttribute('data-account', owned ? owned.row.getAttribute('data-account') : '');
    lead.setAttribute('data-message', path);
    var escapedPath = CSM.esc(path).replace(/\r/g, '&#13;');
    lead.innerHTML = '<td><input type="checkbox" class="form-check-input" aria-label="Select ' + members.length + ' findings on ' + escapedPath + '"></td>' +
        members[0].row.cells[1].outerHTML +
        '<td>' + checksHTML + '</td>' +
        '<td class="csm-break-all" data-sort="' + escapedPath + '"><button type="button" class="csm-group-toggle">' +
        '<span class="csm-group-arrow" aria-hidden="true">&#9660;</span><strong>' + count + '</strong> on <code>' + escapedPath + '</code></button></td>' +
        first.row.cells[4].outerHTML + last.row.cells[5].outerHTML + '<td></td>';

    var fold = { lead: lead, box: lead.querySelector('input'), rows: members.map(function(m) { return m.row; }) };
    function setOpen(open) {
        lead.classList.toggle('collapsed', !open);
        lead.setAttribute('aria-expanded', open ? 'true' : 'false');
        lead.querySelector('.csm-group-toggle').setAttribute('aria-expanded', open ? 'true' : 'false');
        fold.rows.forEach(function(row) { row.classList.toggle('csm-fold-closed', !open); });
    }
    function toggle() {
        var open = !file.open.has(id);
        if (open) file.open.add(id);
        else file.open.delete(id);
        setOpen(open);
    }
    fold.rows.forEach(function(row) {
        row.classList.add('csm-fold-member');
        _foldByRow.set(row, fold);
    });
    _folds.push(fold);
    setOpen(file.open.has(id));

    lead.addEventListener('click', function(e) {
        if (!e.target.closest('input')) toggle();
    });
    lead.addEventListener('keydown', function(e) {
        if (e.target !== lead || (e.key !== 'Enter' && e.key !== ' ')) return;
        e.preventDefault();
        toggle();
    });
    fold.box.addEventListener('change', function() {
        fold.rows.forEach(function(row) { row.querySelector('.row-checkbox').checked = fold.box.checked; });
        updateSelection();
    });
    return { row: lead, members: members };
}

// --- Build action buttons for a row ---
function buildActionButtons(row) {
    var cell = row.querySelector('.action-cell');
    if (!cell) return;
    var hasFix = row.getAttribute('data-hasFix') === 'true';
    var hasVerify = row.getAttribute('data-hasVerify') === 'true';
    var btnHtml = '';
    if (hasFix) {
        btnHtml += '<button class="btn btn-warning btn-sm me-1 fix-btn" title="Apply automated fix for this finding" aria-label="Fix finding"><i class="ti ti-tool"></i></button>';
    }
    if (hasVerify) {
        btnHtml += '<button class="btn btn-ghost-secondary btn-sm me-1 verify-btn" title="Re-check whether this finding is still present" aria-label="Re-check finding"><i class="ti ti-refresh"></i></button>';
    }
    btnHtml += '<button class="btn btn-ghost-secondary btn-sm me-1 dismiss-btn" title="Dismiss: stop alerts for this finding while it stays unchanged. A later scan can list it again; use Suppress to hide it for good." aria-label="Dismiss finding"><i class="ti ti-x"></i></button>';
    btnHtml += '<button class="btn btn-ghost-secondary btn-sm suppress-btn" title="Create a suppression rule to hide similar findings" aria-label="Suppress finding"><i class="ti ti-eye-off"></i></button>';
    cell.innerHTML = btnHtml;

    var fixBtn = cell.querySelector('.fix-btn');
    if (fixBtn) fixBtn.addEventListener('click', function() { fixOne(this); });
    var verifyBtn = cell.querySelector('.verify-btn');
    if (verifyBtn) verifyBtn.addEventListener('click', function() { verifyOne(this); });
    var dismissBtn = cell.querySelector('.dismiss-btn');
    if (dismissBtn) dismissBtn.addEventListener('click', function() {
        dismissOne(row.getAttribute('data-key') || (row.getAttribute('data-check') + ':' + row.getAttribute('data-message')),
            row.getAttribute('data-content-sha256') || '');
    });
    var suppressBtn = cell.querySelector('.suppress-btn');
    if (suppressBtn) suppressBtn.addEventListener('click', function() {
        suppressFinding(row.getAttribute('data-check'), row.getAttribute('data-message'), row.getAttribute('data-filepath'), row.getAttribute('data-program'), row.getAttribute('data-mail-target'));
    });
}

// --- URL param restore ---
function restoreURLParams(currentSearch) {
    var params = new URLSearchParams(window.location.search);
    var checkParam = params.get('check');
    var accountParam = params.get('account');
    var groupParam = params.get('group');
    var perPageParam = params.get('perPage');
    // Missing filters mean all findings, including when a saved view has
    // an empty query. Apply search synchronously before restoring the page.
    var check = document.getElementById('check-filter');
    check.value = checkParam || 'all';
    findingsTable.filterValues['check-filter'] = check.value;
    var account = document.getElementById('account-filter');
    account.value = accountParam || '';
    findingsTable.filterValues['account-filter'] = account.value;
    var search = document.getElementById('findings-search');
    search.value = currentSearch === null ? (params.get('search') || '') : currentSearch;
    findingsTable.searchText = search.value.toLowerCase();
    findingsTable.applyFilters();
    if (groupParam) {
        var groupEl = document.getElementById('group-by');
        if (groupEl) { groupEl.value = groupParam; groupEl.dispatchEvent(new Event('change')); }
    }
    if (perPageParam) {
        var ppEl = document.getElementById('per-page');
        if (ppEl) { ppEl.value = perPageParam; ppEl.dispatchEvent(new Event('change')); }
    }
}

// --- Sync active-tab filter state to URL ---
function syncFindingsURL() {
    // Only sync when active tab is shown (don't overwrite history tab params)
    var activeTab = document.querySelector('#tab-active.active');
    if (!activeTab) return;
    var checkVal = (document.getElementById('check-filter') || {}).value || '';
    var searchVal = (document.getElementById('findings-search') || {}).value || '';
    var accountVal = (document.getElementById('account-filter') || {}).value || '';
    var groupVal = (document.getElementById('group-by') || {}).value || '';
    var perPageVal = (document.getElementById('per-page') || {}).value || '';
    CSM.urlState.set({
        check: checkVal !== 'all' ? checkVal : '',
        search: searchVal,
        account: accountVal,
        group: groupVal !== 'none' ? groupVal : '',
        perPage: perPageVal !== '25' ? perPageVal : ''
    });
}

// (Collapsible scan section removed in phase 4: scan moved to modal.)

// --- Sticky header shadow on scroll ---
(function() {
    var cardHeader = document.querySelector('#findings-card > .card-header');
    if (!cardHeader) return;

    var sentinel = document.createElement('div');
    sentinel.className = 'csm-sticky-sentinel';
    sentinel.style.height = '1px';
    sentinel.style.marginBottom = '-1px';
    cardHeader.parentNode.insertBefore(sentinel, cardHeader);

    var observer = new IntersectionObserver(function(entries) {
        cardHeader.classList.toggle('csm-stuck', !entries[0].isIntersecting);
    }, { threshold: [1] });
    observer.observe(sentinel);
})();

// --- Tab URL sync: remove tab param when Active tab is shown ---
(function() {
    var activeTabLink = document.querySelector('[href="#tab-active"]');
    if (activeTabLink) {
        activeTabLink.addEventListener('shown.bs.tab', function() {
            var params = new URLSearchParams(window.location.search);
            params.delete('tab');
            params.delete('from'); params.delete('to');
            params.delete('severity'); params.delete('hsearch'); params.delete('hpage');
            var qs = params.toString();
            history.replaceState(null, '', '/findings' + (qs ? '?' + qs : ''));
        });
    }
})();

// --- Per-page selector ---
// The table applies and saves the page size (perPageSelectId).
var perPageEl = document.getElementById('per-page');
if (perPageEl) perPageEl.addEventListener('change', syncFindingsURL);

// --- Selection management ---
// The shared bulk helper counts only rows the operator can see: rows on
// other pages, filtered out, or in a collapsed group are never selected. A
// finding under a file row is seen, and selected, through that row.
var _findingsBulk = null;
function findingVisible(cb) {
    var fold = _foldByRow.get(cb.closest('.finding-row'));
    return (fold ? fold.lead : cb).offsetParent !== null;
}

function findingsBulk() {
    if (!_findingsBulk) {
        _findingsBulk = CSM.bulk({
            rowCheckboxSelector: '.finding-row .row-checkbox',
            selectAllSelector: '#select-all',
            valueAttr: 'aria-label',
            isVisible: findingVisible,
            onChange: paintSelection
        });
    }
    return _findingsBulk;
}

function getSelectedRows() {
    if (!_findingsBulk) return [];
    return _findingsBulk.selectedElements().map(function(cb) { return cb.closest('.finding-row'); });
}

function paintSelection(count) {
    var countEl = document.getElementById('selected-count');
    if (countEl) countEl.textContent = count;
    var bulkBar = document.getElementById('findings-bulk-bar');
    if (bulkBar) bulkBar.hidden = (count === 0);
    // Show Fix button only if any selected row is fixable.
    var hasFixable = getSelectedRows().some(function(r) { return r.getAttribute('data-hasFix') === 'true'; });
    var fixBtn = document.getElementById('bulk-fix-btn');
    if (fixBtn) fixBtn.classList.toggle('d-none', !hasFixable);
    _folds.forEach(function(fold) {
        var n = fold.rows.filter(function(row) { return row.querySelector('.row-checkbox').checked; }).length;
        fold.box.checked = n === fold.rows.length;
        fold.box.indeterminate = n > 0 && n < fold.rows.length;
    });
}

function updateSelection() {
    findingsBulk().refresh();
}

function clearAllSelections() {
    findingsBulk().clear();
}

// Warn before navigating away with active selections
window.addEventListener('beforeunload', function(e) {
    if (getSelectedRows().length > 0) {
        e.preventDefault();
        e.returnValue = '';
    }
});

// Reset select-all when check filter changes
var checkFilterEl = document.getElementById('check-filter');
if (checkFilterEl) checkFilterEl.addEventListener('change', function() {
    clearAllSelections();
    syncFindingsURL();
});

// Account filter - bind 'input' to trigger table filtering
var accountFilterEl = document.getElementById('account-filter');
function filterAccount() {
    if (findingsTable) {
        if (findingsTable.filterValues['account-filter'] === this.value) return;
        findingsTable.filterValues['account-filter'] = this.value;
        findingsTable.currentPage = 1;
        findingsTable.applyFilters();
        findingsTable._saveState();
    }
    clearAllSelections();
    syncFindingsURL();
}
accountFilterEl.addEventListener('input', filterAccount);
accountFilterEl.addEventListener('change', filterAccount);

// Re-fetch and re-render the findings list in place after an action. This
// keeps the operator's filters, search, grouping, page size, and scroll
// position instead of throwing them away with a full page reload mid-triage.
function refreshFindings() {
    loadFindings();
}

// --- Single actions ---
function fixOne(btn) {
    var row = btn.closest('tr');
    var desc = row.getAttribute('data-fixdesc');
    CSM.confirm('Apply fix?\n\n' + desc).then(function() {
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span>';
        CSM.post('/api/v1/fix', {
            key: row.getAttribute('data-key') || '',
            check: row.getAttribute('data-check'),
            message: row.getAttribute('data-message'),
            details: row.getAttribute('data-details') || '',
            file_path: row.getAttribute('data-filepath') || ''
        }, { timeoutMs: 0 }).then(function() {
            row.style.opacity = '0.3';
            btn.innerHTML = '<i class="ti ti-check"></i>';
            btn.className = 'btn btn-success btn-sm me-1';
            setTimeout(refreshFindings, 1000);
        }).catch(function(e) {
            // A fix that did not apply is an error status with the reason.
            CSM.toast('Fix failed: ' + CSM.errorText(e), 'error');
            btn.disabled = false;
            btn.innerHTML = '<i class="ti ti-tool"></i>';
        });
    }).catch(function(err) { if (!CSM.isCancel(err)) CSM.toast(CSM.errorText(err), 'error'); });
}

// Re-check whether a finding's condition still holds. Resolves on the server
// against the live filesystem; a resolved finding is dismissed there and
// removed here, while an unresolved or non-verifiable finding stays put with an
// explanatory toast.
function verifyOne(btn) {
    var row = btn.closest('tr');
    btn.disabled = true;
    var orig = btn.innerHTML;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span>';
    CSM.post('/api/v1/verify-finding', {
        key: row.getAttribute('data-key') || '',
        check: row.getAttribute('data-check'),
        message: row.getAttribute('data-message'),
        details: row.getAttribute('data-details') || '',
        file_path: row.getAttribute('data-filepath') || ''
    }).then(function(data) {
        if (data.resolved) {
            row.style.opacity = '0.3';
            CSM.toast('Resolved: ' + (data.detail || 'finding cleared'), 'success');
            setTimeout(refreshFindings, 1000);
        } else if (data.severity_change === 'demoted') {
            // Never cleared, only ranked lower. The applied outcome is
            // separate from the verifier verdict because a concurrent scan
            // can replace the stored snapshot before this mutation lands.
            CSM.toast('Demoted: ' + (data.detail || 'remediation unconfirmed'), 'warning');
            setTimeout(refreshFindings, 1000);
        } else if (data.severity_change === 'restored') {
            CSM.toast('Restored: ' + (data.detail || 'finding needs review'), 'warning');
            setTimeout(refreshFindings, 1000);
        } else if (data.demote) {
            CSM.toast('Severity unchanged: ' + (data.detail || 'reload and retry'), 'info');
            btn.disabled = false;
            btn.innerHTML = orig;
            setTimeout(refreshFindings, 1000);
        } else if (data.checked) {
            CSM.toast('Still present: ' + (data.detail || ''), 'warning');
            btn.disabled = false;
            btn.innerHTML = orig;
            // A re-check can also restore a severity an earlier demotion
            // lowered, so refresh rather than leaving a stale row.
            setTimeout(refreshFindings, 1000);
        } else {
            CSM.toast('Cannot auto-verify: ' + (data.detail || ''), 'info');
            btn.disabled = false;
            btn.innerHTML = orig;
            // An inconclusive re-check still reverses an earlier demotion, so
            // the severity can rise here too.
            setTimeout(refreshFindings, 1000);
        }
    }).catch(function(e) { CSM.toast(CSM.errorText(e), 'error'); btn.disabled = false; btn.innerHTML = orig; });
}

// Dismissal marks the finding as known: it stops alerting while its details
// stay the same, but a later scan that still reports it lists it again. The
// only way back is the short undo window, so the wording says so.
var DISMISS_EXPLAINED = 'Dismissed findings stop alerting while they stay unchanged; a malware finding alerts again if its file changes. A later scan that still finds them lists them again; use Suppress to hide them for good. You can undo for 30 seconds.';

function offerDismissUndo(data, label) {
    if (data && data.undo_token && CSM.undo) CSM.undo.offer({ token: data.undo_token, label: label });
}

function handleDismissError(err) {
    if (err && err.status === 409) {
        CSM.toast(CSM.errorText(err), 'warning');
        refreshFindings();
        return;
    }
    CSM.toast('Dismiss failed: ' + CSM.errorText(err), 'error');
}

// sha is the content hash the row showed; the server refuses the dismissal
// with 409 when the finding changed since the page loaded.
function dismissOne(key, sha) {
    var body = {key: key};
    if (typeof sha === 'string') {
        body.contents = {};
        body.contents[key] = sha;
    }
    CSM.confirm('Dismiss this finding?\n\n' + DISMISS_EXPLAINED).then(function() {
        CSM.post('/api/v1/dismiss', body).then(function(data) {
            offerDismissUndo(data, 'Dismissed 1 finding');
            refreshFindings();
        }).catch(handleDismissError);
    }).catch(function(err) { if (!CSM.isCancel(err)) CSM.toast(CSM.errorText(err), 'error'); });
}

// --- Suppress dialog ---
// A suppression without a path pattern hides every finding of the check and
// stops its remediation, so that scope is a separate, explicit choice in one
// dialog that says what the rule will cover before it is saved.
// suppressDefaultPattern pre-fills the finding's own file. The pattern is a
// glob, so characters the server's matcher treats as syntax are escaped to
// match that file literally. A finding about a process has a program, "" when
// it is unknown: its rules match nothing else, least of all the message, which
// quotes text the account wrote.
function suppressDefaultPattern(message, filePath, program, mailTarget) {
    var isProcess = typeof program === 'string';
    // A mail finding without a file is about a mailbox or a domain.
    var path = isProcess ? program : (filePath || mailTarget);
    // Text inputs drop line breaks. The dialog and the API also trim
    // whitespace, including U+0085 on the server.
    if (isProcess && (/[\r\n]/.test(path) || /[\s\u0085]$/.test(path))) return '';
    if (!path && !isProcess) {
        // e.g. "YARA rule match: /home/user/file.php"
        var m = (message || '').match(/:\s*(\/\S+)/);
        path = m ? m[1] : '';
    }
    return path.replace(/[\\*?[\]]/g, '\\$&');
}

function suppressDialogScope() {
    return document.getElementById('suppress-finding-scope-all').checked ? 'all' : 'path';
}

function updateSuppressDialog() {
    var check = document.getElementById('suppress-finding-check').textContent;
    var pattern = document.getElementById('suppress-finding-pattern').value;
    var scope = suppressDialogScope();
    document.getElementById('suppress-finding-summary').textContent = CSM.suppressionSummary(check, scope, pattern);
    document.getElementById('suppress-finding-submit').disabled = !!CSM.suppressionRequest(check, scope, pattern, '').error;
}

var _suppressDialogBound = false;
var _suppressInFlight = false;
function bindSuppressDialog() {
    if (_suppressDialogBound) return;
    _suppressDialogBound = true;
    var pattern = document.getElementById('suppress-finding-pattern');
    pattern.addEventListener('input', function() {
        document.getElementById('suppress-finding-scope-path').checked = true;
        document.getElementById('suppress-finding-scope-all').checked = false;
        updateSuppressDialog();
    });
    document.getElementById('suppress-finding-scope-path').addEventListener('change', updateSuppressDialog);
    document.getElementById('suppress-finding-scope-all').addEventListener('change', updateSuppressDialog);
    document.getElementById('suppress-finding-form').addEventListener('submit', function(e) {
        e.preventDefault();
        if (_suppressInFlight) return;
        var check = document.getElementById('suppress-finding-check').textContent;
        var body = CSM.suppressionRequest(check, suppressDialogScope(),
            document.getElementById('suppress-finding-pattern').value,
            document.getElementById('suppress-finding-reason').value,
            'Suppressed from findings page');
        if (body.error) {
            CSM.toast(body.error, 'error');
            return;
        }
        _suppressInFlight = true;
        CSM.post('/api/v1/suppressions', body).then(function(resp) {
            bootstrap.Modal.getOrCreateInstance(document.getElementById('suppress-finding-modal')).hide();
            CSM.suppressionSaved(resp);
            refreshFindings();
        }).catch(function(err) {
            CSM.toast('Suppression not saved: ' + (err && err.message ? err.message : 'request failed'), 'error');
        }).then(function() {
            _suppressInFlight = false;
        });
    });
}

var PROGRAM_RULE = 'A rule for an interpreter such as php or bash covers every process of it, whatever script it runs.';

function suppressFinding(check, message, filePath, program, mailTarget) {
    bindSuppressDialog();
    document.getElementById('suppress-finding-check').textContent = check;
    var pattern = suppressDefaultPattern(message, filePath, program, mailTarget);
    document.getElementById('suppress-finding-pattern').value = pattern;
    var note = '';
    if (program && !pattern) note = 'This form cannot preserve the exact program name. ' + PROGRAM_RULE;
    else if (program) note = 'The path is the program that runs. ' + PROGRAM_RULE;
    else if (program === '') note = 'The program of this process is not known, so no path rule can hide this finding.';
    document.getElementById('suppress-finding-program').textContent = note;
    document.getElementById('suppress-finding-reason').value = '';
    document.getElementById('suppress-finding-scope-path').checked = true;
    document.getElementById('suppress-finding-scope-all').checked = false;
    updateSuppressDialog();
    bootstrap.Modal.getOrCreateInstance(document.getElementById('suppress-finding-modal')).show();
}

// --- Bulk actions ---
function bulkFixPayload(items) {
    var payload = items.map(function(i) {
        return { key: i.key, check: i.check, message: i.message, details: i.details, file_path: i.file_path };
    });
    // The endpoint bounds bytes, not item count; finding details may be large
    // and non-ASCII text takes more than one byte per character.
    if (new Blob([JSON.stringify(payload)]).size > CSM.FIX_BULK_BODY_MAX) {
        CSM.toast('Selection is too large for one request. Select fewer findings and repeat.', 'error');
        return null;
    }
    return payload;
}

// bulkFixFailures lists why the first few items of a bulk fix did not apply.
function bulkFixFailures(results) {
    var failed = (results || []).filter(function(r) { return !r.ok; });
    if (failed.length === 0) return '';
    var lines = failed.slice(0, 3).map(function(r) { return r.check + ': ' + (r.error || 'not applied'); });
    if (failed.length > 3) lines.push('and ' + (failed.length - 3) + ' more');
    return '\n' + lines.join('\n');
}

function selectedItems() {
    return getSelectedRows().map(function(row) {
        return {
            key: row.getAttribute('data-key') || '',
            check: row.getAttribute('data-check'),
            message: row.getAttribute('data-message'),
            details: row.getAttribute('data-details') || '',
            file_path: row.getAttribute('data-filepath') || '',
            program: row.getAttribute('data-program'),
            mail_target: row.getAttribute('data-mail-target') || '',
            mail_domain: row.getAttribute('data-mail-domain') || '',
            content_sha256: row.getAttribute('data-content-sha256') || '',
            fixable: row.getAttribute('data-hasFix') === 'true'
        };
    });
}

// A pending search, refresh or page change can hide a selection while a
// confirmation is open. Do not send a different set or act on stale rows.
function selectionMatches(items) {
    var current = selectedItems();
    return items.length === current.length && items.every(function(item, index) {
        return Object.keys(item).every(function(key) { return item[key] === current[index][key]; });
    });
}

// A refreshed row with new content loses its checkmark. If it is still
// visible, submit the original hash so the server can refuse that dismissal
// and process the unchanged findings in the same request.
function dismissalStillVisible(items) {
    if (selectionMatches(items)) return true;
    if (!findingsTable) return false;
    var visible = new Map();
    findingsTable.allRows.forEach(function(entry) {
        var cb = entry.row.querySelector('.row-checkbox');
        if (findingVisible(cb)) visible.set(entry.row.dataset.key, cb);
    });
    return items.every(function(item) {
        var cb = visible.get(item.key);
        if (!cb) return false;
        var data = cb.closest('tr').dataset;
        return data.filepath === item.file_path && (cb.checked || data.contentSha256 !== item.content_sha256);
    });
}

function bulkAction(action) {
    var items = selectedItems();
    if (!items.length) return;

    if (action === 'fix') {
        var fixable = items.filter(function(i) { return i.fixable; });
        if (fixable.length === 0) { CSM.toast('None of the selected findings have automated fixes.', 'warning'); return; }
        var fixItems = bulkFixPayload(fixable);
        if (!fixItems) return;
        CSM.confirm('Fix ' + fixable.length + ' finding(s)?\n\nThis will apply automated fixes (chmod, quarantine, etc.) to the selected items.').then(function() {
            if (!selectionMatches(items)) return CSM.toast('Selection changed. Review the findings and try again.', 'warning');
            CSM.post('/api/v1/fix-bulk', fixItems, { timeoutMs: 0 }).then(function(data) {
                var why = bulkFixFailures(data.results);
                CSM.toast('Fixed ' + data.succeeded + ' of ' + data.total + (data.failed > 0 ? ' (' + data.failed + ' failed)' : '') + why,
                    why ? 'warning' : 'success');
                refreshFindings();
            }).catch(function(e) { CSM.toast(CSM.errorText(e) + bulkFixFailures(e && e.body && e.body.results), 'error'); });
        }).catch(function(err) { if (!CSM.isCancel(err)) CSM.toast(CSM.errorText(err), 'error'); });

    } else if (action === 'dismiss') {
        // One request is one undo entry, so a selection over the server
        // limit is narrowed instead of being split into several.
        if (items.length > CSM.DISMISS_BULK_MAX) {
            CSM.toast('Too many findings selected (' + items.length + '); the bulk dismiss limit is ' + CSM.DISMISS_BULK_MAX + '. Narrow the selection and repeat.', 'error');
            return;
        }
        var keys = [], contents = {}, labels = {};
        items.forEach(function(i) {
            var key = i.key || (i.check + ':' + i.message);
            keys.push(key);
            contents[key] = i.content_sha256;
            labels[key] = i.file_path || i.message || key;
        });
        CSM.confirm('Dismiss ' + items.length + ' finding(s)?\n\n' + DISMISS_EXPLAINED).then(function() {
            if (!dismissalStillVisible(items)) return CSM.toast('Selection changed. Review the findings and try again.', 'warning');
            return CSM.post('/api/v1/dismiss', { keys: keys, contents: contents }).then(function(data) {
                var refused = (data && data.refused) || [];
                if (refused.length > 0) {
                    var names = refused.slice(0, 5).map(function(k) { return labels[k] || k; }).join(', ');
                    if (refused.length > 5) names += ' and ' + (refused.length - 5) + ' more';
                    CSM.toast(refused.length + ' finding(s) changed since the page loaded and were not dismissed: ' + names + '. Review them again.', 'warning');
                }
                offerDismissUndo(data, 'Dismissed ' + data.count + ' finding(s)');
                refreshFindings();
            }).catch(handleDismissError);
        }).catch(function(err) { if (!CSM.isCancel(err)) CSM.toast(CSM.errorText(err), 'error'); });

    } else if (action === 'suppress') {
        bulkSuppress(items);
    }
}

// The server folds only ASCII letters in mail names. Bulk rules are literal,
// so compare the names before escaping glob characters.
function mailRuleID(check, name) {
    return check + '\u0000' + name.replace(/[A-Z]/g, function(c) { return c.toLowerCase(); });
}

// A check-wide rule stays a deliberate choice on one finding.
var _bulkSuppressInFlight = false;
function bulkSuppress(items) {
    if (_bulkSuppressInFlight) return;
    var paths = new Set(), mail = new Set(), rules = [], skipped = 0, programs = false;
    for (var i = 0; i < items.length; i++) {
        var item = items[i];
        var pattern = suppressDefaultPattern(item.message, item.file_path, item.program, item.mail_target);
        if (!pattern) { skipped++; continue; }
        if (item.program) programs = true;
        var mailRule = item.mail_target && !item.file_path && !item.program;
        var seen = mailRule ? mail : paths;
        var id = mailRule ? mailRuleID(item.check, item.mail_target) : item.check + '\u0000' + pattern;
        if (seen.has(id)) continue;
        seen.add(id);
        var rule = CSM.suppressionRequest(item.check, 'path', pattern, '', 'Suppressed from findings page');
        if (rule.path_pattern !== pattern) {
            CSM.toast('Cannot suppress a file with leading or trailing whitespace in its path.', 'warning');
            return;
        }
        rules.push(rule);
    }
    if (rules.length === 0) {
        CSM.toast('None of the selected findings names a file, a known program, a mailbox or a domain. Suppress them one at a time to choose a scope.', 'warning');
        return;
    }
    if (rules.length > CSM.SUPPRESS_BULK_MAX) {
        CSM.toast('Too many suppression rules (' + rules.length + '); the bulk suppress limit is ' + CSM.SUPPRESS_BULK_MAX + '. Narrow the selection and repeat.', 'error');
        return;
    }
    // A check and path rule applies to every match, including siblings
    // omitted by a filter or left unchecked inside an open file.
    var selected = new Set(items.map(function(i) { return i.key; }));
    function coversOthers() {
        return findingsTable && findingsTable.allRows.some(function(entry) {
            var data = entry.row.dataset;
            if (selected.has(data.key)) return false;
            // A domain covers every mailbox in it, including findings that
            // also have a file and would default to a path rule themselves.
            if (mail.size && (mail.has(mailRuleID(data.check, data.mailTarget)) ||
                mail.has(mailRuleID(data.check, data.mailDomain)))) return true;
            return paths.has(data.check + '\u0000' + suppressDefaultPattern(data.message, data.filepath, data.program, data.mailTarget));
        });
    }
    if (coversOthers()) {
        CSM.toast('A rule would suppress unselected findings. Select all findings it covers first.', 'warning');
        return;
    }
    var question = 'Create ' + rules.length + ' suppression rule(s)?\n\nMatching findings are hidden, and their alerts and remediation stop. IP blocking is not affected.';
    if (mail.size) question += '\n\nMail rules also stop the mail response for matching findings. A domain covers every mailbox in that domain.';
    if (programs) question += '\n\n' + PROGRAM_RULE;
    if (skipped) question += '\n\n' + skipped + ' selected finding(s) without a file, known program, mailbox or domain are skipped.';
    _bulkSuppressInFlight = true;
    CSM.confirm(question).then(function() {
        var saved = 0, warnings = [];
        function next() {
            if (saved >= rules.length) return Promise.resolve();
            if (!selectionMatches(items) || coversOthers()) {
                return Promise.reject(new Error('The findings or selection changed. Review the selection and try again.'));
            }
            return CSM.post('/api/v1/suppressions', rules[saved]).then(function(resp) {
                saved++;
                if (resp && resp.warning && warnings.indexOf(resp.warning) < 0) warnings.push(resp.warning);
                return next();
            });
        }
        return next().then(function() {
            CSM.toast('Created ' + saved + ' suppression rule(s)', 'success');
            if (warnings.length) CSM.toast(warnings.join('\n'), 'warning');
        }, function(err) {
            CSM.toast('Saved ' + saved + ' of ' + rules.length + ' suppression rule(s); the rest were not sent: ' + (err && err.message ? err.message : 'request failed'), 'error');
        }).then(function() {
            _bulkSuppressInFlight = false;
            if (selectionMatches(items)) clearAllSelections();
            refreshFindings();
        });
    }, function() { _bulkSuppressInFlight = false; });
}

// --- Scan account ---
document.getElementById('scan-form').addEventListener('submit', function(e) {
    e.preventDefault();
    var account = document.getElementById('scan-account').value.trim();
    if (!account) return;
    var btn = document.getElementById('scan-btn');
    var status = document.getElementById('scan-status');
    btn.disabled = true; btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span> Scanning...';
    status.textContent = '';
    status.className = 'mt-3 small text-muted';
    // Elapsed timer
    var scanStart = Date.now();
    var timerInterval = setInterval(function() {
        var secs = Math.floor((Date.now() - scanStart) / 1000);
        status.textContent = 'Scanning ' + account + '... ' + secs + 's';
        status.className = 'mt-3 small text-muted';
    }, 1000);
    // A scan runs for minutes; the server bounds it, not the 30s default.
    CSM.post('/api/v1/scan-account', {account: account}, { timeoutMs: 0 }).then(function(data) {
        clearInterval(timerInterval);
        btn.disabled = false; btn.innerHTML = '<i class="ti ti-radar-2"></i>&nbsp;Scan';
        if (data.error) { status.textContent = data.error; status.className = 'mt-3 small text-danger'; return; }
        // Only a host without a panel sends listed: how many of these findings
        // the Findings list shows. Some checks skip the sites found there.
        if (data.listed !== undefined && (data.count !== data.listed || !data.count || data.site_gap || data.incomplete)) {
            var duration = ' (' + CSM.formatDuration(data.elapsed_seconds) + ').';
            var text = 'The scan of ' + account;
            if (data.incomplete) {
                text += ' was incomplete' + duration + ' ' + data.incomplete;
                if (!/[.!?]$/.test(text)) text += '.';
            } else {
                text += ' found ' + (data.count ? data.count + (data.count === 1 ? ' problem' : ' problems') : 'nothing') + duration;
            }
            if (data.count) text += ' The Findings list shows ' + data.listed + ' of ' + data.count + '.';
            if (data.count !== data.listed) {
                text += account.startsWith('--') ? ' For a new full report, use the scan jobs API.' :
                    ' For a new full report, run csm scan ' + account + ' --full --wait.';
            }
            status.textContent = data.site_gap ? text + ' ' + data.site_gap : text;
            status.className = data.incomplete ? 'mt-3 small text-warning' : 'mt-3 small';
            return;
        }
        if (!data.count) { status.textContent = account + ' is clean (' + CSM.formatDuration(data.elapsed_seconds) + ')'; status.className = 'mt-3 small text-success'; return; }
        // Redirect to filtered view for the scanned account
        window.location.href = '/findings?account=' + encodeURIComponent(account);
    }).catch(function(e) { clearInterval(timerInterval); btn.disabled=false; btn.innerHTML='<i class="ti ti-radar-2"></i>&nbsp;Scan'; status.textContent=CSM.errorText(e); status.className='mt-3 small text-danger'; });
});

// Load account list for scan autocomplete dropdown
CSM.get('/api/v1/accounts', { silent: true }).then(function(data) {
    var dl = document.getElementById('account-list');
    data.items.forEach(function(a) {
        var opt = document.createElement('option');
        opt.value = a;
        dl.appendChild(opt);
    });
}).catch(function(err){ console.error('loadAccounts:', err); });

// Bind select-all checkbox

// Bind bulk action buttons
var _bulkFixBtn = document.getElementById('bulk-fix-btn');
if (_bulkFixBtn) _bulkFixBtn.addEventListener('click', function() { bulkAction('fix'); });
var _bulkDismissBtn = document.getElementById('bulk-dismiss-btn');
if (_bulkDismissBtn) _bulkDismissBtn.addEventListener('click', function() { bulkAction('dismiss'); });
var _bulkSuppressBtn = document.getElementById('bulk-suppress-btn');
if (_bulkSuppressBtn) _bulkSuppressBtn.addEventListener('click', function() { bulkAction('suppress'); });
var _bulkCancelBtn = document.getElementById('bulk-cancel-btn');
if (_bulkCancelBtn) _bulkCancelBtn.addEventListener('click', clearAllSelections);

// Sync search input to URL (debounced to avoid excessive URL updates while typing)
var _findingsSearchEl = document.getElementById('findings-search');
if (_findingsSearchEl) _findingsSearchEl.addEventListener('input', CSM.debounce(function() {
    syncFindingsURL();
}, 300));

// --- Findings grouping ---
(function() {
    var groupByEl = document.getElementById('group-by');
    if (!groupByEl) return;
    var groupModeButtons = document.querySelectorAll('[data-group-mode]');

    function syncGroupModeButtons() {
        var mode = groupByEl.value || 'none';
        groupModeButtons.forEach(function(btn) {
            var active = btn.getAttribute('data-group-mode') === mode;
            btn.classList.toggle('active', active);
            btn.setAttribute('aria-pressed', active ? 'true' : 'false');
        });
    }

    groupModeButtons.forEach(function(btn) {
        btn.addEventListener('click', function() {
            groupByEl.value = this.getAttribute('data-group-mode') || 'none';
            groupByEl.dispatchEvent(new Event('change'));
        });
    });
    syncGroupModeButtons();

    function extractAccount(row) {
        // Prefer data-account attribute (set from API response)
        var acct = row.getAttribute('data-account');
        if (acct) return acct;
        var msg = row.getAttribute('data-message') || '';
        var match = msg.match(/\/home\/([^\/\s]+)\//);
        return match ? match[1] : '(unknown)';
    }

    function getGroupKey(row, mode) {
        if (mode === 'account') {
            // A file stays in one group, under the row that stands for it.
            var fold = _foldByRow.get(row);
            return extractAccount(fold ? fold.lead : row);
        }
        if (mode === 'check') return row.getAttribute('data-check') || '(unknown)';
        return null;
    }

    function removeGroupHeaders() {
        var headers = document.querySelectorAll('.csm-group-header');
        for (var i = 0; i < headers.length; i++) {
            headers[i].remove();
        }
    }

    // Collapsed groups are remembered by key so a render caused by a search,
    // sort or refresh keeps them collapsed.
    var _collapsedGroups = {};

    function layoutGroups(table) {
        var mode = groupByEl.value;
        removeGroupHeaders();
        document.querySelectorAll('.finding-row').forEach(function(r) {
            r.removeAttribute('data-csm-group');
            r.classList.remove('csm-group-hidden');
        });

        if (mode === 'none') return;
        // Keep the selected size in the toolbar while this view shows all rows.
        if (table && table.perPage !== 0) {
            table.perPage = 0;
            table.render();
            return;
        }

        var tbody = document.getElementById('findings-tbody');
        if (!tbody) return;

        var visibleRows = Array.from(tbody.querySelectorAll('.finding-row, .csm-fold-row')).filter(function(r) {
            return r.style.display !== 'none';
        });

        var groups = Object.create(null);
        var groupOrder = [];
        visibleRows.forEach(function(row) {
            var key = getGroupKey(row, mode);
            if (!groups[key]) {
                groups[key] = [];
                groupOrder.push(key);
            }
            groups[key].push(row);
            row.setAttribute('data-csm-group', key);
        });
        groupOrder.sort(CSM.compareText);

        var colCount = 7;
        var theadRow = document.querySelector('#findings-table thead tr');
        if (theadRow) colCount = theadRow.children.length;

        groupOrder.forEach(function(key) {
            var count = groups[key].filter(function(row) { return row.classList.contains('finding-row'); }).length;
            var collapsed = !!_collapsedGroups[mode + '\u0000' + key];
            var headerRow = document.createElement('tr');
            headerRow.className = 'csm-group-header' + (collapsed ? ' collapsed' : '');
            headerRow.setAttribute('data-csm-group-key', key);
            headerRow.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
            var td = document.createElement('td');
            td.colSpan = colCount;
            td.innerHTML = '<button type="button" class="csm-group-toggle" aria-expanded="' + (collapsed ? 'false' : 'true') + '">' +
                '<span class="csm-group-arrow" aria-hidden="true">&#9660;</span>' + CSM.esc(key) + '</button>' +
                ' <span class="text-muted small">(' + count + ' finding' + (count !== 1 ? 's' : '') + ')</span>';
            var accountURL = mode === 'account' ? CSM.accountURL(key) : '';
            if (accountURL) {
                td.innerHTML += ' <a class="ms-2 small" href="' + CSM.attr(accountURL) + '">Account page</a>';
            }
            headerRow.appendChild(td);

            tbody.appendChild(headerRow);
            groups[key].forEach(function(row) {
                if (collapsed) row.style.display = 'none';
                tbody.appendChild(row);
            });

            headerRow.addEventListener('click', function(e) {
                if (e.target.closest('a')) return;
                var isCollapsed = headerRow.classList.toggle('collapsed');
                headerRow.setAttribute('aria-expanded', isCollapsed ? 'false' : 'true');
                var toggleBtn = headerRow.querySelector('.csm-group-toggle');
                if (toggleBtn) toggleBtn.setAttribute('aria-expanded', isCollapsed ? 'false' : 'true');
                if (isCollapsed) _collapsedGroups[mode + '\u0000' + key] = true;
                else delete _collapsedGroups[mode + '\u0000' + key];
                groups[key].forEach(function(row) {
                    row.style.display = isCollapsed ? 'none' : '';
                });
                updateSelection();
            });
        });
    }

    _layoutFindingGroups = layoutGroups;

    // Filters, search, sorting and paging all go through the table, whose
    // render calls layoutGroups; a mode change just asks for a render.
    groupByEl.addEventListener('change', function() {
        syncGroupModeButtons();
        if (findingsTable) {
            findingsTable.perPage = Number(perPageEl.value);
            findingsTable.currentPage = 1;
            findingsTable.applyFilters();
            findingsTable._saveState();
        }
        syncFindingsURL();
    });
})();

// blockFindingIP blocks a finding's attacker address permanently, as Block on
// an incident does: an operator reaching for it has already decided.
function blockFindingIP(check, ip, btn) {
    if (!ip || btn.disabled) return;
    btn.disabled = true;
    CSM.confirm('Block ' + ip + ' permanently?\n\nThe firewall block does not expire; remove it on the Firewall page.', { danger: true, okLabel: 'Block' }).then(function() {
        return CSM.post('/api/v1/block-ip', {
            ip: ip,
            reason: 'Blocked from finding ' + check,
            duration: '0' // the API reads 0 as permanent
        }).then(function(r) {
            if (r && r.warning) CSM.toast(r.warning, 'warning');
            else CSM.toast('Blocked ' + ip, 'success');
        }).catch(function(err) {
            btn.disabled = false;
            CSM.toast('Block failed: ' + (err && err.message ? err.message : 'request failed'), 'error');
        });
    }, function() {
        btn.disabled = false;
    });
}

// --- Open finding detail in shared CSM.detailPanel (replaces inline row expansion) ---
var _findingDetailSeq = 0;
function toggleFindingDetail(row) {
    var seq = ++_findingDetailSeq;
    var check = row.dataset.check;
    var message = row.dataset.message;
    var hasFix = row.getAttribute('data-hasFix') === 'true';
    var key = row.getAttribute('data-key') || (check + ':' + message);
    // The open finding is part of the URL, so the view can be shared or reloaded.
    CSM.urlState.set({ key: key });
    function onClose() {
        if (seq !== _findingDetailSeq) return;
        _findingDetailSeq++;
        CSM.urlState.set({ key: '' });
    }
    var filepath = row.getAttribute('data-filepath') || '';
    var context = row.getAttribute('data-context') || '';
    var account = row.getAttribute('data-account') || '';
    var blockIP = row.getAttribute('data-block-ip') || '';

    CSM.detailPanel.open({
        title: check,
        bodyHTML: '<div class="text-center text-muted py-4"><span class="spinner-border spinner-border-sm"></span> Loading...</div>',
        onClose: onClose
    });

    CSM.get('/api/v1/finding-detail?check=' + encodeURIComponent(check) + '&message=' + encodeURIComponent(message) +
        '&key=' + encodeURIComponent(key), { refresh: false })
        .then(function(data) {
            if (seq !== _findingDetailSeq) return;
            var html = '<div class="csm-fs-sm">';
            if (account) {
                var accountURL = CSM.accountURL(account);
                var accountHTML = '<code>' + CSM.esc(account) + '</code>';
                if (accountURL) accountHTML = '<a href="' + CSM.attr(accountURL) + '" title="Open the account page">' + accountHTML + '</a>';
                html += '<div class="mb-2"><strong>Account:</strong> ' + accountHTML + '</div>';
            }
            html += '<div class="mb-2"><strong>Check:</strong> <code>' + CSM.esc(check) + '</code></div>';
            html += '<div class="mb-2"><strong>Message:</strong><br>' + CSM.esc(message) + '</div>';
            if (filepath) html += '<div class="mb-2"><strong>File:</strong> <code class="csm-break-all">' + CSM.esc(filepath) + '</code></div>';
            if (context) html += '<div class="mb-2"><strong>Context:</strong><div class="csm-detail csm-break-all">' + CSM.esc(context) + '</div></div>';
            if (data.first_seen) html += '<div class="mb-2"><strong>First seen:</strong> ' + CSM.esc(CSM.fmtDate(data.first_seen)) + '</div>';
            if (data.last_seen) html += '<div class="mb-2"><strong>Last seen:</strong> ' + CSM.esc(CSM.fmtDate(data.last_seen)) + '</div>';
            // The audit log and history are searched by check, not by this
            // finding, so the labels name the check.
            var actions = data.actions || [];
            if (actions.length > 0) {
                html += '<div class="mb-2"><strong>Recent actions on ' + CSM.esc(check) + ' findings (' + actions.length + '):</strong><ul class="mb-0 mt-1">';
                for (var i = 0; i < Math.min(actions.length, 10); i++) {
                    var a = actions[i];
                    html += '<li>' + CSM.esc(a.action) + ' -- ' + CSM.esc(a.target || '') +
                        ' <span class="text-muted">(' + CSM.esc(CSM.fmtDate(a.timestamp || '')) + ')</span></li>';
                }
                if (actions.length > 10) html += '<li class="text-muted">...and ' + (actions.length - 10) + ' more</li>';
                html += '</ul></div>';
            } else {
                html += '<div class="mb-2 text-muted">No recorded actions for ' + CSM.esc(check) + ' findings.</div>';
            }
            var related = data.related || [];
            if (related.length > 0) {
                html += '<div><strong>Recent ' + CSM.esc(check) + ' findings in history:</strong> ' + related.length + (data.related_truncated ? ' or more' : '') + '</div>';
            }
            html += '</div>';

            var footer = '';
            if (blockIP) footer += '<button type="button" class="btn btn-danger btn-sm" data-csm-finding-block title="Block this address in the firewall"><i class="ti ti-ban"></i>&nbsp;Block ' + CSM.esc(blockIP) + '</button>';
            if (hasFix) footer += '<button type="button" class="btn btn-warning btn-sm" data-csm-finding-fix>Fix</button>';
            footer += '<button type="button" class="btn btn-ghost-secondary btn-sm" data-csm-finding-dismiss>Dismiss</button>';
            footer += '<button type="button" class="btn btn-ghost-secondary btn-sm" data-csm-finding-suppress>Suppress</button>';

            CSM.detailPanel.open({ title: check, bodyHTML: html, footerHTML: footer, onClose: onClose });

            var panel = CSM.detailPanel.element();
            if (!panel) return;
            var blockBtn = panel.querySelector('[data-csm-finding-block]');
            if (blockBtn) blockBtn.addEventListener('click', function() {
                blockFindingIP(check, blockIP, blockBtn);
            });
            var fixBtn = panel.querySelector('[data-csm-finding-fix]');
            if (fixBtn) fixBtn.addEventListener('click', function() {
                var rowFix = row.querySelector('.fix-btn');
                if (rowFix) rowFix.click();
                CSM.detailPanel.close();
            });
            var dismissBtn = panel.querySelector('[data-csm-finding-dismiss]');
            if (dismissBtn) dismissBtn.addEventListener('click', function() {
                dismissOne(key, row.getAttribute('data-content-sha256') || '');
                CSM.detailPanel.close();
            });
            var suppressBtn = panel.querySelector('[data-csm-finding-suppress]');
            if (suppressBtn) suppressBtn.addEventListener('click', function() {
                // The panel traps focus; close it so the dialog owns the keyboard.
                CSM.detailPanel.close();
                suppressFinding(check, message, filepath, row.getAttribute('data-program'), row.getAttribute('data-mail-target'));
            });
        })
        .catch(function(err) {
            if (seq !== _findingDetailSeq) return;
            console.error('findingDetail:', err);
            CSM.detailPanel.open({
                title: check,
                bodyHTML: CSM.emptyStateBlock({
                    icon: 'alert-circle',
                    title: 'Failed to load details',
                    reason: 'Try again from the row buttons.'
                }),
                onClose: onClose
            });
        });
}

// --- Export findings (CSV / JSON) via CSM.exportTable ---
var _findingsExportCols = [
    {key:'severity', label:'Severity'},
    {key:'check', label:'Check'},
    {key:'account', label:'Account'},
    {key:'message', label:'Message'},
    {key:'first_seen', label:'First Seen'},
    {key:'last_seen', label:'Last Seen'}
];

// The export follows the table: the rows the current filters and page show.
function getExportData() {
    var rows = Array.from(document.querySelectorAll('.finding-row')).filter(function(r) {
        return r.style.display !== 'none';
    });
    return rows.map(function(r) {
        return {
            severity: r.querySelector('.badge') ? r.querySelector('.badge').textContent.trim() : '',
            check: r.getAttribute('data-check') || '',
            account: r.getAttribute('data-account') || '',
            message: r.getAttribute('data-message') || '',
            first_seen: r.cells[4] ? r.cells[4].textContent.trim() : '',
            last_seen: r.cells[5] ? r.cells[5].textContent.trim() : ''
        };
    });
}

var csvBtn = document.getElementById('export-csv');
if (csvBtn) csvBtn.addEventListener('click', function(e) { e.preventDefault(); CSM.exportTable(getExportData(), _findingsExportCols, 'csv', 'csm-findings'); });
var jsonBtn = document.getElementById('export-json');
if (jsonBtn) jsonBtn.addEventListener('click', function(e) { e.preventDefault(); CSM.exportTable(getExportData(), _findingsExportCols, 'json', 'csm-findings'); });

// --- Auto-refresh: offer the new list when it changes ---
// Live updates check at once when a finding arrives; the poll runs every 15
// seconds without them and every minute as a safety net with them.
var _findingsPoller = null;
var _findingsVersion = null;

function showNewFindings(data) {
    if (!data || !data.version || !_findingsVersion || data.version === _findingsVersion) return;
    var banner = document.getElementById('refresh-banner');
    if (banner) banner.classList.remove('d-none');
}

function initAutoRefresh(version) {
    _findingsVersion = version;
    // Stop any previous poller
    if (_findingsPoller) { _findingsPoller.stop(); _findingsPoller = null; }

    // Poll the enriched endpoint that renders the table, for the version of
    // its list only: the server derives it from the same deduped rows, so it
    // moves exactly when the table would change, without sending the list.
    // The raw /api/v1/findings has no IP dedup and fired the banner on every
    // poll whenever any ip_reputation finding existed.
    _findingsPoller = CSM.poll('/api/v1/findings/enriched?fields=version', 15000, function(err, data) {
        if (err) { console.error('findings auto-refresh:', err); return; }
        showNewFindings(data);
    }, { whileLive: 60000 });
}

if (CSM.live) CSM.live.onFinding(function() {
    CSM.get('/api/v1/findings/enriched?fields=version', { silent: true })
        .then(showNewFindings)
        .catch(function(err) { console.error('findings live check:', err); });
});

window.addEventListener('beforeunload', function() {
    if (_findingsPoller) { _findingsPoller.stop(); _findingsPoller = null; }
});

// Bind refresh button (replaces inline onclick for CSP compliance)
var refreshBtn = document.getElementById('refresh-page-btn');
if (refreshBtn) refreshBtn.addEventListener('click', function(e) {
    e.preventDefault();
    loadFindings({ refresh: true });
});

if (CSM.refresh) CSM.refresh.onRefresh(function() {
    if (document.getElementById('tab-active').classList.contains('active')) refreshFindings();
});

// --- Kick off ---
loadFindings();

})();
