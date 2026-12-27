// CSM Account detail page — tab-based loading
(function() {
    'use strict';
    var params = new URLSearchParams(window.location.search);
    var name = params.get('name');
    if (!name) return;

    var tabs = document.querySelectorAll('#account-tabs [data-tab]');
    var content = document.getElementById('account-tab-content');
    var cachedData = null;
    var currentTab = 'findings';
    var tabTables = {};
    var loadSeq = 0;
    var tabInputs = {};


    function showSpinner() {
        CSM.loading(content);
    }

    function setActiveTab(tab) {
        var activeID = '';
        tabs.forEach(function(t) {
            var active = t.dataset.tab === tab;
            t.classList.toggle('active', active);
            t.setAttribute('aria-selected', active ? 'true' : 'false');
            t.setAttribute('tabindex', active ? '0' : '-1');
            if (active) activeID = t.id || '';
        });
        if (activeID) content.setAttribute('aria-labelledby', activeID);
    }

    function loadTab(tab) {
        var seq = ++loadSeq;
        var values = tabInputs[currentTab] || {};
        content.querySelectorAll('input[id], select[id]').forEach(function(el) { values[el.id] = el.value; });
        tabInputs[currentTab] = values;
        currentTab = tab;
        setActiveTab(tab);

        if (cachedData) {
            renderTabContent(tab, cachedData);
            return;
        }

        showSpinner();
        CSM.fetch('/api/v1/account?name=' + encodeURIComponent(name))
            .then(function(data) {
                if (seq !== loadSeq) return;
                if (data.error) {
                    content.innerHTML = '<div class="alert alert-danger">' + CSM.esc(data.error) + '</div>';
                    return;
                }
                cachedData = data;
                renderTabContent(tab, data);
            })
            .catch(function(err) {
                if (seq !== loadSeq) return;
                CSM.loadError(content, function() { loadTab(tab); }, { title: 'Failed to load the account', error: err });
            });
    }

    function restoreTabInputs(tab) {
        var values = tabInputs[tab] || {};
        Object.keys(values).forEach(function(id) {
            var el = document.getElementById(id);
            if (el) el.value = values[id];
        });
    }

    function renderTabContent(tab, data) {
        if (tab === 'findings') {
            renderFindings(data.findings || []);
        } else if (tab === 'quarantine') {
            renderQuarantine(data.quarantined || []);
        } else if (tab === 'history') {
            renderHistory(data.history || [], data.history_truncated);
        }
    }

    function _buildFindingsToolbar(checkTypes) {
        var bar = '<div class="csm-toolbar">';
        bar += '<input type="text" id="account-findings-search" class="form-control form-control-sm csm-toolbar__search" placeholder="Search findings..." aria-label="Search findings">';
        bar += '<select id="account-findings-sev" class="form-select form-select-sm csm-toolbar__filter" aria-label="Filter by severity">';
        bar += '<option value="">All severities</option>';
        bar += '<option value="2">Critical</option>';
        bar += '<option value="1">High</option>';
        bar += '<option value="0">Warning</option>';
        bar += '</select>';
        bar += '<select id="account-findings-check" class="form-select form-select-sm csm-toolbar__filter" aria-label="Filter by check">';
        bar += '<option value="">All checks</option>';
        for (var i = 0; i < checkTypes.length; i++) {
            bar += '<option value="' + CSM.attr(checkTypes[i]) + '">' + CSM.esc(checkTypes[i]) + '</option>';
        }
        bar += '</select>';
        bar += '</div>';
        return bar;
    }

    function _filteredRowsForTab(tab, rows) {
        rows = rows || [];
        var table = tabTables[tab];
        if (!table || !table.filteredRows) return rows;
        var out = [];
        for (var i = 0; i < table.filteredRows.length; i++) {
            var raw = table.filteredRows[i].row.getAttribute('data-index');
            var idx = Number.parseInt(raw, 10);
            if (Number.isFinite(idx) && idx >= 0 && idx < rows.length) out.push(rows[idx]);
        }
        return out;
    }

    function renderFindings(findings) {
        tabTables.findings = null;
        var checkTypes = {};
        findings.forEach(function(f) { if (f.check) checkTypes[f.check] = true; });
        var checkList = Object.keys(checkTypes).sort(CSM.compareText);
        var html = '<div class="card mb-3"><div class="card-header"><h2 class="card-title">Active Findings (' + findings.length + ')</h2></div>';
        html += _buildFindingsToolbar(checkList);
        if (findings.length > 0) {
            html += '<div class="table-responsive"><table class="table table-vcenter card-table table-sm" id="account-findings-table"><thead><tr><th>Severity</th><th>Check</th><th>Message</th></tr></thead><tbody>';
            for (var i = 0; i < findings.length; i++) {
                var f = findings[i];
                html += '<tr data-index="' + i + '" data-severity="' + CSM.severity(f.severity).level + '" data-check="' + CSM.attr(f.check || '') + '">';
                html += '<td data-sort="' + CSM.severity(f.severity).rank + '"><span class="badge badge-' + CSM.severity(f.severity).cls + '">' + CSM.severity(f.severity).label + '</span></td>';
                html += '<td><code>' + CSM.esc(f.check) + '</code></td><td>' + CSM.esc(f.message) + '</td></tr>';
            }
            html += '</tbody></table></div>';
        } else {
            html += '<div class="card-body text-center text-muted py-3">No active findings for this account.</div>';
        }
        html += '</div>';
        content.innerHTML = html;
        restoreTabInputs('findings');
        if (findings.length > 0) {
            tabTables.findings = new CSM.Table({
                tableId: 'account-findings-table',
                perPage: 25,
                searchId: 'account-findings-search',
                sortable: true,
                stateKey: 'csm-account-findings',
                filters: [
                    { id: 'account-findings-sev',   attr: 'data-severity' },
                    { id: 'account-findings-check', attr: 'data-check' }
                ]
            });
        }
    }

    function renderQuarantine(quarantined) {
        tabTables.quarantine = null;
        var html = '<div class="card mb-3"><div class="card-header"><h2 class="card-title">Quarantined Files (' + quarantined.length + ')</h2></div>';
        html += '<div class="csm-toolbar"><input type="text" id="account-quarantine-search" class="form-control form-control-sm csm-toolbar__search" placeholder="Search by path..." aria-label="Search quarantined files"></div>';
        if (quarantined.length > 0) {
            html += '<div class="table-responsive"><table class="table table-vcenter card-table table-sm" id="account-quarantine-table"><thead><tr><th>Path</th><th>Size</th><th>Reason</th></tr></thead><tbody>';
            for (var q = 0; q < quarantined.length; q++) {
                var size = Number(quarantined[q].size || 0);
                html += '<tr data-index="' + q + '" data-path="' + CSM.attr(quarantined[q].original_path || '') + '"><td><code>' + CSM.esc(quarantined[q].original_path) + '</code></td>';
                html += '<td data-sort="' + size + '">' + CSM.formatSize(quarantined[q].size) + '</td>';
                html += '<td class="small">' + CSM.esc(quarantined[q].reason) + '</td></tr>';
            }
            html += '</tbody></table></div>';
        } else {
            html += '<div class="card-body text-center text-muted py-3">No quarantined files.</div>';
        }
        html += '</div>';
        content.innerHTML = html;
        restoreTabInputs('quarantine');
        if (quarantined.length > 0) {
            tabTables.quarantine = new CSM.Table({
                tableId: 'account-quarantine-table',
                perPage: 25,
                searchId: 'account-quarantine-search',
                searchAttr: 'data-path',
                sortable: true,
                stateKey: 'csm-account-quarantine'
            });
        }
    }

    function _buildHistoryToolbar() {
        var bar = '<div class="csm-toolbar">';
        bar += '<input type="text" id="account-history-search" class="form-control form-control-sm csm-toolbar__search" placeholder="Search history..." aria-label="Search history">';
        bar += '<select id="account-history-sev" class="form-select form-select-sm csm-toolbar__filter" aria-label="Filter by severity">';
        bar += '<option value="">All severities</option>';
        bar += '<option value="2">Critical</option>';
        bar += '<option value="1">High</option>';
        bar += '<option value="0">Warning</option>';
        bar += '</select>';
        bar += '<input type="date" id="account-history-from" class="form-control form-control-sm csm-toolbar__filter" aria-label="From date">';
        bar += '<input type="date" id="account-history-to" class="form-control form-control-sm csm-toolbar__filter" aria-label="To date">';
        bar += '</div>';
        return bar;
    }

    function renderHistory(history, truncated) {
        tabTables.history = null;
        var html = '<div class="card mb-3"><div class="card-header"><h2 class="card-title">Recent History (' + history.length + ')</h2></div>';
        html += _buildHistoryToolbar();
        if (history.length > 0) {
            html += '<div class="table-responsive"><table class="table table-vcenter card-table table-sm" id="account-history-table"><thead><tr><th>Severity</th><th>Check</th><th>Message</th><th>Time</th></tr></thead><tbody>';
            for (var h = 0; h < history.length; h++) {
                var e = history[h];
                html += '<tr data-index="' + h + '" data-severity="' + CSM.severity(e.severity).level + '" data-timestamp="' + CSM.attr(e.timestamp || '') + '">';
                html += '<td data-sort="' + CSM.severity(e.severity).rank + '"><span class="badge badge-' + CSM.severity(e.severity).cls + '">' + CSM.severity(e.severity).label + '</span></td>';
                html += '<td><code>' + CSM.esc(e.check) + '</code></td><td>' + CSM.esc(e.message) + '</td>';
                html += '<td class="text-nowrap"><span class="text-muted small" data-timestamp="' + CSM.esc(e.timestamp) + '" data-time-ago="' + CSM.esc(e.timestamp) + '">' + CSM.esc(CSM.timeAgo(e.timestamp)) + '</span></td></tr>';
            }
            html += '</tbody></table></div>';
            if (truncated) html += '<div class="card-body text-muted small py-2">Only the newest ' + history.length + ' entries are listed. Findings &gt; History holds the older ones.</div>';
        } else {
            html += '<div class="card-body text-center text-muted py-3">No history entries.</div>';
        }
        html += '</div>';
        content.innerHTML = html;
        restoreTabInputs('history');
        if (history.length > 0) {
            var fromEl = document.getElementById('account-history-from');
            var toEl = document.getElementById('account-history-to');
            function _inRange(row) {
                var raw = row.getAttribute('data-timestamp') || '';
                if (!raw) return true;
                var ts = CSM.parseTimestamp(raw);
                if (Number.isNaN(ts)) return true;
                var from = fromEl ? CSM.prefs.dayBoundary(fromEl.value, false) : null;
                var to = toEl ? CSM.prefs.dayBoundary(toEl.value, true) : null;
                if (from !== null && ts < from) return false;
                if (to !== null && ts >= to) return false;
                return true;
            }
            var historyTable = new CSM.Table({
                tableId: 'account-history-table',
                perPage: 25,
                searchId: 'account-history-search',
                sortable: true,
                stateKey: 'csm-account-history',
                filters: [{ id: 'account-history-sev', attr: 'data-severity' }],
                rowFilter: _inRange
            });
            tabTables.history = historyTable;
            function _onDate() { if (historyTable) { historyTable.currentPage = 1; historyTable.applyFilters(); } }
            if (fromEl) fromEl.addEventListener('change', _onDate);
            if (toEl) toEl.addEventListener('change', _onDate);
        }
    }

    tabs.forEach(function(t) {
        t.addEventListener('click', function() { loadTab(t.dataset.tab); });
    });

    // Arrow keys, Home and End move between the tabs, as in any tab list.
    document.getElementById('account-tabs').addEventListener('keydown', function(e) {
        var list = Array.prototype.slice.call(tabs);
        var at = list.indexOf(e.target);
        if (at < 0) return;
        var next = -1;
        if (e.key === 'ArrowRight') next = (at + 1) % list.length;
        else if (e.key === 'ArrowLeft') next = (at - 1 + list.length) % list.length;
        else if (e.key === 'Home') next = 0;
        else if (e.key === 'End') next = list.length - 1;
        if (next < 0) return;
        e.preventDefault();
        loadTab(list[next].dataset.tab);
        list[next].focus();
    });

    // WEB_ROADMAP P2.4: export the active tab's rows via the shared
    // CSM.exportTable helper. Columns are tab-scoped because each tab
    // has a different shape.
    var _accountExportCols = {
        findings: [
            {key: 'severity', label: 'Severity'},
            {key: 'check',    label: 'Check'},
            {key: 'message',  label: 'Message'}
        ],
        quarantine: [
            {key: 'original_path', label: 'Path'},
            {key: 'size',          label: 'Size'},
            {key: 'reason',        label: 'Reason'}
        ],
        history: [
            {key: 'severity',  label: 'Severity'},
            {key: 'check',     label: 'Check'},
            {key: 'message',   label: 'Message'},
            {key: 'timestamp', label: 'Time'}
        ]
    };
    document.querySelectorAll('[data-export]').forEach(function(el) {
        el.addEventListener('click', function(e) {
            e.preventDefault();
            if (!cachedData) { CSM.toast('Account data still loading', 'warning'); return; }
            var rows = [];
            if (currentTab === 'findings') {
                rows = _filteredRowsForTab('findings', cachedData.findings || []).map(function(f) {
                    return {
                        severity: CSM.severity(f.severity).label,
                        check:    f.check || '',
                        message:  f.message || ''
                    };
                });
            } else if (currentTab === 'quarantine') {
                rows = _filteredRowsForTab('quarantine', cachedData.quarantined || []);
            } else if (currentTab === 'history') {
                rows = _filteredRowsForTab('history', cachedData.history || []).map(function(h) {
                    return {
                        severity:  CSM.severity(h.severity).label,
                        check:     h.check || '',
                        message:   h.message || '',
                        timestamp: h.timestamp || ''
                    };
                });
            }
            CSM.exportTable(rows, _accountExportCols[currentTab] || [], this.getAttribute('data-export'), 'csm-account-' + currentTab);
        });
    });

    loadTab('findings');
    if (CSM.refresh) CSM.refresh.onRefresh(function() {
        cachedData = null;
        loadTab(currentTab);
    });
})();
