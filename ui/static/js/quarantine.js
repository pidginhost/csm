// CSM Quarantine page

(function() {

var _quarTable = null;
var _quarURLUnbind = null;
var _quarDateListenersBound = false;
var _quarMutationBusy = false;

// Prefer the entry's account field, which only the server can derive from
// every account root; the /home/<account>/ match covers entries without it.
// Returns '' for system paths so they fall under "All".
function _quarAccount(f) {
    if (f.account) return f.account;
    var m = String(f.original_path || '').match(/^\/home\/([^\/]+)\//);
    return m ? m[1] : '';
}

// Detectors carry a short label as the first colon-delimited segment of
// the reason field (e.g. "YARA rule match: foo", "WordPress upload",
// "ModSec...:"). Use the prefix before the first colon (or the whole
// reason when no colon) as a stable bucket.
function _quarDetectorFromReason(reason) {
    if (!reason) return '';
    var s = String(reason).trim();
    var c = s.indexOf(':');
    return (c > 0 ? s.slice(0, c) : s).trim();
}

// A cleaner's pre-clean backup is listed with the quarantined files; both
// restore through the same endpoint.
function _quarKindLabel(kind) {
    return kind === 'pre_clean' ? 'Pre-clean backup' : 'Quarantine';
}

// _quarStateBadge says how the original path compares with the archive now.
function _quarStateBadge(state) {
    var label = 'Review';
    var cls = 'bg-secondary-lt';
    if (state === 'original_missing') {
        label = 'Original missing';
        cls = 'bg-warning-lt';
    } else if (state === 'live_differs') {
        label = 'Live differs';
        cls = 'bg-orange-lt';
    } else if (state === 'original_not_file') {
        label = 'Original not file';
        cls = 'bg-warning-lt';
    } else if (state === 'archive_missing' || state === 'archive_not_file') {
        label = 'Archive issue';
        cls = 'bg-danger-lt';
    } else if (state === 'unknown') {
        label = 'Unknown';
    }
    return '<span class="badge ' + cls + '">' + label + '</span>';
}

function _quarURLInputs(fromEl, toEl) {
    return {
        q: document.getElementById('quarantine-search'),
        account: document.getElementById('quarantine-account-filter'),
        source: document.getElementById('quarantine-source-filter'),
        kind: document.getElementById('quarantine-kind-filter'),
        from: fromEl,
        to: toEl
    };
}

function _bindQuarURLState(fromEl, toEl) {
    if (_quarURLUnbind) _quarURLUnbind();
    _quarURLUnbind = CSM.urlState.bind({ inputs: _quarURLInputs(fromEl, toEl) });
}

function _resetQuarTable() {
    if (_quarTable) {
        if (typeof _quarTable.destroy === 'function') _quarTable.destroy();
        _quarTable = null;
    }
    var controls = document.getElementById('quarantine-table-controls');
    if (controls) controls.remove();
}

function _bindQuarDateFilters(fromEl, toEl) {
    if (_quarDateListenersBound) return;
    function onDate() {
        if (_quarTable) {
            _quarTable.currentPage = 1;
            _quarTable.applyFilters();
        }
    }
    if (fromEl) fromEl.addEventListener('change', onDate);
    if (toEl) toEl.addEventListener('change', onDate);
    _quarDateListenersBound = true;
}

function _populateQuarFilterOptions(files) {
    var accounts = Object.create(null), detectors = Object.create(null);
    files = files || [];
    for (var i = 0; i < files.length; i++) {
        var a = _quarAccount(files[i]);
        if (a) accounts[a] = true;
        var d = _quarDetectorFromReason(files[i].reason);
        if (d) detectors[d] = true;
    }
    function fill(id, values) {
        var el = document.getElementById(id);
        if (!el) return;
        var prev = el.value;
        // Drop existing options beyond the "All ..." first one.
        while (el.options.length > 1) el.remove(1);
        Object.keys(values).sort(CSM.compareText).forEach(function(v) {
            var opt = document.createElement('option');
            opt.value = v;
            opt.textContent = v;
            el.appendChild(opt);
        });
        if (prev) el.value = prev;
    }
    fill('quarantine-account-filter', accounts);
    fill('quarantine-source-filter', detectors);
}

function loadQuarantine() {
    return CSM.get('/api/v1/quarantine').then(function(data){
        var files = data.items;
        var el = document.getElementById('quarantine-content');
        var fromEl = document.getElementById('quarantine-from');
        var toEl = document.getElementById('quarantine-to');
        var title = document.querySelector('.card-title');
        if (title) title.innerHTML = '<i class="ti ti-lock"></i>&nbsp;Quarantined Files (' + (files ? files.length : 0) + ')';
        _resetQuarTable();
        _populateQuarFilterOptions(files || []);
        if (!files || files.length === 0) {
            _bindQuarURLState(fromEl, toEl);
            el.innerHTML = '<div class="card-body text-center text-muted py-4"><i class="ti ti-circle-check"></i> No quarantined files.</div>';
            updateBulkRestore();
            return;
        }
        var html = '<div class="table-responsive"><table class="table table-vcenter card-table" id="quarantine-table"><thead><tr><th><input type="checkbox" class="form-check-input" id="q-select-all" aria-label="Select all visible quarantined files"></th><th>Type</th><th>Original Path</th><th>Size</th><th>Quarantined</th><th>State</th><th>Reason</th><th>Action</th></tr></thead><tbody>';
        for (var i = 0; i < files.length; i++) {
            var f = files[i];
            var acct = _quarAccount(f);
            var det = _quarDetectorFromReason(f.reason);
            var kind = f.kind === 'pre_clean' ? 'pre_clean' : 'quarantine';
            var size = Number(f.size || 0);
            if (!Number.isFinite(size)) size = 0;
            html += '<tr data-path="' + CSM.attr(f.original_path || '') + '" data-account="' + CSM.attr(acct) + '" data-source="' + CSM.attr(det) + '" data-kind="' + kind + '" data-quar-ts="' + CSM.attr(f.quarantined_at || '') + '">';
            html += '<td><input type="checkbox" class="form-check-input q-cb" data-id="'+CSM.esc(f.id)+'" aria-label="Select '+CSM.attr(f.original_path || f.id)+'"></td><td><span class="badge bg-azure-lt">'+_quarKindLabel(kind)+'</span></td><td><code>'+CSM.esc(f.original_path)+'</code></td><td data-sort="'+size+'">'+formatSize(f.size)+'</td><td class="text-nowrap" data-timestamp="'+CSM.attr(f.quarantined_at || '')+'"><span class="text-muted small">'+CSM.esc(CSM.fmtDate(f.quarantined_at))+'</span></td><td>'+_quarStateBadge(f.live_state)+'</td><td class="small">'+CSM.esc(f.reason)+'</td><td><button class="btn btn-sm btn-ghost-secondary me-1 view-btn" data-id="'+CSM.esc(f.id)+'" data-path="'+CSM.esc(f.original_path)+'"><i class="ti ti-eye"></i>&nbsp;View</button><button class="btn btn-sm btn-warning restore-btn" data-id="'+CSM.esc(f.id)+'"><i class="ti ti-restore"></i>&nbsp;Restore</button></td></tr>';
        }
        html += '</tbody></table></div>';
        el.innerHTML = html;
        function _inRange(row) {
            var raw = row.getAttribute('data-quar-ts') || '';
            if (!raw) return true;
            var ts = CSM.parseTimestamp(raw);
            if (Number.isNaN(ts)) return true;
            var from = fromEl ? CSM.prefs.dayBoundary(fromEl.value, false) : null;
            var to = toEl ? CSM.prefs.dayBoundary(toEl.value, true) : null;
            if (from !== null && ts < from) return false;
            if (to !== null && ts >= to) return false;
            return true;
        }
        // Initialize table component after DOM is ready
        _quarTable = new CSM.Table({
            tableId: 'quarantine-table',
            perPage: 25,
            searchId: 'quarantine-search',
            searchAttr: 'data-path',
            sortable: true,
            stateKey: 'csm-quarantine-table',
            filters: [
                { id: 'quarantine-account-filter', attr: 'data-account' },
                { id: 'quarantine-source-filter',  attr: 'data-source' },
                { id: 'quarantine-kind-filter',    attr: 'data-kind' }
            ],
            rowFilter: _inRange,
            onRender: function() {
                if (_quarBulk) _quarBulk.refresh();
            }
        });
        _bindQuarDateFilters(fromEl, toEl);
        // WEB_ROADMAP P2.1 / P3.3: persist all filters to URL.
        _bindQuarURLState(fromEl, toEl);
        // Bind restore and view buttons after DOM insertion
        el.querySelectorAll('.restore-btn').forEach(function(btn) {
            btn.addEventListener('click', function() { restoreFile(this.getAttribute('data-id')); });
        });
        el.querySelectorAll('.view-btn').forEach(function(btn) {
            btn.addEventListener('click', function() { viewFile(this.getAttribute('data-id'), this.getAttribute('data-path')); });
        });
        // CSM.bulk owns the select-all and per-row checkbox listeners
        // (re-bind is idempotent via the data-csm-bulk-bound flag).
        updateBulkRestore();
    }).catch(function(err){ CSM.loadError(document.getElementById('quarantine-content'), loadQuarantine, { title: 'Failed to load quarantined files', error: err }); });
}
function warnRestoreLoss(data) {
    CSM.toast('Restored: ' + data.path + '. Not kept: ' + data.not_kept, 'warning');
}
function restoreFile(id) {
    if (_quarMutationBusy) return;
    // Restoring puts a detected file back on a live site.
    CSM.confirm('Restore this file? A re-scan is recommended after restore.', { danger: true, okLabel: 'Restore' }).then(function() {
        return withQuarantineMutation(function() {
            return CSM.post('/api/v1/quarantine-restore', {id: id}, { timeoutMs: 0 }).then(function(data){
                if (data.error) { CSM.toast('Error: ' + data.error, 'error'); }
                else if (data.not_kept) { warnRestoreLoss(data); }
                else { CSM.toast('Restored: ' + data.path, 'success'); }
            }).catch(function(e){ CSM.toast(CSM.errorText(e), 'error'); }).then(loadQuarantine);
        });
    }).catch(function(err) { if (!CSM.isCancel(err)) CSM.toast(CSM.errorText(err), 'error'); });
}
function viewFile(id, path) {
    CSM.get('/api/v1/quarantine-preview?id=' + encodeURIComponent(id), { allowNonOK: true, silent: true })
        .then(function(data) {
            if (data.error) { CSM.toast('Error: ' + data.error, 'error'); return; }
            var info = data.truncated ? 'first 8KB of ' + formatSize(data.total_size) : formatSize(data.total_size);
            CSM.filePreview(path, info, data.preview);
        })
        .catch(function(e) { CSM.toast(CSM.errorText(e), 'error'); });
}
var formatSize = CSM.formatSize;

// WEB_ROADMAP P2.5: shared CSM.bulk owns selection state, button
// labels, and the select-all indeterminate. Quarantine just registers
// the two action handlers.
var _quarBulk = null;
function syncQuarantineMutationButtons() {
    // Selection changes and table refreshes repaint the bulk buttons. Keep
    // them locked until every batch and the final reload have settled.
    if (_quarMutationBusy) {
        ['bulk-restore-btn', 'bulk-delete-btn'].forEach(function(id) {
            var btn = document.getElementById(id);
            if (btn) btn.disabled = true;
        });
    }
    document.querySelectorAll('.restore-btn').forEach(function(btn) {
        btn.disabled = _quarMutationBusy;
    });
}

// withQuarantineMutation runs one restore or delete at a time. busy, when
// given, names the bulk button that shows progress ({id, html}); its own
// markup, icon included, comes back when the list has reloaded.
function withQuarantineMutation(fn, busy) {
    if (_quarMutationBusy) return Promise.resolve();
    _quarMutationBusy = true;
    var busyBtn = busy ? document.getElementById(busy.id) : null;
    var idleHTML = busyBtn ? busyBtn.innerHTML : '';
    if (busyBtn) busyBtn.innerHTML = busy.html;
    syncQuarantineMutationButtons();
    return Promise.resolve().then(fn).finally(function() {
        _quarMutationBusy = false;
        if (busyBtn) busyBtn.innerHTML = idleHTML;
        updateBulkRestore();
    });
}

function updateBulkRestore() {
    var restoreBtn = document.getElementById('bulk-restore-btn');
    var deleteBtn  = document.getElementById('bulk-delete-btn');
    var selectAll  = document.getElementById('q-select-all');
    if (!_quarBulk && !selectAll && !document.querySelector('.q-cb')) {
        [restoreBtn, deleteBtn].forEach(function(btn) {
            if (!btn) return;
            btn.disabled = true;
            btn.classList.add('d-none');
        });
        return;
    }
    if (_quarBulk) { _quarBulk.refresh(); return; }
    if (!restoreBtn && !deleteBtn) return;
    _quarBulk = CSM.bulk({
        rowCheckboxSelector: '.q-cb',
        selectAllEl: selectAll,
        selectAllSelector: '#q-select-all',
        valueAttr: 'data-id',
        onChange: syncQuarantineMutationButtons,
        buttons: [
            { el: restoreBtn, labelTemplate: 'Restore {n} file(s)' },
            { el: deleteBtn,  labelTemplate: 'Delete {n} file(s)' }
        ]
    });
}

var bulkRestoreBtn = document.getElementById('bulk-restore-btn');
if (bulkRestoreBtn) {
    bulkRestoreBtn.addEventListener('click', function() {
        if (!_quarBulk || _quarMutationBusy) return;
        var ids = _quarBulk.selectedValues();
        if (ids.length === 0) return;
        CSM.confirm('Restore ' + ids.length + ' file(s)? A re-scan is recommended after restore.', { danger: true, okLabel: 'Restore' }).then(function() {
            return withQuarantineMutation(function() {
                var succeeded = 0, failed = 0, lost = false;
                var chain = Promise.resolve();
                ids.forEach(function(id) {
                    chain = chain.then(function() {
                        return CSM.post('/api/v1/quarantine-restore', {id: id}, { timeoutMs: 0 })
                            .then(function(data) {
                                succeeded++;
                                if (data.not_kept) {
                                    lost = true;
                                    warnRestoreLoss(data);
                                }
                            })
                            .catch(function() { failed++; });
                    });
                });
                return chain.then(function() {
                    CSM.toast('Restored ' + succeeded + ' of ' + (succeeded + failed) + ' file(s)', failed > 0 || lost ? 'warning' : 'success');
                }).then(loadQuarantine);
            }, { id: 'bulk-restore-btn', html: '<i class="ti ti-restore me-1"></i>Restoring...' });
        }).catch(function(err) { if (!CSM.isCancel(err)) CSM.toast(CSM.errorText(err), 'error'); });
    });
}

var bulkDeleteBtn = document.getElementById('bulk-delete-btn');
if (bulkDeleteBtn) {
    bulkDeleteBtn.addEventListener('click', function() {
        if (!_quarBulk || _quarMutationBusy) return;
        var ids = _quarBulk.selectedValues();
        if (ids.length === 0) return;
        CSM.confirm('Permanently delete ' + ids.length + ' quarantined file(s)?', { danger: true, okLabel: 'Delete' }).then(function() {
            return withQuarantineMutation(function() {
                var deleted = 0, undeletable = 0;
                return CSM.postBatches('/api/v1/quarantine/bulk-delete', ids, CSM.QUARANTINE_BULK_MAX,
                    function(batch) { return { ids: batch }; },
                    function(data) { deleted += data.count || 0; undeletable += (data.failed || []).length; }
                ).then(function() {
                    if (undeletable > 0) {
                        CSM.toast('Deleted ' + deleted + ' file(s); ' + undeletable + ' could not be deleted and stay listed', 'warning');
                    } else {
                        CSM.toast('Deleted ' + deleted + ' file(s)', 'success');
                    }
                }).catch(function(err) {
                    CSM.toast('Deleted ' + deleted + ' file(s), then failed: ' + (err.message || 'request failed'), 'error');
                }).then(loadQuarantine);
            }, { id: 'bulk-delete-btn', html: '<i class="ti ti-trash me-1"></i>Deleting...' });
        }).catch(function(err) { if (!CSM.isCancel(err)) CSM.toast(CSM.errorText(err), 'error'); });
    });
}

loadQuarantine();
// A restore or delete in flight reloads the list itself when it ends.
if (CSM.refresh && typeof CSM.refresh.onRefresh === 'function') {
    CSM.refresh.onRefresh(function() {
        if (!_quarMutationBusy) loadQuarantine();
    });
}

})();
