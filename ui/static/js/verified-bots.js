// Verified-bots editor: operator-managed allowlist of crawlers / AI agents.
// Persists the whole reputation.verified_bots list via the admin API with
// optimistic locking (If-Match etag). All requests go through CSM.request.
(function () {
    var etag = '';
    // saved is the list as last loaded or saved; a different form is unsaved work.
    var saved = '[]';
    var saving = false;
    var loading = false;
    var listEl = document.getElementById('vbots-list');
    var loadingEl = document.getElementById('vbots-loading');
    var emptyEl = document.getElementById('vbots-empty');
    // Rows repeat, so each gets its own label ids.
    var rowSeq = 0;

    function rowHTML(bot) {
        bot = bot || {};
        var n = ++rowSeq;
        var ua = (bot.ua_substrings || []).join('\n');
        var rdns = (bot.rdns_suffixes || []).join('\n');
        var ips = (bot.ip_ranges || []).join('\n');
        return '' +
            '<div class="card mb-2 vbots-row">' +
            '<div class="card-body">' +
            '<div class="row g-2">' +
            '<div class="col-md-3">' +
            '<label class="form-label" for="vb-name-' + n + '">Name</label>' +
            '<input type="text" class="form-control vb-name" id="vb-name-' + n + '" placeholder="examplebot" value="' + CSM.attr(bot.name || '') + '">' +
            '</div>' +
            '<div class="col-md-3">' +
            '<label class="form-label" for="vb-ua-' + n + '">UA substrings <span class="text-muted">(one per line)</span></label>' +
            '<textarea class="form-control vb-ua" id="vb-ua-' + n + '" rows="3" placeholder="examplebot">' + CSM.esc(ua) + '</textarea>' +
            '</div>' +
            '<div class="col-md-3">' +
            '<label class="form-label" for="vb-rdns-' + n + '">rDNS suffixes <span class="text-muted">(one per line)</span></label>' +
            '<textarea class="form-control vb-rdns" id="vb-rdns-' + n + '" rows="3" placeholder="crawler.example.com">' + CSM.esc(rdns) + '</textarea>' +
            '</div>' +
            '<div class="col-md-3">' +
            '<label class="form-label" for="vb-ip-' + n + '">IP ranges <span class="text-muted">(one per line)</span></label>' +
            '<textarea class="form-control vb-ip" id="vb-ip-' + n + '" rows="3" placeholder="203.0.113.0/24">' + CSM.esc(ips) + '</textarea>' +
            '</div>' +
            '</div>' +
            '<div class="d-flex justify-content-between align-items-center mt-2">' +
            '<div class="vb-errors text-danger small"></div>' +
            '<button type="button" class="btn btn-ghost-danger btn-sm vb-remove"><i class="ti ti-trash"></i>&nbsp;Remove</button>' +
            '</div>' +
            '</div>' +
            '</div>';
    }

    function addRow(bot) {
        var wrap = document.createElement('div');
        wrap.innerHTML = rowHTML(bot);
        listEl.appendChild(wrap.firstChild);
        updateVisibility();
    }

    function updateVisibility() {
        loadingEl.classList.add('d-none');
        if (listEl.querySelectorAll('.vbots-row').length === 0) {
            emptyEl.classList.remove('d-none');
            listEl.classList.add('d-none');
        } else {
            emptyEl.classList.add('d-none');
            listEl.classList.remove('d-none');
        }
    }

    function lines(el) {
        return (el.value || '').split('\n').map(function (s) { return s.trim(); }).filter(Boolean);
    }

    function collect() {
        var rows = listEl.querySelectorAll('.vbots-row');
        var bots = [];
        for (var i = 0; i < rows.length; i++) {
            var r = rows[i];
            bots.push({
                name: r.querySelector('.vb-name').value.trim(),
                ua_substrings: lines(r.querySelector('.vb-ua')),
                rdns_suffixes: lines(r.querySelector('.vb-rdns')),
                ip_ranges: lines(r.querySelector('.vb-ip'))
            });
        }
        return bots;
    }

    function clearErrors() {
        var boxes = listEl.querySelectorAll('.vb-errors');
        for (var i = 0; i < boxes.length; i++) { boxes[i].textContent = ''; }
    }

    function showErrors(errors) {
        clearErrors();
        var rows = listEl.querySelectorAll('.vbots-row');
        (errors || []).forEach(function (e) {
            var m = /verified_bots\[(\d+)\]/.exec(e.field || '');
            var idx = m ? Number.parseInt(m[1], 10) : -1;
            var label = (e.field || '').replace(/^reputation\.verified_bots(\[\d+\])?\.?/, '');
            var msg = (label ? label + ': ' : '') + e.message;
            if (idx >= 0 && rows[idx]) {
                var box = rows[idx].querySelector('.vb-errors');
                box.textContent += (box.textContent ? '  |  ' : '') + msg;
            } else {
                CSM.toast(e.message, 'error');
            }
        });
    }

    function renderRanges(br) {
        br = br || {};
        document.getElementById('vbots-ranges-auto').textContent = br.auto_update ? 'On' : 'Off';
        document.getElementById('vbots-ranges-interval').textContent = CSM.formatDuration(br.update_interval_seconds) || '24h';
        document.getElementById('vbots-ranges-refresh').textContent = br.last_refresh ? CSM.fmtDate(br.last_refresh) : 'never';
        var prefixes = br.prefixes || {};
        var names = Object.keys(prefixes).sort(CSM.compareText);
        if (names.length === 0) {
            document.getElementById('vbots-ranges-prefixes').textContent = 'none loaded yet';
            return;
        }
        var parts = names.map(function (k) { return k + ': ' + prefixes[k]; });
        document.getElementById('vbots-ranges-prefixes').textContent = parts.join(', ');
    }

    function load(options) {
        if (loading || saving) return;
        loading = true;
        var snapshot = JSON.stringify(collect());
        document.getElementById('vbots-save').disabled = true;
        CSM.get('/api/v1/verified-bots', options).then(function (data) {
            CSM.clearLoadError(loadingEl);
            if (JSON.stringify(collect()) !== snapshot) {
                CSM.toast('Kept edits made while the verified bots were loading. Refresh again to reload.', 'warning');
                return;
            }
            etag = data.etag || '';
            renderRanges(data.bot_ranges);
            listEl.innerHTML = '';
            data.items.forEach(addRow);
            updateVisibility();
            saved = JSON.stringify(collect());
        }).catch(function (err) {
            CSM.loadError(loadingEl, function () { load(); }, { title: 'Failed to load verified bots', error: err });
        }).then(function () {
            loading = false;
            document.getElementById('vbots-save').disabled = false;
        });
    }

    // A refused save (412) keeps the edited list. When csm.yaml changed, only
    // the ETag is renewed, so the next Save can go through.
    function keepEditsAfterConflict(refusal) {
        if (refusal.code === 'confd_changed') {
            CSM.toast(refusal.error, 'error');
            return;
        }
        return CSM.get('/api/v1/verified-bots').then(function (data) {
            etag = data.etag || '';
            var stored = JSON.stringify(data.items.map(function (b) {
                return { name: b.name || '', ua_substrings: b.ua_substrings || [], rdns_suffixes: b.rdns_suffixes || [], ip_ranges: b.ip_ranges || [] };
            }));
            var listChanged = stored !== saved;
            saved = stored;
            CSM.toast('The configuration changed since this page loaded. Your edits are kept. ' + (listChanged ?
                'The saved bot list changed too: saving replaces it, Refresh shows it.' : 'Save again.'), 'warning');
        });
    }

    function save() {
        if (saving || loading) return;
        saving = true;
        document.getElementById('vbots-save').disabled = true;
        clearErrors();
        var bots = collect();
        CSM.request('/api/v1/verified-bots/apply', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': CSM.csrfToken,
                'If-Match': etag
            },
            body: JSON.stringify({ bots: bots }),
            allowNonOK: true,
            silent: true
        }).then(function (r) {
            return r.json().then(function (body) { return { status: r.status, body: body }; });
        }).then(function (res) {
            if (res.status === 200) {
                etag = res.body.new_etag || etag;
                saved = JSON.stringify(bots);
                CSM.toast('Saved ' + (res.body.count || 0) + ' verified bot(s)', 'success');
            } else if (res.status === 422) {
                showErrors(res.body.errors);
                CSM.toast('Validation failed — see highlighted entries', 'error');
            } else if (res.status === 412) {
                return keepEditsAfterConflict(res.body);
            } else {
                CSM.toast((res.body && res.body.error) || ('HTTP ' + res.status), 'error');
            }
        }).catch(function (err) {
            CSM.toast('Save failed: ' + err.message, 'error');
        }).then(function () {
            saving = false;
            document.getElementById('vbots-save').disabled = loading;
        });
    }

    document.getElementById('vbots-add').addEventListener('click', function () { addRow({}); });
    document.getElementById('vbots-save').addEventListener('click', save);
    listEl.addEventListener('click', function (e) {
        var btn = e.target.closest('.vb-remove');
        if (!btn) { return; }
        var row = btn.closest('.vbots-row');
        if (row) { row.remove(); }
        updateVisibility();
    });

    load();
    if (CSM.refresh) CSM.refresh.onRefresh(function () {
        if (saving || loading) return;
        var ask = JSON.stringify(collect()) === saved ? Promise.resolve() :
            CSM.confirm('Discard unsaved verified bot changes and reload?', { danger: true, okLabel: 'Discard' });
        ask.then(function () { load({ refresh: true }); }, function () { /* kept */ });
    });
})();
