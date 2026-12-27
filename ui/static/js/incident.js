// CSM incidents
(function() {
    'use strict';

    var statusClasses = {
        open: 'danger',
        contained: 'warning',
        resolved: 'success',
        dismissed: 'secondary'
    };
    var incidents = [];
    var selectedID = '';
    var detailSeq = 0;
    var pageOffset = 0;
    var pageTotal = 0;
    var groupedPageOffset = 0;
    var groupedPageTotal = 0;
    var groupedPageReturned = 0;

    function currentHours() {
        var active = document.querySelector('.incident-hours-btn.active');
        return active ? active.getAttribute('data-hours') : '72';
    }

    var activeTab = 'incidents';
    var incidentsLoaded = false;
    var incidentsTable = null;
    // Each load bumps its counter; a response for an older request is dropped.
    var incidentsSeq = 0;
    var groupsSeq = 0;
    var timelineSeq = 0;

    function switchTab(name) {
        activeTab = name;
        var tabs = [
            { tab: 'incidents-tab', panel: 'incidents-panel', name: 'incidents' },
            { tab: 'grouped-tab',   panel: 'grouped-panel',   name: 'grouped' },
            { tab: 'timeline-tab',  panel: 'timeline-panel',  name: 'timeline' },
        ];
        for (var i = 0; i < tabs.length; i++) {
            var entry = tabs[i];
            var active = entry.name === name;
            var tabEl = document.getElementById(entry.tab);
            var panelEl = document.getElementById(entry.panel);
            if (tabEl) {
                tabEl.classList.toggle('active', active);
                tabEl.setAttribute('aria-selected', active ? 'true' : 'false');
                tabEl.setAttribute('tabindex', active ? '0' : '-1');
            }
            if (panelEl) {
                panelEl.classList.toggle('d-none', !active);
            }
        }
        if (name === 'grouped') loadGroups();
        // A timeline deep link opens the page without loading the list.
        if (name === 'incidents' && !incidentsLoaded) loadIncidents();
    }

    // ---------- Grouped tab ----------

    function ageLabel(iso) {
        if (!iso) return '';
        if (CSM.timeAgo) return CSM.timeAgo(iso);
        return iso;
    }

    var kindLabel = CSM.incidentKindLabel;


    function incidentSourceIP(inc) {
        if (!inc) return '';
        if (inc.correlation_key && inc.correlation_key.remote_ip) return inc.correlation_key.remote_ip;
        var candidate = '';
        var tl = inc.timeline || [];
        for (var i = 0; i < tl.length; i++) {
            // Partial or mixed-source timelines cannot identify a block target.
            if (tl[i].kind === 'truncated') return '';
            var ip = tl[i].remote_ip;
            if (!ip) continue;
            if (candidate && candidate !== ip) return '';
            candidate = ip;
        }
        return candidate;
    }

    function firewallStatusClass(baseClass, tone) {
        var classes = (baseClass || '').split(/\s+/).filter(function(cls) {
            return cls && cls !== 'text-muted' && cls !== 'text-danger'
                && cls !== 'text-warning' && cls !== 'text-success';
        });
        classes.push('text-' + tone);
        return classes.join(' ');
    }

    function setFirewallStatus(target, expectedIP, text, tone) {
        if (!target || target.getAttribute('data-csm-fw-ip') !== expectedIP) return;
        target.textContent = text;
        target.className = firewallStatusClass(target.getAttribute('data-csm-fw-base-class') || '', tone);
    }

    function attachFirewallStatus(targetID, ip) {
        var el = document.getElementById(targetID);
        if (!el) return;
        var requestedIP = ip || '';
        el.setAttribute('data-csm-fw-ip', requestedIP);
        el.setAttribute('data-csm-fw-base-class', el.className || '');
        if (!requestedIP) {
            setFirewallStatus(el, requestedIP, 'no source IP', 'muted');
            return;
        }
        CSM.get('/api/v1/firewall/check?ip=' + encodeURIComponent(ip))
            .then(function(r) {
                var target = document.getElementById(targetID);
                if (!r) {
                    setFirewallStatus(target, requestedIP, 'lookup failed', 'muted');
                    return;
                }
                if (r.permanent) {
                    setFirewallStatus(target, requestedIP, 'Blocked (permanent) -- ' + r.permanent, 'danger');
                    return;
                }
                if (r.temporary) {
                    setFirewallStatus(target, requestedIP, 'Blocked (temporary) -- ' + r.temporary, 'danger');
                    return;
                }
                if (r.cphulk) {
                    setFirewallStatus(target, requestedIP, 'cPanel hulk blocked', 'warning');
                    return;
                }
                setFirewallStatus(target, requestedIP, 'Not blocked', 'success');
            })
            .catch(function() {
                var target = document.getElementById(targetID);
                setFirewallStatus(target, requestedIP, 'lookup failed', 'muted');
            });
    }


    function currentGroupedPageSize() {
        var sel = document.getElementById('grouped-page-size');
        var n = Number.parseInt(sel ? sel.value : '50', 10);
        return n > 0 ? n : 50;
    }

    function loadGroups() {
        var content = document.getElementById('grouped-content');
        var footer = document.getElementById('grouped-footer');
        if (!content) return;
        var status = (document.getElementById('grouped-status-filter') || {}).value || 'active';
        var kind = (document.getElementById('grouped-kind-filter') || {}).value || '';
        var limit = currentGroupedPageSize();
        var qs = 'status=' + encodeURIComponent(status)
            + '&limit=' + encodeURIComponent(limit)
            + '&offset=' + encodeURIComponent(groupedPageOffset);
        if (kind) qs += '&kind=' + encodeURIComponent(kind);
        var seq = ++groupsSeq;
        CSM.get('/api/v1/incidents/groups?' + qs)
            .then(function(data) {
                if (seq !== groupsSeq) return;
                groupedPageTotal = data.total;
                groupedPageReturned = data.items.length;
                if (groupedPageTotal > 0 && groupedPageReturned === 0 && groupedPageOffset >= groupedPageTotal) {
                    groupedPageOffset = lastGroupedPageOffset();
                    loadGroups();
                    return;
                }
                renderGroups(data, content, footer);
                renderGroupedPagination();
            })
            .catch(function(err) {
                if (seq !== groupsSeq) return;
                groupedPageTotal = 0;
                groupedPageReturned = 0;
                content.replaceChildren();
                CSM.loadError(content, loadGroups, { title: 'Failed to load incident groups', error: err });
                if (footer) footer.textContent = '';
                renderGroupedPagination();
            });
    }

    function lastGroupedPageOffset() {
        var limit = currentGroupedPageSize();
        if (groupedPageTotal <= 0) return 0;
        return Math.floor((groupedPageTotal - 1) / limit) * limit;
    }

    function setGroupedPageOffset(off) {
        groupedPageOffset = Math.max(0, off);
        loadGroups();
    }

    function renderGroupedPagination() {
        CSM.pager(document.getElementById('grouped-pagination'), {
            total: groupedPageTotal, offset: groupedPageOffset, limit: currentGroupedPageSize(),
            count: groupedPageReturned, onOffset: setGroupedPageOffset
        });
    }

    function renderGroups(data, content, footer) {
        content.replaceChildren();
        var groups = data.items;
        if (groups.length === 0) {
            content.appendChild(CSM.emptyStateNode('circle-check', 'No groups', 'No incidents match the selected filters.'));
            if (footer) footer.textContent = '';
            return;
        }
        for (var i = 0; i < groups.length; i++) {
            var g = groups[i];
            var sourceText = g.source_kind === 'ip'
                ? g.source
                : g.source_kind === 'host'
                    ? 'host'
                : g.source_kind === '_unkeyed'
                    ? 'unkeyed'
                    : g.source_kind + ': ' + g.source;
            var titleHTML = '<code>' + CSM.esc(sourceText) + '</code>'
                + ' <span class="text-muted">' + CSM.esc(kindLabel(g.kind)) + '</span>';
            var meta = g.open_count + ' open';
            if (g.contained_count) meta += ', ' + g.contained_count + ' contained';
            if (g.resolved_count) meta += ', ' + g.resolved_count + ' resolved';
            var item = CSM.summaryItem({
                severity: CSM.severity(g.severity_max).level,
                titleHTML: titleHTML,
                meta: meta,
                count: g.incident_count,
                age: ageLabel(g.last_seen),
                onClick: (function(group) { return function() { openGroupDetail(group); }; })(g),
            });
            content.appendChild(item);
        }
        if (footer) {
            var summary = data.total + ' group' + (data.total === 1 ? '' : 's')
                + ' from ' + data.scanned_incidents + ' incident' + (data.scanned_incidents === 1 ? '' : 's');
            if (data.scan_truncated) summary += ' (scan capped)';
            footer.textContent = summary;
        }
    }

    function openGroupDetail(g) {
        var bodyHTML = '<dl class="row mb-2">';
        bodyHTML += '<dt class="col-4 text-muted">Kind</dt><dd class="col-8">' + CSM.esc(kindLabel(g.kind)) + '</dd>';
        bodyHTML += '<dt class="col-4 text-muted">Source</dt><dd class="col-8 font-monospace">' + CSM.esc(g.source || '(unkeyed)') + '</dd>';
        bodyHTML += '<dt class="col-4 text-muted">Incidents</dt><dd class="col-8">' + g.incident_count + '</dd>';
        bodyHTML += '<dt class="col-4 text-muted">Open</dt><dd class="col-8">' + g.open_count + '</dd>';
        if (g.contained_count) bodyHTML += '<dt class="col-4 text-muted">Contained</dt><dd class="col-8">' + g.contained_count + '</dd>';
        if (g.resolved_count) bodyHTML += '<dt class="col-4 text-muted">Resolved</dt><dd class="col-8">' + g.resolved_count + '</dd>';
        bodyHTML += '<dt class="col-4 text-muted">Severity max</dt><dd class="col-8">' + CSM.esc(g.severity_max) + '</dd>';
        bodyHTML += '<dt class="col-4 text-muted">First seen</dt><dd class="col-8">' + CSM.fmtDate(g.first_seen) + '</dd>';
        bodyHTML += '<dt class="col-4 text-muted">Last seen</dt><dd class="col-8">' + CSM.fmtDate(g.last_seen) + '</dd>';
        if (g.source_kind === 'ip' && g.source) {
            bodyHTML += '<dt class="col-4 text-muted">Firewall</dt><dd class="col-8 text-muted" id="csm-group-fw-status">Checking...</dd>';
        }
        bodyHTML += '</dl>';
        if (g.sample_ids && g.sample_ids.length > 0) {
            bodyHTML += '<div class="mb-2"><div class="subheader">Sample incidents</div>';
            for (var i = 0; i < g.sample_ids.length; i++) {
                var sid = CSM.esc(g.sample_ids[i]);
                bodyHTML += '<div><a href="#' + sid + '" data-csm-incident-id="' + sid + '">' + sid + '</a></div>';
            }
            bodyHTML += '</div>';
        }
        CSM.detailPanel.open({
            title: 'Group: ' + (g.source || '(unkeyed)'),
            bodyHTML: bodyHTML,
        });
        if (g.source_kind === 'ip' && g.source) {
            attachFirewallStatus('csm-group-fw-status', g.source);
        }
        var panel = CSM.detailPanel.element();
        if (panel) {
            var links = panel.querySelectorAll('[data-csm-incident-id]');
            for (var l = 0; l < links.length; l++) {
                links[l].addEventListener('click', function(ev) {
                    ev.preventDefault();
                    var id = this.getAttribute('data-csm-incident-id');
                    CSM.detailPanel.close();
                    switchTab('incidents');
                    openIncident(id, true);
                });
            }
        }
    }

    function currentPageSize() {
        var sel = document.getElementById('incident-page-size');
        var n = Number.parseInt(sel ? sel.value : '50', 10);
        return n > 0 ? n : 50;
    }

    function currentStatusParam() {
        var status = document.getElementById('incident-status-filter').value;
        return status === 'all' ? '' : status;
    }

    function incidentIDFromHash() {
        var raw = window.location.hash || '';
        if (raw.length <= 1) return '';
        try {
            return decodeURIComponent(raw.slice(1));
        } catch (e) {
            return raw.slice(1);
        }
    }

    function setIncidentHash(id) {
        if (!id || !window.history || !window.history.replaceState) return;
        window.history.replaceState(null, '', window.location.pathname + window.location.search + '#' + encodeURIComponent(id));
    }

    function highlightSelectedIncident() {
        document.querySelectorAll('#incidents-content tr[data-incident-id]').forEach(function(row) {
            row.classList.toggle('table-active', row.getAttribute('data-incident-id') === selectedID);
        });
    }

    function openIncident(id, updateHash) {
        if (!id) return;
        selectedID = id;
        if (updateHash !== false) setIncidentHash(id);
        highlightSelectedIncident();
        loadIncidentDetail(id);
    }

    // dropIncidentsTable retires the table over the previous list before the
    // list markup is replaced.
    function dropIncidentsTable() {
        if (incidentsTable) { incidentsTable.destroy(); incidentsTable = null; }
    }

    function loadIncidents() {
        var container = document.getElementById('incidents-content');
        dropIncidentsTable();
        CSM.loading(container);
        var limit = currentPageSize();
        var statusParam = currentStatusParam();
        var params = 'limit=' + encodeURIComponent(limit) + '&offset=' + encodeURIComponent(pageOffset);
        params += '&status=' + encodeURIComponent(statusParam);
        incidentsLoaded = true;
        var seq = ++incidentsSeq;
        CSM.get('/api/v1/incidents?' + params)
            .then(function(data) {
                if (seq !== incidentsSeq) return;
                incidents = data.items;
                pageTotal = data.total;
                pageOffset = data.offset;
                if (pageTotal > 0 && incidents.length === 0 && pageOffset >= pageTotal) {
                    pageOffset = lastPageOffset();
                    loadIncidents();
                    return;
                }
                renderIncidentList();
                renderPagination();
            })
            .catch(function(err) {
                if (seq !== incidentsSeq) return;
                CSM.loadError(container, loadIncidents, { title: 'Failed to load incidents', error: err });
            });
    }

    function renderPagination() {
        CSM.pager(document.getElementById('incidents-pagination'), {
            total: pageTotal, offset: pageOffset, limit: currentPageSize(),
            count: incidents.length, onOffset: setPageOffset
        });
    }

    function setPageOffset(off) {
        pageOffset = Math.max(0, off);
        closeSelectedIncident();
        loadIncidents();
    }

    function lastPageOffset() {
        var limit = currentPageSize();
        if (pageTotal <= 0) return 0;
        return Math.floor((pageTotal - 1) / limit) * limit;
    }

    function renderIncidentList() {
        var container = document.getElementById('incidents-content');
        var rows = incidents;
        dropIncidentsTable();
        if (rows.length === 0) {
            container.innerHTML = CSM.emptyStateBlock({ icon: 'circle-check', title: 'No incidents', reason: 'No incidents match the current filter.' });
            incidentBulk().refresh();
            return;
        }

        var html = '<div class="table-responsive"><table class="table table-vcenter card-table" id="incidents-correlated-table">';
        html += '<thead><tr><th class="w-1"><input type="checkbox" class="form-check-input" id="incidents-select-all" aria-label="Select all incidents on this page"></th><th>Status</th><th>Severity</th><th>Kind</th><th>Owner</th><th>Findings</th><th>Updated</th></tr></thead><tbody>';
        for (var i = 0; i < rows.length; i++) {
            var inc = rows[i];
            var owner = inc.mailbox || inc.domain || inc.account || keySummary(inc.correlation_key) || 'unknown';
            var active = inc.id === selectedID ? ' class="table-active"' : '';
            html += '<tr data-incident-id="' + CSM.attr(inc.id) + '" tabindex="0"' + active + '>';
            html += '<td><input type="checkbox" class="form-check-input incident-cb" data-incident-id="' + CSM.attr(inc.id) + '" aria-label="Select incident ' + CSM.attr(kindLabel(inc.kind) + ' ' + owner) + '"></td>';
            html += '<td><span class="badge bg-' + (statusClasses[inc.status] || 'secondary') + '-lt">' + CSM.esc(inc.status) + '</span></td>';
            html += '<td data-sort="' + CSM.severity(inc.severity).rank + '">' + CSM.severityBadge(inc.severity) + '</td>';
            html += '<td>' + CSM.esc(kindLabel(inc.kind)) + '</td>';
            html += '<td><span class="text-truncate d-inline-block csm-tw-260">' + CSM.esc(owner) + '</span></td>';
            html += '<td>' + ((inc.findings || []).length) + '</td>';
            html += '<td class="text-muted text-nowrap" data-timestamp="' + CSM.attr(inc.updated_at) + '" data-time-ago="' + CSM.attr(inc.updated_at) + '">' + CSM.esc(CSM.timeAgo(inc.updated_at)) + '</td>';
            html += '</tr>';
        }
        html += '</tbody></table></div>';
        container.innerHTML = html;
        incidentsTable = new CSM.Table({
            tableId: 'incidents-correlated-table',
            perPage: 0,
            search: false,
            sortable: true,
            // v2: a checkbox column now comes first, shifting saved sort columns.
            stateKey: 'csm-incidents-correlated-v2',
            controls: false,
            persistPerPage: false,
            mobileRowCard: true
        });
        CSM.initTimeAgo();

        var trs = container.querySelectorAll('tr[data-incident-id]');
        trs.forEach(function(tr) {
            tr.addEventListener('click', function(e) {
                if (e.target.closest('input')) return;
                openIncident(this.getAttribute('data-incident-id'), true);
            });
            tr.addEventListener('keydown', function(e) {
                if (e.target !== this || (e.key !== 'Enter' && e.key !== ' ')) return;
                e.preventDefault();
                openIncident(this.getAttribute('data-incident-id'), true);
            });
        });
        incidentBulk().refresh();

    }

    function closeSelectedIncident() {
        if (!selectedID) return;
        onIncidentPanelClose(detailSeq);
        CSM.detailPanel.close();
    }

    // A closed incident is no longer selected, so a reload or a copied link
    // does not open it again.
    function onIncidentPanelClose(seq) {
        if (seq !== detailSeq) return;
        detailSeq++;
        selectedID = '';
        if (window.history && window.history.replaceState) {
            window.history.replaceState(null, '', window.location.pathname + window.location.search);
        }
        var row = document.querySelector('#incidents-content tr.table-active');
        if (row) row.classList.remove('table-active');
    }

    function loadIncidentDetail(id) {
        var seq = ++detailSeq;
        function onClose() { onIncidentPanelClose(seq); }
        selectedID = id;
        CSM.detailPanel.open({
            title: 'Incident',
            bodyHTML: '<div class="text-center text-muted py-4"><span class="spinner-border spinner-border-sm"></span> Loading...</div>',
            onClose: onClose
        });
        CSM.get('/api/v1/incidents/' + encodeURIComponent(id), { silent: true })
            .then(function(inc) {
                if (seq === detailSeq && selectedID === id) renderIncidentDetail(inc, onClose);
            })
            .catch(function(err) {
                if (seq !== detailSeq || selectedID !== id) return;
                if (err.status !== 404) {
                    var box = document.createElement('div');
                    CSM.loadError(box, function() { loadIncidentDetail(id); }, { title: 'Failed to load the incident', error: err });
                    CSM.detailPanel.open({ title: 'Incident', bodyNode: box, onClose: onClose });
                    return;
                }
                CSM.detailPanel.open({
                    title: 'Incident',
                    bodyHTML: CSM.emptyStateBlock({
                        icon: 'alert-circle',
                        title: 'Incident not found',
                        reason: 'The incident may have been compacted or the link is no longer valid.'
                    }),
                    footerHTML: '<button class="btn btn-outline-secondary btn-sm" type="button" data-incident-retry="' + CSM.attr(id) + '">Retry</button>',
                    onClose: onClose
                });
                var panel = CSM.detailPanel.element();
                var retry = panel && panel.querySelector('[data-incident-retry]');
                if (retry) retry.addEventListener('click', function() { loadIncidentDetail(this.getAttribute('data-incident-retry')); });
            });
    }

    function renderIncidentDetail(inc, onClose) {
        selectedID = inc.id || selectedID;
        var owner = inc.mailbox || inc.domain || inc.account || keySummary(inc.correlation_key) || 'unknown';
        var html = '';
        html += '<div class="row g-3 mb-3">';
        var incSourceIP = incidentSourceIP(inc);
        html += statBlock('Status', inc.status);
        html += statBlock('Severity', inc.severity || 'UNKNOWN');
        html += statBlock('Owner', owner);
        html += statBlock('Updated', CSM.fmtDate(inc.updated_at, {tz: true}));
        if (incSourceIP) {
            html += '<div class="col-sm-6 col-lg-3"><div class="subheader">Firewall</div><div class="h3 m-0 text-muted" id="csm-incident-fw-status">Checking...</div><div class="text-muted small font-monospace">' + CSM.esc(incSourceIP) + '</div></div>';
        }
        html += '</div>';
        var accountURL = CSM.accountURL(inc.account || (inc.correlation_key && inc.correlation_key.account));
        if (accountURL) {
            html += '<div class="mb-3"><a class="btn btn-ghost-secondary btn-sm" href="' + CSM.attr(accountURL) + '"><i class="ti ti-user"></i>&nbsp;Account page</a></div>';
        }
        html += '<div class="timeline-list">';
        var events = (inc.timeline || []).slice().sort(function(a, b) {
            return new Date(b.time).getTime() - new Date(a.time).getTime();
        });
        for (var i = 0; i < events.length; i++) {
            html += eventHTML(events[i]);
        }
        var actions = (inc.actions || []).slice().sort(function(a, b) {
            return new Date(b.time).getTime() - new Date(a.time).getTime();
        });
        for (var j = 0; j < actions.length; j++) {
            html += actionHTML(actions[j]);
        }
        html += '</div>';
        var footer = '';
        if (incSourceIP) {
            footer += '<button class="btn btn-danger btn-sm" id="csm-incident-block-btn" ' +
                'data-csm-block-ip="' + CSM.attr(incSourceIP) + '" ' +
                'title="Block this address" aria-label="Block this address">' +
                '<i class="ti ti-ban"></i>&nbsp;Block</button>';
        }
        footer += statusButton(inc, 'open', 'rotate-clockwise');
        footer += statusButton(inc, 'contained', 'shield-check');
        footer += statusButton(inc, 'resolved', 'circle-check');
        footer += statusButton(inc, 'dismissed', 'circle-x');
        CSM.detailPanel.open({
            title: kindLabel(inc.kind),
            bodyHTML: html,
            footerHTML: footer,
            onClose: onClose
        });
        CSM.initTimeAgo();
        if (incSourceIP) {
            attachFirewallStatus('csm-incident-fw-status', incSourceIP);
        }
        var panel = CSM.detailPanel.element();
        panel.querySelectorAll('[data-status-target]').forEach(function(btn) {
            btn.addEventListener('click', function() {
                setIncidentStatus(inc.id, this.getAttribute('data-status-target'));
            });
        });
        var blockBtn = panel.querySelector('#csm-incident-block-btn');
        if (blockBtn) {
            blockBtn.addEventListener('click', function() {
                blockIncidentIP(inc.id, this.getAttribute('data-csm-block-ip'), this);
            });
        }
    }

    // blockIncidentIP blocks the incident's address from the incident view.
    // The block is permanent: an operator reaching for this has already
    // decided, and the automatic ladder's expiring blocks are what let an
    // attacker walk in the first place.
    function blockIncidentIP(id, ip, btn) {
        if (!ip) return;
        return CSM.confirm('Block ' + ip + ' permanently?', { danger: true, okLabel: 'Block' }).then(function() {
            if (btn) btn.disabled = true;
            return CSM.post('/api/v1/block-ip', {
                ip: ip,
                reason: 'Blocked from incident ' + id,
                duration: '0', // the API reads 0 as permanent
                incident_id: id
            }).then(function(r) {
                if (r && r.warning) {
                    CSM.toast(r.warning, 'warning');
                } else {
                    CSM.toast('Blocked ' + ip, 'success');
                }
                if (selectedID === id) loadIncidentDetail(id);
            }).catch(function(err) {
                if (btn) btn.disabled = false;
                CSM.toast('Block failed: ' + (err && err.message ? err.message : 'request failed'), 'error');
            });
        }, function() { /* cancelled */ });
    }

    function statusButton(inc, status, icon) {
        var disabled = inc.status === status ? ' disabled' : '';
        return '<button class="btn btn-outline-secondary btn-sm" data-status-target="' + CSM.attr(status) + '"' + disabled + ' title="Mark ' + CSM.attr(status) + '" aria-label="Mark ' + CSM.attr(status) + '">' +
            '<i class="ti ti-' + CSM.attr(icon) + '"></i></button>';
    }

    // incidentBulk drives the selection on the correlated list. It resolves
    // the select-all box by selector because each render replaces the table.
    var _incidentBulk = null;
    var _incidentBulkInFlight = false;
    function incidentBulk() {
        if (!_incidentBulk) {
            _incidentBulk = CSM.bulk({
                rowCheckboxSelector: '.incident-cb',
                selectAllSelector: '#incidents-select-all',
                valueAttr: 'data-incident-id',
                onChange: function(n) {
                    var bar = document.getElementById('incidents-bulk-bar');
                    if (bar) bar.hidden = n === 0;
                    var count = document.getElementById('incidents-selected-count');
                    if (count) count.textContent = String(n);
                }
            });
        }
        return _incidentBulk;
    }

    // bulkSetStatus changes each selected incident in turn and stops at the
    // first failure, so the report says exactly which part was applied.
    function bulkSetStatus(status) {
        if (_incidentBulkInFlight) return;
        var ids = incidentBulk().selectedValues();
        if (ids.length === 0) return;
        _incidentBulkInFlight = true;
        CSM.confirm('Mark ' + ids.length + ' incident(s) ' + status + '?').then(function() {
            var done = 0;
            function next() {
                if (done >= ids.length) return Promise.resolve();
                return CSM.post('/api/v1/incidents/' + encodeURIComponent(ids[done]) + '/status', {
                    status: status,
                    details: 'web-ui'
                }).then(function() {
                    done++;
                    return next();
                });
            }
            return next().then(function() {
                CSM.toast('Marked ' + done + ' incident(s) ' + status, 'success');
            }, function(err) {
                CSM.toast('Updated ' + done + ' of ' + ids.length + ' incident(s); the rest were not sent: ' + (err && err.message ? err.message : 'request failed'), 'error');
            }).then(function() {
                _incidentBulkInFlight = false;
                incidentBulk().clear();
                loadIncidents();
            });
        }, function() { _incidentBulkInFlight = false; });
    }

    document.querySelectorAll('#incidents-bulk-bar [data-bulk-status]').forEach(function(btn) {
        btn.addEventListener('click', function() { bulkSetStatus(this.getAttribute('data-bulk-status')); });
    });
    var bulkCancel = document.getElementById('incidents-bulk-cancel');
    if (bulkCancel) bulkCancel.addEventListener('click', function() { incidentBulk().clear(); });

    function setIncidentStatus(id, status) {
        return CSM.post('/api/v1/incidents/' + encodeURIComponent(id) + '/status', {
            status: status,
            details: 'web-ui'
        }).then(function() {
            CSM.toast('Incident updated', 'success');
            loadIncidents();
            if (selectedID === id) loadIncidentDetail(id);
        }).catch(function(err) {
            CSM.toast('Incident not updated: ' + (err && err.message ? err.message : 'request failed'), 'error');
        });
    }

    function statBlock(label, value) {
        return '<div class="col-6 col-lg-3"><div class="text-muted small">' + CSM.esc(label) + '</div><div class="fw-semibold text-truncate">' + CSM.esc(value || 'unknown') + '</div></div>';
    }

    function eventHTML(e) {
        // The correlator marks elided events with one synthetic entry.
        if (e.kind === 'truncated') {
            return '<div class="d-flex mb-2 align-items-start">' +
                '<div class="text-nowrap me-3 text-muted small csm-mw-80" data-timestamp="' + CSM.attr(e.time) + '" data-time-ago="' + CSM.attr(e.time) + '">' + CSM.esc(CSM.timeAgo(e.time)) + '</div>' +
                '<div class="me-2"><span class="badge bg-secondary-lt">Gap</span></div>' +
                '<div class="csm-break-word text-muted">' + CSM.esc(e.message || '') + '</div></div>';
        }
        var bits = [];
        if (e.pid) bits.push('pid=' + e.pid);
        if (e.uid) bits.push('uid=' + e.uid);
        if (e.process) bits.push(e.process);
        if (e.remote_ip) bits.push(e.remote_ip);
        if (e.path) bits.push(e.path);
        return '<div class="d-flex mb-2 align-items-start">' +
            '<div class="text-nowrap me-3 text-muted small csm-mw-80" data-timestamp="' + CSM.attr(e.time) + '" data-time-ago="' + CSM.attr(e.time) + '">' + CSM.esc(CSM.timeAgo(e.time)) + '</div>' +
            '<div class="me-2"><span class="badge bg-azure-lt">Finding</span></div>' +
            '<div class="csm-break-word"><div class="fw-semibold">' + CSM.esc(e.check || e.kind || 'finding') + '</div>' +
            '<div>' + CSM.esc(e.message || '') + '</div>' +
            (bits.length ? '<div class="text-muted small mt-1">' + CSM.esc(bits.join(', ')) + '</div>' : '') +
            '</div></div>';
    }

    function actionHTML(a) {
        return '<div class="d-flex mb-2 align-items-start">' +
            '<div class="text-nowrap me-3 text-muted small csm-mw-80" data-timestamp="' + CSM.attr(a.time) + '" data-time-ago="' + CSM.attr(a.time) + '">' + CSM.esc(CSM.timeAgo(a.time)) + '</div>' +
            '<div class="me-2"><span class="badge bg-green-lt">Action</span></div>' +
            '<div class="csm-break-word"><div class="fw-semibold">' + CSM.esc(a.action || 'action') + '</div>' +
            '<div>' + CSM.esc(a.result || '') + '</div>' +
            (a.details ? '<div class="text-muted small mt-1">' + CSM.esc(a.details) + '</div>' : '') +
            '</div></div>';
    }

    function keySummary(key) {
        if (!key) return '';
        return key.mailbox || key.domain || key.account || key.remote_ip || (key.pid ? 'pid=' + key.pid : '') || (key.uid ? 'uid=' + key.uid : '');
    }

    function loadTimeline() {
        var query = document.getElementById('incident-query').value.trim();
        if (!query) return;
        var hours = currentHours();
        var isIP = CSM.validateIP(query);
        var url = '/api/v1/incident?hours=' + hours;
        if (isIP) { url += '&ip=' + encodeURIComponent(query); }
        else { url += '&account=' + encodeURIComponent(query); }

        var container = document.getElementById('incident-content');
        container.innerHTML = '<div class="card-body text-center text-muted py-4"><span class="spinner-border spinner-border-sm"></span> Searching...</div>';

        var seq = ++timelineSeq;
        CSM.get(url, { silent: true })
            .then(function(data) { if (seq === timelineSeq) renderTimeline(data); })
            .catch(function(err) {
                if (seq === timelineSeq) CSM.loadError(container, loadTimeline, { title: 'Failed to load the timeline', error: err });
            });
    }

    function renderTimeline(data) {
        var container = document.getElementById('incident-content');
        var events = data.items;
        if (events.length === 0) {
            container.innerHTML = '<div class="card-body">' + CSM.emptyStateBlock({ icon: 'search', title: 'No events', reason: 'No events found for this query.' }) + '</div>';
            return;
        }

        var html = '<div class="card-body">';
        var found = data.total > events.length ? events.length + ' of ' + data.total : events.length;
        html += '<div class="text-muted small mb-3">' + found + ' events found</div>';
        html += '<button class="btn btn-ghost-secondary btn-sm mb-3" id="incident-export"><i class="ti ti-download"></i>&nbsp;Export CSV</button>';
        html += '<div class="timeline-list">';

        for (var i = 0; i < events.length; i++) {
            var e = events[i];
            // Timeline entries without a severity are actions, shown as INFO.
            var evSev = CSM.severity(e.severity);
            var sevClass = evSev.level < 0 ? 'secondary' : evSev.cls;
            var sevLabel = evSev.level < 0 ? 'INFO' : evSev.label;
            var typeLabel = e.type === 'finding' ? 'Finding' : e.type === 'action' ? 'Action' : 'Event';
            var ago = CSM.timeAgo(e.timestamp);

            html += '<div class="d-flex mb-2 align-items-start">';
            html += '<div class="text-nowrap me-3 text-muted small csm-mw-80" data-timestamp="' + CSM.esc(e.timestamp) + '" data-time-ago="' + CSM.esc(e.timestamp) + '">' + CSM.esc(ago) + '</div>';
            html += '<div class="me-2"><span class="badge badge-' + sevClass + '">' + sevLabel + '</span></div>';
            html += '<div class="me-2"><span class="badge bg-azure-lt">' + CSM.esc(typeLabel) + '</span></div>';
            html += '<div class="csm-break-word">' + CSM.esc(e.summary);
            if (e.details) {
                html += '<div class="text-muted small mt-1 csm-detail">' + CSM.esc(e.details) + '</div>';
            }
            html += '</div></div>';
        }

        html += '</div></div>';
        container.innerHTML = html;
        CSM.truncationNote(container.querySelector('.card-body'), data.truncated, 'events');
        CSM.initTimeAgo();

        var exportBtn = document.getElementById('incident-export');
        if (exportBtn) {
            exportBtn.addEventListener('click', function() {
                var rows = events.map(function(ev) {
                    return {
                        timestamp: ev.timestamp || '',
                        severity: CSM.severity(ev.severity).label,
                        type: ev.type || '',
                        summary: ev.summary || '',
                        details: ev.details || ''
                    };
                });
                CSM.exportTable(rows, [
                    { key: 'timestamp', label: 'Timestamp' },
                    { key: 'severity', label: 'Severity' },
                    { key: 'type', label: 'Type' },
                    { key: 'summary', label: 'Summary' },
                    { key: 'details', label: 'Details' }
                ], 'csv', 'csm-incident-' + new Date().toISOString().slice(0, 10));
            });
        }
    }

    document.getElementById('incidents-tab').addEventListener('click', function() { switchTab('incidents'); });
    document.getElementById('timeline-tab').addEventListener('click', function() { switchTab('timeline'); });
    var groupedTabBtn = document.getElementById('grouped-tab');
    if (groupedTabBtn) groupedTabBtn.addEventListener('click', function() { switchTab('grouped'); });
    // Arrow keys, Home and End move between the tabs, as in any tab list.
    var tabList = document.querySelector('[role="tablist"]');
    if (tabList) tabList.addEventListener('keydown', function(e) {
        var tabs = Array.prototype.slice.call(tabList.querySelectorAll('[role="tab"]'));
        var at = tabs.indexOf(e.target);
        if (at < 0) return;
        var next = -1;
        if (e.key === 'ArrowRight') next = (at + 1) % tabs.length;
        else if (e.key === 'ArrowLeft') next = (at - 1 + tabs.length) % tabs.length;
        else if (e.key === 'Home') next = 0;
        else if (e.key === 'End') next = tabs.length - 1;
        if (next < 0) return;
        e.preventDefault();
        tabs[next].click();
        tabs[next].focus();
    });
    var groupedRefresh = document.getElementById('grouped-refresh-btn');
    if (groupedRefresh) groupedRefresh.addEventListener('click', loadGroups);
    var groupedStatus = document.getElementById('grouped-status-filter');
    if (groupedStatus) groupedStatus.addEventListener('change', function() { groupedPageOffset = 0; loadGroups(); });
    var groupedKind = document.getElementById('grouped-kind-filter');
    if (groupedKind) groupedKind.addEventListener('change', function() { groupedPageOffset = 0; loadGroups(); });
    var groupedPageSize = document.getElementById('grouped-page-size');
    if (groupedPageSize) groupedPageSize.addEventListener('change', function() { groupedPageOffset = 0; loadGroups(); });
    document.getElementById('incidents-refresh-btn').addEventListener('click', loadIncidents);
    document.getElementById('incident-status-filter').addEventListener('change', function() {
        closeSelectedIncident();
        pageOffset = 0;
        loadIncidents();
    });
    var pageSizeSel = document.getElementById('incident-page-size');
    if (pageSizeSel) {
        pageSizeSel.addEventListener('change', function() {
            pageOffset = 0;
            loadIncidents();
        });
    }
    document.getElementById('incident-search-btn').addEventListener('click', loadTimeline);
    document.getElementById('incident-query').addEventListener('keydown', function(e) {
        if (e.key === 'Enter') loadTimeline();
    });
    document.querySelectorAll('.incident-hours-btn').forEach(function(btn) {
        btn.addEventListener('click', function() {
            var picked = this;
            document.querySelectorAll('.incident-hours-btn').forEach(function(b) {
                b.classList.toggle('active', b === picked);
                b.setAttribute('aria-pressed', b === picked ? 'true' : 'false');
            });
            if (document.getElementById('incident-query').value.trim()) loadTimeline();
        });
    });

    var params = new URLSearchParams(window.location.search);
    var preIP = params.get('ip');
    var preAccount = params.get('account');
    if (preIP || preAccount) {
        switchTab('timeline');
        document.getElementById('incident-query').value = preIP || preAccount;
        loadTimeline();
    } else {
        var pendingIncidentID = incidentIDFromHash();
        if (pendingIncidentID) loadIncidentDetail(pendingIncidentID);
        loadIncidents();
    }

    // A new finding can open or grow an incident. Reload the list, but not
    // under a selection the operator is building for a bulk change.
    if (CSM.live) CSM.live.onFinding(function() {
        if (_incidentBulkInFlight || incidentBulk().selectedCount() > 0) return;
        if (activeTab === 'grouped') loadGroups();
        else if (activeTab === 'incidents') loadIncidents();
    });

    if (CSM.refresh) CSM.refresh.onRefresh(function() {
        if (activeTab === 'grouped') loadGroups();
        else if (activeTab === 'timeline') {
            if (document.getElementById('incident-query').value.trim()) loadTimeline();
        } else loadIncidents();
    });

    window.addEventListener('hashchange', function() {
        var id = incidentIDFromHash();
        if (!id) {
            selectedID = '';
            CSM.detailPanel.close();
            highlightSelectedIncident();
            return;
        }
        switchTab('incidents');
        openIncident(id, false);
    });
})();
