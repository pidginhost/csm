// CSM Firewall page

(function() {

var _fwBlockedData = [];
var _fwSetView = function() {};
var _fwTables = {};
var _fwAuditSeq = 0;
var _fwAuditURL = '';

function removeTableControls(id) {
    var el = document.getElementById(id);
    if (el) el.remove();
}

function resetFirewallTable(name, controlsId) {
    if (_fwTables[name] && typeof _fwTables[name].destroy === 'function') {
        _fwTables[name].destroy();
    }
    _fwTables[name] = null;
    if (controlsId) removeTableControls(controlsId);
}

function formatReason(reason, fallback) {
    return CSM.esc(reason || fallback || '-');
}

// formatExpiresBadge shows how long a block has left, counting down from its
// expiry instant; a block without one is permanent.
function formatExpiresBadge(expiresAt) {
    if (!expiresAt) {
        return '<span class="badge bg-red-lt">Permanent</span>';
    }
    return '<span class="badge bg-azure-lt" data-time-ago="' + CSM.attr(expiresAt) + '" title="' + CSM.attr(CSM.fmtDate(expiresAt)) + '">' +
        CSM.esc(CSM.timeAgo(expiresAt)) + '</span>';
}

// expiresSort is an Expires cell's sort key: the expiry instant, with
// permanent entries last.
function expiresSort(expiresAt) {
    return (expiresAt && CSM.parseTimestamp(expiresAt)) || 9e15;
}

function formatGeo(geo) {
    if (!geo || geo.error || !geo.country) return '-';
    var html = CSM.countryFlag(geo.country) + ' ' + CSM.esc(geo.country);
    if (geo.as_org) html += ' <span class="text-muted small">' + CSM.esc(geo.as_org) + '</span>';
    return html;
}

function humanizeAction(action) {
    return CSM.esc((action || '').replace(/_/g, ' '));
}

function renderStatusBadge(enabled, onLabel, offLabel) {
    return enabled ? '<span class="badge bg-green-lt">' + onLabel + '</span>' : '<span class="badge bg-secondary-lt">' + offLabel + '</span>';
}

function sourceLabel(source) {
    var labels = {
        web_ui: 'Web UI',
        cli: 'CLI',
        auto_response: 'Auto-response',
        challenge: 'Challenge',
        whitelist: 'Whitelist',
        dyndns: 'DynDNS',
        system: 'System',
        config: 'Config',
        unknown: 'Unknown'
    };
    return labels[source] || 'Unknown';
}

function sourceBadge(source) {
    var cls = {
        web_ui: 'bg-blue-lt',
        cli: 'bg-indigo-lt',
        auto_response: 'bg-red-lt',
        challenge: 'bg-yellow-lt',
        whitelist: 'bg-green-lt',
        dyndns: 'bg-cyan-lt',
        system: 'bg-secondary-lt',
        config: 'bg-purple-lt',
        unknown: 'bg-secondary-lt'
    };
    return '<span class="badge ' + (cls[source] || 'bg-secondary-lt') + '">' + CSM.esc(sourceLabel(source)) + '</span>';
}

function classifyLifetime(item) {
    return item && item.expires_at ? 'temporary' : 'permanent';
}

function extractLookupIP(target) {
    if (!target) return '';
    if (CSM.validateIP(target)) return target;
    if (target.indexOf('/') > 0) {
        var base = target.split('/')[0];
        if (CSM.validateIP(base)) return base;
    }
    if (target.indexOf('.') >= 0 && target.indexOf(':') > 0) {
        var ipv4 = target.split(':')[0];
        if (CSM.validateIP(ipv4)) return ipv4;
    }
    return '';
}

function setAuditSearch(value) {
    var el = document.getElementById('fw-audit-search');
    if (!el) return;
    el.value = value || '';
    el.dispatchEvent(new Event('input', { bubbles: true }));
}

function currentAuditURL() {
    var url = '/api/v1/firewall/audit?limit=50';
    var params = [];
    var search = document.getElementById('fw-audit-search');
    var action = document.getElementById('fw-audit-action-filter');
    var source = document.getElementById('audit-source-filter');
    if (search && search.value.trim()) params.push('search=' + encodeURIComponent(search.value.trim()));
    if (action && action.value && action.value !== 'all') params.push('action=' + encodeURIComponent(action.value));
    if (source && source.value && source.value !== 'all') params.push('source=' + encodeURIComponent(source.value));
    if (!params.length) return url;
    return url + '&' + params.join('&');
}

function switchFirewallView(name) {
    _fwSetView(name, true);
}

// inspectIP is the cross-view shortcut wired to per-row Inspect buttons
// (Blocks, Allow Rules, audit table). The Inspect IP form on the Overview
// card calls loadLookup directly; this helper only matters when the user is
// on a different subview and wants to jump back to Overview's lookup panel.
function inspectIP(ip) {
    if (!ip) return;
    var input = document.getElementById('lookup-ip');
    if (input) input.value = ip;
    switchFirewallView('overview');
    loadLookup(ip);
}

// closeAuditExpansion removes any open audit inspect expansion row.
// Called when the audit table is filtered, searched, or reloaded so the
// expansion can't end up orphaned below a now-hidden parent row.
function closeAuditExpansion() {
    var el = document.getElementById('fw-audit-content');
    if (!el) return;
    var rows = el.querySelectorAll('tr.audit-inspect-row');
    for (var i = 0; i < rows.length; i++) {
        rows[i].parentNode.removeChild(rows[i]);
    }
}

// toggleAuditInspect opens an inline details row directly below the clicked
// Inspect button in the "Recent Firewall Activity" table. Clicking Inspect
// again on the same row (or clicking Inspect on a different row) collapses
// any existing expansion first. This keeps the user anchored in place
// instead of jumping to the top-of-page Lookup section.
function toggleAuditInspect(btn, ip) {
    if (!ip) return;
    var row = btn.closest('tr');
    if (!row) return;
    var tbody = row.parentNode;
    if (!tbody) return;

    // Any previously-open expansion row for this table is removed first.
    // Only one expansion may be visible at a time — matches the mental
    // model of a master/detail pane.
    var existing = tbody.querySelector('tr.audit-inspect-row');
    var wasThisRow = existing && existing.previousElementSibling === row;
    if (existing) {
        existing.parentNode.removeChild(existing);
    }
    if (wasThisRow) {
        // Second click on the same row — caller wanted to collapse, done.
        return;
    }

    var colCount = row.children.length || 6;
    var expansion = document.createElement('tr');
    expansion.className = 'audit-inspect-row';
    expansion.setAttribute('data-ip', ip);

    var cell = document.createElement('td');
    cell.colSpan = colCount;
    cell.className = 'bg-body-tertiary border-top-0';

    var body = document.createElement('div');
    body.className = 'audit-inspect-body p-3';
    var loading = document.createElement('div');
    loading.className = 'text-muted';
    var spinner = document.createElement('span');
    spinner.className = 'spinner-border spinner-border-sm me-2';
    loading.appendChild(spinner);
    loading.appendChild(document.createTextNode('Checking firewall and GeoIP status for '));
    var ipCode = document.createElement('code');
    ipCode.textContent = ip;
    loading.appendChild(ipCode);
    body.appendChild(loading);

    cell.appendChild(body);
    expansion.appendChild(cell);
    row.parentNode.insertBefore(expansion, row.nextSibling);

    // Inline expansion should NOT trigger the audit filter + reload side
    // effects the top-of-page Lookup section does — that would reshuffle
    // the table under the user's cursor. Render details only.
    renderIPDetails(ip, body);
}

function loadStatus() {
    CSM.get('/api/v1/firewall/status', {silent: true})
        .then(function(d) {
            // The loader fills the cards inside #fw-status, so an error from
            // an earlier poll is cleared here rather than wiped by a rebuild.
            CSM.clearLoadError(document.getElementById('fw-status'));
            var allowedTotal = (d.allowed_count || 0) + (d.port_allow_count || 0);
            var countryCount = (d.country_block || []).length;
            var dynDNSCount = (d.dyndns_hosts || []).length;

            document.getElementById('fw-enabled').innerHTML = d.enabled ? '<span class="text-success">ACTIVE</span>' : '<span class="text-muted">DISABLED</span>';
            document.getElementById('fw-status-meta').textContent = 'IPv6 ' + (d.ipv6 ? 'on' : 'off') + ' • drop logging ' + (d.log_dropped ? 'on' : 'off');
            document.getElementById('fw-blocked').textContent = d.blocked_count || 0;
            document.getElementById('fw-blocked-meta').textContent = (d.blocked_temporary || 0) + ' temporary • ' + (d.blocked_permanent || 0) + ' permanent';
            document.getElementById('fw-subnets').textContent = d.blocked_net_count || 0;
            document.getElementById('fw-subnets-meta').textContent = (d.deny_ip_limit || 'unlimited') + ' deny limit';
            document.getElementById('fw-allowed').textContent = allowedTotal;
            document.getElementById('fw-allowed-meta').textContent = (d.allow_temporary || 0) + ' temporary • ' + (d.port_allow_count || 0) + ' port exceptions';
            document.getElementById('fw-geo-summary').textContent = countryCount + dynDNSCount;
            document.getElementById('fw-geo-meta').textContent = countryCount + ' countries • ' + dynDNSCount + ' DynDNS hosts';

            var highlights = [
                '<span class="badge bg-blue-lt">Infra IPs: ' + (d.infra_count || 0) + '</span>',
                '<span class="badge bg-azure-lt">Restricted TCP: ' + ((d.restricted_tcp || []).length || 0) + '</span>',
                '<span class="badge bg-yellow-lt">Port flood rules: ' + (d.port_flood_rules || 0) + '</span>',
                '<span class="badge bg-orange-lt">Conn limit: ' + (d.conn_limit || 'off') + '</span>'
            ];
            document.getElementById('fw-highlights').innerHTML = highlights.join('');

            var flags = [
                renderStatusBadge(d.syn_flood_protection, 'SYN flood protection', 'SYN flood off'),
                renderStatusBadge(d.udp_flood, 'UDP flood protection', 'UDP flood off'),
                renderStatusBadge(d.smtp_block, 'SMTP block', 'SMTP open'),
                renderStatusBadge(d.log_dropped, 'Drop logging', 'Drop logging off'),
                renderStatusBadge(d.ipv6, 'IPv6 enabled', 'IPv6 disabled')
            ];
            if (countryCount > 0) flags.push('<span class="badge bg-red-lt">Country blocks: ' + countryCount + '</span>');
            if (dynDNSCount > 0) flags.push('<span class="badge bg-blue-lt">DynDNS hosts: ' + dynDNSCount + '</span>');
            document.getElementById('fw-config-flags').innerHTML = flags.join('');

            function portList(ports) {
                return '<code class="small">' + ((ports || []).length ? CSM.esc((ports || []).join(', ')) : 'none') + '</code>';
            }

            var passiveFtp = d.passive_ftp && d.passive_ftp.length >= 2 && d.passive_ftp[0] > 0 && d.passive_ftp[1] > 0
                ? d.passive_ftp[0] + '-' + d.passive_ftp[1]
                : 'not configured';

            var infraList = d.infra_ips || [];
            var countryList = d.country_block || [];
            var dynHosts = d.dyndns_hosts || [];

            // The template carries each row and its setting name; this fills
            // the value cell named by data-fw-config.
            var config = {
                tcp_in: portList(d.tcp_in),
                tcp_out: portList(d.tcp_out),
                udp_in: portList(d.udp_in),
                udp_out: portList(d.udp_out),
                restricted_tcp: portList(d.restricted_tcp),
                passive_ftp: '<code>' + CSM.esc(passiveFtp) + '</code>',
                infra_ips: infraList.length ? '<code class="small">' + CSM.esc(infraList.join(', ')) + '</code>' : '<span class="text-danger">none configured</span>',
                conn_rate: (d.conn_rate_limit || 0) + '/min per IP',
                conn_limit: d.conn_limit || 'disabled',
                deny_limit: d.deny_ip_limit || 'unlimited',
                country_block: countryList.length ? '<code class="small">' + CSM.esc(countryList.join(', ')) + '</code>' : '<span class="text-muted">none</span>',
                dyndns_allow: dynHosts.length ? '<code class="small">' + CSM.esc(dynHosts.join(', ')) + '</code>' : '<span class="text-muted">none</span>',
                port_flood_rules: d.port_flood_rules || 0
            };
            var configCells = document.querySelectorAll('#fw-config [data-fw-config]');
            for (var ci = 0; ci < configCells.length; ci++) {
                configCells[ci].innerHTML = config[configCells[ci].getAttribute('data-fw-config')];
            }
        })
        .catch(function(err) {
            CSM.loadError(document.getElementById('fw-status'), loadStatus, { title: 'Failed to load firewall status', error: err });
        });
}

function loadSubnets() {
    CSM.get('/api/v1/firewall/subnets', {silent: true})
        .then(function(data) {
            var subs = data.items;
            var el = document.getElementById('subnet-content');
            resetFirewallTable('subnets', 'subnets-table-controls');
            if (!subs || subs.length === 0) {
                el.innerHTML = '<div class="card-body text-center text-muted py-3">No blocked subnets.</div>';
                return;
            }

            var h = '<div class="table-responsive"><table class="table table-vcenter card-table" id="subnets-table">';
            h += '<thead><tr><th>CIDR</th><th>Location</th><th>Reason</th><th>Blocked</th><th>Expires</th><th>Action</th></tr></thead><tbody>';
            for (var i = 0; i < subs.length; i++) {
                var baseIP = subs[i].cidr.replace(/\/.*/, '');
                h += '<tr>';
                h += '<td><code class="csm-copy" title="Click to copy">' + CSM.esc(subs[i].cidr) + '</code></td>';
                h += '<td class="small text-muted text-nowrap geo-cell" data-ip="' + CSM.esc(baseIP) + '"></td>';
                h += '<td class="small"><div>' + formatReason(subs[i].reason, 'Blocked via CSM') + '</div><div class="mt-1">' + sourceBadge(subs[i].source || 'unknown') + '</div></td>';
                h += '<td class="small text-muted" data-timestamp="' + CSM.esc(subs[i].blocked_at || '') + '" data-time-ago="' + CSM.esc(subs[i].blocked_at || '') + '">' + CSM.esc(CSM.timeAgo(subs[i].blocked_at) || '-') + '</td>';
                h += '<td data-sort="' + expiresSort(subs[i].expires_at) + '">' + formatExpiresBadge(subs[i].expires_at) + '</td>';
                h += '<td><button class="btn btn-sm btn-outline-secondary remove-subnet-btn" data-cidr="' + CSM.esc(subs[i].cidr) + '">Remove</button></td>';
                h += '</tr>';
            }
            h += '</tbody></table></div>';
            el.innerHTML = h;

            _fwTables.subnets = new CSM.Table({ tableId: 'subnets-table', searchId: 'subnet-search', sortable: true, perPage: 10, stateKey: 'csm-firewall-subnets', mobileRowCard: true });
            enrichGeoIP(el);
            el.querySelectorAll('.remove-subnet-btn').forEach(function(btn) {
                btn.addEventListener('click', function() { removeSubnet(this.getAttribute('data-cidr')); });
            });
        })
        .catch(function(err) {
            CSM.loadError(document.getElementById('subnet-content'), loadSubnets, { title: 'Failed to load blocked subnets', error: err });
        });
}

// Bulk unblock selection. Only rows the table currently shows count: acting
// on hidden rows would let a narrowed filter mass-unblock entries the
// operator never saw. The shared bulk helper ignores checked rows that a
// later filter or page change hid.
var _blockedBulk = null;
function blockedBulk() {
    if (!_blockedBulk) {
        _blockedBulk = CSM.bulk({
            rowCheckboxSelector: '#blocked-table .fw-blocked-cb',
            selectAllSelector: '#select-all-blocked',
            valueAttr: 'data-ip',
            buttons: [{ el: document.getElementById('blocked-bulk-unblock-btn'), labelTemplate: 'Unblock selected ({n})' }]
        });
    }
    return _blockedBulk;
}

function getSelectedBlockedIPs() {
    return blockedBulk().selectedValues();
}

function updateBlockedBulkButton() {
    blockedBulk().refresh();
}

function blockedTableStateKey() {
    var oldKey = 'csm-firewall-blocked';
    var newKey = 'csm-firewall-blocked-selectable';
    try {
        if (localStorage.getItem(newKey) === null) {
            var raw = localStorage.getItem(oldKey);
            if (raw !== null) {
                var state = JSON.parse(raw);
                // The new checkbox is column zero; old sortable columns were
                // zero through four and now sit one position to the right.
                if (typeof state.sortCol === 'number' && state.sortCol >= 0 && state.sortCol <= 4) {
                    state.sortCol += 1;
                }
                localStorage.setItem(newKey, JSON.stringify(state));
            }
        }
    } catch (e) { /* localStorage may be unavailable or contain invalid JSON */ }
    return newKey;
}

function loadBlocked() {
    CSM.get('/api/v1/blocked-ips', {silent: true})
        .then(function(data) {
            var ips = data.items;
            var el = document.getElementById('blocked-content');
            resetFirewallTable('blocked', 'blocked-table-controls');
            if (!ips || ips.length === 0) {
                _fwBlockedData = [];
                el.innerHTML = '<div class="card-body text-center text-muted py-3">No blocked IPs.</div>';
                updateBlockedBulkButton();
                return;
            }

            _fwBlockedData = ips.map(function(b) {
                return {
                    ip: b.ip,
                    reason: b.reason || '',
                    source: b.source || 'unknown',
                    blocked_at: b.blocked_at || '',
                    expires: b.expires_at || '',
                    lifetime: classifyLifetime(b)
                };
            });

            var h = '<div class="table-responsive"><table class="table table-vcenter card-table table-sm" id="blocked-table"><thead><tr>';
            h += '<th class="w-1"><input type="checkbox" class="form-check-input" id="select-all-blocked" aria-label="Select all visible blocked IPs"></th>';
            h += '<th>IP</th><th>Location</th><th>Reason</th><th>Blocked</th><th>Expires</th><th>Action</th></tr></thead><tbody>';

            for (var i = 0; i < ips.length; i++) {
                var blockedAt = ips[i].blocked_at ? CSM.fmtDate(ips[i].blocked_at) : '-';
                var source = ips[i].source || 'unknown';
                var lifetime = classifyLifetime(ips[i]);
                h += '<tr data-source="' + CSM.esc(source) + '" data-lifetime="' + lifetime + '" data-index="' + i + '">';
                h += '<td><input type="checkbox" class="form-check-input fw-blocked-cb" data-ip="' + CSM.esc(ips[i].ip) + '" aria-label="Select ' + CSM.esc(ips[i].ip) + '"></td>';
                h += '<td><code class="csm-copy" title="Click to copy">' + CSM.esc(ips[i].ip) + '</code></td>';
                h += '<td class="small text-muted text-nowrap geo-cell" data-ip="' + CSM.esc(ips[i].ip) + '"></td>';
                h += '<td class="small"><div>' + formatReason(ips[i].reason, 'Blocked via CSM') + '</div><div class="mt-1">' + sourceBadge(source) + '</div></td>';
                h += '<td class="small text-muted" data-timestamp="' + CSM.esc(ips[i].blocked_at || '') + '">' + blockedAt + '</td>';
                h += '<td data-sort="' + expiresSort(ips[i].expires_at) + '">' + formatExpiresBadge(ips[i].expires_at) + '</td>';
                h += '<td class="text-nowrap">';
                h += '<div class="dropdown d-inline-block me-1">';
                h += '<button class="btn btn-sm btn-outline-primary dropdown-toggle" data-bs-toggle="dropdown">Respond</button>';
                h += '<div class="dropdown-menu dropdown-menu-end">';
                h += '<a class="dropdown-item fw-inspect-btn" href="#" data-ip="' + CSM.esc(ips[i].ip) + '"><i class="ti ti-search me-2"></i>Inspect</a>';
                h += '<a class="dropdown-item fw-clear-btn" href="#" data-ip="' + CSM.esc(ips[i].ip) + '"><i class="ti ti-eraser me-2"></i>Clear only</a>';
                h += '<a class="dropdown-item fw-temp-whitelist-btn" href="#" data-ip="' + CSM.esc(ips[i].ip) + '"><i class="ti ti-clock-check me-2"></i>Clear and allow 24h</a>';
                if (CSM.feature('cphulk')) h += '<a class="dropdown-item fw-cphulk-btn" href="#" data-ip="' + CSM.esc(ips[i].ip) + '"><i class="ti ti-door-exit me-2"></i>Flush cPHulk only</a>';
                h += '</div></div>';
                h += '<button class="btn btn-sm btn-outline-secondary fw-unblock-btn me-1" data-ip="' + CSM.esc(ips[i].ip) + '">Unblock</button>';
                h += '<button class="btn btn-sm btn-outline-warning fw-whitelist-btn" data-ip="' + CSM.esc(ips[i].ip) + '">Whitelist</button>';
                h += '</td>';
                h += '</tr>';
            }
            h += '</tbody></table></div>';
            el.innerHTML = h;

            _fwTables.blocked = new CSM.Table({
                tableId: 'blocked-table',
                perPage: 25,
                perPageSelectId: 'blocked-perpage',
                stateKey: blockedTableStateKey(),
                searchId: 'blocked-search',
                sortable: true,
                onRender: updateBlockedBulkButton,
                filters: [
                    { id: 'blocked-lifetime-filter', attr: 'data-lifetime' },
                    { id: 'blocked-source-filter', attr: 'data-source' }
                ]
            });
            if (document.getElementById('blocked-search').value) {
                document.getElementById('blocked-search').dispatchEvent(new Event('input', { bubbles: true }));
            }
            if (document.getElementById('blocked-lifetime-filter').value !== 'all') {
                document.getElementById('blocked-lifetime-filter').dispatchEvent(new Event('change', { bubbles: true }));
            }
            if (document.getElementById('blocked-source-filter').value !== 'all') {
                document.getElementById('blocked-source-filter').dispatchEvent(new Event('change', { bubbles: true }));
            }
            enrichGeoIP(el);

            el.querySelectorAll('.fw-unblock-btn').forEach(function(btn) {
                btn.addEventListener('click', function() { unblockIP(this.getAttribute('data-ip')); });
            });
            el.querySelectorAll('.fw-whitelist-btn').forEach(function(btn) {
                btn.addEventListener('click', function() { whitelistIP(this.getAttribute('data-ip'), 'permanent'); });
            });
            el.querySelectorAll('.fw-inspect-btn').forEach(function(btn) {
                btn.addEventListener('click', function(e) {
                    e.preventDefault();
                    inspectIP(this.getAttribute('data-ip'));
                });
            });
            el.querySelectorAll('.fw-clear-btn').forEach(function(btn) {
                btn.addEventListener('click', function(e) {
                    e.preventDefault();
                    clearThreatState(this.getAttribute('data-ip'));
                });
            });
            el.querySelectorAll('.fw-temp-whitelist-btn').forEach(function(btn) {
                btn.addEventListener('click', function(e) {
                    e.preventDefault();
                    whitelistIP(this.getAttribute('data-ip'), '24');
                });
            });
            el.querySelectorAll('.fw-cphulk-btn').forEach(function(btn) {
                btn.addEventListener('click', function(e) {
                    e.preventDefault();
                    flushCphulkOnly(this.getAttribute('data-ip'));
                });
            });

            updateBlockedBulkButton();

        })
        .catch(function(err) {
            CSM.loadError(document.getElementById('blocked-content'), loadBlocked, { title: 'Failed to load blocked IPs', error: err });
            updateBlockedBulkButton();
        });
}

function loadAllowed() {
    CSM.get('/api/v1/firewall/allowed', {silent: true})
        .then(function(data) {
            var el = document.getElementById('allowed-content');
            var allowed = data.allowed || [];
            var portAllowed = data.port_allowed || [];
            resetFirewallTable('allowed', 'allowed-table-controls');

            if (allowed.length === 0 && portAllowed.length === 0) {
                el.innerHTML = '<div class="card-body text-center text-muted py-3">No active allow rules.</div>';
                return;
            }

            var h = '<div class="card-body border-bottom">';
            h += '<div class="d-flex flex-wrap gap-2">';
            h += '<span class="badge bg-green-lt">IP allow rules: ' + allowed.length + '</span>';
            h += '<span class="badge bg-blue-lt">Port exceptions: ' + portAllowed.length + '</span>';
            h += '</div></div>';

            if (allowed.length > 0) {
                h += '<div class="table-responsive"><table class="table table-vcenter card-table table-sm" id="allowed-table">';
                h += '<thead><tr><th>IP</th><th>Location</th><th>Reason</th><th>Expires</th><th>Action</th></tr></thead><tbody>';
                for (var i = 0; i < allowed.length; i++) {
                    var expiresText = allowed[i].expires_at ? CSM.fmtDate(allowed[i].expires_at) : 'Permanent';
                    h += '<tr>';
                    h += '<td><code class="csm-copy" title="Click to copy">' + CSM.esc(allowed[i].ip) + '</code></td>';
                    h += '<td class="small text-muted text-nowrap geo-cell" data-ip="' + CSM.esc(allowed[i].ip) + '"></td>';
                    h += '<td class="small"><div>' + formatReason(allowed[i].reason, 'Allowed via CSM') + '</div><div class="mt-1">' + sourceBadge(allowed[i].source || 'unknown') + '</div></td>';
                    h += '<td data-sort="' + expiresSort(allowed[i].expires_at) + '">' + (allowed[i].expires_at ? '<div>' + expiresText + '</div><div class="text-muted small" data-time-ago="' + CSM.attr(allowed[i].expires_at) + '">' + CSM.esc(CSM.timeAgo(allowed[i].expires_at)) + '</div>' : formatExpiresBadge('')) + '</td>';
                    h += '<td><button class="btn btn-sm btn-outline-secondary remove-allow-btn" data-ip="' + CSM.esc(allowed[i].ip) + '">Remove</button></td>';
                    h += '</tr>';
                }
                h += '</tbody></table></div>';
            } else {
                h += '<div class="card-body text-muted small border-bottom">No active IP allow rules.</div>';
            }

            if (portAllowed.length > 0) {
                h += '<div class="card-body border-top">';
                h += '<div class="text-muted small mb-2">Port exceptions are shown for visibility. They are tracked separately from full-IP allow rules.</div>';
                h += '<div class="table-responsive"><table class="table table-vcenter table-sm mb-0">';
                h += '<thead><tr><th>IP</th><th>Port</th><th>Proto</th><th>Reason</th></tr></thead><tbody>';
                for (var j = 0; j < portAllowed.length; j++) {
                    h += '<tr>';
                    h += '<td><code class="csm-copy">' + CSM.esc(portAllowed[j].ip) + '</code></td>';
                    h += '<td><code>' + CSM.esc(String(portAllowed[j].port)) + '</code></td>';
                    h += '<td><span class="badge bg-blue-lt">' + CSM.esc(portAllowed[j].proto || 'tcp') + '</span></td>';
                    h += '<td class="small"><div>' + formatReason(portAllowed[j].reason, 'Port allow') + '</div><div class="mt-1">' + sourceBadge(portAllowed[j].source || 'unknown') + '</div></td>';
                    h += '</tr>';
                }
                h += '</tbody></table></div></div>';
            }

            el.innerHTML = h;
            if (allowed.length > 0) {
                _fwTables.allowed = new CSM.Table({ tableId: 'allowed-table', perPage: 15, searchId: 'allowed-search', sortable: true, stateKey: 'csm-firewall-allowed', mobileRowCard: true });
                el.querySelectorAll('.remove-allow-btn').forEach(function(btn) {
                    btn.addEventListener('click', function() { removeAllowRule(this.getAttribute('data-ip')); });
                });
                enrichGeoIP(el);
            }
        })
        .catch(function(err) {
            CSM.loadError(document.getElementById('allowed-content'), loadAllowed, { title: 'Failed to load allowed IPs', error: err });
        });
}

function loadWhitelist() {
    CSM.get('/api/v1/threat/whitelist', {silent: true})
        .then(function(data) {
            var ips = data.items;
            var el = document.getElementById('whitelist-content');
            resetFirewallTable('whitelist', 'whitelist-table-controls');
            if (!ips || ips.length === 0) {
                el.innerHTML = '<div class="card-body text-center text-muted py-3">No whitelisted IPs.</div>';
                return;
            }

            var h = '<div class="table-responsive"><table class="table table-vcenter card-table table-sm" id="whitelist-table">';
            h += '<thead><tr><th>IP</th><th>Status</th><th>Action</th></tr></thead><tbody>';
            for (var i = 0; i < ips.length; i++) {
                var wl = ips[i];
                var ip = typeof wl === 'string' ? wl : wl.ip;
                var configured = wl && wl.configured;
                var status = configured
                    ? '<span class="badge bg-blue-lt">Configured</span>'
                    : '<span class="badge bg-green-lt">Permanent</span>';
                if (!configured && wl && wl.expires_at) {
                    status = '<div><span class="badge bg-yellow-lt">Temporary</span></div><div class="text-muted small mt-1">' + CSM.fmtDate(wl.expires_at) + '</div>';
                }
                h += '<tr>';
                h += '<td><code class="csm-copy">' + CSM.esc(ip) + '</code></td>';
                h += '<td>' + status + '</td>';
                h += '<td>' + (configured
                    ? '<span class="text-muted small">Edit csm.yaml</span>'
                    : '<button class="btn btn-sm btn-outline-secondary wl-remove-btn" data-ip="' + CSM.esc(ip) + '">Remove</button>') + '</td>';
                h += '</tr>';
            }
            h += '</tbody></table></div>';
            el.innerHTML = h;

            _fwTables.whitelist = new CSM.Table({ tableId: 'whitelist-table', searchId: 'whitelist-search', sortable: true, perPage: 15, stateKey: 'csm-firewall-whitelist', mobileRowCard: true });
            el.querySelectorAll('.wl-remove-btn').forEach(function(btn) {
                btn.addEventListener('click', function() { removeWhitelist(this.getAttribute('data-ip')); });
            });
        })
        .catch(function(err) {
            CSM.loadError(document.getElementById('whitelist-content'), loadWhitelist, { title: 'Failed to load whitelisted IPs', error: err });
        });
}

function loadAudit() {
    var seq = ++_fwAuditSeq;
    _fwAuditURL = currentAuditURL();
    CSM.get(currentAuditURL(), {silent: true})
        .then(function(data) {
            if (seq !== _fwAuditSeq) return;
            var entries = data.items;
            var el = document.getElementById('fw-audit-content');
            resetFirewallTable('audit', 'firewall-audit-table-controls');
            if (!entries || entries.length === 0) {
                el.innerHTML = '<div class="card-body text-center text-muted py-3">No recent firewall activity.</div>';
                return;
            }

            var h = '<div class="table-responsive"><table class="table table-vcenter card-table table-sm" id="firewall-audit-table">';
            h += '<thead><tr><th>When</th><th>Action</th><th>Target</th><th>Reason</th><th>Duration</th><th>Inspect</th></tr></thead><tbody>';
            for (var i = 0; i < entries.length; i++) {
                var source = entries[i].source || 'unknown';
                var inspectIPValue = extractLookupIP(entries[i].ip || '');
                h += '<tr data-action="' + CSM.esc(entries[i].action || '') + '" data-source="' + CSM.esc(source) + '">';
                var ts = entries[i].timestamp || '';
                h += '<td data-timestamp="' + CSM.esc(ts) + '"><div data-time-ago="' + CSM.esc(ts) + '">' + CSM.esc(CSM.timeAgo(ts) || '-') + '</div><div class="text-muted small">' + CSM.esc(CSM.fmtDate(ts)) + '</div></td>';
                h += '<td><div><span class="badge bg-secondary-lt">' + humanizeAction(entries[i].action) + '</span></div><div class="mt-1">' + sourceBadge(source) + '</div></td>';
                h += '<td><code>' + CSM.esc(entries[i].ip || '-') + '</code></td>';
                h += '<td class="small">' + formatReason(entries[i].reason, '-') + '</td>';
                h += '<td class="small text-muted">' + CSM.esc(CSM.formatDuration(entries[i].duration_seconds) || '-') + '</td>';
                h += '<td>' + (inspectIPValue ? '<button class="btn btn-sm btn-outline-secondary audit-inspect-btn" data-ip="' + CSM.esc(inspectIPValue) + '">Inspect</button>' : '') + '</td>';
                h += '</tr>';
            }
            h += '</tbody></table></div>';
            el.innerHTML = h;
            _fwTables.audit = new CSM.Table({
                tableId: 'firewall-audit-table',
                perPage: 12,
                // The server already applied the typed search to raw values
                // the rows show reworded, so a second pass here would hide them.
                search: false,
                sortable: true,
                controlsId: 'firewall-audit-table-controls',
                filters: [
                    { id: 'fw-audit-action-filter', attr: 'data-action' },
                    { id: 'audit-source-filter', attr: 'data-source' }
                ]
            });
            if (document.getElementById('fw-audit-action-filter').value !== 'all') {
                document.getElementById('fw-audit-action-filter').dispatchEvent(new Event('change', { bubbles: true }));
            }
            if (document.getElementById('audit-source-filter').value !== 'all') {
                document.getElementById('audit-source-filter').dispatchEvent(new Event('change', { bubbles: true }));
            }
            el.querySelectorAll('.audit-inspect-btn').forEach(function(btn) {
                btn.addEventListener('click', function() {
                    toggleAuditInspect(this, this.getAttribute('data-ip'));
                });
            });
        })
        .catch(function(err) {
            if (seq !== _fwAuditSeq) return;
            CSM.loadError(document.getElementById('fw-audit-content'), loadAudit, { title: 'Failed to load firewall activity', error: err });
        });
}

// loadLookup is called from the top-of-page IP lookup form and from the
// dropdowns in the blocked / allowed / whitelist tables. It updates the
// top-of-page details panel AND filters the audit table to the target IP,
// so the user can see the history and state together.
function loadLookup(ip) {
    setAuditSearch(ip);
    loadAudit();
    renderIPDetails(ip, document.getElementById('lookup-result'));
}

// renderIPDetails does the pure "what do we know about this IP" rendering.
// Callable with any target element so the same UI can be used from the
// top-of-page Lookup panel (targetEl = #lookup-result) or from an inline
// audit-table expansion row. Action buttons are wired per-instance via
// scoped querySelector calls so multiple panels can coexist without
// conflicting IDs.
function renderIPDetails(ip, targetEl) {
    if (!targetEl) return;
    // Only the newest lookup may draw: the buttons act on the address shown.
    var seq = targetEl._ipDetailsSeq = (targetEl._ipDetailsSeq || 0) + 1;
    function current() { return targetEl._ipDetailsSeq === seq; }
    targetEl.innerHTML = '<div class="text-muted"><span class="spinner-border spinner-border-sm me-2"></span>Checking firewall and GeoIP status</div>';

    Promise.all([
        CSM.get('/api/v1/firewall/check?ip=' + encodeURIComponent(ip), {silent: true}),
        CSM.get('/api/v1/geoip?ip=' + encodeURIComponent(ip), { allowNonOK: true, silent: true }).catch(function() { return {}; })
    ]).then(function(results) {
        if (!current()) return;
        // A failed check rejects and lands in the catch below.
        var data = results[0] || {};
        var geo = results[1] || {};

        var state = [];
        if (data.permanent) state.push('<span class="badge bg-red-lt">Blocked</span>');
        if (data.temporary) state.push('<span class="badge bg-orange-lt">Temporary block</span>');
        if (data.cphulk) state.push('<span class="badge bg-yellow-lt">cPHulk match</span>');
        if (state.length === 0) state.push('<span class="badge bg-green-lt">No active block</span>');

        var details = '<div class="fw-lookup-target mb-2"><code>' + CSM.esc(ip) + '</code></div>';
        details += '<div class="d-flex flex-wrap gap-2 mb-3">' + state.join('') + '</div>';
        details += '<div class="row g-3">';
        details += '<div class="col-md-6"><div class="border rounded p-3 h-100">';
        details += '<div class="subheader mb-2">Firewall</div>';
        details += '<div class="small"><strong>Permanent:</strong> ' + formatReason(data.permanent, 'No') + '</div>';
        details += '<div class="small mt-2"><strong>Temporary:</strong> ' + formatReason(data.temporary, 'No') + '</div>';
        if (CSM.feature('cphulk')) details += '<div class="small mt-2"><strong>cPHulk:</strong> ' + (data.cphulk ? 'Yes' : 'No') + '</div>';
        details += '</div></div>';
        details += '<div class="col-md-6"><div class="border rounded p-3 h-100">';
        details += '<div class="subheader mb-2">GeoIP</div>';
        details += '<div class="small">' + formatGeo(geo) + '</div>';
        if (geo.city) details += '<div class="small text-muted mt-2">' + CSM.esc(geo.city) + '</div>';
        if (geo.asn) details += '<div class="small text-muted mt-2">AS' + CSM.esc(String(geo.asn)) + '</div>';
        details += '</div></div>';
        details += '</div>';
        details += '<div class="d-flex gap-2 flex-wrap mt-3">';
        if (data.permanent || data.temporary || data.cphulk) {
            details += '<button class="btn btn-outline-danger btn-sm lookup-unban-btn" data-ip="' + CSM.esc(ip) + '">Unban everywhere</button>';
        }
        details += '<button class="btn btn-outline-secondary btn-sm lookup-clear-btn" data-ip="' + CSM.esc(ip) + '">Clear only</button>';
        details += '<button class="btn btn-outline-warning btn-sm lookup-allow-btn" data-ip="' + CSM.esc(ip) + '">Clear and allow 24h</button>';
        if (CSM.feature('cphulk')) details += '<button class="btn btn-outline-primary btn-sm lookup-cphulk-btn" data-ip="' + CSM.esc(ip) + '">Flush cPHulk only</button>';
        details += '<button class="btn btn-outline-warning btn-sm lookup-whitelist-btn" data-ip="' + CSM.esc(ip) + '">Permanent whitelist</button>';
        details += '<a class="btn btn-ghost-secondary btn-sm" href="/threat?ip=' + encodeURIComponent(ip) + '" title="Reputation, attack history and score for this IP"><i class="ti ti-spy"></i>&nbsp;Threat Intel</a>';
        details += '</div>';
        targetEl.innerHTML = details;

        // Scope all action-button bindings to targetEl so inline expansion
        // rows and the top-of-page Lookup panel don't stomp on each other.
        function rerender() { if (current()) renderIPDetails(ip, targetEl); }
        var unbanBtn = targetEl.querySelector('.lookup-unban-btn');
        if (unbanBtn) {
            unbanBtn.addEventListener('click', function() { unbanEverywhere(this.getAttribute('data-ip')); });
        }
        var clearBtn = targetEl.querySelector('.lookup-clear-btn');
        if (clearBtn) {
            clearBtn.addEventListener('click', function() { clearThreatState(this.getAttribute('data-ip')); });
        }
        var allowBtn = targetEl.querySelector('.lookup-allow-btn');
        if (allowBtn) {
            allowBtn.addEventListener('click', function() { whitelistIP(ip, '24', rerender); });
        }
        var cphulkBtn = targetEl.querySelector('.lookup-cphulk-btn');
        if (cphulkBtn) {
            cphulkBtn.addEventListener('click', function() { flushCphulkOnly(this.getAttribute('data-ip')); });
        }
        var whitelistBtn = targetEl.querySelector('.lookup-whitelist-btn');
        if (whitelistBtn) {
            whitelistBtn.addEventListener('click', function() { whitelistIP(ip, 'permanent', rerender); });
        }
    }).catch(function(err) {
        if (!current()) return;
        CSM.loadError(targetEl, function() { renderIPDetails(ip, targetEl); }, { title: 'Failed to inspect ' + ip, error: err });
    });
}

// The change is live; a warning says what is still missing.
function toastDone(message, data) {
    if (data && data.warning) CSM.toast(message + '; ' + data.warning, 'warning');
    else CSM.toast(message, 'success');
}

function removeSubnet(cidr) {
    CSM.confirm('Remove subnet block ' + cidr + '?').then(function() {
        CSM.post('/api/v1/firewall/remove-subnet', { cidr: cidr }).then(function(data) {
            toastDone('Subnet block removed', data);
            loadSubnets();
            loadStatus();
            loadAudit();
        }).catch(function(e) { CSM.toast(CSM.errorText(e), 'error'); });
    }).catch(function(err) {
        if (!CSM.isCancel(err)) CSM.toast(CSM.errorText(err), 'error');
    });
}

function unblockIP(ip) {
    CSM.confirm('Unblock ' + ip + '?').then(function() {
        // After a release cPHulk alone can use the default 30s. Wait
        // for the server's deadline so we can report what took effect.
        CSM.post('/api/v1/unblock-ip', { ip: ip }, { timeoutMs: 0 }).then(function(data) {
            if (data && data.warning) CSM.toast('Unblocked ' + ip + '; ' + data.warning, 'warning');
            else CSM.toast('Unblocked ' + ip, 'success');
            refreshFirewallData();
        }).catch(function(e) { CSM.toast(CSM.errorText(e), 'error'); });
    }).catch(function(err) {
        if (!CSM.isCancel(err)) CSM.toast(CSM.errorText(err), 'error');
    });
}

function unbanEverywhere(ip) {
    CSM.confirm('Unban ' + ip + (CSM.feature('cphulk') ? ' from CSM and cPHulk?' : ' from CSM?')).then(function() {
        CSM.post('/api/v1/firewall/unban', { ip: ip }, { timeoutMs: 0 }).then(function(data) {
            var msg = 'Removed lockouts for ' + ip;
            if (data.subnet_removed) msg += ' (also removed subnet ' + data.subnet_removed + ')';
            if (data.warning) msg += '; ' + data.warning;
            if (data.subnet_kept) msg += '; still dropped by blocked subnet ' + data.subnet_kept + ', unblock that subnet to restore access';
            if (data.warning || data.subnet_kept) CSM.toast(msg, 'warning');
            else CSM.toast(msg, 'success');
            refreshFirewallData();
            loadLookup(ip);
        }).catch(function(e) { CSM.toast(CSM.errorText(e), 'error'); });
    }).catch(function(err) {
        if (!CSM.isCancel(err)) CSM.toast(CSM.errorText(err), 'error');
    });
}

function removeAllowRule(ip) {
    CSM.confirm('Remove allow rule for ' + ip + '?').then(function() {
        CSM.post('/api/v1/firewall/remove-allow', { ip: ip }).then(function(data) {
            toastDone('Allow rule removed', data);
            loadAllowed();
            loadStatus();
            loadAudit();
        }).catch(function(e) { CSM.toast(CSM.errorText(e), 'error'); });
    }).catch(function(err) {
        if (!CSM.isCancel(err)) CSM.toast(CSM.errorText(err), 'error');
    });
}

function clearThreatState(ip) {
    CSM.confirm('Clear firewall and threat state for ' + ip + ' without whitelisting it?').then(function() {
        CSM.post('/api/v1/threat/clear-ip', { ip: ip }, { timeoutMs: 0 }).then(function(data) {
            toastDone('Threat state cleared', data);
            refreshFirewallData();
            loadLookup(ip);
        }).catch(function(e) { CSM.toast(CSM.errorText(e), 'error'); });
    }).catch(function(err) {
        if (!CSM.isCancel(err)) CSM.toast(CSM.errorText(err), 'error');
    });
}

function flushCphulkOnly(ip) {
    CSM.confirm('Flush cPHulk login history for ' + ip + ' without changing firewall state?').then(function() {
        CSM.post('/api/v1/firewall/cphulk-clear', { ip: ip }).then(function() {
            CSM.toast('cPHulk history cleared', 'success');
            loadAudit();
            loadLookup(ip);
        }).catch(function(e) { CSM.toast(CSM.errorText(e), 'error'); });
    }).catch(function(err) {
        if (!CSM.isCancel(err)) CSM.toast(CSM.errorText(err), 'error');
    });
}

function whitelistIP(ip, durationHours, onSuccess) {
    var permanent = !durationHours || durationHours === 'permanent';
    var confirmMsg = permanent
        ? 'Whitelist ' + ip + ' permanently?\n\nThis will unblock the IP, add a firewall allow rule, and prevent future auto-blocking.'
        : 'Temporarily whitelist ' + ip + ' for ' + durationHours + ' hours?';
    CSM.confirm(confirmMsg, { danger: permanent, okLabel: permanent ? 'Whitelist' : 'OK' }).then(function() {
        var endpoint = permanent ? '/api/v1/threat/whitelist-ip' : '/api/v1/threat/temp-whitelist-ip';
        var payload = permanent ? { ip: ip } : { ip: ip, hours: Number.parseInt(durationHours, 10) };
        CSM.post(endpoint, payload, { timeoutMs: 0 }).then(function(data) {
            var msg = permanent ? 'IP whitelisted' : 'Temporary whitelist added';
            if (data && data.warning) CSM.toast(msg + '; ' + data.warning, 'warning');
            else CSM.toast(msg, 'success');
            refreshFirewallData();
            if (onSuccess) onSuccess();
        }).catch(function(e) { CSM.toast(CSM.errorText(e), 'error'); });
    }).catch(function(err) {
        if (!CSM.isCancel(err)) CSM.toast(CSM.errorText(err), 'error');
    });
}

function removeWhitelist(ip) {
    CSM.confirm('Remove ' + ip + ' from whitelist?').then(function() {
        CSM.post('/api/v1/threat/unwhitelist-ip', { ip: ip }).then(function(data) {
            toastDone('Removed from whitelist', data);
            loadWhitelist();
            loadStatus();
            loadAllowed();
        }).catch(function(e) { CSM.toast(CSM.errorText(e), 'error'); });
    }).catch(function(err) {
        if (!CSM.isCancel(err)) CSM.toast(CSM.errorText(err), 'error');
    });
}

function flushBlocked() {
    var blocked = Number.parseInt((document.getElementById('fw-blocked') || {}).textContent || '0', 10);
    var msg = 'This unblocks every dynamic IP block at once';
    if (!Number.isNaN(blocked) && blocked > 0) msg += ' (' + blocked + ' currently blocked)';
    msg += '. Subnet bans, allow rules, and whitelist entries are not touched. The action is recorded in the firewall audit log and cannot be undone individually.';
    confirmDangerAction(msg, 'FLUSH').then(function() {
        CSM.post('/api/v1/firewall/flush', {}).then(function(data) {
            toastDone('Blocked IPs flushed', data);
            refreshFirewallData();
        }).catch(function(e) { CSM.toast(CSM.errorText(e), 'error'); });
    }).catch(function(err) {
        if (!CSM.isCancel(err)) CSM.toast(CSM.errorText(err), 'error');
    });
}

function confirmDangerAction(message, token) {
    return CSM.prompt(message + '\n\nType ' + token + ' to continue.', '', { danger: true, okLabel: 'Flush' }).then(function(value) {
        if ((value || '').trim() !== token) {
            throw new Error('Confirmation token did not match');
        }
    });
}

function refreshFirewallData() {
    loadStatus();
    loadChallenges();
    loadBlocked();
    loadAllowed();
    loadSubnets();
    loadWhitelist();
    loadAudit();
}

// loadChallenges renders the proof-of-work challenge activity panel: live
// pending count, how many timeouts escalated to a hard block, cumulative routes
// per source check (since restart), and the most recent routes.
function loadChallenges() {
    CSM.get('/api/v1/challenge/stats', { silent: true })
        .then(function(d) {
            CSM.clearLoadError(document.getElementById('fw-chal-body'));
            document.getElementById('fw-chal-pending').textContent = d.pending || 0;
            document.getElementById('fw-chal-escalated').textContent = d.escalated || 0;

            var byCheck = d.routed_by_check || {};
            var rows = Object.keys(byCheck).map(function(k) { return [k, byCheck[k]]; });
            rows.sort(function(a, b) { return b[1] - a[1]; });
            var max = rows.length ? rows[0][1] : 0;
            var bc = document.getElementById('fw-chal-bychecks');
            if (rows.length === 0) {
                bc.innerHTML = '<div class="text-muted small">No challenges routed since restart.</div>';
            } else {
                bc.innerHTML = rows.map(function(r) {
                    var pct = max > 0 ? Math.max(3, Math.round(r[1] / max * 100)) : 0;
                    return '<div class="mb-2">' +
                        '<div class="d-flex justify-content-between"><span class="font-monospace small">' + CSM.esc(r[0]) + '</span>' +
                        '<span class="small text-secondary">' + r[1] + '</span></div>' +
                        '<div class="progress csm-progress-thin"><div class="progress-bar" data-pct="' + pct + '"></div></div>' +
                        '</div>';
                }).join('');
                bc.querySelectorAll('.progress-bar[data-pct]').forEach(function(el) {
                    el.style.width = el.getAttribute('data-pct') + '%';
                });
            }

            var recent = (d.recent || []).slice().reverse().slice(0, 8);
            var rc = document.getElementById('fw-chal-recent');
            if (recent.length === 0) {
                rc.innerHTML = '<tr><td colspan="3" class="text-muted small">None yet.</td></tr>';
            } else {
                rc.innerHTML = recent.map(function(e) {
                    var t = e.at ? CSM.fmtDate(e.at) : '';
                    return '<tr>' +
                        '<td class="text-muted small text-nowrap">' + CSM.esc(t) + '</td>' +
                        '<td class="font-monospace small">' + CSM.esc(e.ip || '') + '</td>' +
                        '<td><span class="badge bg-azure-lt">' + CSM.esc(e.check || '') + '</span></td>' +
                        '</tr>';
                }).join('');
            }
        })
        .catch(function(err) {
            // Refreshed on the shared auto-refresh poll, so a toast per failed
            // poll would spam; show the error in the panel instead and let
            // Retry, the next poll or Refresh fill it again.
            CSM.loadError(document.getElementById('fw-chal-body'), loadChallenges, { title: 'Failed to load challenge activity', error: err });
        });
}

function enrichGeoIP(container) {
    CSM.enrichGeoIP(container, { format: formatGeo, failText: '-' });
}

function updateTrustForm() {
    var modeEl = document.getElementById('trust-mode');
    var durationEl = document.getElementById('trust-duration');
    var reasonEl = document.getElementById('trust-reason');
    var reasonGroupEl = document.getElementById('trust-reason-group');
    var helpEl = document.getElementById('trust-help');
    var submitEl = document.getElementById('trust-submit-btn');
    if (!modeEl || !durationEl || !reasonEl || !reasonGroupEl || !helpEl || !submitEl) return;

    var mode = modeEl.value || 'firewall';
    if (mode === 'trusted') {
        durationEl.innerHTML = [
            '<option value="permanent">Permanent</option>',
            '<option value="24">24 hours</option>',
            '<option value="168">7 days</option>'
        ].join('');
        reasonGroupEl.classList.add('d-none');
        reasonEl.value = '';
        submitEl.innerHTML = '<i class="ti ti-shield-check"></i>&nbsp;Whitelist IP';
        helpEl.textContent = 'Whitelisting clears current blocks, adds a firewall allow rule, and prevents future auto-blocking until it expires or is removed.';
        return;
    }

    durationEl.innerHTML = [
        '<option value="24h">24 hours</option>',
        '<option value="7d">7 days</option>',
        '<option value="30d">30 days</option>',
        '<option value="0">Permanent</option>'
    ].join('');
    reasonGroupEl.classList.remove('d-none');
    reasonEl.placeholder = 'Reason for firewall allow rule';
    submitEl.innerHTML = '<i class="ti ti-shield-up"></i>&nbsp;Add allow rule';
    helpEl.textContent = 'Firewall allow rules bypass only the firewall. Threat systems may still flag or clear the IP separately.';
}

document.getElementById('block-form').addEventListener('submit', function(e) {
    e.preventDefault();
    var target = document.getElementById('block-target').value.trim();
    var reason = document.getElementById('block-reason').value.trim() || 'Blocked via CSM Web UI';
    var duration = document.getElementById('block-duration').value;
    if (!target) return;

    var isSubnet = target.indexOf('/') !== -1;
    if (isSubnet) {
        if (!CSM.validateCIDR(target)) {
            CSM.toast('Invalid CIDR format (e.g. 192.0.2.0/24)', 'error');
            return;
        }
    } else if (!CSM.validateIP(target)) {
        CSM.toast('Invalid IP address format', 'error');
        return;
    }

    var confirmLabel = isSubnet ? 'subnet ' + target : 'IP ' + target;
    var endpoint = isSubnet ? '/api/v1/firewall/deny-subnet' : '/api/v1/block-ip';
    var payload = isSubnet
        ? { cidr: target, reason: reason, duration: duration }
        : { ip: target, reason: reason, duration: duration };

    CSM.confirm('Block ' + confirmLabel + '?', { danger: true, okLabel: 'Block' }).then(function() {
        CSM.post(endpoint, payload).then(function(data) {
            toastDone('Blocked ' + target, data);
            document.getElementById('block-target').value = '';
            document.getElementById('block-reason').value = '';
            if (isSubnet) {
                loadSubnets();
                loadStatus();
                loadAudit();
                return;
            }
            refreshFirewallData();
        }).catch(function(e) { CSM.toast(CSM.errorText(e), 'error'); });
    }).catch(function(err) {
        if (!CSM.isCancel(err)) CSM.toast(CSM.errorText(err), 'error');
    });
});

document.getElementById('trust-form').addEventListener('submit', function(e) {
    e.preventDefault();
    var ip = document.getElementById('trust-ip').value.trim();
    var mode = document.getElementById('trust-mode').value;
    var duration = document.getElementById('trust-duration').value;
    var reason = document.getElementById('trust-reason').value.trim() || 'Allowed via CSM Web UI';
    if (!ip) return;
    if (!CSM.validateIP(ip)) {
        CSM.toast('Invalid IP address format', 'error');
        return;
    }

    if (mode === 'trusted') {
        whitelistIP(ip, duration, function() {
            document.getElementById('trust-ip').value = '';
            updateTrustForm();
        });
        return;
    }

    CSM.confirm('Add firewall allow rule for ' + ip + '?').then(function() {
        CSM.post('/api/v1/firewall/allow-ip', { ip: ip, reason: reason, duration: duration }).then(function(data) {
            toastDone('Allow rule added', data);
            document.getElementById('trust-ip').value = '';
            document.getElementById('trust-reason').value = '';
            loadAllowed();
            loadBlocked();
            loadStatus();
            loadAudit();
        }).catch(function(e) { CSM.toast(CSM.errorText(e), 'error'); });
    }).catch(function(err) {
        if (!CSM.isCancel(err)) CSM.toast(CSM.errorText(err), 'error');
    });
});

document.getElementById('lookup-form').addEventListener('submit', function(e) {
    e.preventDefault();
    var ip = document.getElementById('lookup-ip').value.trim();
    if (!ip) return;
    if (!CSM.validateIP(ip)) {
        CSM.toast('Invalid IP address format', 'error');
        return;
    }
    loadLookup(ip);
});

var flushBtn = document.getElementById('flush-blocked-btn');
if (flushBtn) flushBtn.addEventListener('click', flushBlocked);

var bulkUnblockBtn = document.getElementById('blocked-bulk-unblock-btn');
if (bulkUnblockBtn) {
    bulkUnblockBtn.addEventListener('click', function() {
        var ips = getSelectedBlockedIPs();
        if (ips.length === 0) return;
        if (ips.length > 500) {
            CSM.toast('Too many IPs selected (' + ips.length + '); the bulk limit is 500. Narrow the filter or page and repeat.', 'error');
            return;
        }
        CSM.confirm('Unblock ' + ips.length + ' selected IP(s)?\n\nThis also clears their auto-block threat rows' + (CSM.feature('cphulk') ? ' and cPHulk history.' : '.')).then(function() {
            CSM.post('/api/v1/unblock-bulk', { ips: ips }, { timeoutMs: 0 }).then(function(data) {
                var succeeded = data.succeeded || 0;
                var total = data.total || ips.length;
                if (succeeded < total) {
                    var msg = 'Unblocked ' + succeeded + ' of ' + total + ' IP(s); the rest failed or were already gone';
                    if (data.warning) msg += '; ' + data.warning;
                    CSM.toast(msg, 'warning');
                } else {
                    toastDone('Unblocked ' + succeeded + ' IP(s)', data);
                }
                if (data.undo_token) CSM.undo.offer({ token: data.undo_token, label: 'Unblocked ' + succeeded + ' IP(s)' });
                refreshFirewallData();
            }).catch(function(e) { CSM.toast(CSM.errorText(e), 'error'); });
        }).catch(function(err) {
            if (!CSM.isCancel(err)) CSM.toast(CSM.errorText(err), 'error');
        });
    });
}

var refreshBtn = document.getElementById('firewall-refresh-btn');
if (refreshBtn) refreshBtn.addEventListener('click', refreshFirewallData);

var trustMode = document.getElementById('trust-mode');
if (trustMode) {
    trustMode.addEventListener('change', updateTrustForm);
    updateTrustForm();
}

var auditResetBtn = document.getElementById('audit-reset-btn');
if (auditResetBtn) {
    auditResetBtn.addEventListener('click', function() {
        closeAuditExpansion();
        document.getElementById('fw-audit-search').value = '';
        document.getElementById('fw-audit-action-filter').value = 'all';
        document.getElementById('audit-source-filter').value = 'all';
        document.getElementById('fw-audit-search').dispatchEvent(new Event('input', { bubbles: true }));
        document.getElementById('fw-audit-action-filter').dispatchEvent(new Event('change', { bubbles: true }));
        document.getElementById('audit-source-filter').dispatchEvent(new Event('change', { bubbles: true }));
    });
}

// Close any open audit expansion when the user interacts with the filters.
// The CSM.Table module hides rows by setting style.display on parent rows,
// which would leave the expansion row orphaned and visually inconsistent.
// Listening on capture phase so we beat the Table module's own handler.
// The server filters the whole log before its limit, so a changed filter
// also refetches. loadAudit re-fires these events after each render; the
// URL check keeps that from looping.
(function() {
    function reloadAuditIfChanged() {
        if (currentAuditURL() !== _fwAuditURL) loadAudit();
    }
    var searchEl = document.getElementById('fw-audit-search');
    if (searchEl) {
        searchEl.addEventListener('input', closeAuditExpansion);
        searchEl.addEventListener('input', CSM.debounce(reloadAuditIfChanged, 300));
    }
    var actionFilterEl = document.getElementById('fw-audit-action-filter');
    if (actionFilterEl) {
        actionFilterEl.addEventListener('change', closeAuditExpansion);
        actionFilterEl.addEventListener('change', reloadAuditIfChanged);
    }
    var sourceFilterEl = document.getElementById('audit-source-filter');
    if (sourceFilterEl) {
        sourceFilterEl.addEventListener('change', closeAuditExpansion);
        sourceFilterEl.addEventListener('change', reloadAuditIfChanged);
    }
})();

// blockedExportRows is what the Blocked IPs table shows: its search and
// filters on every page, in its sort order.
function blockedExportRows() {
    var table = _fwTables.blocked;
    if (!table) return _fwBlockedData;
    return table.filteredRows.map(function(item) {
        return _fwBlockedData[item.row.getAttribute('data-index')];
    });
}

(function() {
    var cols = [
        { key: 'ip', label: 'IP' },
        { key: 'reason', label: 'Reason' },
        { key: 'source', label: 'Source' },
        { key: 'blocked_at', label: 'Blocked At' },
        { key: 'expires', label: 'Expires At' }
    ];
    document.querySelectorAll('[data-export]').forEach(function(el) {
        el.addEventListener('click', function(e) {
            e.preventDefault();
            CSM.exportTable(blockedExportRows(), cols, this.getAttribute('data-export'), 'csm-firewall-blocked');
        });
    });
})();

// --- Firewall subview switcher: routes /firewall?view=<name> to the
//     matching <section data-fw-view="..."> block. Default = overview. ---
(function() {
    var nav = document.getElementById('fw-subview-nav');
    if (!nav) return;
    var sections = document.querySelectorAll('[data-fw-view]');
    if (sections.length === 0) return;
    var validViews = {};
    for (var i = 0; i < sections.length; i++) {
        validViews[sections[i].getAttribute('data-fw-view')] = true;
    }

    function applyView(name) {
        if (!validViews[name]) name = 'overview';
        for (var i = 0; i < sections.length; i++) {
            sections[i].hidden = (sections[i].getAttribute('data-fw-view') !== name);
        }
        var buttons = nav.querySelectorAll('[data-fw-nav]');
        for (var j = 0; j < buttons.length; j++) {
            var match = buttons[j].getAttribute('data-fw-nav') === name;
            buttons[j].classList.toggle('active', match);
            buttons[j].setAttribute('aria-selected', match ? 'true' : 'false');
            buttons[j].setAttribute('tabindex', match ? '0' : '-1');
        }
    }

    function setView(name, updateURL) {
        applyView(name);
        if (updateURL) setURLView(name);
    }

    function viewFromURL() {
        var params = new URLSearchParams(window.location.search);
        return params.get('view') || 'overview';
    }

    function setURLView(name) {
        if (!window.history || !window.history.replaceState) return;
        var params = new URLSearchParams(window.location.search);
        if (name === 'overview') params.delete('view');
        else params.set('view', name);
        var qs = params.toString();
        window.history.replaceState(null, '', window.location.pathname + (qs ? '?' + qs : ''));
    }

    nav.querySelectorAll('[data-fw-nav]').forEach(function(btn) {
        btn.addEventListener('click', function() {
            var name = this.getAttribute('data-fw-nav');
            setView(name, true);
        });
    });

    // Arrow keys, Home and End move between the tabs, as in any tab list.
    nav.addEventListener('keydown', function(e) {
        var tabs = Array.prototype.slice.call(nav.querySelectorAll('[data-fw-nav]'));
        var at = tabs.indexOf(e.target);
        if (at < 0) return;
        var next = -1;
        if (e.key === 'ArrowRight') next = (at + 1) % tabs.length;
        else if (e.key === 'ArrowLeft') next = (at - 1 + tabs.length) % tabs.length;
        else if (e.key === 'Home') next = 0;
        else if (e.key === 'End') next = tabs.length - 1;
        if (next < 0) return;
        e.preventDefault();
        setView(tabs[next].getAttribute('data-fw-nav'), true);
        tabs[next].focus();
    });

    _fwSetView = setView;
    setView(viewFromURL(), false);
})();

refreshFirewallData();
if (CSM.refresh && typeof CSM.refresh.onRefresh === 'function') {
    CSM.refresh.onRefresh(refreshFirewallData);
}

// Other pages link here with ?ip= to inspect one address.
(function() {
    var ip = (new URLSearchParams(window.location.search).get('ip') || '').trim();
    if (CSM.validateIP(ip)) inspectIP(ip);
})();

})();
