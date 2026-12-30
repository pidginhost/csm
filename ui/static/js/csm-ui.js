// CSM.ui - Shared rendering primitives (no modal/confirm logic - that stays in toast.js)
var CSM = CSM || {};

(function() {

// The severity table. Findings carry a numeric level (0-2) and some APIs a
// label; CSM.severity accepts either, in any case, and returns the label, the
// token-backed .badge-* class, the level and a sort rank. Anything else is
// UNKNOWN with the neutral class, never a guessed severity.
var _severities = [
    { level: 0, label: 'WARNING', cls: 'warning', title: 'Warning: low-risk issue to review' },
    { level: 1, label: 'HIGH', cls: 'high', title: 'High: should be addressed promptly' },
    { level: 2, label: 'CRITICAL', cls: 'critical', title: 'Critical: immediate action required' }
];
CSM.severity = function(value) {
    var found = null;
    if (typeof value === 'number') {
        found = _severities[value] || null;
    } else if (typeof value === 'string') {
        var label = value.trim().toUpperCase();
        for (var i = 0; i < _severities.length; i++) {
            if (_severities[i].label === label) found = _severities[i];
        }
    }
    if (!found) return { level: -1, rank: 0, label: 'UNKNOWN', cls: 'secondary', title: 'Unknown severity value' };
    return { level: found.level, rank: found.level + 1, label: found.label, cls: found.cls, title: found.title };
};

// Severity badge HTML
CSM.severityBadge = function(severity) {
    var s = CSM.severity(severity);
    return '<span class="badge badge-' + s.cls + '" title="' + s.title + '">' + s.label + '</span>';
};

// Severity badge class name
CSM.severityClass = function(severity) {
    return CSM.severity(severity).cls;
};

// Incident kind label, shared by the Incidents page and the dashboard queue.
CSM.incidentKindLabel = function(k) {
    switch (k) {
        case 'mailbox_takeover':       return 'Mailbox takeover';
        case 'mailbox_bruteforce':     return 'Mailbox brute force';
        case 'web_account_compromise': return 'Web account compromise';
        case 'web_attack':             return 'Web attack';
        case 'credential_spray':       return 'Credential spray';
        case 'post_exploit_process':   return 'Post-exploit process';
        case 'host_integrity_risk':    return 'Host integrity';
        case 'host_takeover':          return 'Host takeover';
    }
    return String(k || 'incident').replace(/_/g, ' ').replace(/\b\w/g, function(ch) { return ch.toUpperCase(); });
};

// Empty state placeholder HTML
CSM.emptyState = function(message, colspan) {
    if (colspan) {
        return '<tr><td colspan="' + colspan + '" class="text-center text-muted py-4">' + CSM.esc(message) + '</td></tr>';
    }
    return '<div class="text-muted text-center py-3">' + CSM.esc(message) + '</div>';
};

// Country flag emoji from 2-letter ISO code (e.g. "US" → 🇺🇸).
// Returns '' for anything other than two ASCII letters so a malformed
// payload from the API cannot throw RangeError out of String.fromCodePoint
// or smuggle surrogate code points into the regional-indicator range.
CSM.countryFlag = function(code) {
    if (typeof code !== 'string' || code.length !== 2) return '';
    var a = code.charCodeAt(0), b = code.charCodeAt(1);
    if (a >= 97 && a <= 122) a -= 32;
    else if (a < 65 || a > 90) return '';
    if (b >= 97 && b <= 122) b -= 32;
    else if (b < 65 || b > 90) return '';
    return String.fromCodePoint(127397 + a, 127397 + b);
};

// Make a non-table element keyboard-accessible (tabindex + Enter/Space activation)
CSM.makeClickable = function(el) {
    el.setAttribute('tabindex', '0');
    el.addEventListener('keydown', function(e) {
        if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            el.click();
        }
    });
};

// fmtDateTime removed - use CSM.fmtDate(ts) instead (defined in csm-format.js)

// A server-rendered form with data-csm-confirm asks before it submits. The
// page scripts cannot use inline handlers under the CSP, so one listener
// serves every such form. form.submit() does not fire submit again.
document.addEventListener('submit', function(e) {
    var form = e.target;
    var message = form && form.getAttribute && form.getAttribute('data-csm-confirm');
    if (!message) return;
    e.preventDefault();
    CSM.confirm(message, {
        danger: form.hasAttribute('data-csm-confirm-danger'),
        okLabel: form.getAttribute('data-csm-confirm-ok') || ''
    }).then(function() { form.submit(); }, function() { /* cancelled */ });
});

// enrichGeoIP fills every .geo-cell in container (data-ip holds the address)
// from /api/v1/geoip/batch. Each address is looked up once, in chunks of
// 250: the endpoint caps a request at 500, and a per-address fallback would
// trip the API rate limit. opts.format(geo) returns the cell HTML, or '' to
// leave the cell as it is; opts.failText, when set, replaces the cells of a
// chunk that failed.
CSM.GEOIP_CHUNK = 250;
CSM.enrichGeoIP = function(container, opts) {
    opts = opts || {};
    var cells = container ? container.querySelectorAll('.geo-cell') : [];
    var byIP = {};
    for (var i = 0; i < cells.length; i++) {
        var ip = cells[i].dataset.ip;
        if (ip) (byIP[ip] = byIP[ip] || []).push(cells[i]);
    }
    var ips = Object.keys(byIP);
    function paint(results) {
        Object.keys(results).forEach(function(ip) {
            var html = byIP[ip] ? opts.format(results[ip] || {}) : '';
            if (!html) return;
            byIP[ip].forEach(function(cell) { cell.innerHTML = html; });
        });
    }
    function fail(chunk) {
        if (opts.failText == null) return;
        chunk.forEach(function(ip) {
            byIP[ip].forEach(function(cell) { cell.textContent = opts.failText; });
        });
    }
    for (var s = 0; s < ips.length; s += CSM.GEOIP_CHUNK) {
        (function(chunk) {
            CSM.post('/api/v1/geoip/batch', { ips: chunk })
                .then(function(data) { paint((data && data.results) || {}); })
                .catch(function() { fail(chunk); });
        })(ips.slice(s, s + CSM.GEOIP_CHUNK));
    }
};

// chartTheme gives the chart colours for the current theme; applyChartTheme
// repaints every chart, tooltips included, when the theme changes.
CSM.chartTheme = function() {
    var dark = document.documentElement.classList.contains('theme-dark');
    var textColor = dark ? '#94a3b8' : '#64748b';
    return {
        dark: dark,
        grid: dark ? 'rgba(255,255,255,0.1)' : 'rgba(0,0,0,0.1)',
        text: textColor,
        tooltip: {
            backgroundColor: dark ? '#1e293b' : '#ffffff',
            titleColor: dark ? '#c8d3e0' : '#1a2234',
            bodyColor: dark ? '#c8d3e0' : '#1a2234',
            borderColor: dark ? '#2d3a4e' : '#e6e8eb'
        }
    };
};

CSM.applyChartTheme = function() {
    if (typeof Chart === 'undefined') return;
    var theme = CSM.chartTheme();
    Chart.defaults.color = theme.text;
    Chart.defaults.borderColor = theme.grid;
    Object.keys(Chart.instances || {}).forEach(function(id) {
        var chart = Chart.instances[id];
        var scales = chart.options.scales || {};
        Object.keys(scales).forEach(function(axis) {
            if (scales[axis].grid) scales[axis].grid.color = theme.grid;
            if (scales[axis].ticks) scales[axis].ticks.color = theme.text;
        });
        var tooltip = chart.options.plugins && chart.options.plugins.tooltip;
        if (tooltip) Object.assign(tooltip, theme.tooltip);
        chart.update('none');
    });
};

// accountURL returns the Account page URL for a hosting account name, or ''
// when the value is not one (a placeholder, a mailbox, a path). The rule is
// the server's account name check.
CSM.accountURL = function(name) {
    name = String(name || '');
    return /^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(name) ? '/account?name=' + encodeURIComponent(name) : '';
};

// pager renders the footer of a server-paged list into footer: a summary
// and first/previous/next/last buttons around a page indicator. o.total,
// o.offset and o.limit describe the list, o.count the rows on this page, and
// o.onOffset(offset) loads another page. An empty list hides the footer.
CSM.pager = function(footer, o) {
    if (!footer) return;
    var total = Math.max(0, o.total || 0);
    var limit = Math.max(1, o.limit || 1);
    var offset = Math.max(0, o.offset || 0);
    if (total > 0 && offset >= total) {
        o.onOffset(Math.floor((total - 1) / limit) * limit);
        return;
    }
    var count = o.count == null ? Math.min(limit, total - offset) : o.count;
    var active = document.activeElement;
    var refocus = active && footer.contains(active) ? active.getAttribute('data-pager') : null;
    footer.replaceChildren();
    footer.classList.toggle('d-none', total === 0);
    if (total === 0) return;
    var pages = Math.max(1, Math.ceil(total / limit));
    var atStart = offset === 0;
    var atEnd = offset + limit >= total;
    var row = document.createElement('div');
    row.className = 'd-flex align-items-center justify-content-between flex-wrap gap-2 w-100';
    var summary = document.createElement('div');
    summary.className = 'text-muted small';
    summary.textContent = 'Showing ' + (offset + 1) + '-' + Math.min(offset + count, total) + ' of ' + total;
    row.appendChild(summary);
    var list = document.createElement('ul');
    list.className = 'pagination pagination-sm m-0';
    function item(name, label, icon, target, disabled) {
        var li = document.createElement('li');
        li.className = 'page-item' + (disabled ? ' disabled' : '');
        var b = document.createElement('button');
        b.type = 'button';
        b.className = 'page-link';
        b.setAttribute('data-pager', name);
        b.setAttribute('aria-label', label);
        b.disabled = disabled;
        var i = document.createElement('i');
        i.className = 'ti ' + icon;
        i.setAttribute('aria-hidden', 'true');
        b.appendChild(i);
        b.addEventListener('click', function() { if (!b.disabled) o.onOffset(target); });
        li.appendChild(b);
        list.appendChild(li);
    }
    item('first', 'First page', 'ti-chevrons-left', 0, atStart);
    item('prev', 'Previous page', 'ti-chevron-left', Math.max(0, offset - limit), atStart);
    var here = document.createElement('li');
    here.className = 'page-item active';
    var indicator = document.createElement('span');
    indicator.className = 'page-link';
    indicator.setAttribute('data-pager', 'indicator');
    indicator.tabIndex = -1;
    indicator.textContent = (Math.floor(offset / limit) + 1) + ' / ' + pages;
    here.appendChild(indicator);
    list.appendChild(here);
    item('next', 'Next page', 'ti-chevron-right', offset + limit, atEnd);
    item('last', 'Last page', 'ti-chevrons-right', (pages - 1) * limit, atEnd);
    row.appendChild(list);
    footer.appendChild(row);
    // Keep a keyboard user on the pager; a disabled button cannot hold focus.
    if (refocus) {
        var same = footer.querySelector('[data-pager="' + refocus + '"]');
        (same && !same.disabled ? same : indicator).focus({ preventScroll: true });
    }
};

// statusChip builds one chip of a page's status strip. The value and label
// are set as text.
CSM.statusChip = function(opts) {
    var span = document.createElement('span');
    span.className = 'csm-status-strip__chip' + (opts.cls ? ' ' + opts.cls : '');
    if (opts.title) span.title = opts.title;
    var icon = document.createElement('i');
    icon.className = 'ti ' + (opts.icon || 'ti-circle');
    span.appendChild(icon);
    var val = document.createElement('span');
    val.className = 'csm-status-strip__chip-value';
    val.textContent = opts.value;
    span.appendChild(val);
    var lbl = document.createElement('span');
    lbl.className = 'csm-status-strip__chip-label';
    lbl.textContent = opts.label;
    span.appendChild(lbl);
    return span;
};

// emptyStateNode is CSM.emptyStateBlock as an element, for pages that build
// their lists with the DOM; title and reason are set as text.
CSM.emptyStateNode = function(icon, title, reason) {
    var wrap = document.createElement('div');
    wrap.className = 'csm-empty';
    var i = document.createElement('div');
    i.className = 'csm-empty__icon';
    var ie = document.createElement('i');
    ie.className = 'ti ti-' + icon;
    i.appendChild(ie);
    wrap.appendChild(i);
    if (title) {
        var t = document.createElement('div');
        t.className = 'csm-empty__title';
        t.textContent = title;
        wrap.appendChild(t);
    }
    if (reason) {
        var r = document.createElement('div');
        r.className = 'csm-empty__reason';
        r.textContent = reason;
        wrap.appendChild(r);
    }
    return wrap;
};

// Standard empty state block (non-table). Tables still use CSM.emptyState.
//
//   CSM.emptyStateBlock({
//       icon: 'circle-check',          // ti-icon name without prefix
//       title: 'No active findings',
//       reason: 'Last scan completed 4 min ago.',
//       actionHTML: '<button id="run-scan" class="btn btn-primary">Run scan</button>',
//   })
CSM.emptyStateBlock = function(opts) {
    opts = opts || {};
    var html = '<div class="csm-empty">';
    if (opts.icon) {
        html += '<div class="csm-empty__icon"><i class="ti ti-' + CSM.esc(opts.icon) + '"></i></div>';
    }
    if (opts.title)  html += '<div class="csm-empty__title">' + CSM.esc(opts.title) + '</div>';
    if (opts.reason) html += '<div class="csm-empty__reason">' + CSM.esc(opts.reason) + '</div>';
    if (opts.actionHTML) html += '<div>' + opts.actionHTML + '</div>';
    html += '</div>';
    return html;
};

// Build a single grouped action row for the csm-summary-list pattern.
// Returns an HTMLElement; caller appends and may bind a click handler.
//
//   CSM.summaryItem({
//       severity: 'CRITICAL',             // label or 0-2 level (optional)
//       title: 'jane@example.com',
//       meta: '54 auth failures from 3 IPs',
//       count: 54,                         // optional badge value
//       age: '12m',                        // optional relative age
//       statusHTML: '<span class="badge bg-danger-lt">Compromised</span>',
//       actionHTML: '<button class="btn btn-sm btn-primary">Review</button>',
//       href: '/incident?id=42',           // optional; renders <a> instead of <div>
//       onClick: function(ev) { ... },     // optional click handler (also Enter/Space)
//   })
CSM.summaryItem = function(opts) {
    opts = opts || {};
    var tag = opts.href ? 'a' : 'div';
    var el = document.createElement(tag);
    el.className = 'csm-summary-list__item';
    var level = CSM.severity(opts.severity).level;
    if (level === 2) el.classList.add('csm-summary-list__item--crit');
    else if (level === 1) el.classList.add('csm-summary-list__item--high');
    else if (level === 0) el.classList.add('csm-summary-list__item--warn');
    if (opts.href) {
        el.setAttribute('href', opts.href);
    }
    el.setAttribute('role', 'button');
    el.tabIndex = 0;

    var sevHTML = '';
    if (level >= 0) {
        sevHTML = '<span class="csm-summary-list__sev">' + CSM.severityBadge(opts.severity) + '</span>';
    }
    var titleHTML = '<div class="csm-summary-list__title">' + (opts.titleHTML || CSM.esc(opts.title || '')) + '</div>';
    var metaHTML = opts.meta ? '<div class="csm-summary-list__meta">' + CSM.esc(opts.meta) + '</div>' : '';
    var mainHTML = '<div class="csm-summary-list__main">' + titleHTML + metaHTML + '</div>';
    var countHTML = (opts.count != null) ? '<span class="csm-summary-list__count" title="Hit count">' + CSM.esc(String(opts.count)) + '</span>' : '';
    var ageHTML = opts.age ? '<span class="csm-summary-list__age">' + CSM.esc(opts.age) + '</span>' : '';
    var statusHTML = opts.statusHTML ? '<span class="csm-summary-list__status">' + opts.statusHTML + '</span>' : '';
    var actionHTML = opts.actionHTML ? '<span class="csm-summary-list__action">' + opts.actionHTML + '</span>' : '';
    el.innerHTML = sevHTML + mainHTML + countHTML + ageHTML + statusHTML + actionHTML;

    if (typeof opts.onClick === 'function') {
        el.addEventListener('click', opts.onClick);
        el.addEventListener('keydown', function(e) {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                opts.onClick.call(el, e);
            }
        });
    }
    return el;
};

// Middle-truncate a string. Keeps the head and tail and inserts a single
// ellipsis in the middle. Used for paths, URIs, message IDs.
//
//   CSM.truncateMiddle('/very/long/path/to/file.php', 24)
//   -> '/very/lo...o/file.php'
CSM.truncateMiddle = function(text, max) {
    text = text == null ? '' : String(text);
    // A budget that is not a finite number means no limit.
    max = Number(max);
    max = Number.isFinite(max) ? Math.trunc(max) : 0;
    if (max <= 0 || text.length <= max) return text;
    var keep = max - 1;
    var head = Math.ceil(keep / 2);
    var tail = Math.floor(keep / 2);
    return text.slice(0, head) + '…' + text.slice(text.length - tail);
};

// Apply CSM.truncateMiddle to every element with [data-csm-truncate-middle].
// The attribute value is the max character budget. The original text is
// preserved on data-csm-full and surfaced via title so operators can hover
// for the full value.
CSM.applyTruncateMiddle = function(root) {
    var scope = root || document;
    var nodes = scope.querySelectorAll('[data-csm-truncate-middle]');
    for (var i = 0; i < nodes.length; i++) {
        var el = nodes[i];
        var max = Number.parseInt(el.getAttribute('data-csm-truncate-middle'), 10);
        if (!Number.isFinite(max) || max <= 0) continue;
        var full = el.getAttribute('data-csm-full');
        if (full == null) {
            full = el.textContent;
            el.setAttribute('data-csm-full', full);
        }
        var truncated = CSM.truncateMiddle(full, max);
        if (truncated !== full) {
            el.textContent = truncated;
            if (!el.hasAttribute('title')) el.setAttribute('title', full);
            el.classList.add('csm-truncate-middle');
        } else {
            el.textContent = full;
        }
    }
};

CSM.clampPercent = function(value) {
    var n = Number(value);
    if (!Number.isFinite(n)) return 0;
    return Math.max(0, Math.min(100, Math.round(n)));
};

CSM.setProgressBar = function(bar, value) {
    if (!bar) return 0;
    var pct = CSM.clampPercent(value);
    if (!bar.hasAttribute('role')) bar.setAttribute('role', 'progressbar');
    if (!bar.hasAttribute('aria-valuemin')) bar.setAttribute('aria-valuemin', '0');
    if (!bar.hasAttribute('aria-valuemax')) bar.setAttribute('aria-valuemax', '100');
    bar.style.width = pct + '%';
    bar.setAttribute('aria-valuenow', String(pct));
    return pct;
};

CSM.applyProgressBars = function(root) {
    var scope = root || document;
    var bars = scope.querySelectorAll('[data-csm-progress]');
    for (var i = 0; i < bars.length; i++) {
        CSM.setProgressBar(bars[i], bars[i].getAttribute('data-csm-progress'));
    }
};

// Bulk-action wiring (WEB_ROADMAP P2.5). Centralizes select-all
// indeterminate state, per-button enable/disable, and count-aware
// labels so every page with a row-checkbox bulk bar uses the same
// behavior. Returns a small handle:
//
//   var bulk = CSM.bulk({
//       rowCheckboxSelector: '.q-cb',
//       selectAllEl: document.getElementById('q-select-all'),
//       selectAllSelector: '#q-select-all', // optional, for re-rendered tables
//       valueAttr: 'data-id', // attribute to read for selectedValues()
//       buttons: [
//           { el: btn1, labelTemplate: 'Restore {n} file(s)' },
//           { el: btn2, labelTemplate: 'Delete {n} file(s)' }
//       ],
//       onChange: function(count, values) { ... } // optional
//   });
//   bulk.selectedValues();  // returns ['id-a', 'id-b']
//   bulk.clear();           // unchecks every row + select-all + refreshes labels
//   bulk.refresh();         // re-reads checkboxes (call after re-render)
//
// labelTemplate placeholders: {n} = selected count. When n===0 the
// button gets the d-none class and disabled=true so a stale click
// during a re-render can't fire on the previous selection.
CSM.bulk = function(opts) {
    opts = opts || {};
    var rowSel = opts.rowCheckboxSelector;
    var selectAllEl = opts.selectAllEl || null;
    var selectAllSelector = opts.selectAllSelector || '';
    var selectAllID = selectAllEl && selectAllEl.id ? selectAllEl.id : '';
    var valueAttr = opts.valueAttr || 'data-id';
    var buttons = opts.buttons || [];
    var changeCb = (typeof opts.onChange === 'function') ? opts.onChange : function() {};

    function resolveSelectAll() {
        var el = null;
        if (selectAllSelector) {
            selectAllEl = document.querySelector(selectAllSelector);
            return selectAllEl;
        } else if (selectAllID) {
            el = document.getElementById(selectAllID);
        }
        if (el) {
            selectAllEl = el;
        }
        return selectAllEl;
    }

    function all() {
        return Array.prototype.slice.call(document.querySelectorAll(rowSel));
    }
    // A checkbox whose row is paginated or filtered away is hidden via
    // display:none, so its offsetParent is null. Bulk actions act only on
    // rows the operator can currently see: select-all must never reach rows
    // on other pages (a permanent-delete footgun), and a selection left
    // checked but hidden by a later filter change must not be acted upon.
    // "Act on everything" is still reachable by setting the page size to All.
    // A page that shows some rows through another one passes its own test.
    var isVisible = opts.isVisible || function(cb) {
        return cb.offsetParent !== null;
    };
    function visible() {
        return all().filter(isVisible);
    }
    function checked() {
        return visible().filter(function(cb) { return cb.checked; });
    }

    function paint() {
        var sel = checked();
        var total = visible().length;
        var n = sel.length;
        var selectAll = resolveSelectAll();
        if (selectAll) {
            selectAll.checked = (n > 0 && n === total);
            selectAll.indeterminate = (n > 0 && n < total);
        }
        for (var i = 0; i < buttons.length; i++) {
            var b = buttons[i];
            if (!b || !b.el) continue;
            if (b.labelTemplate) {
                setButtonLabel(b.el, b.labelTemplate.replace(/\{n\}/g, n));
            }
            b.el.disabled = (n === 0);
            b.el.classList.toggle('d-none', n === 0);
        }
        var values = sel.map(function(cb) { return cb.getAttribute(valueAttr); });
        changeCb(n, values);
    }

    // setButtonLabel writes the count into a button and keeps its icon.
    function setButtonLabel(btn, text) {
        var icon = btn.querySelector('i.ti');
        btn.textContent = text;
        if (!icon) return;
        icon.classList.add('me-1');
        btn.insertBefore(icon, btn.firstChild);
    }

    function bindRowListeners() {
        all().forEach(function(cb) {
            if (cb.dataset.csmBulkBound === '1') return;
            cb.dataset.csmBulkBound = '1';
            cb.addEventListener('change', paint);
        });
    }

    function bindSelectAllListener() {
        selectAllEl = resolveSelectAll();
        if (!selectAllEl) return;
        if (selectAllEl.dataset.csmBulkSelectAllBound === '1') return;
        selectAllEl.dataset.csmBulkSelectAllBound = '1';
        selectAllEl.addEventListener('change', function() {
            var v = this.checked;
            visible().forEach(function(cb) { cb.checked = v; });
            paint();
        });
    }
    bindSelectAllListener();
    bindRowListeners();
    paint();

    return {
        selectedValues: function() {
            return checked().map(function(cb) { return cb.getAttribute(valueAttr); });
        },
        selectedCount: function() { return checked().length; },
        // selectedElements returns the checked, visible checkboxes, for pages
        // that act on the rows rather than on one attribute.
        selectedElements: function() { return checked(); },
        clear: function() {
            all().forEach(function(cb) { cb.checked = false; });
            var selectAll = resolveSelectAll();
            if (selectAll) { selectAll.checked = false; selectAll.indeterminate = false; }
            paint();
        },
        refresh: function() {
            bindSelectAllListener();
            bindRowListeners();
            paint();
        }
    };
};

// Matches an open dialog or panel, including while Bootstrap animates it.
// Global shortcuts stay quiet while one owns the keyboard.
CSM.OVERLAY_OPEN = '.modal.csm-dialog-active, .modal.show, .modal.showing, .modal.hiding, .offcanvas.show, .offcanvas.showing, .offcanvas.hiding';

// Shared focus trap. On a Tab keydown, cycle focus among the focusable
// descendants of `container` (or the container itself when it has none) so
// keyboard users cannot tab out of an open dialog/overlay. Callers pass the
// keydown event; the helper calls preventDefault() when it moves focus. Used
// by detailPanel, the command palette, and the shortcuts-help overlay so they
// all behave the same instead of each re-focusing a single element.
CSM.focusTrap = function(container, e) {
    if (!container || !e || e.key !== 'Tab') return;
    var focusableSelector = [
        'a[href]:not([tabindex="-1"])',
        'button:not([disabled]):not([tabindex="-1"])',
        'input:not([disabled]):not([type="hidden"]):not([tabindex="-1"])',
        'select:not([disabled]):not([tabindex="-1"])',
        'textarea:not([disabled]):not([tabindex="-1"])',
        '[tabindex]:not([tabindex="-1"])'
    ].join(', ');
    var focusables = container.querySelectorAll(focusableSelector);
    if (focusables.length === 0) {
        e.preventDefault();
        if (typeof container.focus === 'function') container.focus();
        return;
    }
    var first = focusables[0];
    var last = focusables[focusables.length - 1];
    if (!container.contains(document.activeElement)) {
        e.preventDefault();
        (e.shiftKey ? last : first).focus();
        return;
    }
    if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
    }
};

// Capture a return point before an overlay takes focus. Refreshes can remove
// the opener, so fall back to its still-open panel or the main landmark.
CSM.captureFocus = function() {
    var opener = document.activeElement;
    var panel = opener && opener.closest ? opener.closest('.offcanvas') : null;
    return function() {
        var candidates = [opener, panel, document.getElementById('csm-main')];
        for (var i = 0; i < candidates.length; i++) {
            var el = candidates[i];
            if (!el || el === document.body || !document.contains(el) || el.disabled) continue;
            if (el.closest('[hidden], .d-none, [aria-hidden="true"]')) continue;
            var overlay = el.closest('.offcanvas, .modal');
            if (overlay && !overlay.classList.contains('show')) continue;
            if (typeof el.focus === 'function') {
                el.focus();
                if (document.activeElement === el) return;
            }
        }
    };
};

// Detail panel helper. Thin wrapper around the Bootstrap offcanvas that
// ships with Tabler. Mounts a single shared offcanvas element on first use
// so callers do not need page-specific markup.
//
//   CSM.detailPanel.open({
//       title: 'Finding detail',
//       bodyHTML: pre_escaped_html,
//       footerHTML: pre_escaped_actions,
//   });
//   CSM.detailPanel.close();
CSM.detailPanel = (function() {
    var instance = null;
    var panelEl  = null;
    var dismissBound = false;
    var api = null;
    // onClose of the content on show; runs once when the panel closes.
    var currentOnClose = null;
    var closing = false;
    var hidingOnClose = null;
    var pendingShow = false;
    var showing = false;
    var pendingHide = false;
    // returnFocus is what had focus when the panel opened; closing puts
    // focus back there, so a keyboard user stays in place in the list.
    var returnFocus = null;

    function restoreFocus() {
        var restore = returnFocus;
        returnFocus = null;
        if (restore) restore();
    }

    function fireClose() {
        var fn = currentOnClose;
        currentOnClose = null;
        if (fn) fn();
    }

    function showPanel() {
        if (window.bootstrap && window.bootstrap.Offcanvas) {
            instance = window.bootstrap.Offcanvas.getOrCreateInstance(panelEl);
            instance.show();
        } else {
            panelEl.classList.add('show');
        }
        bindDismissShortcuts();
    }

    function isOpen() {
        return panelEl && panelEl.classList.contains('show');
    }

    function onKey(e) {
        if (!isOpen()) return;
        // A dialog opened from the panel owns the keyboard while it is shown.
        if (document.querySelector('.modal.show, .modal.csm-dialog-active')) return;
        if (e.key === 'Escape' || e.key === 'Esc' || e.keyCode === 27) {
            e.preventDefault();
            api.close();
            return;
        }
        // WEB_ROADMAP P4.2: focus trap. Cycle Tab through focusable
        // descendants so keyboard users don't lose focus to the page
        // behind the panel while it's open.
        if (e.key === 'Tab' && panelEl) {
            CSM.focusTrap(panelEl, e);
        }
    }

    function onOutsideClick(e) {
        if (!isOpen()) return;
        if (panelEl.contains(e.target)) return;
        // Triggers that toggle the panel themselves rely on their own
        // click handler running first; closing here would reopen a beat
        // later and feel like a flash. Skip the click when the target is
        // a button/anchor inside a modal trigger group. Toasts and the undo
        // banner float above the panel and are not part of the page behind.
        if (e.target.closest && e.target.closest('[data-bs-toggle], .modal, .modal-dialog, #csm-toasts, #csm-undo-banner')) {
            return;
        }
        api.close();
    }

    function bindDismissShortcuts() {
        if (dismissBound) return;
        dismissBound = true;
        // Defer one tick so the click event that opened the panel finishes
        // propagating before the outside-click listener attaches; otherwise
        // the open-triggering click would itself match "outside" and
        // immediately close the panel.
        setTimeout(function() {
            if (!dismissBound) return;
            document.addEventListener('keydown', onKey);
            document.addEventListener('mousedown', onOutsideClick);
        }, 0);
    }

    function unbindDismissShortcuts() {
        if (!dismissBound) return;
        dismissBound = false;
        document.removeEventListener('keydown', onKey);
        document.removeEventListener('mousedown', onOutsideClick);
    }

    function ensureMount() {
        if (panelEl) return panelEl;
        panelEl = document.createElement('div');
        panelEl.className = 'offcanvas offcanvas-end csm-detail-panel';
        panelEl.tabIndex = -1;
        panelEl.setAttribute('role', 'dialog');
        panelEl.setAttribute('aria-modal', 'true');
        panelEl.setAttribute('aria-labelledby', 'csm-detail-panel-title');
        var header = document.createElement('div');
        header.className = 'csm-detail-panel__header';
        var title = document.createElement('h2');
        title.className = 'csm-detail-panel__title';
        title.id = 'csm-detail-panel-title';
        var close = document.createElement('button');
        close.type = 'button';
        close.className = 'btn-close';
        close.setAttribute('aria-label', 'Close');
        close.setAttribute('data-bs-dismiss', 'offcanvas');
        // Bootstrap's data-bs-dismiss delegated handler does not fire on every
        // build (Tabler bundles the JS without the offcanvas dismiss event
        // wiring on dynamically mounted nodes). Bind explicitly so the X
        // button always closes the panel.
        close.addEventListener('click', function() {
            api.close();
        });
        header.appendChild(title);
        header.appendChild(close);
        var body = document.createElement('div');
        body.className = 'csm-detail-panel__body offcanvas-body';
        var footer = document.createElement('div');
        footer.className = 'csm-detail-panel__footer';
        panelEl.appendChild(header);
        panelEl.appendChild(body);
        panelEl.appendChild(footer);
        document.body.appendChild(panelEl);
        // hidden.bs.offcanvas runs after the backdrop click handler so we
        // can lean on it to drop the global listeners even when the close
        // happens through Bootstrap's own backdrop or ESC path.
        panelEl.addEventListener('show.bs.offcanvas', function() { showing = true; });
        panelEl.addEventListener('shown.bs.offcanvas', function() {
            showing = false;
            if (pendingHide) {
                pendingHide = false;
                api.close();
            }
        });
        panelEl.addEventListener('hide.bs.offcanvas', function() {
            closing = true;
            hidingOnClose = currentOnClose;
            currentOnClose = null;
        });
        panelEl.addEventListener('hidden.bs.offcanvas', function() {
            unbindDismissShortcuts();
            if (closing) {
                var fn = hidingOnClose;
                hidingOnClose = null;
                if (fn) fn();
            } else {
                fireClose();
            }
            closing = false;
            // Bootstrap finishes hiding before a replacement can be shown.
            if (pendingShow) {
                pendingShow = false;
                showPanel();
            } else {
                restoreFocus();
            }
        });
        return panelEl;
    }

    api = {
        open: function(opts) {
            var el = ensureMount();
            opts = opts || {};
            if (!returnFocus) returnFocus = CSM.captureFocus();
            currentOnClose = typeof opts.onClose === 'function' ? opts.onClose : null;
            var active = document.activeElement;
            var focusInside = el.contains(active);
            var titleEl = el.querySelector('.csm-detail-panel__title');
            var bodyEl  = el.querySelector('.csm-detail-panel__body');
            var footEl  = el.querySelector('.csm-detail-panel__footer');

            titleEl.textContent = opts.title || '';

            // Callers must pre-escape any HTML they pass; CSM.esc / CSM.attr.
            if (typeof opts.bodyHTML === 'string') {
                bodyEl.innerHTML = opts.bodyHTML;
            } else if (opts.bodyNode) {
                bodyEl.replaceChildren(opts.bodyNode);
            } else {
                bodyEl.replaceChildren();
            }

            if (typeof opts.footerHTML === 'string' && opts.footerHTML.length > 0) {
                footEl.innerHTML = opts.footerHTML;
                footEl.hidden = false;
            } else {
                footEl.replaceChildren();
                footEl.hidden = true;
            }

            if (focusInside && !el.contains(active)) el.focus();
            if (closing) pendingShow = true;
            else {
                pendingHide = false;
                showPanel();
            }
        },
        close: function() {
            pendingShow = false;
            unbindDismissShortcuts();
            fireClose();
            if (showing) {
                pendingHide = true;
            } else if (instance) {
                instance.hide();
            } else if (panelEl) {
                panelEl.classList.remove('show');
                restoreFocus();
            }
        },
        element: function() { return panelEl; }
    };
    return api;
})();

// File / DB object preview. Renders a quarantined file or dropped DB row in
// the shared detail panel. The sample text is attacker-controlled (malware
// bodies, dropped table contents), so it is set via textContent and never
// interpolated into innerHTML.
CSM.filePreview = function(title, subhead, text) {
    var body = document.createElement('div');
    if (subhead) {
        var meta = document.createElement('div');
        meta.className = 'text-muted small mb-2';
        meta.textContent = subhead;
        body.appendChild(meta);
    }
    var pre = document.createElement('pre');
    pre.className = 'csm-file-preview';
    pre.textContent = (text != null && text !== '') ? text : '(empty file)';
    body.appendChild(pre);
    CSM.detailPanel.open({ title: title || 'File preview', bodyNode: body });
};

// truncationNote tells the operator a list shows only some of the matches the
// server returned within its budget, instead of letting a capped list read as
// the complete answer.
CSM.truncationNote = function(container, truncated, what) {
    if (!container || !truncated) return;
    var note = document.createElement('div');
    note.className = 'csm-truncation-note text-muted small px-3 py-2';
    note.textContent = 'Showing only some ' + what + ' in this range; narrow the date range to see more.';
    container.appendChild(note);
};

// Suppression scope. A rule without a path pattern hides every finding of its
// check and stops that check's remediation, so it is only ever built from an
// explicit "all paths" choice; a blank pattern is refused rather than widened.
// suppressionRequest returns the API body, or {error} when the choice is
// incomplete. suppressionSummary states what the rule will cover.
CSM.suppressionRequest = function(check, scope, pattern, reason, defaultReason) {
    var body = { check: check, reason: (reason || '').trim() || defaultReason || 'Suppressed from the web UI' };
    if (scope === 'all') {
        body.all_paths = true;
        return body;
    }
    pattern = (pattern || '').trim();
    if (!pattern) return { error: 'Enter a path, mailbox or domain, or choose every finding of this check.' };
    body.path_pattern = pattern;
    return body;
};

// Muting one of these checks as a whole also turns its mail response off.
var MAIL_RESPONSE_CHECKS = ['email_compromised_account', 'email_cloud_relay_abuse', 'email_spam_outbreak', 'email_mailbox_compromise', 'mail_account_compromised'];
CSM.suppressionMailWarning = function(check) {
    if (check === 'email_filter_exfil') {
        return 'This stops CSM from using mail redirects as compromise evidence for every mailbox on the server. To mute one false positive, enter its file, mailbox or domain instead.';
    }
    if (MAIL_RESPONSE_CHECKS.indexOf(check) < 0) return '';
    if (check === 'email_spam_outbreak') {
        return 'This turns off outgoing mail holds for this check for every mailbox on the server. To mute one false positive, enter its domain instead.';
    }
    return 'This turns off the mail response to this check for every mailbox on the server. To mute one false positive, enter its mailbox or domain instead.';
};

CSM.suppressionSummary = function(check, scope, pattern) {
    if (scope === 'all') {
        var warning = CSM.suppressionMailWarning(check);
        return 'Hides every ' + check + ' finding on this server, stops its alerts, and stops file, process and account remediation for it. IP blocking and challenges are not affected.' + (warning ? ' ' + warning : '');
    }
    pattern = (pattern || '').trim();
    if (!pattern) return 'Enter the path, mailbox or domain this rule should cover. Glob patterns work.';
    return 'Hides ' + check + ' findings that match ' + pattern + ', stops their alerts, and stops file, process and account remediation for them.';
};

// suppressionSaved reports a created rule. The server warns when no known
// check has the rule's name, since such a rule matches nothing.
CSM.suppressionSaved = function(resp) {
    if (resp && resp.warning) {
        CSM.toast('Suppression rule created. ' + resp.warning, 'warning');
        return;
    }
    CSM.toast('Suppression rule created', 'success');
};
// End suppression scope.

})();
