// CSM.shortcuts - Global keyboard shortcuts
var CSM = CSM || {};

CSM.shortcuts = (function() {
    var _helpVisible = false;
    var _helpOverlay = null;
    var _helpReturnFocus = null;
    var _pendingChord = null;
    var _chordTimer = null;
    var _selectedRowIndex = -1;

    // Route map for g+key chords
    var _chords = {
        d: '/dashboard',
        f: '/findings',
        h: '/findings?tab=history',
        t: '/threat',
        r: '/rules',
        b: '/firewall?view=blocks'
    };

    // The help overlay mirrors the operator workflow instead of listing
    // every key in one flat table.
    var _shortcutGroups = [
        {
            label: 'General',
            items: [
                { keys: '?', desc: 'Show this help' },
                { keys: '/', desc: 'Focus search input' },
                { keys: 'Ctrl-K / Cmd-K', desc: 'Open command palette' }
            ]
        },
        {
            label: 'Navigate',
            items: [
                { keys: 'g d', desc: 'Go to Dashboard' },
                { keys: 'g f', desc: 'Go to Findings' },
                { keys: 'g h', desc: 'Go to Findings > History tab' },
                { keys: 'g t', desc: 'Go to Threat Intel' },
                { keys: 'g r', desc: 'Go to Rules' },
                { keys: 'g b', desc: 'Go to Blocked IPs (Firewall)' }
            ]
        },
        {
            label: 'Findings page',
            items: [
                { keys: 'j / k', desc: 'Move selection down / up' },
                { keys: 'o / Enter', desc: 'Open selected finding' },
                { keys: 'd', desc: 'Dismiss selected finding' },
                { keys: 'f', desc: 'Fix selected finding' }
            ]
        }
    ];

    function _isInputFocused() {
        var el = document.activeElement;
        if (!el) return false;
        var tag = el.tagName.toLowerCase();
        return tag === 'input' || tag === 'textarea' || tag === 'select' || el.isContentEditable;
    }

    function _hasNonShiftModifier(e) {
        return e.metaKey || e.ctrlKey || e.altKey;
    }

    function _isFindingsPage() {
        return !!document.getElementById('findings-table');
    }

    // The row of a file with several findings is a stop too; it opens to them.
    var ROWS = '.finding-row, .csm-fold-row';

    function _getVisibleFindingRows() {
        return Array.from(document.querySelectorAll(ROWS)).filter(function(r) {
            return r.offsetParent !== null;
        });
    }

    // Tab and table sorting can change focus independently of j/k.
    function _focusedRowIndex() {
        var rows = _getVisibleFindingRows();
        var active = document.activeElement;
        var row = active && active.closest ? active.closest(ROWS) : null;
        if (row) return rows.indexOf(row);
        var selected = document.querySelector('.csm-kbd-selected');
        return rows.indexOf(selected);
    }

    function _clearSelection() {
        var prev = document.querySelector('.csm-kbd-selected');
        if (prev) prev.classList.remove('csm-kbd-selected');
        _selectedRowIndex = -1;
    }

    function _selectRow(index) {
        var rows = _getVisibleFindingRows();
        if (rows.length === 0) return;
        _clearSelection();
        if (index < 0) index = 0;
        if (index >= rows.length) index = rows.length - 1;
        _selectedRowIndex = index;
        rows[index].classList.add('csm-kbd-selected');
        // Focus follows the selection, so Enter opens the row and screen
        // readers announce it.
        if (typeof rows[index].focus === 'function') rows[index].focus({ preventScroll: true });
        // Scroll into view if needed
        rows[index].scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    }

    function _buildHelpOverlay() {
        if (_helpOverlay) return _helpOverlay;

        _helpOverlay = document.createElement('div');
        _helpOverlay.id = 'csm-shortcuts-help';
        _helpOverlay.tabIndex = -1;
        _helpOverlay.setAttribute('role', 'dialog');
        _helpOverlay.setAttribute('aria-modal', 'true');
        _helpOverlay.setAttribute('aria-labelledby', 'csm-shortcuts-title');
        _helpOverlay.style.cssText = 'position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,0.6);z-index:10000;display:flex;align-items:center;justify-content:center;';

        var box = document.createElement('div');
        box.style.cssText = 'background:var(--csm-bg-card);color:var(--csm-text);border:1px solid var(--csm-border);border-radius:8px;padding:24px 32px;max-width:420px;width:90%;max-height:80vh;overflow-y:auto;box-shadow:0 8px 32px rgba(0,0,0,0.4);';

        var title = document.createElement('h3');
        title.id = 'csm-shortcuts-title';
        title.style.cssText = 'margin:0 0 16px 0;font-size:16px;font-weight:600;';
        title.textContent = 'Keyboard Shortcuts';
        box.appendChild(title);

        for (var g = 0; g < _shortcutGroups.length; g++) {
            var group = _shortcutGroups[g];
            var groupID = 'csm-shortcuts-group-' + g;
            var groupHeader = document.createElement('h4');
            groupHeader.id = groupID;
            groupHeader.style.cssText = 'margin:' + (g === 0 ? '0' : '14px') + ' 0 6px 0;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0;color:var(--csm-text-muted);';
            groupHeader.textContent = group.label;
            box.appendChild(groupHeader);

            var table = document.createElement('table');
            table.setAttribute('aria-labelledby', groupID);
            table.style.cssText = 'width:100%;border-collapse:collapse;';
            for (var i = 0; i < group.items.length; i++) {
                var tr = document.createElement('tr');
                tr.style.cssText = 'border-bottom:1px solid var(--csm-border);';
                var tdKey = document.createElement('td');
                tdKey.style.cssText = 'padding:6px 12px 6px 0;white-space:nowrap;';
                var parts = group.items[i].keys.split(' / ');
                for (var p = 0; p < parts.length; p++) {
                    if (p > 0) tdKey.appendChild(document.createTextNode(' / '));
                    var kbd = document.createElement('kbd');
                    kbd.style.cssText = 'background:var(--csm-bg-page);border:1px solid var(--csm-border);border-radius:3px;padding:2px 6px;font-size:12px;font-family:monospace;';
                    kbd.textContent = parts[p].trim();
                    tdKey.appendChild(kbd);
                }
                var tdDesc = document.createElement('td');
                tdDesc.style.cssText = 'padding:6px 0;color:var(--csm-text-muted);font-size:13px;';
                tdDesc.textContent = group.items[i].desc;
                tr.appendChild(tdKey);
                tr.appendChild(tdDesc);
                table.appendChild(tr);
            }
            box.appendChild(table);
        }

        var hint = document.createElement('div');
        hint.style.cssText = 'margin-top:16px;text-align:center;color:var(--csm-text-muted);font-size:12px;';
        hint.textContent = 'Press ? or Escape to close';
        box.appendChild(hint);

        _helpOverlay.appendChild(box);

        _helpOverlay.addEventListener('click', function(e) {
            if (e.target === _helpOverlay) _hideHelp();
        });

        document.body.appendChild(_helpOverlay);
        return _helpOverlay;
    }

    function _showHelp() {
        if (!_helpVisible && document.activeElement && document.activeElement !== document.body) {
            _helpReturnFocus = document.activeElement;
        }
        _buildHelpOverlay();
        _helpOverlay.style.display = 'flex';
        _helpVisible = true;
        _helpOverlay.focus();
    }

    function _hideHelp() {
        if (_helpOverlay) _helpOverlay.style.display = 'none';
        _helpVisible = false;
        if (_helpReturnFocus && document.contains(_helpReturnFocus) && typeof _helpReturnFocus.focus === 'function') {
            _helpReturnFocus.focus();
        }
        _helpReturnFocus = null;
    }

    function _cancelChord() {
        _pendingChord = null;
        if (_chordTimer) {
            clearTimeout(_chordTimer);
            _chordTimer = null;
        }
    }

    // The selected-row outline lives in csm.css so keyboard navigation
    // does not create a runtime style block.

    document.addEventListener('keydown', function(e) {
        if (CSM.palette && CSM.palette.isVisible()) {
            _cancelChord();
            return;
        }
        // Close help on Escape
        if (e.key === 'Escape') {
            if (_helpVisible) { _hideHelp(); e.preventDefault(); return; }
            _cancelChord();
            return;
        }

        // If help is visible, keep focus inside the modal overlay and only
        // accept its close shortcuts.
        if (_helpVisible) {
            if (e.key === '?') { _hideHelp(); e.preventDefault(); return; }
            if (e.key === 'Tab') {
                if (_helpOverlay) CSM.focusTrap(_helpOverlay, e);
                return;
            }
            e.preventDefault();
            if (_helpOverlay && document.activeElement !== _helpOverlay) {
                _helpOverlay.focus();
            }
            return;
        }

        // Overlays own their keyboard, including while Bootstrap animates.
        if (document.querySelector(CSM.OVERLAY_OPEN)) return;

        // Don't activate shortcuts when typing in form elements
        if (_isInputFocused()) {
            return;
        }

        if (_hasNonShiftModifier(e)) {
            _cancelChord();
            return;
        }

        // Handle pending chord (g was pressed)
        if (_pendingChord === 'g') {
            _cancelChord();
            var target = _chords[e.key];
            if (target) {
                e.preventDefault();
                window.location.href = target;
            }
            return;
        }

        // Single-key shortcuts
        if (e.key === '?') {
            e.preventDefault();
            _showHelp();
            return;
        }

        if (e.key === '/') {
            // Pages keep search boxes in hidden tabs; pick the one on screen.
            var searchInput = Array.prototype.find.call(document.querySelectorAll('input[id*="search"]'), function(el) {
                return el.offsetParent !== null && !el.disabled;
            });
            if (searchInput) {
                e.preventDefault();
                searchInput.focus();
            }
            return;
        }

        if (e.key === 'g') {
            // Start chord sequence
            _pendingChord = 'g';
            _chordTimer = setTimeout(function() {
                _pendingChord = null;
            }, 1000);
            return;
        }

        // Findings-page shortcuts
        if (_isFindingsPage()) {
            _selectedRowIndex = _focusedRowIndex();
            if (e.key === 'j') {
                e.preventDefault();
                _selectRow(_selectedRowIndex + 1);
                return;
            }
            if (e.key === 'k') {
                e.preventDefault();
                _selectRow(_selectedRowIndex - 1);
                return;
            }
            if (e.key === 'o' && _selectedRowIndex >= 0) {
                e.preventDefault();
                var openRow = _getVisibleFindingRows()[_selectedRowIndex];
                if (openRow) openRow.click();
                return;
            }
            if (e.key === 'd' && _selectedRowIndex >= 0) {
                e.preventDefault();
                var rows = _getVisibleFindingRows();
                var row = rows[_selectedRowIndex];
                if (row) {
                    var dismissBtn = row.querySelector('.dismiss-btn');
                    if (dismissBtn) dismissBtn.click();
                }
                return;
            }
            if (e.key === 'f' && _selectedRowIndex >= 0) {
                e.preventDefault();
                var rows2 = _getVisibleFindingRows();
                var row2 = rows2[_selectedRowIndex];
                if (row2) {
                    var fixBtn = row2.querySelector('.fix-btn');
                    if (fixBtn) fixBtn.click();
                }
                return;
            }
        }
    });

    // Bind shortcuts help button (replaces inline onclick for CSP compliance)
    var helpBtn = document.getElementById('shortcuts-help-btn');
    if (helpBtn) helpBtn.addEventListener('click', function() { CSM.shortcuts.showHelp(); });

    return {
        showHelp: _showHelp,
        hideHelp: _hideHelp,
        clearSelection: _clearSelection
    };
})();
