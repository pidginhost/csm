(function () {
    "use strict";

    // ---- Section group metadata ------------------------------------------
    let groupOrder = [];
    const GROUP_ICON = {
        "Alerting": "ti-bell-ringing",
        "Detection": "ti-radar",
        "Integrations": "ti-plug",
        "Operations": "ti-adjustments-horizontal"
    };

    // ---- State -----------------------------------------------------------
    let sections = [];
    let currentSection = null;
    let currentETag = null;
    let currentSchema = null;
    // The value each untouched field reads back as, so a setting missing from
    // csm.yaml is not taken for an edit.
    let baseline = Object.create(null);
    let dirty = false;
    let saving = false;
    let sectionLoading = false;
    let sectionLoadSeq = 0;
    const dirtySections = new Set();
    let pendingLeaveConfirm = null;
    let pendingPopstateSection = null;
    let popstateConfirmOpen = false;
    let busyDisabledControls = null;

    function byId(id) { return document.getElementById(id); }
    function clearNode(el) { if (el) el.replaceChildren(); }
    function hasURLState() { return typeof CSM !== "undefined" && CSM.urlState; }

    function iconEl(name, extraClass) {
        const i = document.createElement("i");
        i.className = "ti " + name + (extraClass ? " " + extraClass : "");
        return i;
    }
    function btnWithIcon(text, iconName, cls) {
        const b = document.createElement("button");
        b.type = "button";
        b.className = cls;
        b.appendChild(iconEl("ti-" + iconName, "me-1"));
        b.appendChild(document.createTextNode(text));
        return b;
    }

    // Lock the whole section form while a save/apply round-trip is in
    // flight. Disabling only the Save button left inputs editable (those
    // edits get clobbered by the post-save reload) and left Discard and
    // tentative-apply clickable (a second If-Match submit). Only controls
    // that were enabled get re-enabled, so an intentionally-disabled
    // unset secret field stays disabled.
    function setPanelBusy(busy) {
        const panel = byId("settings-panel");
        if (!panel) return;
        if (busy) {
            busyDisabledControls = [];
            panel.querySelectorAll("input, select, textarea, button").forEach(function (el) {
                if (el.disabled) return;
                el.disabled = true;
                busyDisabledControls.push(el);
            });
            panel.classList.add("settings-panel-busy");
        } else {
            (busyDisabledControls || []).forEach(function (el) { el.disabled = false; });
            busyDisabledControls = null;
            panel.classList.remove("settings-panel-busy");
        }
    }

    // The header badge reports the live restart state from the runtime
    // diff (pending_restart, which config.Diff computes with field-level
    // override accuracy). The previous static restart_hint guess could
    // claim "Applies live" while the post-save banner said restart
    // required; pending_restart removes that contradiction. If any section
    // has a pending restart, keep the green live badge off while the global
    // banner is visible. With nothing pending, restart_hint stays as a
    // softer forward-looking hint.
    function restartBadgeForData(data) {
        if (data.pending_restart) return {cls: "bg-orange-lt", text: "Restart required"};
        if (pendingSectionNames(data.pending_sections).length > 0) return {cls: "bg-orange-lt", text: "Restart pending"};
        if (data.section && data.section.restart_hint) return {cls: "bg-blue-lt", text: "Needs restart to apply"};
        return {cls: "bg-green-lt", text: "Applies live"};
    }

    function sectionHref(id) {
        const url = new URL(window.location);
        url.searchParams.set("section", id);
        url.hash = "";
        return url.pathname + url.search;
    }

    function updateSectionURL(id, mode) {
        if (mode === "none") return;
        if (hasURLState()) {
            const opts = {clearHash: true};
            if (mode === "push" && CSM.urlState.push) {
                CSM.urlState.push({section: id}, opts);
            } else {
                CSM.urlState.set({section: id}, opts);
            }
            return;
        }
        window.location.hash = "#" + id;
    }

    // ---- Section list ----------------------------------------------------
    async function loadSections() {
        const data = await CSM.get("/api/v1/settings");
        sections = data.sections || [];
        groupOrder = data.groups || [];
    }

    // ---- Nav rendering ---------------------------------------------------
    function renderNav() {
        const nav = byId("settings-nav");
        clearNode(nav);
        groupOrder.forEach(function (group) {
            const inGroup = sections.filter(function (s) { return s.group === group; });
            if (inGroup.length === 0) return;

            const header = document.createElement("div");
            header.className = "settings-nav-group-header";
            header.appendChild(iconEl(GROUP_ICON[group] || "ti-circle", "me-2"));
            header.appendChild(document.createTextNode(group));
            nav.appendChild(header);

            inGroup.forEach(function (s) {
                const item = document.createElement("a");
                item.className = "settings-nav-link";
                item.href = sectionHref(s.id);
                item.dataset.section = s.id;
                item.dataset.search = sectionSearchText(s);
                item.appendChild(iconEl("ti-" + s.icon));
                const label = document.createElement("span");
                label.className = "settings-nav-label";
                label.textContent = s.title;
                item.appendChild(label);
                const dot = document.createElement("span");
                dot.className = "settings-nav-dirty-dot";
                dot.title = "Unsaved changes";
                item.appendChild(dot);
                item.addEventListener("click", function (ev) {
                    ev.preventDefault();
                    confirmLeaveIfDirty().then(function () {
                        void loadSection(s.id, {urlMode: "push"});
                    }).catch(function () { /* stay on current section */ });
                });
                nav.appendChild(item);
            });
        });
    }

    function setActiveNav(id) {
        document.querySelectorAll(".settings-nav-link").forEach(function (el) {
            el.classList.toggle("active", el.dataset.section === id);
        });
    }

    // Filter the sidebar by free-text. Matches section metadata and field
    // labels/keys so operators can search for the setting they need.
    function filterNav(query) {
        const q = (query || "").trim().toLowerCase();
        const links = document.querySelectorAll(".settings-nav-link");
        links.forEach(function (link) {
            if (!q) { link.hidden = false; return; }
            const haystack = link.dataset.search || "";
            const match = haystack.indexOf(q) >= 0;
            link.hidden = !match;
        });
        const headers = document.querySelectorAll(".settings-nav-group-header");
        headers.forEach(function (header) {
            let nextVisible = false;
            let n = header.nextElementSibling;
            while (n && !n.classList.contains("settings-nav-group-header")) {
                if (n.classList.contains("settings-nav-link") && !n.hidden) {
                    nextVisible = true;
                    break;
                }
                n = n.nextElementSibling;
            }
            header.hidden = !nextVisible;
        });
    }

    function sectionSearchText(section) {
        const parts = [
            section.id,
            section.title,
            section.yaml_path,
            section.group
        ];
        (section.fields || []).forEach(function (field) {
            parts.push(field.label, field.yaml_path, field.help, field.field_group);
        });
        return parts.filter(function (v) { return v !== undefined && v !== null && v !== ""; })
            .join(" ")
            .toLowerCase();
    }

    function refreshDirtyMarkers() {
        document.querySelectorAll(".settings-nav-link").forEach(function (el) {
            el.classList.toggle("is-dirty", dirtySections.has(el.dataset.section));
        });
    }

    // Resolves when it is safe to leave the current section (no unsaved edits,
    // or the operator chose to discard); rejects when they choose to stay. The
    // shared modal is async, so every caller branches on the promise rather
    // than a synchronous boolean.
    function confirmLeaveIfDirty() {
        if (saving || tentativeApplyRunning) {
            CSM.toast("Wait for the current settings request to finish.", "info");
            return Promise.reject();
        }
        if (!dirty) return Promise.resolve();
        if (pendingLeaveConfirm) return pendingLeaveConfirm;
        pendingLeaveConfirm = CSM.confirm("You have unsaved changes in this section. Discard them?", { danger: true, okLabel: "Discard" })
            .then(function () {
                pendingLeaveConfirm = null;
            }, function (err) {
                pendingLeaveConfirm = null;
                return Promise.reject(err);
            });
        return pendingLeaveConfirm;
    }

    function pendingSectionNames(sections) {
        return (sections || []).map(function (s) {
            return (s && (s.title || s.id)) ? (s.title || s.id) : "";
        }).filter(function (name) { return name !== ""; });
    }

    function currentSectionSummary() {
        const meta = sectionMeta(currentSection);
        return currentSection ? [{id: currentSection, title: meta.title || currentSection}] : [];
    }

    function pendingSectionsSentence(sections) {
        const names = pendingSectionNames(sections);
        return names.length ? "Changed sections: " + names.join(", ") + ". " : "";
    }

    function normaliseErrorField(fieldName) {
        let name = fieldName || "";
        if (!currentSchema) return name;
        const root = currentSchema.yaml_path || currentSchema.id || "";
        if (root && name.indexOf(root + ".") === 0) {
            name = name.slice(root.length + 1);
        } else if (name === root) {
            name = "";
        }
        return name;
    }

    function schemaFieldByKey(key) {
        if (!currentSchema || !currentSchema.fields) return null;
        for (let i = 0; i < currentSchema.fields.length; i++) {
            if (currentSchema.fields[i].yaml_path === key) return currentSchema.fields[i];
        }
        return null;
    }

    function clearValidationErrors() {
        const panel = byId("settings-panel");
        if (!panel) return;
        panel.querySelectorAll(".is-invalid").forEach(function (el) { el.classList.remove("is-invalid"); });
        panel.querySelectorAll(".settings-field-error").forEach(function (el) { el.remove(); });
        const summary = byId("settings-validation-summary");
        if (summary) summary.remove();
    }

    function showValidationErrors(errors) {
        clearValidationErrors();
        const unmatched = [];
        (errors || []).forEach(function (err) {
            const key = normaliseErrorField(err.field);
            const field = schemaFieldByKey(key);
            if (!field) {
                unmatched.push(err);
                return;
            }
            const input = byId(fieldId(field));
            const wrapper = input ? input.closest(".settings-field") : null;
            if (!input || !wrapper) {
                unmatched.push(err);
                return;
            }
            input.classList.add("is-invalid");
            const msg = document.createElement("div");
            msg.className = "invalid-feedback d-block settings-field-error";
            msg.textContent = err.message || "Invalid value";
            wrapper.appendChild(msg);
        });
        if (unmatched.length > 0) {
            const body = document.querySelector("#settings-panel .settings-panel-body");
            if (!body) return;
            const summary = document.createElement("div");
            summary.id = "settings-validation-summary";
            summary.className = "alert alert-danger mb-3";
            summary.textContent = "Validation errors: " + unmatched.map(function (err) {
                return (err.field ? err.field + ": " : "") + (err.message || "Invalid value");
            }).join("; ");
            body.insertBefore(summary, body.firstChild);
        }
    }

    // ---- Section loader --------------------------------------------------
    async function fetchSection(id, refresh) {
        const resp = await CSM.request("/api/v1/settings/" + encodeURIComponent(id), {headers: {Accept: "application/json"}, refresh: refresh});
        const data = await resp.json();
        if (!data || !data.section || data.section.id !== id || !Array.isArray(data.section.fields) ||
            !data.values || typeof data.values !== "object" || Array.isArray(data.values) ||
            typeof data.etag !== "string" || !data.etag) {
            throw new Error("Incomplete or mismatched settings response");
        }
        return data;
    }

    // A refused save (412) keeps what the operator typed. When csm.yaml
    // changed, the form takes the current values and gets the edits back on
    // top, so the next Save sends only them.
    async function keepEditsAfterConflict(resp, changes) {
        const refusal = await resp.json().catch(function () { return {}; });
        if (refusal.code === "confd_changed") {
            CSM.toast(refusal.error, "error");
            return;
        }
        const seq = sectionLoadSeq;
        const before = baseline;
        let data;
        try {
            data = await fetchSection(currentSection);
        } catch (e) {
            CSM.toast("The configuration changed and the current values did not load: " + CSM.errorText(e) + ". Your edits are kept. Save again to retry.", "error");
            return;
        }
        if (seq !== sectionLoadSeq) return;
        currentETag = data.etag;
        currentSchema = data.section;
        renderForm(data);
        const current = baseline;
        const edited = currentSchema.fields.filter(function (f) { return f.yaml_path in changes; });
        edited.forEach(function (f) { setValue(data.values, f.yaml_path, changes[f.yaml_path]); });
        renderForm(data);
        edited.forEach(function (f) { if (f.secret) byId(fieldId(f)).value = changes[f.yaml_path]; });
        baseline = current;
        markDirty();
        const both = edited.filter(function (f) { return before[f.yaml_path] !== current[f.yaml_path]; });
        CSM.toast("The configuration changed since this page loaded. Your edits are kept. Check them and save again." +
            (both.length ? " Also changed elsewhere: " + both.map(function (f) { return f.label; }).join(", ") + "." : ""), "warning");
    }

    async function loadSection(id, opts) {
        opts = opts || {};
        const seq = ++sectionLoadSeq;
        sectionLoading = true;
        dirtySections.delete(currentSection);
        dirty = false;
        currentSection = id;
        currentSchema = null;
        currentETag = null;
        refreshDirtyMarkers();
        setActiveNav(id);
        updateSectionURL(id, opts.urlMode || "replace");

        const panel = byId("settings-panel");
        clearNode(panel);
        const loading = document.createElement("div");
        loading.className = "settings-loading";
        const spinner = document.createElement("div");
        spinner.className = "spinner-border spinner-border-sm text-muted me-2";
        spinner.setAttribute("role", "status");
        loading.appendChild(spinner);
        loading.appendChild(document.createTextNode("Loading..."));
        panel.appendChild(loading);

        // The URL already names this section; Retry must not add a history
        // entry for it again.
        function retry() {
            void loadSection(id, {urlMode: "replace", refresh: opts.refresh});
        }
        // CSM.request throws for both network failures and !ok HTTP responses,
        // so a single catch is enough — no separate resp.ok branch.
        try {
            const data = await fetchSection(id, opts.refresh);
            if (seq !== sectionLoadSeq) return;
            currentETag = data.etag;
            currentSchema = data.section;
            renderForm(data);
        } catch (e) {
            if (seq !== sectionLoadSeq) return;
            currentSchema = null;
            currentETag = null;
            renderError("Failed to load this settings section", e, retry);
        } finally {
            if (seq === sectionLoadSeq) sectionLoading = false;
        }
    }

    function renderError(title, err, retry) {
        const panel = byId("settings-panel");
        clearNode(panel);
        CSM.loadError(panel, retry, {title: title, error: err});
    }

    // ---- Form rendering --------------------------------------------------
    function renderForm(data) {
        const panel = byId("settings-panel");
        clearNode(panel);

        // Header
        const header = document.createElement("div");
        header.className = "settings-panel-header";
        const h = document.createElement("h2");
        h.className = "settings-panel-title";
        h.appendChild(iconEl("ti-" + (sectionMeta(data.section.id).icon || "settings")));
        h.appendChild(document.createTextNode(" " + data.section.title));
        header.appendChild(h);

        const badgeState = restartBadgeForData(data);
        const restartBadge = document.createElement("span");
        restartBadge.className = "badge " + badgeState.cls;
        restartBadge.textContent = badgeState.text;
        header.appendChild(restartBadge);
        panel.appendChild(header);

        // Single restart notice: the top banner. pendingRestartSections
        // always includes this section when pending_restart is set, so
        // the banner covers the in-panel alert that used to duplicate it.
        const pendingSectionList = data.pending_sections || [];
        if (!activeRollbackStatus) {
            if (pendingSectionNames(pendingSectionList).length > 0) {
                showRestartBanner(pendingSectionList);
            } else {
                hideSettingsBanner();
            }
        }

        // Form body: scalars in a two-column grid; wide types span full row.
        // When any field carries a field_group, render one fieldset per group
        // so large sections (firewall, thresholds) read by topic instead of
        // as a flat wall of inputs. Sections without field_group fall back to
        // the original flat grid for back-compat.
        const body = document.createElement("div");
        body.className = "settings-panel-body";
        const fields = data.section.fields || [];
        const hasGroups = fields.some(function (f) { return f.field_group; });
        if (hasGroups) {
            const groupsOrder = [];
            const groupMap = Object.create(null);
            fields.forEach(function (f) {
                const key = f.field_group || "Other";
                if (!groupMap[key]) {
                    groupMap[key] = [];
                    groupsOrder.push(key);
                }
                groupMap[key].push(f);
            });
            groupsOrder.forEach(function (label) {
                const fset = document.createElement("fieldset");
                fset.className = "settings-field-group";
                const legend = document.createElement("legend");
                legend.className = "settings-field-group__legend";
                legend.textContent = label;
                fset.appendChild(legend);
                const grid = document.createElement("div");
                grid.className = "settings-field-grid";
                groupMap[label].forEach(function (field) {
                    grid.appendChild(fieldCell(field, data));
                });
                fset.appendChild(grid);
                body.appendChild(fset);
            });
        } else {
            const grid = document.createElement("div");
            grid.className = "settings-field-grid";
            fields.forEach(function (field) {
                grid.appendChild(fieldCell(field, data));
            });
            body.appendChild(grid);
        }
        panel.appendChild(body);

        // Footer actions
        const footer = document.createElement("div");
        footer.className = "settings-panel-footer";
        footer.id = "settings-panel-footer";
        const btn = btnWithIcon("Save", "device-floppy", "btn btn-primary");
        btn.id = "settings-save";
        btn.addEventListener("click", save);
        const btnReset = btnWithIcon("Discard", "arrow-back", "btn btn-ghost-secondary ms-2");
        btnReset.id = "settings-reset";
        btnReset.addEventListener("click", function () {
            if (!dirty) return;
            confirmLeaveIfDirty().then(function () {
                void loadSection(currentSection, {urlMode: "replace"});
            }).catch(function () { /* keep edits */ });
        });
        footer.appendChild(btn);
        if (currentSection === "firewall") {
            const btnTentative = btnWithIcon("Apply with rollback timer", "shield-half-filled", "btn btn-warning ms-2");
            btnTentative.id = "settings-tentative-apply";
            btnTentative.title = "Save and restart, but auto-revert in 5 minutes unless you confirm. Use this when changing port lists or other lockout-prone fields.";
            btnTentative.addEventListener("click", tentativeApplyFirewall);
            footer.appendChild(btnTentative);
        }
        footer.appendChild(btnReset);
        panel.appendChild(footer);
        renderRollbackFooter(activeRollbackStatus);

        baseline = Object.create(null);
        fields.forEach(function (field) { baseline[field.yaml_path] = JSON.stringify(readFieldValue(field)); });
        attachDirtyListeners();
    }

    function sectionMeta(id) {
        for (let i = 0; i < sections.length; i++) {
            if (sections[i].id === id) return sections[i];
        }
        return {};
    }

    function isWideField(field) {
        return field.type === "[]string" || field.type === "[]enum" || field.type === "[]int";
    }

    function lookupValue(values, path) {
        if (path === "") return values[currentSchema.yaml_path];
        const parts = path.split(".");
        let cur = values;
        for (let i = 0; i < parts.length; i++) {
            if (cur === null || cur === undefined) return undefined;
            cur = cur[parts[i]];
        }
        return cur;
    }

    function setValue(values, path, value) {
        const parts = (path || currentSchema.yaml_path).split(".");
        const leaf = parts.pop();
        parts.forEach(function (part) {
            if (!values[part] || typeof values[part] !== "object") values[part] = {};
            values = values[part];
        });
        values[leaf] = value;
    }

    function fieldId(field) {
        return "f_" + (field.yaml_path || "root").replace(/\./g, "_");
    }

    function fieldCell(field, data) {
        const fromDropIn = (data.drop_in_fields || []).includes(field.yaml_path);
        const cell = fieldRow(field, lookupValue(data.values || {}, field.yaml_path), fromDropIn);
        const wide = isWideField(field);
        cell.classList.add(wide ? "settings-field-wide" : "settings-field-half");
        if ((data.drop_in_resets || []).includes(field.yaml_path)) {
            appendHint(cell, "Reset by a drop-in file in conf.d. Change it there.");
        } else if (fromDropIn) {
            appendHint(cell, wide ? "A drop-in file in conf.d adds entries to this list. Remove them there."
                : "Set by a drop-in file in conf.d. Change it there.");
        }
        return cell;
    }

    function fieldRow(field, value, fromDropIn) {
        const wrapper = document.createElement("div");
        wrapper.className = "settings-field";
        const id = fieldId(field);

        if (field.type === "bool" && !field.nullable) {
            wrapper.classList.add("settings-field-toggle");
            const lbl = document.createElement("label");
            lbl.className = "form-check form-switch mb-0";
            const inp = document.createElement("input");
            inp.className = "form-check-input";
            inp.type = "checkbox";
            inp.id = id;
            inp.checked = !!value;
            const sp = document.createElement("span");
            sp.className = "form-check-label";
            sp.textContent = field.label;
            lbl.appendChild(inp);
            lbl.appendChild(sp);
            wrapper.appendChild(lbl);
            if (field.help) appendHint(wrapper, field.help);
            return wrapper;
        }

        const lbl = document.createElement("label");
        lbl.className = "form-label";
        lbl.setAttribute("for", id);
        lbl.textContent = field.label;
        if (field.secret) {
            const lock = iconEl("ti-lock", "ms-1 text-muted");
            lock.title = "Secret field";
            lbl.appendChild(lock);
        }
        wrapper.appendChild(lbl);

        let inp;
        if (field.type === "int") {
            inp = document.createElement("input");
            inp.className = "form-control";
            inp.type = "number";
            inp.id = id;
            inp.value = (value === undefined || value === null) ? "" : value;
            if (field.min !== undefined && field.min !== null) inp.min = field.min;
            if (field.max !== undefined && field.max !== null) inp.max = field.max;
        } else if (field.type === "float") {
            inp = document.createElement("input");
            inp.className = "form-control";
            inp.type = "number";
            inp.step = "any";
            inp.id = id;
            inp.value = (value === undefined || value === null) ? "" : value;
        } else if (field.type === "[]string") {
            inp = document.createElement("textarea");
            inp.className = "form-control";
            inp.id = id;
            inp.rows = 4;
            if (field.placeholder) inp.placeholder = field.placeholder;
            inp.value = Array.isArray(value) ? value.join("\n") : "";
        } else if (field.type === "[]int") {
            inp = document.createElement("textarea");
            inp.className = "form-control";
            inp.id = id;
            inp.rows = 4;
            inp.placeholder = field.placeholder || "one port per line, range 1-65535";
            inp.value = Array.isArray(value) ? value.join("\n") : "";
        } else if (field.type === "[]enum") {
            inp = buildMultiSelect(id, field, Array.isArray(value) ? value : []);
        } else if (field.type === "enum") {
            inp = document.createElement("select");
            inp.className = "form-select";
            inp.id = id;
            (field.options || []).forEach(function (o) {
                const opt = document.createElement("option");
                opt.value = o;
                opt.textContent = o;
                if (o === value) opt.selected = true;
                inp.appendChild(opt);
            });
            // Otherwise the browser selects the first option and any save
            // of the section would rewrite the stored value.
            const current = typeof value === "string" ? value : "";
            if ((field.options || []).indexOf(current) < 0) {
                const opt = document.createElement("option");
                opt.value = current;
                opt.textContent = current || "(not set)";
                opt.selected = true;
                inp.insertBefore(opt, inp.firstChild);
            }
        } else if (field.type === "bool" && field.nullable) {
            inp = document.createElement("select");
            inp.className = "form-select";
            inp.id = id;
            const triOpts = [["", "Default (enabled)"], ["true", "Enabled"], ["false", "Disabled"]];
            triOpts.forEach(function (pair) {
                const opt = document.createElement("option");
                opt.value = pair[0];
                opt.textContent = pair[1];
                const v = value === null || value === undefined ? "" : String(Boolean(value));
                if (pair[0] === v) opt.selected = true;
                inp.appendChild(opt);
            });
        } else {
            inp = document.createElement("input");
            inp.className = "form-control";
            inp.type = field.secret ? "password" : "text";
            inp.id = id;
            if (field.secret) {
                inp.placeholder = "Secret unchanged";
                inp.value = "";
                inp.disabled = true;
            } else {
                if (field.placeholder) inp.placeholder = field.placeholder;
                inp.value = (value === undefined || value === null) ? "" : String(value);
            }
        }
        wrapper.appendChild(inp);
        if (field.file_only) {
            inp.readOnly = true;
            if (!fromDropIn) appendHint(wrapper, "Set in csm.yaml. The web UI cannot change this setting.");
        }
        if (field.secret) {
            const secretBtn = btnWithIcon("Set new value", "key", "btn btn-outline-secondary btn-sm mt-2 settings-secret-set");
            secretBtn.addEventListener("click", function () {
                inp.disabled = false;
                inp.placeholder = "New secret value";
                secretBtn.remove();
                inp.focus();
            });
            wrapper.appendChild(secretBtn);
        }
        if (field.help) appendHint(wrapper, field.help);
        return wrapper;
    }

    function appendHint(wrapper, text) {
        const hint = document.createElement("div");
        hint.className = "form-hint";
        hint.textContent = text;
        wrapper.appendChild(hint);
    }

    // ---- Multi-select (tag-pill + searchable menu) ----------------------
    function buildMultiSelect(id, field, initialSelected) {
        const root = document.createElement("div");
        root.className = "csm-multi";
        root.id = id;
        root.tabIndex = -1;
        root.dataset.type = "[]enum";

        const control = document.createElement("div");
        control.className = "csm-multi-control form-control";

        const chipsEl = document.createElement("div");
        chipsEl.className = "csm-multi-chips";
        control.appendChild(chipsEl);

        const search = document.createElement("input");
        search.type = "text";
        search.className = "csm-multi-search";
        search.placeholder = initialSelected.length ? "Add…" : "Search and add…";
        search.setAttribute("aria-label", field.label);
        control.appendChild(search);

        control.appendChild(iconEl("ti-chevron-down", "csm-multi-caret"));

        const menu = document.createElement("div");
        menu.className = "csm-multi-menu";
        menu.setAttribute("role", "listbox");

        root.appendChild(control);
        root.appendChild(menu);

        const selected = initialSelected.slice();
        const selectedSet = new Set(selected);
        let highlightIdx = -1;
        let filtered = [];

        function renderChips() {
            clearNode(chipsEl);
            selected.forEach(function (name, idx) {
                const chip = document.createElement("span");
                chip.className = "csm-multi-chip";
                const text = document.createElement("span");
                text.textContent = name;
                chip.appendChild(text);
                const rm = document.createElement("button");
                rm.type = "button";
                rm.className = "csm-multi-chip-remove";
                rm.setAttribute("aria-label", "Remove " + name);
                rm.textContent = "×";
                rm.addEventListener("click", function (ev) {
                    ev.stopPropagation();
                    removeAt(idx);
                });
                chip.appendChild(rm);
                chipsEl.appendChild(chip);
            });
            search.placeholder = selected.length ? "Add…" : "Search and add…";
        }

        function addValue(v) {
            if (selectedSet.has(v)) return;
            selected.push(v);
            selectedSet.add(v);
            renderChips();
            search.value = "";
            renderMenu();
            emitChange(root);
        }

        function removeAt(idx) {
            const v = selected[idx];
            selected.splice(idx, 1);
            selectedSet.delete(v);
            renderChips();
            renderMenu();
            emitChange(root);
        }

        function buildItems() {
            if (field.option_groups && field.option_groups.length > 0) {
                const out = [];
                field.option_groups.forEach(function (g) {
                    if (g.values && g.values.length > 0) {
                        out.push({isGroup: true, label: g.label});
                        g.values.forEach(function (v) { out.push({name: v, group: g.label}); });
                    }
                });
                return out;
            }
            return (field.options || []).map(function (v) { return {name: v}; });
        }

        function renderMenu() {
            clearNode(menu);
            const q = search.value.trim().toLowerCase();
            const items = buildItems();
            filtered = [];

            const output = [];
            let pendingGroup = null;
            let childrenInGroup = 0;
            items.forEach(function (it) {
                if (it.isGroup) {
                    pendingGroup = it;
                    childrenInGroup = 0;
                    return;
                }
                if (selectedSet.has(it.name)) return;
                if (q && it.name.toLowerCase().indexOf(q) === -1) return;
                if (pendingGroup && childrenInGroup === 0) {
                    output.push(pendingGroup);
                    pendingGroup = null;
                }
                output.push(it);
                childrenInGroup++;
            });

            const hasItems = output.some(function (x) { return !x.isGroup; });
            if (!hasItems) {
                const empty = document.createElement("div");
                empty.className = "csm-multi-empty";
                empty.textContent = q ? "No matches" : "All options selected";
                menu.appendChild(empty);
                return;
            }

            output.forEach(function (it) {
                if (it.isGroup) {
                    const hdr = document.createElement("div");
                    hdr.className = "csm-multi-menu-group";
                    hdr.textContent = it.label;
                    menu.appendChild(hdr);
                    return;
                }
                const row = document.createElement("div");
                row.className = "csm-multi-menu-item";
                row.setAttribute("role", "option");
                row.dataset.value = it.name;
                const nameEl = document.createElement("span");
                nameEl.textContent = it.name;
                row.appendChild(nameEl);
                row.addEventListener("mousedown", function (ev) {
                    ev.preventDefault();
                    addValue(it.name);
                    search.focus();
                });
                filtered.push(row);
                menu.appendChild(row);
            });
            highlightIdx = filtered.length > 0 ? 0 : -1;
            paintHighlight();
        }

        function paintHighlight() {
            filtered.forEach(function (el, i) {
                el.classList.toggle("is-highlighted", i === highlightIdx);
            });
            if (highlightIdx >= 0 && filtered[highlightIdx]) {
                const el = filtered[highlightIdx];
                const menuR = menu.getBoundingClientRect();
                const elR = el.getBoundingClientRect();
                if (elR.top < menuR.top) menu.scrollTop -= (menuR.top - elR.top);
                else if (elR.bottom > menuR.bottom) menu.scrollTop += (elR.bottom - menuR.bottom);
            }
        }

        function openMenu() {
            root.classList.add("is-open");
            renderMenu();
        }
        function closeMenu() { root.classList.remove("is-open"); }

        control.addEventListener("mousedown", function (ev) {
            if (ev.target.classList.contains("csm-multi-chip-remove")) return;
            ev.preventDefault();
            search.focus();
            openMenu();
        });
        search.addEventListener("focus", openMenu);
        search.addEventListener("input", openMenu);
        search.addEventListener("keydown", function (ev) {
            if (ev.key === "Backspace" && search.value === "" && selected.length > 0) {
                removeAt(selected.length - 1);
                return;
            }
            if (ev.key === "ArrowDown") {
                ev.preventDefault();
                if (!root.classList.contains("is-open")) openMenu();
                if (filtered.length > 0) {
                    highlightIdx = Math.min(filtered.length - 1, highlightIdx + 1);
                    paintHighlight();
                }
            } else if (ev.key === "ArrowUp") {
                ev.preventDefault();
                if (filtered.length > 0) {
                    highlightIdx = Math.max(0, highlightIdx - 1);
                    paintHighlight();
                }
            } else if (ev.key === "Enter") {
                ev.preventDefault();
                if (highlightIdx >= 0 && filtered[highlightIdx]) {
                    addValue(filtered[highlightIdx].dataset.value);
                }
            } else if (ev.key === "Escape") {
                closeMenu();
                search.blur();
            }
        });

        document.addEventListener("mousedown", function (ev) {
            if (!root.contains(ev.target)) closeMenu();
        });

        root.csmGetValues = function () { return selected.slice(); };
        renderChips();
        return root;
    }

    function emitChange(el) {
        const ev = document.createEvent("Event");
        ev.initEvent("change", true, true);
        el.dispatchEvent(ev);
    }

    // ---- Dirty tracking --------------------------------------------------
    function attachDirtyListeners() {
        const panel = byId("settings-panel");
        panel.addEventListener("input", markDirty);
        panel.addEventListener("change", markDirty);
    }

    function markDirty() {
        clearValidationErrors();
        const changed = Object.keys(computeChanges()).length > 0;
        dirty = changed;
        if (changed) dirtySections.add(currentSection); else dirtySections.delete(currentSection);
        refreshDirtyMarkers();
    }

    // ---- Change computation + save --------------------------------------
    function readFieldValue(field) {
        const id = fieldId(field);
        const el = byId(id);
        if (!el) return undefined;
        if (field.type === "bool" && !field.nullable) return el.checked;
        if (field.type === "bool" && field.nullable) {
            if (el.value === "") return null;
            return el.value === "true";
        }
        if (field.type === "int") {
            if (el.value === "") return null;
            return Number.parseInt(el.value, 10);
        }
        if (field.type === "float") {
            if (el.value === "") return null;
            const f = Number.parseFloat(el.value);
            return Number.isNaN(f) ? null : f;
        }
        if (field.type === "[]string") {
            return el.value.split("\n").map(function (s) { return s.trim(); }).filter(function (s) { return s !== ""; });
        }
        if (field.type === "[]int") {
            const tokens = el.value.split(/[\s,]+/).map(function (s) { return s.trim(); }).filter(function (s) { return s !== ""; });
            const out = [];
            const seen = {};
            let hasInvalid = false;
            for (let i = 0; i < tokens.length; i++) {
                const token = tokens[i];
                if (/^[+-]?\d+$/.test(token)) {
                    const n = Number(token);
                    if (Number.isSafeInteger(n) && !seen["n:" + n]) {
                        seen["n:" + n] = true;
                        out.push(n);
                        continue;
                    }
                }
                hasInvalid = true;
                if (!seen["s:" + token]) {
                    seen["s:" + token] = true;
                    out.push(token);
                }
            }
            if (!hasInvalid) out.sort(function (a, b) { return a - b; });
            return out;
        }
        if (field.type === "[]enum") {
            return el.csmGetValues ? el.csmGetValues() : [];
        }
        return el.value;
    }

    function computeChanges() {
        const out = {};
        if (!currentSchema) return out;
        currentSchema.fields.forEach(function (field) {
            if (field.file_only) return;
            const nv = readFieldValue(field);
            if (field.secret && nv === "") return;
            if (JSON.stringify(nv) !== baseline[field.yaml_path]) {
                out[field.yaml_path] = nv;
            }
        });
        return out;
    }

    async function failText(resp, action) {
        const data = await resp.json().catch(function () { return {}; });
        return data.error || (action + " failed: " + resp.status);
    }

    // The server accepts a change with warnings, such as a firewall that no
    // longer opens the Web UI port.
    function showWarnings(warnings) {
        (warnings || []).forEach(function (w) {
            CSM.toast(warningText(w), "warning");
        });
    }

    function warningText(w) {
        return (w.field ? w.field + ": " : "") + w.message;
    }

    async function save() {
        if (saving) return;
        if (tentativeApplyRunning || pendingLeaveConfirm) return;
        const changes = computeChanges();
        clearValidationErrors();
        if (Object.keys(changes).length === 0) {
            CSM.toast("No changes to save.", "info");
            return;
        }
        saving = true;
        setPanelBusy(true);
        try {
            let resp;
            try {
                resp = await CSM.request("/api/v1/settings/" + encodeURIComponent(currentSection), {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "If-Match": currentETag,
                        "X-CSRF-Token": CSM.csrfToken
                    },
                    body: JSON.stringify({changes: changes}),
                    allowNonOK: true,
                    silent: true
                });
            } catch (e) {
                CSM.toast("Network error: " + (e && e.message ? e.message : "request failed"), "error");
                return;
            }
            if (resp.status === 412) {
                await keepEditsAfterConflict(resp, changes);
                return;
            }
            if (resp.status === 422) {
                const data = await resp.json().catch(function () { return {}; });
                showValidationErrors(data.errors || []);
                CSM.toast("Validation errors. Review the highlighted fields.", "error");
                return;
            }
            if (!resp.ok) {
                CSM.toast(await failText(resp, "Save"), "error");
                return;
            }
            const data = await resp.json();
            currentETag = data.new_etag;
            dirty = false;
            dirtySections.delete(currentSection);
            refreshDirtyMarkers();
            showWarnings(data.warnings);
            if (data.pending_restart) {
                const pendingSections = pendingSectionNames(data.pending_sections).length ? data.pending_sections : currentSectionSummary();
                showRestartBanner(pendingSections);
                CSM.toast("Saved on disk. Restart required.", "warning");
            } else if (data.applied && data.applied.length === 0) {
                CSM.toast("Saved. The running settings did not change.", "info");
            } else {
                CSM.toast("Saved. Applied live.", "success");
            }
            void loadSection(currentSection, {urlMode: "replace"});
        } finally {
            saving = false;
            setPanelBusy(false);
        }
    }

    // ---- Restart banner --------------------------------------------------
    function showRestartBanner(sections) {
        const banner = byId("settings-banner");
        clearNode(banner);
        banner.classList.remove("d-none");
        banner.appendChild(iconEl("ti-alert-triangle", "me-2"));
        banner.appendChild(document.createTextNode("Restart required to apply changes. " + pendingSectionsSentence(sections)));
        const btn = btnWithIcon("Restart daemon", "refresh", "btn btn-sm btn-warning ms-2");
        btn.id = "settings-restart";
        btn.addEventListener("click", restartDaemon);
        banner.appendChild(btn);
    }

    function hideSettingsBanner() {
        const banner = byId("settings-banner");
        clearNode(banner);
        banner.classList.add("d-none");
    }

    function showRestarting() {
        const banner = byId("settings-banner");
        clearNode(banner);
        banner.classList.remove("d-none");
        const sp = document.createElement("div");
        sp.className = "d-flex align-items-center";
        const spin = document.createElement("div");
        spin.className = "spinner-border spinner-border-sm me-2";
        spin.setAttribute("role", "status");
        sp.appendChild(spin);
        sp.appendChild(document.createTextNode("Restarting…"));
        banner.appendChild(sp);
        return banner;
    }

    async function restartDaemon() {
        const banner = showRestarting();
        let previousStartToken = "";
        try {
            previousStartToken = await currentStartToken();
        } catch (e) { /* the restart response carries the same token */ }
        try {
            const resp = await CSM.request("/api/v1/settings/restart", {
                method: "POST",
                headers: {"X-CSRF-Token": CSM.csrfToken},
                allowNonOK: true,
                silent: true
            });
            if (resp.status === 202) {
                const data = await resp.json().catch(function () { return null; });
                const responseStartToken = startMarker(data);
                const acceptFirstStartToken = !responseStartToken && !previousStartToken && data !== null;
                if (await pollRestart(responseStartToken || previousStartToken, acceptFirstStartToken)) {
                    window.location.reload();
                    return;
                }
                showRestartNotConfirmed(banner);
                return;
            }
            const data = await resp.json().catch(function () { return {}; });
            clearNode(banner);
            const strong = document.createElement("strong");
            strong.textContent = "Restart failed. ";
            banner.appendChild(strong);
            banner.appendChild(document.createTextNode((data.error || "Unknown error") + ". Check journalctl -u csm -n 200 on the server."));
        } catch (e) {
            if (await pollRestart(previousStartToken, false)) {
                window.location.reload();
                return;
            }
            showRestartNotConfirmed(banner);
        }
    }

    function showRestartNotConfirmed(banner) {
        clearNode(banner);
        const strong = document.createElement("strong");
        strong.textContent = "Restart not confirmed. ";
        banner.appendChild(strong);
        banner.appendChild(document.createTextNode("The browser could not verify a new daemon start. Check journalctl -u csm -n 200 on the server."));
    }

    async function currentStartToken() {
        const resp = await CSM.request("/api/v1/status", {cache: "no-store", allowNonOK: true, silent: true, timeoutMs: 3000});
        if (!resp.ok) return "";
        const data = await resp.json().catch(function () { return {}; });
        return startMarker(data);
    }

    function startMarker(data) {
        return data ? (data.started_at_token || data.started_at || "") : "";
    }

    async function pollRestart(previousStartToken, acceptFirstStartToken) {
        let baseline = previousStartToken || "";
        const deadline = Date.now() + 60000;
        while (Date.now() < deadline) {
            try {
                const resp = await CSM.request("/api/v1/status", {cache: "no-store", allowNonOK: true, silent: true, timeoutMs: 3000});
                if (resp.ok) {
                    const data = await resp.json().catch(function () { return {}; });
                    const marker = startMarker(data);
                    if (marker) {
                        if (baseline && marker !== baseline) return true;
                        if (!baseline && acceptFirstStartToken) return true;
                        if (!baseline) baseline = marker;
                    }
                }
            } catch (e) { /* keep polling */ }
            await new Promise(function (r) { setTimeout(r, 1000); });
        }
        return false;
    }

    // ---- Tentative apply (firewall section) -----------------------------
    let rollbackTimer = null;
    let activeRollbackStatus = null;
    let tentativeApplyRunning = false;
    let revertRollbackRunning = false;
    let confirmRollbackRunning = false;

    // The restart a tentative apply triggers signs the browser out, so its
    // warnings are kept for the Confirm banner shown after sign-in.
    const ROLLBACK_WARNINGS_KEY = "csm-settings-rollback-warnings";

    function keepRollbackWarnings(warnings, status) {
        try {
            if (warnings && warnings.length) sessionStorage.setItem(ROLLBACK_WARNINGS_KEY, JSON.stringify({expires: status.expires_at, warnings: warnings}));
            else sessionStorage.removeItem(ROLLBACK_WARNINGS_KEY);
        } catch (e) { /* storage blocked: the toasts still showed them */ }
    }

    function keptRollbackWarnings(status) {
        try {
            const saved = JSON.parse(sessionStorage.getItem(ROLLBACK_WARNINGS_KEY));
            return saved && saved.expires === status.expires_at && Array.isArray(saved.warnings) ? saved.warnings : [];
        } catch (e) {
            return [];
        }
    }

    async function tentativeApplyFirewall() {
        if (tentativeApplyRunning || saving) return;
        if (pendingLeaveConfirm) return;
        tentativeApplyRunning = true;
        setPanelBusy(true);
        try {
            const changes = computeChanges();
            if (Object.keys(changes).length === 0) {
                CSM.toast("No changes to apply.", "info");
                return;
            }
            let minutesStr;
            try {
                minutesStr = await CSM.prompt("Auto-revert if unconfirmed within how many minutes? (1-30)", "5");
            } catch (e) {
                return;
            }
            const minutes = Number.parseInt(minutesStr, 10);
            if (Number.isNaN(minutes) || minutes < 1 || minutes > 30) {
                CSM.toast("Timeout must be 1-30 minutes.", "error");
                return;
            }
            const confirmMsg = "Apply firewall changes with a " + minutes + "-minute rollback timer?\n\n"
                + "The daemon will restart with the new config. If you do not click Confirm before "
                + "the timer expires, the previous config is restored automatically and the daemon "
                + "restarts again.\n\n"
                + "The restart signs out every browser. Sign in again: you land on Settings > Firewall "
                + "to confirm the change.";
            try {
                await CSM.confirm(confirmMsg);
            } catch (e) {
                return;
            }
            let previousStartToken = "";
            try {
                previousStartToken = await currentStartToken();
            } catch (e) { /* pollRestart takes the first marker it sees */ }
            let resp;
            try {
                resp = await CSM.request("/api/v1/settings/firewall/tentative-apply", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "If-Match": currentETag,
                        "X-CSRF-Token": CSM.csrfToken
                    },
                    body: JSON.stringify({changes: changes, timeout_min: minutes}),
                    allowNonOK: true,
                    silent: true
                });
            } catch (e) {
                CSM.toast("Network error: " + (e && e.message ? e.message : "request failed"), "error");
                return;
            }
            if (resp.status === 412) { await keepEditsAfterConflict(resp, changes); return; }
            if (resp.status === 422) {
                const data = await resp.json().catch(function () { return {}; });
                showValidationErrors(data.errors || []);
                CSM.toast("Validation errors. Review the highlighted fields.", "error");
                return;
            }
            if (resp.status === 409) { CSM.toast("A rollback is already pending. Confirm or revert it first.", "warning"); return; }
            if (!resp.ok) { CSM.toast(await failText(resp, "Tentative apply"), "error"); return; }
            const data = await resp.json();
            currentETag = data.new_etag;
            dirty = false;
            dirtySections.delete(currentSection);
            refreshDirtyMarkers();
            showWarnings(data.warnings);
            keepRollbackWarnings(data.warnings, data.rollback);
            const banner = showRestarting();
            // The old daemon answers until its deferred restart; a Confirm
            // sent to it is lost.
            if (await pollRestart(previousStartToken, false)) {
                window.location.reload();
            } else {
                showRestartNotConfirmed(banner);
            }
        } finally {
            tentativeApplyRunning = false;
            setPanelBusy(false);
        }
    }

    function renderRollbackBanner(status) {
        activeRollbackStatus = status || null;
        const banner = byId("settings-banner");
        clearNode(banner);
        banner.classList.remove("d-none");
        banner.classList.remove("alert-warning");
        banner.classList.add("alert-warning");
        const iconWrap = iconEl("ti-shield-half", "me-2");
        banner.appendChild(iconWrap);
        const textNode = document.createElement("strong");
        textNode.textContent = "Firewall changes pending confirmation. ";
        banner.appendChild(textNode);
        const remainingSpan = document.createElement("span");
        remainingSpan.id = "rollback-remaining";
        banner.appendChild(remainingSpan);
        banner.appendChild(document.createTextNode(" "));
        const confirmBtn = btnWithIcon("Confirm", "check", "btn btn-sm btn-success ms-2");
        confirmBtn.addEventListener("click", confirmRollback);
        banner.appendChild(confirmBtn);
        const revertBtn = btnWithIcon("Revert now", "rotate", "btn btn-sm btn-outline-warning ms-2");
        revertBtn.addEventListener("click", revertRollback);
        banner.appendChild(revertBtn);
        keptRollbackWarnings(status).forEach(function (w) {
            const line = document.createElement("div");
            line.className = "small mt-1";
            line.textContent = warningText(w);
            banner.appendChild(line);
        });

        startRollbackTimer(status);
        renderRollbackFooter(status);
    }

    function renderRollbackFooter(status) {
        activeRollbackStatus = status || null;
        const old = byId("settings-rollback-footer");
        if (old) old.remove();
        if (!activeRollbackStatus || currentSection !== "firewall") return;
        const footer = byId("settings-panel-footer");
        if (!footer) return;
        const badge = document.createElement("span");
        badge.id = "settings-rollback-footer";
        badge.className = "badge bg-warning-lt ms-auto";
        badge.textContent = "Rollback pending";
        footer.appendChild(badge);
    }

    function startRollbackTimer(status) {
        if (rollbackTimer) { clearInterval(rollbackTimer); rollbackTimer = null; }
        const expiresAt = new Date(status.expires_at).getTime();
        function tick() {
            const remaining = Math.max(0, Math.floor((expiresAt - Date.now()) / 1000));
            const min = Math.floor(remaining / 60);
            const sec = remaining % 60;
            const span = byId("rollback-remaining");
            if (span) span.textContent = "Reverts in " + min + ":" + (sec < 10 ? "0" : "") + sec + ".";
            const footerSpan = byId("settings-rollback-footer");
            if (footerSpan) footerSpan.textContent = "Rollback: " + min + ":" + (sec < 10 ? "0" : "") + sec;
            if (remaining <= 0) {
                clearInterval(rollbackTimer);
                rollbackTimer = null;
                void pollUntilRollbackGone();
            }
        }
        tick();
        rollbackTimer = setInterval(tick, 1000);
    }

    async function pollUntilRollbackGone() {
        const deadline = Date.now() + 60000;
        while (Date.now() < deadline) {
            try {
                const resp = await CSM.request("/api/v1/settings/firewall/rollback", {cache: "no-store", allowNonOK: true, silent: true});
                if (resp.ok) {
                    const data = await resp.json();
                    if (!data.pending) {
                        CSM.toast("Firewall rollback expired; previous config restored.", "warning");
                        window.location.reload();
                        return;
                    }
                }
            } catch (e) { /* keep polling */ }
            await new Promise(function (r) { setTimeout(r, 2000); });
        }
        window.location.reload();
    }

    async function confirmRollback() {
        if (confirmRollbackRunning) return;
        confirmRollbackRunning = true;
        try {
            const resp = await CSM.request("/api/v1/settings/firewall/confirm", {
                method: "POST",
                headers: {"X-CSRF-Token": CSM.csrfToken},
                allowNonOK: true,
                silent: true
            });
            if (resp.ok) {
                if (rollbackTimer) { clearInterval(rollbackTimer); rollbackTimer = null; }
                activeRollbackStatus = null;
                keepRollbackWarnings(null);
                renderRollbackFooter(null);
                const banner = byId("settings-banner");
                clearNode(banner);
                banner.classList.add("d-none");
                CSM.toast("Firewall changes confirmed.", "success");
                void loadSection(currentSection);
            } else {
                CSM.toast(await failText(resp, "Confirm"), "error");
            }
        } catch (e) {
            // An ended session already sends the page to sign in.
            if (!e.csmSessionExpired) CSM.toast("Confirm failed: " + CSM.errorText(e), "error");
        } finally {
            confirmRollbackRunning = false;
        }
    }

    async function revertRollback() {
        if (revertRollbackRunning) return;
        revertRollbackRunning = true;
        try {
            try {
                await CSM.confirm("Revert firewall changes now? The daemon will restart with the previous config.");
            } catch (e) {
                return;
            }
            let resp;
            try {
                resp = await CSM.request("/api/v1/settings/firewall/revert", {
                    method: "POST",
                    headers: {"X-CSRF-Token": CSM.csrfToken},
                    allowNonOK: true,
                    silent: true
                });
            } catch (e) {
                if (!e.csmSessionExpired) CSM.toast("Revert failed: " + CSM.errorText(e), "error");
                return;
            }
            if (resp.ok) {
                if (rollbackTimer) { clearInterval(rollbackTimer); rollbackTimer = null; }
                activeRollbackStatus = null;
                renderRollbackFooter(null);
                await pollHealth();
                window.location.reload();
            } else {
                CSM.toast(await failText(resp, "Revert"), "error");
            }
        } finally {
            revertRollbackRunning = false;
        }
    }

    async function checkPendingRollbackOnLoad() {
        try {
            const resp = await CSM.request("/api/v1/settings/firewall/rollback", {cache: "no-store", allowNonOK: true, silent: true});
            if (!resp.ok) return;
            const data = await resp.json();
            if (data && data.pending) renderRollbackBanner(data);
            else keepRollbackWarnings(null);
        } catch (e) { /* silent */ }
    }

    async function pollHealth() {
        const deadline = Date.now() + 60000;
        while (Date.now() < deadline) {
            try {
                const resp = await CSM.request("/api/v1/health", {cache: "no-store", allowNonOK: true, silent: true});
                if (resp.ok) return;
            } catch (e) { /* keep polling */ }
            await new Promise(function (r) { setTimeout(r, 1000); });
        }
    }

    // ---- Boot ------------------------------------------------------------
    window.addEventListener("beforeunload", function (e) {
        if (dirty) { e.preventDefault(); e.returnValue = ""; }
    });

    document.addEventListener("DOMContentLoaded", function () {
        const search = byId("settings-search");
        if (search) {
            search.addEventListener("input", function () { filterNav(this.value); });
        }
        loadSections().then(function () {
            renderNav();
            const search = byId("settings-search");
            if (search) filterNav(search.value);
            // Query-string sections win over legacy hash bookmarks.
            const qsSection = hasURLState() ? CSM.urlState.get("section") : "";
            const hash = window.location.hash.replace(/^#/, "");
            const first = sections.length > 0 ? sections[0].id : "alerts";
            function isKnown(id) { return id && sections.some(function (s) { return s.id === id; }); }
            function requestedSection() {
                const nextQSSection = hasURLState() ? CSM.urlState.get("section") : "";
                const nextHash = window.location.hash.replace(/^#/, "");
                return isKnown(nextQSSection) ? nextQSSection
                    : (isKnown(nextHash) ? nextHash : first);
            }
            const target = isKnown(qsSection) ? qsSection
                : (isKnown(hash) ? hash : first);
            void loadSection(target, {urlMode: "replace", refresh: true});
            void checkPendingRollbackOnLoad();
            // Refresh reloads the open section; unsaved edits get the same
            // discard question as leaving the section.
            if (CSM.refresh) CSM.refresh.onRefresh(function () {
                if (!currentSection || sectionLoading || saving || tentativeApplyRunning) return;
                confirmLeaveIfDirty().then(function () {
                    if (sectionLoading || saving || tentativeApplyRunning) return;
                    void loadSection(currentSection, {urlMode: "none", refresh: true});
                }, function () { /* kept */ });
            });
            // Back/forward changes the visible section without a full page
            // reload, but dirty fields still get the same discard prompt as
            // sidebar navigation.
            window.addEventListener("popstate", function () {
                const next = requestedSection();
                if (popstateConfirmOpen) {
                    // Browser history can change again while the discard modal is open.
                    // Keep the final URL target instead of stacking another modal.
                    pendingPopstateSection = next || currentSection;
                    return;
                }
                if (next && next !== currentSection) {
                    pendingPopstateSection = next;
                    popstateConfirmOpen = true;
                    confirmLeaveIfDirty().then(function () {
                        const target = pendingPopstateSection;
                        pendingPopstateSection = null;
                        popstateConfirmOpen = false;
                        if (target && target !== currentSection) {
                            void loadSection(target, {urlMode: "none"});
                        } else if (target === currentSection && dirty) {
                            // The operator returned to the current URL before confirming;
                            // OK still means discard the edits in this section.
                            void loadSection(currentSection, {urlMode: "replace"});
                        }
                    }).catch(function () {
                        pendingPopstateSection = null;
                        popstateConfirmOpen = false;
                        // popstate already moved the URL to `next`; restoring it
                        // happens after the operator dismisses the discard modal.
                        updateSectionURL(currentSection, "push");
                    });
                }
            });
        }).catch(function (e) {
            // The page is built from this list, so Retry starts it over.
            renderError("Failed to load settings", e, function () { window.location.reload(); });
        });
    });
})();
