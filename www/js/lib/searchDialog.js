// Note-name search dialog. Shows a search box above a filterable list of note
// names and resolves with the chosen name (or null if the user cancels /
// escapes). Supports optional tag filter chips, Recent / Pinned / All Notes
// grouping, and on-demand RAM full-text search over normal (non-sensitive)
// notes. Renders into #overlay-root so it floats above the main page.

import {
    extractHostname,
    extractRegistrableDomain,
    isLoopbackHost,
    scoreDomainSearchMatch,
} from "./loginParser.js";

const isMobile = () => window.matchMedia("(max-width: 768px)").matches;

function isDomainQuery(rawQuery) {
    const trimmed = typeof rawQuery === "string" ? rawQuery.trim() : "";
    if (!trimmed) return false;
    const host = extractHostname(trimmed);
    if (!host) return false;
    return isLoopbackHost(host) || Boolean(extractRegistrableDomain(host));
}

// names: an array of note names, pre-sorted by the caller.
// sensitive (optional): a Set of the names that are sensitive notes; they are
// listed with a padlock after the name (like the file selector). Filtering and
// the returned value only ever use the plain name.
// opts (optional):
//   pinnedNames       - Set<string> of pinned note names
//   recentNames       - string[] of RAM-only recent note names (newest first)
//   tagsByName        - Map<string, string[]> of noteName -> encrypted tags
//   onContentSearch   - async (query, onProgress) => Array<{ name, snippet }>
//   expiringNames     - Set<string> of note names with expired/soon expiry dates
//   expiringCount     - number of expired/soon expiry items for badge display
//   shoulderSurfing   - boolean; mask inactive note titles when true
//   activeNoteName    - string; currently open note name (unmasked in shoulder-surfing mode)
//   sortOrder         - "alpha" | "modified" | "recent"
//   onSortChange      - async (order) => string[] (returns newly sorted note names)
//   onBulkAction      - async (action, selectedNames) => { ok, updatedNames?, pinnedNames?, tagsByName?, exitBulk? }
//   getNoteHtmlByName - (name) => string; returns RAM-cached normal note HTML for smart domain search
//   onWarmDomainCache - (onWarmed, isStillOpen) => void; opportunistically warms normal notes into RAM
export function showNoteSearch(names, sensitive = null, opts = {}) {
    const {
        pinnedNames = null,
        recentNames = [],
        tagsByName = null,
        onContentSearch = null,
        expiringNames = null,
        expiringCount = 0,
        shoulderSurfing = false,
        activeNoteName = "",
        sortOrder = "alpha",
        onSortChange = null,
        onBulkAction = null,
        getNoteHtmlByName = null,
        onWarmDomainCache = null,
    } = opts || {};

    let currentNames = Array.isArray(names) ? names.slice() : [];
    let pinnedSet = pinnedNames instanceof Set
        ? new Set(pinnedNames)
        : new Set(Array.isArray(pinnedNames) ? pinnedNames : []);
    const recentList = Array.isArray(recentNames) ? recentNames : [];
    let tagsMap = tagsByName instanceof Map ? new Map(tagsByName) : new Map();
    const hasContentSearch = typeof onContentSearch === "function";
    const expiringSet = expiringNames instanceof Set
        ? expiringNames
        : new Set(Array.isArray(expiringNames) ? expiringNames : []);
    const expiringBadgeCount = expiringCount > 0 ? expiringCount : expiringSet.size;

    const collectUniqueTags = () => {
        const uniqueTagSet = new Set();
        for (const n of currentNames) {
            const listForNote = tagsMap.get(n);
            if (!Array.isArray(listForNote)) continue;
            for (const t of listForNote) {
                const s = String(t).trim();
                if (s) uniqueTagSet.add(s);
            }
        }
        return Array.from(uniqueTagSet).sort((a, b) =>
            a.localeCompare(b, undefined, { sensitivity: "base" })
        );
    };

    return new Promise((resolve) => {
        const mobile = isMobile();

        const backdrop = document.createElement("div");
        backdrop.className = "modal-backdrop";

        const modal = document.createElement("div");
        modal.className = "modal-card search-modal";
        modal.innerHTML = `
            <input type="text" class="text-input search-input" placeholder="Search notes..."
                   autocomplete="off" autocapitalize="off" spellcheck="false" />
            <div class="search-controls-row">
                <select id="search-sort-select" class="sort-select" aria-label="Sort notes">
                    <option value="alpha">A–Z</option>
                    <option value="modified">Modified</option>
                    <option value="recent">Recent</option>
                </select>
                <button id="btn-search-bulk" type="button" class="btn btn-secondary btn-xs" aria-pressed="false">Select</button>
            </div>
            <div id="search-bulk-bar" class="bulk-action-bar" hidden></div>
            <ul class="search-list" role="listbox" tabindex="0"></ul>
            <div class="modal-actions">
                <button type="button" class="btn btn-tonal search-cancel">Cancel</button>
            </div>`;

        const input = modal.querySelector(".search-input");
        const sortSelect = modal.querySelector("#search-sort-select");
        const bulkToggleBtn = modal.querySelector("#btn-search-bulk");
        const bulkBar = modal.querySelector("#search-bulk-bar");
        const list = modal.querySelector(".search-list");
        const cancelBtn = modal.querySelector(".search-cancel");

        let currentSort = ["alpha", "modified", "recent"].includes(sortOrder) ? sortOrder : "alpha";
        sortSelect.value = currentSort;

        let activeTag = "";
        let filterExpiringOnly = false;
        let fullTextMode = false;
        let fullTextResults = []; // [{ name, snippet }] — cleared immediately on exit/close
        let fullTextSeq = 0;
        let fullTextTimer = null;
        let filtered = [];        // note names currently shown as .search-item in DOM order
        let activeIdx = -1;       // highlighted index within `filtered`
        let settled = false;
        let bulkMode = false;
        let bulkBusy = false;
        const selectedBulkNames = new Set();

        // Optional encrypted tag & Expiring Soon filter chip bar.
        const tagBar = document.createElement("div");
        tagBar.className = "search-tag-bar";
        tagBar.setAttribute("role", "group");
        tagBar.setAttribute("aria-label", "Filter notes");
        list.parentNode.insertBefore(tagBar, list);

        function rebuildTagBar() {
            const uniqueTags = collectUniqueTags();
            if (activeTag && !uniqueTags.includes(activeTag)) {
                activeTag = "";
            }
            tagBar.textContent = "";
            if (uniqueTags.length === 0 && expiringSet.size === 0) {
                tagBar.hidden = true;
                return;
            }
            tagBar.hidden = false;
            const addChip = (label, value, isActive) => {
                const chip = document.createElement("button");
                chip.type = "button";
                chip.className = "search-tag-chip" + (isActive ? " active" : "");
                chip.dataset.tag = value;
                chip.setAttribute("aria-pressed", isActive ? "true" : "false");
                chip.textContent = label;
                tagBar.appendChild(chip);
            };
            if (uniqueTags.length > 0) {
                addChip("All", "", activeTag === "" && !filterExpiringOnly);
            }
            if (expiringSet.size > 0) {
                const expChip = document.createElement("button");
                expChip.id = "search-expiry-chip";
                expChip.type = "button";
                expChip.className = "search-tag-chip search-expiry-chip" + (filterExpiringOnly ? " active" : "");
                expChip.dataset.expiryChip = "1";
                expChip.setAttribute("aria-pressed", filterExpiringOnly ? "true" : "false");
                expChip.textContent = `\u23F0 Expiring Soon (${expiringBadgeCount})`;
                tagBar.appendChild(expChip);
            }
            for (const tag of uniqueTags) {
                addChip(tag, tag, activeTag === tag);
            }
        }
        rebuildTagBar();

        tagBar.addEventListener("click", (e) => {
            const chip = e.target.closest(".search-tag-chip");
            if (!chip) return;
            if (chip.dataset.expiryChip === "1") {
                filterExpiringOnly = !filterExpiringOnly;
                chip.classList.toggle("active", filterExpiringOnly);
                chip.setAttribute("aria-pressed", filterExpiringOnly ? "true" : "false");
            } else {
                activeTag = chip.dataset.tag || "";
                if (activeTag === "") {
                    filterExpiringOnly = false;
                    const expEl = tagBar.querySelector("#search-expiry-chip");
                    if (expEl) {
                        expEl.classList.remove("active");
                        expEl.setAttribute("aria-pressed", "false");
                    }
                }
                tagBar.querySelectorAll(".search-tag-chip:not([data-expiry-chip])").forEach((el) => {
                    const on = (el.dataset.tag || "") === activeTag;
                    el.classList.toggle("active", on);
                    el.setAttribute("aria-pressed", on ? "true" : "false");
                });
            }
            if (fullTextMode) renderFullTextResults();
            else renderList();
            input.focus();
        });

        // Optional RAM full-text search mode bar (normal non-sensitive notes only).
        let fullTextBtn = null;
        let fullTextStatus = null;
        if (hasContentSearch) {
            const modeBar = document.createElement("div");
            modeBar.className = "search-mode-bar";

            fullTextBtn = document.createElement("button");
            fullTextBtn.id = "btn-ram-fulltext";
            fullTextBtn.type = "button";
            fullTextBtn.className = "btn btn-tonal btn-sm";
            fullTextBtn.setAttribute("aria-pressed", "false");
            fullTextBtn.textContent = "Search inside notes (RAM)";

            fullTextStatus = document.createElement("span");
            fullTextStatus.id = "search-fulltext-status";
            fullTextStatus.className = "search-fulltext-status";
            fullTextStatus.setAttribute("aria-live", "polite");

            modeBar.append(fullTextBtn, fullTextStatus);
            list.parentNode.insertBefore(modeBar, list);

            fullTextBtn.addEventListener("click", () => {
                if (bulkMode) setBulkMode(false);
                fullTextMode = !fullTextMode;
                fullTextBtn.setAttribute("aria-pressed", fullTextMode ? "true" : "false");
                fullTextBtn.classList.toggle("is-active", fullTextMode);
                if (fullTextMode) {
                    input.placeholder = "Search inside notes (min 2 chars)...";
                    fullTextStatus.textContent = "Normal notes only (sensitive notes skipped)";
                    const q = input.value.trim();
                    if (q.length >= 2) {
                        runFullTextSearch(q);
                    } else {
                        fullTextResults = [];
                        renderFullTextResults();
                    }
                } else {
                    clearFullTextState();
                    input.placeholder = "Search notes...";
                    fullTextStatus.textContent = "";
                    renderList();
                }
                input.focus();
            });
        }

        function updateBulkBarUi() {
            if (!bulkMode) {
                bulkBar.hidden = true;
                bulkBar.textContent = "";
                return;
            }
            const countEl = bulkBar.querySelector(".bulk-count");
            if (countEl) {
                countEl.textContent = `${selectedBulkNames.size} selected`;
            }
            const pinBtn = bulkBar.querySelector("#btn-bulk-pin");
            if (pinBtn) {
                const selArr = Array.from(selectedBulkNames);
                const allPinned = selArr.length > 0 && selArr.every((n) => pinnedSet.has(n));
                pinBtn.textContent = allPinned ? "Unpin" : "Pin";
            }
        }

        async function runBulkAction(action) {
            if (bulkBusy || typeof onBulkAction !== "function") return;
            const chosenNames = Array.from(selectedBulkNames);
            bulkBusy = true;
            try {
                const res = await onBulkAction(action, chosenNames);
                if (settled || !backdrop.isConnected) return;
                if (res && res.ok) {
                    if (Array.isArray(res.updatedNames)) {
                        currentNames = res.updatedNames.slice();
                    }
                    if (res.pinnedNames instanceof Set) {
                        pinnedSet = new Set(res.pinnedNames);
                    } else if (Array.isArray(res.pinnedNames)) {
                        pinnedSet = new Set(res.pinnedNames);
                    }
                    if (res.tagsByName instanceof Map) {
                        tagsMap = new Map(res.tagsByName);
                    }
                    // Drop any selected names that no longer exist.
                    const validSet = new Set(currentNames);
                    for (const n of Array.from(selectedBulkNames)) {
                        if (!validSet.has(n)) selectedBulkNames.delete(n);
                    }
                    rebuildTagBar();
                    if (res.exitBulk) {
                        setBulkMode(false);
                    } else {
                        updateBulkBarUi();
                        renderList();
                    }
                }
            } finally {
                bulkBusy = false;
            }
        }

        function setBulkMode(enabled) {
            bulkMode = Boolean(enabled);
            selectedBulkNames.clear();
            bulkToggleBtn.setAttribute("aria-pressed", String(bulkMode));
            bulkToggleBtn.classList.toggle("is-active", bulkMode);
            if (bulkMode && fullTextMode) {
                fullTextMode = false;
                clearFullTextState();
                input.placeholder = "Search notes...";
                if (fullTextBtn) {
                    fullTextBtn.setAttribute("aria-pressed", "false");
                    fullTextBtn.classList.remove("is-active");
                }
                if (fullTextStatus) fullTextStatus.textContent = "";
            }
            if (bulkMode) {
                bulkBar.textContent = "";
                const countSpan = document.createElement("span");
                countSpan.className = "bulk-count";
                countSpan.textContent = "0 selected";

                const btnsWrap = document.createElement("div");
                btnsWrap.className = "bulk-action-btns";

                const pinBtn = document.createElement("button");
                pinBtn.id = "btn-bulk-pin";
                pinBtn.type = "button";
                pinBtn.className = "btn btn-tonal btn-xs";
                pinBtn.textContent = "Pin";
                pinBtn.addEventListener("click", () => runBulkAction("pin"));

                const tagBtn = document.createElement("button");
                tagBtn.id = "btn-bulk-tag";
                tagBtn.type = "button";
                tagBtn.className = "btn btn-tonal btn-xs";
                tagBtn.textContent = "Tag";
                tagBtn.addEventListener("click", () => runBulkAction("tag"));

                const trashBtn = document.createElement("button");
                trashBtn.id = "btn-bulk-trash";
                trashBtn.type = "button";
                trashBtn.className = "btn btn-danger btn-xs";
                trashBtn.textContent = "Trash";
                trashBtn.addEventListener("click", () => runBulkAction("trash"));

                const cancelBulkBtn = document.createElement("button");
                cancelBulkBtn.id = "btn-bulk-cancel";
                cancelBulkBtn.type = "button";
                cancelBulkBtn.className = "btn btn-secondary btn-xs";
                cancelBulkBtn.textContent = "Cancel";
                cancelBulkBtn.addEventListener("click", () => setBulkMode(false));

                btnsWrap.append(pinBtn, tagBtn, trashBtn, cancelBulkBtn);
                bulkBar.append(countSpan, btnsWrap);
                bulkBar.hidden = false;
                updateBulkBarUi();
            } else {
                bulkBar.hidden = true;
                bulkBar.textContent = "";
            }
            renderList();
        }

        bulkToggleBtn.addEventListener("click", () => {
            setBulkMode(!bulkMode);
        });

        sortSelect.addEventListener("change", async () => {
            const nextOrder = sortSelect.value;
            currentSort = ["alpha", "modified", "recent"].includes(nextOrder) ? nextOrder : "alpha";
            if (typeof onSortChange === "function") {
                try {
                    const updated = await onSortChange(currentSort);
                    if (Array.isArray(updated)) {
                        currentNames = updated.slice();
                    }
                } catch (err) {
                    console.error("Failed to update note sort order", err);
                }
            }
            if (settled || !backdrop.isConnected) return;
            if (fullTextMode) renderFullTextResults();
            else renderList();
        });

        function clearFullTextState() {
            fullTextSeq++;
            if (fullTextTimer) {
                clearTimeout(fullTextTimer);
                fullTextTimer = null;
            }
            fullTextResults = [];
        }

        function matchesActiveFilters(name) {
            if (filterExpiringOnly && !expiringSet.has(name)) return false;
            if (!activeTag) return true;
            const listForNote = tagsMap.get(name);
            return Array.isArray(listForNote) && listForNote.includes(activeTag);
        }

        let domainCacheWarmStarted = false;

        function triggerDomainCacheWarm() {
            if (domainCacheWarmStarted || typeof onWarmDomainCache !== "function") return;
            domainCacheWarmStarted = true;
            try {
                onWarmDomainCache(
                    () => {
                        if (settled || !backdrop.isConnected || fullTextMode) return;
                        if (isDomainQuery(input.value)) {
                            renderList();
                        }
                    },
                    () => !settled && backdrop.isConnected
                );
            } catch (_) {
                /* best-effort non-blocking warm */
            }
        }

        function createSearchItem(name, idx, snippet = "", matchType = null) {
            const li = document.createElement("li");
            li.className = "search-item" + (bulkMode && selectedBulkNames.has(name) ? " is-bulk-selected" : "");
            li.setAttribute("role", "option");
            li.dataset.idx = String(idx);
            li.dataset.name = name;

            const isMaskedTitle = Boolean(shoulderSurfing && name !== activeNoteName);
            const displayTitle = isMaskedTitle ? "••••••" : name;

            const target = snippet ? document.createElement("div") : li;
            if (snippet) target.className = "search-item-title";

            if (bulkMode) {
                const cb = document.createElement("input");
                cb.type = "checkbox";
                cb.className = "bulk-select-cb";
                cb.checked = selectedBulkNames.has(name);
                cb.setAttribute("aria-label", `Select ${displayTitle}`);
                cb.addEventListener("click", (e) => {
                    e.stopPropagation();
                    if (cb.checked) selectedBulkNames.add(name);
                    else selectedBulkNames.delete(name);
                    li.classList.toggle("is-bulk-selected", cb.checked);
                    updateBulkBarUi();
                });
                target.appendChild(cb);
            }

            if (pinnedSet.has(name)) {
                const pin = document.createElement("span");
                pin.className = "search-pin";
                pin.setAttribute("aria-hidden", "true");
                pin.textContent = "\u2605 ";
                target.appendChild(pin);
            }

            target.appendChild(document.createTextNode(displayTitle));

            if (sensitive && sensitive.has(name)) {
                const lock = document.createElement("span");
                lock.className = "search-lock";
                lock.title = "Sensitive note";
                lock.setAttribute("aria-label", "sensitive note");
                lock.textContent = " \u{1F512}";
                target.appendChild(lock);
            }

            if (!isMaskedTitle && (matchType === "domain" || matchType === "title")) {
                const pill = document.createElement("span");
                pill.className = `search-match-pill search-match-pill-${matchType}`;
                pill.textContent = matchType === "domain" ? "Domain" : "Title match";
                target.appendChild(pill);
            }

            const noteTags = tagsMap.get(name);
            if (!isMaskedTitle && Array.isArray(noteTags) && noteTags.length > 0) {
                const wrap = document.createElement("span");
                wrap.className = "search-item-tags";
                for (const t of noteTags) {
                    const badge = document.createElement("span");
                    badge.className = "search-tag-badge";
                    badge.textContent = t;
                    wrap.appendChild(badge);
                }
                target.appendChild(wrap);
            }

            if (snippet) {
                li.appendChild(target);
                const snip = document.createElement("div");
                snip.className = "search-snippet";
                snip.textContent = isMaskedTitle ? "••••••••" : snippet;
                li.appendChild(snip);
            }

            return li;
        }

        function appendSectionHeader(label) {
            const hdr = document.createElement("li");
            hdr.className = "search-section-header";
            hdr.setAttribute("role", "presentation");
            hdr.textContent = label;
            list.appendChild(hdr);
        }

        function renderEmpty(text) {
            const empty = document.createElement("li");
            empty.className = "search-empty";
            empty.textContent = text;
            list.appendChild(empty);
            activeIdx = -1;
        }

        function renderList() {
            // Blank or whitespace-only search is treated as empty -> show all.
            const rawQ = input.value.trim();
            const q = rawQ.toLowerCase();
            const filteredPool = (activeTag || filterExpiringOnly) ? currentNames.filter(matchesActiveFilters) : currentNames.slice();

            if (rawQ && isDomainQuery(rawQ)) {
                triggerDomainCacheWarm();
                const scored = [];
                for (let origIdx = 0; origIdx < filteredPool.length; origIdx++) {
                    const name = filteredPool[origIdx];
                    const noteHtml = typeof getNoteHtmlByName === "function"
                        ? (getNoteHtmlByName(name) || "")
                        : "";
                    const res = scoreDomainSearchMatch(rawQ, name, noteHtml);
                    if (res && res.matched) {
                        scored.push({
                            name,
                            rank: res.rank || 0,
                            matchType: res.matchType || null,
                            origIdx,
                        });
                    }
                }
                scored.sort((a, b) => (b.rank - a.rank) || (a.origIdx - b.origIdx));

                list.textContent = "";
                filtered = [];

                if (scored.length === 0) {
                    renderEmpty("No matching notes");
                    return;
                }

                scored.forEach((item, i) => {
                    filtered.push(item.name);
                    list.appendChild(createSearchItem(item.name, i, "", item.matchType));
                });
                activeIdx = 0;
                paintActive();
                return;
            }

            const matched = q
                ? filteredPool.filter((n) => n.toLowerCase().includes(q))
                : filteredPool;

            list.textContent = "";
            filtered = [];

            if (matched.length === 0) {
                renderEmpty("No matching notes");
                return;
            }

            if (!q && currentSort === "alpha" && (recentList.length > 0 || pinnedSet.size > 0)) {
                const matchedSet = new Set(matched);
                const recents = [];
                const seen = new Set();
                for (const n of recentList) {
                    if (matchedSet.has(n) && !seen.has(n)) {
                        seen.add(n);
                        recents.push(n);
                    }
                }
                const pinned = [];
                for (const n of matched) {
                    if (pinnedSet.has(n) && !seen.has(n)) {
                        seen.add(n);
                        pinned.push(n);
                    }
                }
                const rest = [];
                for (const n of matched) {
                    if (!seen.has(n)) {
                        seen.add(n);
                        rest.push(n);
                    }
                }

                if (recents.length > 0 || pinned.length > 0) {
                    const addGroup = (title, group) => {
                        if (group.length === 0) return;
                        appendSectionHeader(title);
                        for (const name of group) {
                            const idx = filtered.length;
                            filtered.push(name);
                            list.appendChild(createSearchItem(name, idx));
                        }
                    };
                    addGroup("Recent", recents);
                    addGroup("Pinned", pinned);
                    addGroup("All Notes", rest);
                    activeIdx = 0;
                    paintActive();
                    return;
                }
            }

            if (!q && currentSort !== "alpha" && pinnedSet.size > 0) {
                const pinned = matched.filter((n) => pinnedSet.has(n));
                const rest = matched.filter((n) => !pinnedSet.has(n));
                if (pinned.length > 0) {
                    appendSectionHeader("Pinned");
                    for (const name of pinned) {
                        const idx = filtered.length;
                        filtered.push(name);
                        list.appendChild(createSearchItem(name, idx));
                    }
                    if (rest.length > 0) {
                        appendSectionHeader("All Notes");
                        for (const name of rest) {
                            const idx = filtered.length;
                            filtered.push(name);
                            list.appendChild(createSearchItem(name, idx));
                        }
                    }
                    activeIdx = 0;
                    paintActive();
                    return;
                }
            }

            // Flat list (when query is non-empty or no recents/pins exist).
            matched.forEach((name, i) => {
                filtered.push(name);
                list.appendChild(createSearchItem(name, i));
            });
            activeIdx = 0;
            paintActive();
        }

        function renderFullTextResults(searching = false) {
            const q = input.value.trim();
            list.textContent = "";
            filtered = [];

            if (q.length < 2) {
                if (fullTextStatus) {
                    fullTextStatus.textContent = "Normal notes only (sensitive notes skipped)";
                }
                renderEmpty("Type at least 2 characters to search inside normal notes (RAM only)");
                return;
            }

            if (searching) {
                renderEmpty("Searching normal notes in RAM...");
                return;
            }

            const visible = fullTextResults.filter((r) => r && matchesActiveFilters(r.name));
            if (fullTextStatus) {
                fullTextStatus.textContent =
                    `${visible.length} match${visible.length === 1 ? "" : "es"} · Normal notes only (sensitive notes skipped)`;
            }

            if (visible.length === 0) {
                renderEmpty("No matching content in normal notes");
                return;
            }

            visible.forEach((r, i) => {
                filtered.push(r.name);
                list.appendChild(createSearchItem(r.name, i, r.snippet || ""));
            });
            activeIdx = 0;
            paintActive();
        }

        async function runFullTextSearch(query) {
            if (!hasContentSearch || settled || !fullTextMode) return;
            const q = query.trim();
            const seq = ++fullTextSeq;
            if (q.length < 2) {
                fullTextResults = [];
                renderFullTextResults(false);
                return;
            }
            if (fullTextStatus) {
                fullTextStatus.textContent = "Searching in RAM... (sensitive notes skipped)";
            }
            renderFullTextResults(true);
            try {
                const results = await onContentSearch(q, (progress) => {
                    if (seq !== fullTextSeq || settled || !fullTextMode || !fullTextStatus) return;
                    if (progress && typeof progress.done === "number" && typeof progress.total === "number") {
                        fullTextStatus.textContent =
                            `Searching ${progress.done}/${progress.total} normal notes... (sensitive notes skipped)`;
                    }
                });
                if (seq !== fullTextSeq || settled || !fullTextMode) return;
                fullTextResults = Array.isArray(results) ? results : [];
                renderFullTextResults(false);
            } catch (err) {
                if (seq !== fullTextSeq || settled || !fullTextMode) return;
                console.error(err);
                fullTextResults = [];
                if (fullTextStatus) {
                    fullTextStatus.textContent = "Search failed · Normal notes only (sensitive notes skipped)";
                }
                renderEmpty("Could not search note contents");
            }
        }

        function paintActive() {
            Array.from(list.querySelectorAll(".search-item")).forEach((li, i) => {
                const on = i === activeIdx;
                li.classList.toggle("active", on);
                li.setAttribute("aria-selected", on ? "true" : "false");
            });
            const el = list.querySelector(".search-item.active");
            if (el) el.scrollIntoView({ block: "nearest" });
        }

        function setActive(i) {
            if (filtered.length === 0) return;
            activeIdx = Math.max(0, Math.min(filtered.length - 1, i));
            paintActive();
        }

        function toggleBulkItem(li) {
            const name = li && li.dataset.name;
            if (!name) return;
            const cb = li.querySelector(".bulk-select-cb");
            if (selectedBulkNames.has(name)) {
                selectedBulkNames.delete(name);
                if (cb) cb.checked = false;
                li.classList.remove("is-bulk-selected");
            } else {
                selectedBulkNames.add(name);
                if (cb) cb.checked = true;
                li.classList.add("is-bulk-selected");
            }
            updateBulkBarUi();
        }

        function finish(value) {
            if (settled) return;
            settled = true;
            clearFullTextState();
            filtered = [];
            selectedBulkNames.clear();
            bulkBar.textContent = "";
            list.innerHTML = "";
            document.removeEventListener("keydown", onEsc);
            backdrop.remove();
            resolve(value);
        }
        function choose(i) {
            if (bulkMode) return;
            if (i >= 0 && i < filtered.length) finish(filtered[i]);
        }

        // Typing/deleting re-filters; refocusing the box selects the whole word.
        input.addEventListener("input", () => {
            if (fullTextMode) {
                if (fullTextTimer) clearTimeout(fullTextTimer);
                const q = input.value.trim();
                if (q.length < 2) {
                    fullTextSeq++;
                    fullTextResults = [];
                    renderFullTextResults(false);
                    return;
                }
                fullTextTimer = setTimeout(() => {
                    fullTextTimer = null;
                    runFullTextSearch(input.value.trim());
                }, 220);
            } else {
                renderList();
            }
        });
        input.addEventListener("focus", () => input.select());
        input.addEventListener("keydown", (e) => {
            if (fullTextMode && e.key === "Enter" && fullTextTimer) {
                e.preventDefault();
                clearTimeout(fullTextTimer);
                fullTextTimer = null;
                runFullTextSearch(input.value.trim());
                return;
            }
            // Enter or ArrowDown drops focus into the list at the first match.
            if ((e.key === "ArrowDown" || e.key === "Enter") && filtered.length) {
                e.preventDefault();
                list.focus();
                setActive(0);
            }
        });

        list.addEventListener("focus", () => {
            if (activeIdx < 0 && filtered.length) setActive(0);
        });
        list.addEventListener("keydown", (e) => {
            if (e.key === "ArrowDown") { e.preventDefault(); setActive(activeIdx + 1); }
            else if (e.key === "ArrowUp") {
                e.preventDefault();
                if (activeIdx <= 0) input.focus(); // step back up into the search box
                else setActive(activeIdx - 1);
            }
            else if (e.key === "Home") { e.preventDefault(); setActive(0); }
            else if (e.key === "End") { e.preventDefault(); setActive(filtered.length - 1); }
            else if (e.key === " " && bulkMode) {
                e.preventDefault();
                const li = list.querySelector(`.search-item[data-idx="${activeIdx}"]`);
                if (li) toggleBulkItem(li);
            }
            else if (e.key === "Enter") {
                e.preventDefault();
                if (bulkMode) {
                    const li = list.querySelector(`.search-item[data-idx="${activeIdx}"]`);
                    if (li) toggleBulkItem(li);
                } else {
                    choose(activeIdx);
                }
            }
        });

        // On mobile a single tap selects (no hover/double-click); on PC a single
        // click highlights and a double-click selects. In bulk mode, clicking toggles selection.
        list.addEventListener("click", (e) => {
            const li = e.target.closest(".search-item");
            if (!li) return;
            if (bulkMode) {
                toggleBulkItem(li);
                return;
            }
            const i = Number(li.dataset.idx);
            if (mobile) choose(i);
            else setActive(i);
        });
        list.addEventListener("dblclick", (e) => {
            if (bulkMode) return;
            const li = e.target.closest(".search-item");
            if (li) choose(Number(li.dataset.idx));
        });

        cancelBtn.addEventListener("click", () => finish(null));
        backdrop.addEventListener("click", (e) => { if (e.target === backdrop) finish(null); });

        function onEsc(e) {
            // Removed without an answer (logout closes open popups): just detach.
            if (!backdrop.isConnected) {
                clearFullTextState();
                filtered = [];
                document.removeEventListener("keydown", onEsc);
                return;
            }
            // Ignore Escape while a nested modal (confirm / prompt / alert) sits above Search.
            if (backdrop.nextElementSibling && backdrop.nextElementSibling.classList && backdrop.nextElementSibling.classList.contains("modal-backdrop")) {
                return;
            }
            if (e.key === "Escape") {
                if (bulkMode) setBulkMode(false);
                else finish(null);
            }
        }
        document.addEventListener("keydown", onEsc);

        backdrop.appendChild(modal);
        document.getElementById("overlay-root").appendChild(backdrop);

        renderList();
        setTimeout(() => input.focus(), 0);
    });
}

