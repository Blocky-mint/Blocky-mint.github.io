// ==UserScript==
// @name         Google AI Studio - Hardened Optimizer UI
// @namespace    urn:local:aistudio-hardened-optimizer
// @version      6.2.0-hardened
// @description  OpenBSD/Qubes/NSA-DiD/GrapheneOS-hardened optimizer for Google AI Studio. Isolated realm, non-destructive rendering, zero network/remote code.
// @match        https://aistudio.google.com/*
// @noframes
// @run-at       document-idle
// @grant        GM_getValue
// @grant        GM_setValue
// @license      MIT
// ==/UserScript==

(() => {
    'use strict';

    // =========================================================================
    // LAYER 1: EXECUTION BOUNDARY & REALM INTEGRITY
    // =========================================================================
    if (window.self !== window.top) return;
    if (window.location.protocol !== 'https:' || window.location.hostname !== 'aistudio.google.com') return;

    const INSTANCE_GUARD = Symbol.for('urn:local:aistudio-hardened-opt:v6');
    if (Object.prototype.hasOwnProperty.call(window, INSTANCE_GUARD)) return;
    try {
        Object.defineProperty(window, INSTANCE_GUARD, {
            value: true,
            configurable: false,
            enumerable: false,
            writable: false
        });
    } catch {
        return;
    }

    const _ObjectCreate = Object.create;
    const _ObjectFreeze = Object.freeze;
    const _ObjectGetOwnPropertyNames = Object.getOwnPropertyNames;
    const _hasOwn = Object.prototype.hasOwnProperty;
    const _JSONParse = JSON.parse;
    const _JSONStringify = JSON.stringify;
    const _URL = window.URL;
    const _Blob = window.Blob;
    const _createObjectURL = typeof _URL?.createObjectURL === 'function' ? _URL.createObjectURL.bind(_URL) : null;
    const _revokeObjectURL = typeof _URL?.revokeObjectURL === 'function' ? _URL.revokeObjectURL.bind(_URL) : null;

    // =========================================================================
    // LAYER 2: ISOLATED STORAGE & STRICT FAIL-CLOSED SCHEMA VALIDATION
    // =========================================================================
    const CONFIG_KEY = 'aistudio_hardened_opt_cfg_v2';
    // Notice: expIncludeSystem is intentionally excluded from persistence (ephemeral per-export only)
    const ALLOWED_KEYS = new Set([
        'enabled', 'foldOldTurns', 'maxVisible', 'restoreCount',
        'expIncludeThoughts', 'expRemoveEmojis',
        'expFormat', 'btnBottom', 'btnRight'
    ]);
    const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

    const DEFAULTS = _ObjectFreeze({
        enabled: true,             // Non-destructive CSS content-visibility: auto only
        foldOldTurns: false,       // Secure default: OFF (never hides DOM by default)
        maxVisible: 35,
        restoreCount: 10,
        expIncludeThoughts: false, // Secure default: OFF (least privilege)
        expIncludeSystem: false,   // Ephemeral secure default: ALWAYS starts OFF
        expRemoveEmojis: false,
        expFormat: 'md',
        btnBottom: 18,
        btnRight: 72
    });

    const LIMITS = _ObjectFreeze({
        maxVisible: _ObjectFreeze([5, 500]),
        restoreCount: _ObjectFreeze([1, 100]),
        btnBottom: _ObjectFreeze([12, 2000]),
        btnRight: _ObjectFreeze([12, 2000])
    });

    function clampInt(val, min, max, fallback) {
        if (typeof val !== 'number' || !Number.isFinite(val)) return fallback;
        const intVal = Math.trunc(val);
        if (intVal < min) return min;
        if (intVal > max) return max;
        return intVal;
    }

    function createEmptyConfig() {
        const obj = _ObjectCreate(null);
        obj.enabled = DEFAULTS.enabled;
        obj.foldOldTurns = DEFAULTS.foldOldTurns;
        obj.maxVisible = DEFAULTS.maxVisible;
        obj.restoreCount = DEFAULTS.restoreCount;
        obj.expIncludeThoughts = DEFAULTS.expIncludeThoughts;
        obj.expIncludeSystem = false;
        obj.expRemoveEmojis = DEFAULTS.expRemoveEmojis;
        obj.expFormat = DEFAULTS.expFormat;
        obj.btnBottom = DEFAULTS.btnBottom;
        obj.btnRight = DEFAULTS.btnRight;
        return obj;
    }

    function validateConfig(raw) {
        const cfg = createEmptyConfig();
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return cfg;

        const keys = _ObjectGetOwnPropertyNames(raw);
        if (keys.length > ALLOWED_KEYS.size) return cfg;
        for (let i = 0; i < keys.length; i++) {
            const k = keys[i];
            if (FORBIDDEN_KEYS.has(k) || !ALLOWED_KEYS.has(k)) return cfg;
        }

        if (_hasOwn.call(raw, 'enabled') && typeof raw.enabled === 'boolean') cfg.enabled = raw.enabled;
        if (_hasOwn.call(raw, 'foldOldTurns') && typeof raw.foldOldTurns === 'boolean') cfg.foldOldTurns = raw.foldOldTurns;
        if (_hasOwn.call(raw, 'maxVisible')) {
            cfg.maxVisible = clampInt(raw.maxVisible, LIMITS.maxVisible[0], LIMITS.maxVisible[1], DEFAULTS.maxVisible);
        }
        if (_hasOwn.call(raw, 'restoreCount')) {
            cfg.restoreCount = clampInt(raw.restoreCount, LIMITS.restoreCount[0], LIMITS.restoreCount[1], DEFAULTS.restoreCount);
        }
        if (_hasOwn.call(raw, 'expIncludeThoughts') && typeof raw.expIncludeThoughts === 'boolean') {
            cfg.expIncludeThoughts = raw.expIncludeThoughts;
        }
        if (_hasOwn.call(raw, 'expRemoveEmojis') && typeof raw.expRemoveEmojis === 'boolean') {
            cfg.expRemoveEmojis = raw.expRemoveEmojis;
        }
        if (_hasOwn.call(raw, 'expFormat') && (raw.expFormat === 'md' || raw.expFormat === 'json')) {
            cfg.expFormat = raw.expFormat;
        }
        if (_hasOwn.call(raw, 'btnBottom')) {
            cfg.btnBottom = clampInt(raw.btnBottom, LIMITS.btnBottom[0], LIMITS.btnBottom[1], DEFAULTS.btnBottom);
        }
        if (_hasOwn.call(raw, 'btnRight')) {
            cfg.btnRight = clampInt(raw.btnRight, LIMITS.btnRight[0], LIMITS.btnRight[1], DEFAULTS.btnRight);
        }
        return cfg;
    }

    function loadConfig() {
        try {
            if (typeof GM_getValue !== 'function') return createEmptyConfig();
            const rawStr = GM_getValue(CONFIG_KEY, '');
            if (typeof rawStr !== 'string' || !rawStr || rawStr.length > 1024) return createEmptyConfig();
            const parsed = _JSONParse(rawStr);
            return validateConfig(parsed);
        } catch {
            return createEmptyConfig();
        }
    }

    function saveConfig(cfg) {
        try {
            if (typeof GM_setValue !== 'function') return;
            const clean = {
                enabled: cfg.enabled,
                foldOldTurns: cfg.foldOldTurns,
                maxVisible: cfg.maxVisible,
                restoreCount: cfg.restoreCount,
                expIncludeThoughts: cfg.expIncludeThoughts,
                expRemoveEmojis: cfg.expRemoveEmojis,
                expFormat: cfg.expFormat,
                btnBottom: cfg.btnBottom,
                btnRight: cfg.btnRight
            };
            GM_setValue(CONFIG_KEY, _JSONStringify(clean));
        } catch {
            // Fail closed
        }
    }

    const state = {
        cfg: loadConfig(),
        sessionExtraVisible: 0,
        unfoldedTurns: new WeakSet(),
        measuredTurns: new WeakSet(),
        exportSuspendFold: false,
        isExporting: false,
        lastPathname: window.location.pathname,
        observedRoot: null
    };

    // =========================================================================
    // LAYER 3: HOST INTEGRITY & NON-DESTRUCTIVE PERFORMANCE LAYER
    // =========================================================================
    const PERF_CSS = `
        ms-chat-turn.as-opt-cv {
            content-visibility: auto;
            contain-intrinsic-size: auto var(--as-opt-h, 320px);
        }
        ms-chat-turn.as-opt-folded {
            content-visibility: hidden !important;
            contain-intrinsic-size: auto var(--as-opt-h, 320px) !important;
        }
    `;

    function injectHostPerfStyles() {
        try {
            if (document.adoptedStyleSheets != null && typeof document.adoptedStyleSheets === 'object') {
                const sheet = new CSSStyleSheet();
                sheet.replaceSync(PERF_CSS);
                document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
                return;
            }
        } catch {
            // Expected in cross-world isolated content scripts; fall back to <style>
        }
        const style = document.createElement('style');
        style.textContent = PERF_CSS;
        (document.head || document.documentElement).appendChild(style);
    }
    injectHostPerfStyles();

    function getTurns() {
        return Array.from(document.querySelectorAll('ms-chat-turn'));
    }

    let foldRevealObserver = null;
    if ('IntersectionObserver' in window) {
        foldRevealObserver = new IntersectionObserver((entries) => {
            for (let i = 0; i < entries.length; i++) {
                const entry = entries[i];
                if (entry.isIntersecting) {
                    const el = entry.target;
                    state.unfoldedTurns.add(el);
                    el.classList.remove('as-opt-folded');
                    if (state.cfg.enabled) el.classList.add('as-opt-cv');
                    foldRevealObserver.unobserve(el);
                }
            }
        }, { rootMargin: '450px 0px' });
    }

    function unfoldTurnAndNeighbors(turns, targetIndex, radius) {
        const start = Math.max(0, targetIndex - radius);
        const end = Math.min(turns.length - 1, targetIndex + radius);
        for (let i = start; i <= end; i++) {
            const t = turns[i];
            state.unfoldedTurns.add(t);
            t.classList.remove('as-opt-folded');
            if (state.cfg.enabled) t.classList.add('as-opt-cv');
            if (foldRevealObserver) foldRevealObserver.unobserve(t);
        }
    }

    function resolveChatObserverRoot() {
        const turn = document.querySelector('ms-chat-turn');
        if (turn && turn.parentElement) return turn.parentElement;
        return document.querySelector('ms-chat-session, main') || document.body;
    }

    function attachScopedObserver() {
        const target = resolveChatObserverRoot();
        if (!target || target === state.observedRoot) return;
        domObserver.disconnect();
        domObserver.observe(target, { childList: true, subtree: true });
        state.observedRoot = target;
    }

    function applyOptimization() {
        if (window.location.pathname !== state.lastPathname) {
            state.lastPathname = window.location.pathname;
            state.sessionExtraVisible = 0;
            state.unfoldedTurns = new WeakSet();
            state.measuredTurns = new WeakSet();
            state.observedRoot = null;
        }

        const currentRoot = resolveChatObserverRoot();
        if (currentRoot && currentRoot !== state.observedRoot && currentRoot !== document.body) {
            attachScopedObserver();
        }

        const turns = getTurns();
        const total = turns.length;

        if (!state.cfg.enabled) {
            for (let i = 0; i < total; i++) {
                const t = turns[i];
                t.classList.remove('as-opt-cv', 'as-opt-folded');
                if (foldRevealObserver) foldRevealObserver.unobserve(t);
            }
            updateRestoreLabel(0);
            return;
        }

        const activeTailCount = 3; // Leave newest turns untouched
        const cvCutoff = Math.max(0, total - activeTailCount);
        const effectiveWindow = state.cfg.maxVisible + state.sessionExtraVisible;
        const foldCutoff = (state.cfg.foldOldTurns && !state.exportSuspendFold)
            ? Math.max(0, total - effectiveWindow)
            : 0;

        // Phase 1 (READ): batch-measure unmeasured turns (zero layout thrashing)
        const pendingHeights = [];
        for (let i = 0; i < cvCutoff; i++) {
            const turn = turns[i];
            if (!state.measuredTurns.has(turn) &&
                !turn.classList.contains('as-opt-cv') &&
                !turn.classList.contains('as-opt-folded')) {
                const h = turn.offsetHeight;
                if (h > 40) pendingHeights.push([turn, h]);
                state.measuredTurns.add(turn);
            }
        }

        // Phase 2 (WRITE): apply CSS properties and classes
        for (let i = 0; i < pendingHeights.length; i++) {
            const [turn, h] = pendingHeights[i];
            turn.style.setProperty('--as-opt-h', `${h}px`);
        }

        let foldedCount = 0;
        for (let i = 0; i < total; i++) {
            const turn = turns[i];
            if (i >= cvCutoff) {
                turn.classList.remove('as-opt-cv', 'as-opt-folded');
                if (foldRevealObserver) foldRevealObserver.unobserve(turn);
                continue;
            }

            if (i < foldCutoff && !state.unfoldedTurns.has(turn)) {
                if (!turn.classList.contains('as-opt-folded')) {
                    turn.classList.remove('as-opt-cv');
                    turn.classList.add('as-opt-folded');
                    if (foldRevealObserver) foldRevealObserver.observe(turn);
                }
                foldedCount++;
            } else {
                turn.classList.remove('as-opt-folded');
                turn.classList.add('as-opt-cv');
                if (foldRevealObserver) foldRevealObserver.unobserve(turn);
            }
        }

        updateRestoreLabel(foldedCount);
    }

    let optTimer = null;
    function scheduleOptimization() {
        if (optTimer !== null) return;
        optTimer = window.setTimeout(() => {
            optTimer = null;
            applyOptimization();
        }, 200);
    }

    const domObserver = new MutationObserver((mutations) => {
        if (!state.cfg.enabled) return;
        if (mutations.length > 64) {
            scheduleOptimization();
            return;
        }
        for (let i = 0; i < mutations.length; i++) {
            const m = mutations[i];
            for (let j = 0; j < m.addedNodes.length; j++) {
                const node = m.addedNodes[j];
                if (node.nodeType === 1 && (
                    node.tagName === 'MS-CHAT-TURN' ||
                    (typeof node.querySelector === 'function' && node.querySelector('ms-chat-turn') !== null)
                )) {
                    scheduleOptimization();
                    return;
                }
            }
            for (let j = 0; j < m.removedNodes.length; j++) {
                const node = m.removedNodes[j];
                if (node.nodeType === 1 && node.tagName === 'MS-CHAT-TURN') {
                    scheduleOptimization();
                    return;
                }
            }
        }
    });

    // Defense-in-depth for side navigation dots (ms-prompt-scrollbar / ms-items-scrollbar)
    function handleScrollbarInteraction(e) {
        if (!e.isTrusted) return;
        if (!state.cfg.enabled || !state.cfg.foldOldTurns) return;

        const rawTarget = e.target;
        if (!rawTarget) return;
        const elem = rawTarget.nodeType === 1 ? rawTarget : rawTarget.parentElement;
        if (!elem || typeof elem.closest !== 'function') return;

        const scrollbar = elem.closest('ms-prompt-scrollbar, ms-items-scrollbar');
        if (!scrollbar) return;

        const btn = elem.closest('button');
        if (!btn) return;

        const turns = getTurns();
        if (turns.length === 0) return;

        let matchedIndex = -1;
        const ctrlId = btn.getAttribute('aria-controls');
        if (ctrlId) {
            const targetEl = document.getElementById(ctrlId);
            if (targetEl) matchedIndex = turns.indexOf(targetEl);
        }

        if (matchedIndex === -1) {
            const navBtns = Array.from(scrollbar.querySelectorAll('button'));
            const btnIdx = navBtns.indexOf(btn);
            if (btnIdx >= 0 && btnIdx < turns.length) matchedIndex = btnIdx;
        }

        if (matchedIndex !== -1) {
            unfoldTurnAndNeighbors(turns, matchedIndex, 2);
        }
    }

    document.addEventListener('pointerdown', handleScrollbarInteraction, { capture: true, passive: true });
    document.addEventListener('click', handleScrollbarInteraction, { capture: true, passive: true });

    // =========================================================================
    // LAYER 4: EXPLICIT USER-ONLY ACTIONS (Scoped & Verified)
    // =========================================================================
    function collapseOpenCodeBlocks() {
        const buttons = document.querySelectorAll('ms-chat-turn ms-code-block button[data-test-id="expand-icon-button"]');
        let count = 0;
        for (let i = 0; i < buttons.length; i++) {
            const btn = buttons[i];
            if (btn.type === 'submit' || btn.closest('a, form')) continue;
            const ariaExpanded = btn.getAttribute('aria-expanded');
            const iconText = btn.textContent ? btn.textContent.trim() : '';
            if (ariaExpanded === 'true' || iconText === 'expand_less' || iconText === 'keyboard_arrow_up') {
                btn.click();
                count++;
            }
        }
        return count;
    }

    // =========================================================================
    // LAYER 5: REDUCED-SURFACE PARSER & DISPOSABLE ON-DEMAND EXPORTER
    // =========================================================================
    const MAX_DOM_DEPTH = 48;
    const MAX_NODES_PER_TURN = 25000;
    const MAX_TURNS_EXPORT = 5000;
    const MAX_EXPORT_BYTES = 50 * 1024 * 1024;
    const SAFE_PROTOCOLS = new Set(['https:', 'http:', 'mailto:']);

    // Strip C0, C1 (including 0x9B CSI terminal escape), DEL, and BiDi override/isolate controls
    const UNSAFE_TEXT_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F\u202A-\u202E\u2066-\u2069]/g;
    function sanitizeText(str) {
        if (!str) return '';
        return String(str).replace(/\r\n?/g, '\n').replace(UNSAFE_TEXT_RE, '');
    }

    function sanitizeUrl(rawHref) {
        if (typeof rawHref !== 'string') return null;
        const trimmed = rawHref.trim();
        if (!trimmed || trimmed.length > 4096) return null;
        try {
            let parsed = new _URL(trimmed, 'https://aistudio.google.com');
            if (parsed.origin === 'https://www.google.com' && parsed.pathname === '/url') {
                const unwrapped = parsed.searchParams.get('q') || parsed.searchParams.get('url');
                if (unwrapped) parsed = new _URL(unwrapped);
            }
            if (!SAFE_PROTOCOLS.has(parsed.protocol)) return null;
            if (parsed.username || parsed.password) return null;
            return parsed.href
                .replace(/\(/g, '%28')
                .replace(/\)/g, '%29')
                .replace(/</g, '%3C')
                .replace(/>/g, '%3E')
                .replace(/"/g, '%22')
                .replace(/\s/g, '%20');
        } catch {
            return null;
        }
    }

    function dynamicFence(text, minLen) {
        let maxRun = 0;
        let cur = 0;
        for (let i = 0; i < text.length; i++) {
            if (text.charCodeAt(i) === 96) {
                cur++;
                if (cur > maxRun) maxRun = cur;
            } else {
                cur = 0;
            }
        }
        return '`'.repeat(Math.max(minLen, maxRun + 1));
    }

    function convertTableToMarkdown(tableNode, depth, listDepth, budget) {
        const rows = [];
        const trNodes = tableNode.querySelectorAll('tr');
        for (let i = 0; i < trNodes.length && i < 500; i++) {
            if (budget.nodes > MAX_NODES_PER_TURN) break;
            const cells = Array.from(trNodes[i].children).filter((c) => {
                const tag = c.tagName.toLowerCase();
                return tag === 'th' || tag === 'td';
            });
            if (cells.length === 0) continue;
            const rowVals = cells.map((cell) =>
                htmlToMarkdown(cell, depth + 1, listDepth, budget)
                    .replace(/\s*\n+\s*/g, ' ')
                    .replace(/\|/g, '\\|')
                    .trim()
            );
            rows.push(rowVals);
        }
        if (rows.length === 0) return '';
        const colCount = rows.reduce((m, r) => Math.max(m, r.length), 0);
        if (colCount === 0) return '';

        const padRow = (r) => {
            const copy = r.slice();
            while (copy.length < colCount) copy.push('');
            return '| ' + copy.join(' | ') + ' |';
        };

        const lines = [padRow(rows[0]), '| ' + Array(colCount).fill('---').join(' | ') + ' |'];
        for (let i = 1; i < rows.length; i++) lines.push(padRow(rows[i]));
        return '\n\n' + lines.join('\n') + '\n\n';
    }

    function htmlToMarkdown(node, depth = 0, listDepth = 0, budget = { nodes: 0 }) {
        if (!node) return '';
        if (budget.nodes++ > MAX_NODES_PER_TURN) return '';
        if (node.nodeType === 3) return sanitizeText(node.nodeValue);
        if (node.nodeType !== 1) return '';
        if (depth > MAX_DOM_DEPTH) return sanitizeText(node.textContent);

        const tag = node.tagName.toLowerCase();
        if (
            tag === 'ms-thought-chunk' ||
            tag === 'script' ||
            tag === 'style' ||
            tag === 'noscript' ||
            tag === 'template' ||
            tag === 'button' ||
            tag === 'svg' ||
            tag === 'mat-icon'
        ) {
            return '';
        }

        if (node.classList && (
            node.classList.contains('material-symbols-outlined') ||
            node.classList.contains('mat-icon')
        )) {
            return '';
        }

        if (tag === 'span' && node.classList && node.classList.contains('katex')) {
            const texNode = node.querySelector('annotation[encoding="application/x-tex"]');
            if (texNode && texNode.textContent) {
                const tex = sanitizeText(texNode.textContent).trim();
                if (tex) {
                    return node.closest('.katex-display') ? `\n\n$$\n${tex}\n$$\n\n` : `$${tex}$`;
                }
            }
        }

        if (tag === 'ms-code-block') {
            const rawLang = node.getAttribute('data-test-language') || '';
            const lang = rawLang.replace(/[^a-zA-Z0-9_+-]/g, '').slice(0, 32);
            const code = sanitizeText(node.querySelector('pre code')?.textContent || '');
            const fence = dynamicFence(code, 3);
            return `\n\n${fence}${lang}\n${code}\n${fence}\n\n`;
        }

        if (tag === 'pre') {
            const codeEl = node.querySelector('code');
            const code = sanitizeText(codeEl ? codeEl.textContent : node.textContent);
            let lang = '';
            if (codeEl && codeEl.className) {
                const m = String(codeEl.className).match(/language-([a-zA-Z0-9_+-]+)/);
                if (m) lang = m[1].slice(0, 32);
            }
            const fence = dynamicFence(code, 3);
            return `\n\n${fence}${lang}\n${code}\n${fence}\n\n`;
        }

        if (tag === 'table') {
            return convertTableToMarkdown(node, depth, listDepth, budget);
        }

        const nextListDepth = (tag === 'ul' || tag === 'ol') ? listDepth + 1 : listDepth;
        let childrenMd = '';
        const children = node.childNodes;
        for (let i = 0; i < children.length; i++) {
            childrenMd += htmlToMarkdown(children[i], depth + 1, nextListDepth, budget);
        }

        switch (tag) {
            case 'p': return `\n\n${childrenMd.trim()}\n\n`;
            case 'strong': case 'b': return childrenMd.trim() ? `**${childrenMd}**` : '';
            case 'em': case 'i': return childrenMd.trim() ? `*${childrenMd}*` : '';
            case 'del': case 's': return childrenMd.trim() ? `~~${childrenMd}~~` : '';
            case 'code': {
                const raw = sanitizeText(node.textContent).replace(/\n/g, ' ');
                const fence = dynamicFence(raw, 1);
                const pad = (raw.startsWith('`') || raw.endsWith('`')) ? ' ' : '';
                return `${fence}${pad}${raw}${pad}${fence}`;
            }
            case 'a': {
                const safeHref = sanitizeUrl(node.getAttribute('href'));
                const label = childrenMd
                    .replace(/\s*\n+\s*/g, ' ')
                    .replace(/\[/g, '\\[')
                    .replace(/\]/g, '\\]')
                    .trim() || safeHref || '';
                return safeHref ? `[${label}](${safeHref})` : label;
            }
            case 'blockquote': {
                const trimmed = childrenMd.trim();
                if (!trimmed) return '';
                return '\n\n' + trimmed.split('\n').map((l) => `> ${l}`).join('\n') + '\n\n';
            }
            case 'hr': return '\n\n---\n\n';
            case 'ul': case 'ol': return listDepth === 0 ? `\n${childrenMd}\n` : `\n${childrenMd}`;
            case 'li': {
                const indent = '  '.repeat(Math.max(0, listDepth - 1));
                const parentList = node.parentElement;
                const cleanBody = childrenMd.replace(/^\n+|\n+$/g, '').replace(/\n{2,}/g, '\n');
                if (parentList && parentList.tagName.toLowerCase() === 'ol') {
                    const directItems = Array.from(parentList.children).filter(
                        (c) => c.tagName && c.tagName.toLowerCase() === 'li'
                    );
                    const idx = directItems.indexOf(node) + 1;
                    return `${indent}${idx > 0 ? idx : 1}. ${cleanBody}\n`;
                }
                return `${indent}* ${cleanBody}\n`;
            }
            case 'h1': return `\n\n# ${childrenMd.replace(/\s*\n+\s*/g, ' ').trim()}\n\n`;
            case 'h2': return `\n\n## ${childrenMd.replace(/\s*\n+\s*/g, ' ').trim()}\n\n`;
            case 'h3': return `\n\n### ${childrenMd.replace(/\s*\n+\s*/g, ' ').trim()}\n\n`;
            case 'h4': case 'h5': case 'h6': return `\n\n#### ${childrenMd.replace(/\s*\n+\s*/g, ' ').trim()}\n\n`;
            case 'br': return '\n';
            default: return childrenMd;
        }
    }

    const EMOJI_SEQ_RE = /(?:\p{Emoji_Presentation}|\p{Extended_Pictographic})\uFE0F?(?:\u200D(?:\p{Emoji_Presentation}|\p{Extended_Pictographic})\uFE0F?)*/gu;

    function stripEmojisSafe(text) {
        if (!text) return text;
        let result = '';
        const n = text.length;
        let i = 0;
        let bufStart = 0;

        while (i < n) {
            if (text.charCodeAt(i) === 96) {
                const tickStart = i;
                while (i < n && text.charCodeAt(i) === 96) i++;
                const tickLen = i - tickStart;

                if (tickLen <= 16) {
                    const fence = '`'.repeat(tickLen);
                    let searchFrom = i;
                    let closeIdx = -1;

                    while (true) {
                        const pos = text.indexOf(fence, searchFrom);
                        if (pos === -1) break;
                        let endPos = pos;
                        while (endPos < n && text.charCodeAt(endPos) === 96) endPos++;
                        const foundLen = endPos - pos;
                        if ((tickLen >= 3 && foundLen >= tickLen) || (tickLen < 3 && foundLen === tickLen)) {
                            closeIdx = endPos;
                            break;
                        }
                        searchFrom = endPos;
                    }

                    if (closeIdx !== -1) {
                        if (tickStart > bufStart) {
                            result += text.slice(bufStart, tickStart).replace(EMOJI_SEQ_RE, '');
                        }
                        result += text.slice(tickStart, closeIdx);
                        i = closeIdx;
                        bufStart = i;
                    }
                }
            } else {
                i++;
            }
        }

        if (bufStart < n) {
            result += text.slice(bufStart).replace(EMOJI_SEQ_RE, '');
        }
        return result;
    }

    function getConversationTitle() {
        const titleEl = document.querySelector('.page-title h1, h1.mode-title');
        const raw = titleEl ? sanitizeText(titleEl.textContent).trim() : '';
        return raw || 'Google_AI_Studio_Export';
    }

    function getSystemInstructions() {
        if (!state.cfg.expIncludeSystem) return '';
        const panel = document.querySelector('ms-system-instructions-panel');
        if (!panel) return '';

        const textarea = panel.querySelector('textarea');
        if (textarea && typeof textarea.value === 'string') {
            return sanitizeText(textarea.value).trim();
        }

        const subtitleEl = panel.querySelector('.subtitle');
        if (subtitleEl) {
            const text = sanitizeText(subtitleEl.textContent).trim();
            const defaultPlaceholder = 'optional tone and style instructions for the model';
            if (text && text.toLowerCase() !== defaultPlaceholder) return text;
        }
        return '';
    }

    function yamlSafeSingleLine(str) {
        const cleaned = sanitizeText(str).replace(/[\n\t]/g, ' ').trim();
        return _JSONStringify(cleaned);
    }

    function yamlSafeBlock(str) {
        return sanitizeText(str).split('\n').map((line) => `  ${line}`).join('\n');
    }

    function formatAsMarkdownQuote(heading, bodyText) {
        const lines = sanitizeText(bodyText).trim().split('\n');
        return `> **${heading}**\n>\n` + lines.map((l) => (l ? `> ${l}` : '>')).join('\n');
    }

    function makeSafeFilename(title, ext) {
        const base = String(title || '')
            .normalize('NFKD')
            .replace(/[\u0300-\u036f]/g, '')
            .replace(/[^a-zA-Z0-9_-]+/g, '_')
            .replace(/^_+|_+$/g, '')
            .slice(0, 60) || 'aistudio_export';
        const ts = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
        return `${base}_${ts}.${ext}`;
    }

    function collectVisibleTurns(sessionTurns, orderedKeys, seenKeys, fallbackIds, nextSeqRef) {
        const turns = document.querySelectorAll('ms-chat-turn');
        for (let i = 0; i < turns.length; i++) {
            if (orderedKeys.length >= MAX_TURNS_EXPORT) break;

            const turn = turns[i];
            let key = turn.id;
            if (!key) {
                key = fallbackIds.get(turn);
                if (!key) {
                    key = `__anon_turn_${nextSeqRef.val++}`;
                    fallbackIds.set(turn, key);
                }
            }

            if (!seenKeys.has(key)) {
                seenKeys.add(key);
                orderedKeys.push(key);
            }

            const contentRoot = turn.querySelector('ms-prompt-chunk, .text-chunk, ms-text-chunk');
            if (!contentRoot) continue;

            const rawText = contentRoot.textContent;
            if (!rawText || !rawText.trim()) continue;

            let role = 'Unknown';
            if (turn.querySelector('[data-turn-role="User"], .user, .user-prompt-container')) role = 'User';
            else if (turn.querySelector('[data-turn-role="Model"], .model, .model-prompt-container')) role = 'Gemini';

            const sig = `${rawText.length}-${role}`;
            const prev = sessionTurns.get(key);
            if (prev && prev.sig === sig) continue;

            let thoughts = '';
            if (state.cfg.expIncludeThoughts) {
                const thoughtNode = turn.querySelector('ms-thought-chunk');
                if (thoughtNode) {
                    const body = thoughtNode.querySelector('.mat-expansion-panel-body, ms-text-chunk');
                    if (body) thoughts = htmlToMarkdown(body, 0, 0, { nodes: 0 }).replace(/\n{3,}/g, '\n\n').trim();
                }
            }

            const markdown = htmlToMarkdown(contentRoot, 0, 0, { nodes: 0 }).replace(/\n{3,}/g, '\n\n').trim();
            if (!markdown && !thoughts) continue;

            sessionTurns.set(key, { role, thoughts, markdown, sig });
        }
    }

    function generateAndDownloadExport(orderedKeys, sessionTurns) {
        if (!_createObjectURL || !_revokeObjectURL) {
            throw new Error('Blob URL API unavailable');
        }

        let title = getConversationTitle();
        let systemInstructions = getSystemInstructions();
        const date = new Date().toISOString().split('T')[0];

        if (state.cfg.expRemoveEmojis) {
            title = stripEmojisSafe(title);
            systemInstructions = stripEmojisSafe(systemInstructions);
        }

        let fileContent = '';
        let fileExt = 'md';
        let mimeType = 'text/markdown';

        if (state.cfg.expFormat === 'json') {
            const payload = {
                title,
                date,
                ...(systemInstructions ? { system_instructions: systemInstructions } : {}),
                history: []
            };

            for (let i = 0; i < orderedKeys.length; i++) {
                const data = sessionTurns.get(orderedKeys[i]);
                if (!data) continue;
                let content = data.markdown;
                let thoughts = data.thoughts;
                if (state.cfg.expRemoveEmojis) {
                    content = stripEmojisSafe(content);
                    thoughts = stripEmojisSafe(thoughts);
                }
                if (!content && !(state.cfg.expIncludeThoughts && thoughts)) continue;

                const entry = { role: data.role.toLowerCase() };
                if (state.cfg.expIncludeThoughts && thoughts) entry.thoughts = thoughts;
                if (content) entry.content = content;
                payload.history.push(entry);
            }

            fileContent = _JSONStringify(payload, null, 2);
            fileExt = 'json';
            mimeType = 'application/json';
        } else {
            const parts = [
                `---\nTitle: ${yamlSafeSingleLine(title)}\nDate: ${date}\n`
            ];
            if (systemInstructions) {
                parts.push(`System Instructions: |\n${yamlSafeBlock(systemInstructions)}\n`);
            }
            parts.push('---\n\n# Conversation History\n\n');

            const iconUser = state.cfg.expRemoveEmojis ? '' : '👤 ';
            const iconBot = state.cfg.expRemoveEmojis ? '' : '🤖 ';
            const thoughtHeading = state.cfg.expRemoveEmojis ? "Gemini's Thoughts" : "💭 Gemini's Thoughts";

            for (let i = 0; i < orderedKeys.length; i++) {
                const data = sessionTurns.get(orderedKeys[i]);
                if (!data) continue;
                let text = data.markdown;
                let thoughts = data.thoughts;
                if (state.cfg.expRemoveEmojis) {
                    text = stripEmojisSafe(text);
                    thoughts = stripEmojisSafe(thoughts);
                }

                // Pure Markdown output (zero raw HTML tags injected into exported .md)
                if (state.cfg.expIncludeThoughts && thoughts) {
                    const quoteBlock = formatAsMarkdownQuote(thoughtHeading, thoughts);
                    text = text ? `${quoteBlock}\n\n${text}` : quoteBlock;
                }

                if (!text) continue;
                if (data.role === 'User') parts.push(`### ${iconUser}User\n${text}\n\n`);
                else if (data.role === 'Gemini') parts.push(`### ${iconBot}Gemini\n${text}\n\n`);
                else parts.push(`${text}\n\n`);
            }
            fileContent = parts.join('');
        }

        const blob = new _Blob([fileContent], { type: `${mimeType};charset=utf-8` });
        if (blob.size > MAX_EXPORT_BYTES) {
            throw new Error('Export size limit exceeded');
        }

        const url = _createObjectURL(blob);
        if (typeof url !== 'string' || !url.startsWith('blob:https://aistudio.google.com/')) {
            _revokeObjectURL(url);
            throw new Error('Untrusted Blob URL origin');
        }

        // Trigger download inside Closed Shadow DOM so host observers cannot see the transient link
        const a = document.createElement('a');
        a.href = url;
        a.rel = 'noopener noreferrer';
        a.download = makeSafeFilename(title, fileExt);
        a.style.display = 'none';
        shadow.appendChild(a);
        a.click();
        a.remove();

        window.setTimeout(() => {
            _revokeObjectURL(url);
        }, 10000);
    }

    function abortableSleep(ms, signal) {
        if (signal.aborted) return Promise.resolve();
        return new Promise((resolve) => {
            const onAbort = () => {
                window.clearTimeout(timer);
                resolve();
            };
            const timer = window.setTimeout(() => {
                signal.removeEventListener('abort', onAbort);
                resolve();
            }, ms);
            signal.addEventListener('abort', onAbort, { once: true });
        });
    }

    function findScrollContainer() {
        const chatTurn = document.querySelector('ms-chat-turn');
        if (chatTurn) {
            let parent = chatTurn.parentElement;
            while (parent && parent !== document.body && parent !== document.documentElement) {
                const style = window.getComputedStyle(parent);
                if ((style.overflowY === 'auto' || style.overflowY === 'scroll') && parent.scrollHeight > parent.clientHeight) {
                    return parent;
                }
                parent = parent.parentElement;
            }
        }
        return document.scrollingElement || document.documentElement;
    }

    let activeAbortCtrl = null;

    async function performOnDemandExport(e) {
        if (!e || !e.isTrusted) return;
        if (state.isExporting) return;

        if (!document.querySelector('ms-chat-turn')) {
            setModalStatus('No conversation turns found on this page.', true);
            return;
        }

        state.isExporting = true;
        activeAbortCtrl = new AbortController();
        const signal = activeAbortCtrl.signal;

        setExportBusyUI(true);
        setModalStatus('Preparing scan...', false);

        const exportRouteSnapshot = window.location.pathname + window.location.search;
        const scrollEl = findScrollContainer();
        const originalScrollTop = scrollEl.scrollTop;
        const sessionTurns = new Map();
        const orderedKeys = [];
        const seenKeys = new Set();
        const fallbackIds = new WeakMap();
        const nextSeqRef = { val: 1 };
        const deadline = Date.now() + 90000; // Hard 90s wall-clock fuse

        state.exportSuspendFold = true;
        applyOptimization();

        try {
            let upSteps = 0;
            let lastUp = -1;
            while (scrollEl.scrollTop > 0 && scrollEl.scrollTop !== lastUp && upSteps < 500 && !signal.aborted) {
                if ((window.location.pathname + window.location.search) !== exportRouteSnapshot) {
                    throw new Error('ROUTE_CHANGED');
                }
                if (Date.now() > deadline) {
                    throw new Error('SCAN_TIMEOUT');
                }
                lastUp = scrollEl.scrollTop;
                scrollEl.scrollTop = Math.max(0, scrollEl.scrollTop - 2500);
                upSteps++;
                await abortableSleep(40, signal);
            }
            if (!signal.aborted) {
                scrollEl.scrollTop = 0;
                await abortableSleep(250, signal);
            }

            let step = 0;
            let stuckCount = 0;
            let lastScrollTop = -1;
            const MAX_STEPS = 1500;

            while (step < MAX_STEPS && !signal.aborted) {
                if ((window.location.pathname + window.location.search) !== exportRouteSnapshot) {
                    throw new Error('ROUTE_CHANGED');
                }
                if (Date.now() > deadline) {
                    throw new Error('SCAN_TIMEOUT');
                }

                step++;
                collectVisibleTurns(sessionTurns, orderedKeys, seenKeys, fallbackIds, nextSeqRef);

                const maxScroll = Math.max(0, scrollEl.scrollHeight - scrollEl.clientHeight);
                const currentTop = scrollEl.scrollTop;
                const pct = maxScroll > 0 ? Math.min(100, Math.round((currentTop / maxScroll) * 100)) : 100;
                setModalStatus(`Scanning (${orderedKeys.length} turns, ${pct}%)...`, false);

                if (currentTop >= maxScroll - 2) {
                    await abortableSleep(180, signal);
                    if (!signal.aborted && (window.location.pathname + window.location.search) === exportRouteSnapshot) {
                        collectVisibleTurns(sessionTurns, orderedKeys, seenKeys, fallbackIds, nextSeqRef);
                    }
                    break;
                }

                if (Math.abs(currentTop - lastScrollTop) < 1) {
                    stuckCount++;
                    if (stuckCount >= 5) break;
                } else {
                    stuckCount = 0;
                }
                lastScrollTop = currentTop;

                const scrollStep = Math.max(400, Math.floor(scrollEl.clientHeight * 0.8));
                scrollEl.scrollTop = Math.min(maxScroll, currentTop + scrollStep);
                await abortableSleep(120, signal);
            }

            if ((window.location.pathname + window.location.search) !== exportRouteSnapshot) {
                throw new Error('ROUTE_CHANGED');
            }

            if (signal.aborted) {
                setModalStatus('Export cancelled.', true);
                return;
            }

            if (sessionTurns.size === 0) {
                setModalStatus('No exportable content detected.', true);
                return;
            }

            generateAndDownloadExport(orderedKeys, sessionTurns);
            setModalStatus('', false);
            closeExportModal();
        } catch (err) {
            if (err && err.message === 'ROUTE_CHANGED') {
                setModalStatus('Chat changed during scan; aborted to prevent cross-chat mixing.', true);
            } else if (err && err.message === 'SCAN_TIMEOUT') {
                setModalStatus('Scan exceeded 90s safety limit and stopped.', true);
            } else {
                setModalStatus('Export failed safely without altering the page.', true);
            }
        } finally {
            sessionTurns.clear();
            orderedKeys.length = 0;
            seenKeys.clear();

            // Always reset sensitive ephemeral flag after export attempt
            state.cfg.expIncludeSystem = false;
            cbSystem.checked = false;

            state.exportSuspendFold = false;
            applyOptimization();
            if ((window.location.pathname + window.location.search) === exportRouteSnapshot) {
                scrollEl.scrollTop = originalScrollTop;
            }

            activeAbortCtrl = null;
            state.isExporting = false;
            setExportBusyUI(false);
        }
    }

    // =========================================================================
    // LAYER 6: COMPARTMENTALIZED UI (Closed Shadow DOM outside <body>)
    // =========================================================================
    const UI_CSS = `
        :host, * {
            box-sizing: border-box;
            font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        }
        .dock {
            position: fixed;
            display: flex;
            align-items: center;
            gap: 6px;
            padding: 5px 6px;
            background: rgba(32, 33, 36, 0.94);
            border: 1px solid rgba(255, 255, 255, 0.14);
            border-radius: 10px;
            box-shadow: 0 6px 20px rgba(0, 0, 0, 0.45);
            pointer-events: auto;
            user-select: none;
            backdrop-filter: blur(6px);
        }
        .drag-grip {
            cursor: grab;
            color: #9aa0a6;
            font-size: 13px;
            padding: 4px 3px;
            line-height: 1;
            touch-action: none;
        }
        .drag-grip:active { cursor: grabbing; }
        .icon-btn {
            background: #3c4043;
            color: #e8eaed;
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 7px;
            padding: 6px 10px;
            font-size: 13px;
            cursor: pointer;
            line-height: 1.2;
            transition: background 0.15s, transform 0.1s;
        }
        .icon-btn:hover { background: #4e5256; }
        .icon-btn:active { transform: scale(0.95); }

        .panel {
            position: fixed;
            width: 276px;
            max-height: calc(100vh - 24px);
            overflow-y: auto;
            background: #202124;
            color: #e8eaed;
            border: 1px solid rgba(255, 255, 255, 0.15);
            border-radius: 12px;
            padding: 14px;
            box-shadow: 0 12px 32px rgba(0, 0, 0, 0.65);
            display: none;
            flex-direction: column;
            gap: 10px;
            font-size: 13px;
            pointer-events: auto;
            outline: none;
        }
        .panel-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            font-weight: 600;
            font-size: 13px;
            color: #8ab4f8;
            padding-bottom: 6px;
            border-bottom: 1px solid #3c4043;
        }
        .badge {
            font-size: 10px;
            padding: 2px 6px;
            border-radius: 99px;
            background: rgba(129, 201, 149, 0.15);
            color: #81c995;
            border: 1px solid rgba(129, 201, 149, 0.3);
        }
        .row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 8px;
        }
        .row-label {
            color: #bdc1c6;
            font-size: 12.5px;
        }
        .num-input, .select-input {
            width: 68px;
            padding: 4px 6px;
            border-radius: 6px;
            border: 1px solid #5f6368;
            background: #171717;
            color: #e8eaed;
            text-align: center;
            font-size: 12.5px;
        }
        .select-input {
            width: 144px;
            text-align: left;
            cursor: pointer;
        }
        .checkbox {
            accent-color: #34a853;
            cursor: pointer;
            width: 15px;
            height: 15px;
        }
        .divider {
            border: none;
            border-top: 1px solid #3c4043;
            margin: 2px 0;
        }
        .action-btn {
            width: 100%;
            padding: 8px 10px;
            border: none;
            border-radius: 7px;
            color: #fff;
            font-weight: 600;
            font-size: 12.5px;
            cursor: pointer;
            transition: opacity 0.15s;
        }
        .action-btn:hover:not(:disabled) { opacity: 0.88; }
        .action-btn:disabled { opacity: 0.45; cursor: not-allowed; }
        .btn-on { background: #2e7d32; }
        .btn-off { background: #a50e0e; }
        .btn-blue { background: #1967d2; }
        .btn-amber { background: #b06000; }
        .btn-green { background: #1e8e3e; }
        .btn-neutral { background: #5f6368; }

        .modal-overlay {
            position: fixed;
            inset: 0;
            background: rgba(0, 0, 0, 0.65);
            display: none;
            align-items: center;
            justify-content: center;
            pointer-events: auto;
        }
        .modal {
            width: 410px;
            max-width: calc(100vw - 24px);
            max-height: calc(100vh - 24px);
            overflow-y: auto;
            background: #202124;
            color: #e8eaed;
            border: 1px solid rgba(255, 255, 255, 0.16);
            border-radius: 12px;
            padding: 20px;
            display: flex;
            flex-direction: column;
            gap: 13px;
            box-shadow: 0 16px 48px rgba(0, 0, 0, 0.8);
            font-size: 13.5px;
            outline: none;
        }
        .modal-title {
            margin: 0;
            font-size: 16px;
            font-weight: 600;
            text-align: center;
            color: #e8eaed;
        }
        .modal-status {
            min-height: 18px;
            font-size: 12px;
            text-align: center;
            color: #8ab4f8;
        }
        .modal-status.err { color: #f28b82; }
        .modal-actions {
            display: flex;
            gap: 10px;
            margin-top: 4px;
        }
    `;

    // Mounted on <html> outside <body>, with zero id/class/data-* markers
    const uiHost = document.createElement('div');
    uiHost.style.cssText = 'all: initial; position: fixed; inset: 0; pointer-events: none; z-index: 2147483000;';

    const shadow = uiHost.attachShadow({ mode: 'closed' });

    try {
        const uiSheet = new CSSStyleSheet();
        uiSheet.replaceSync(UI_CSS);
        shadow.adoptedStyleSheets = [uiSheet];
    } catch {
        const styleEl = document.createElement('style');
        styleEl.textContent = UI_CSS;
        shadow.appendChild(styleEl);
    }

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined) node.textContent = text;
        return node;
    }

    const dock = el('div', 'dock');
    const dragGrip = el('span', 'drag-grip', '⋮⋮');
    dragGrip.title = 'Drag to reposition';

    const collapseBtn = el('button', 'icon-btn', '▼');
    collapseBtn.type = 'button';
    collapseBtn.title = 'Collapse open code blocks';

    const menuBtn = el('button', 'icon-btn', '⚙');
    menuBtn.type = 'button';
    menuBtn.title = 'Hardened Optimizer & Export';

    dock.append(dragGrip, collapseBtn, menuBtn);

    const panel = el('div', 'panel');
    panel.tabIndex = -1;
    const panelHeader = el('div', 'panel-header');
    panelHeader.append(el('span', '', 'AI Studio Optimizer'), el('span', 'badge', 'HARDENED'));

    function makeRow(labelText, control) {
        const r = el('label', 'row');
        r.style.cursor = control.type === 'checkbox' ? 'pointer' : 'default';
        r.append(el('span', 'row-label', labelText), control);
        return r;
    }

    const foldCheckbox = el('input', 'checkbox');
    foldCheckbox.type = 'checkbox';
    foldCheckbox.checked = state.cfg.foldOldTurns;

    const maxVisInput = el('input', 'num-input');
    maxVisInput.type = 'number';
    maxVisInput.min = String(LIMITS.maxVisible[0]);
    maxVisInput.max = String(LIMITS.maxVisible[1]);
    maxVisInput.value = String(state.cfg.maxVisible);

    const restoreInput = el('input', 'num-input');
    restoreInput.type = 'number';
    restoreInput.min = String(LIMITS.restoreCount[0]);
    restoreInput.max = String(LIMITS.restoreCount[1]);
    restoreInput.value = String(state.cfg.restoreCount);

    const toggleBtn = el('button', `action-btn ${state.cfg.enabled ? 'btn-on' : 'btn-off'}`);
    toggleBtn.type = 'button';
    const restoreBtn = el('button', 'action-btn btn-blue', '⬆ Restore (0)');
    restoreBtn.type = 'button';
    const resetFoldBtn = el('button', 'action-btn btn-amber', '⬇ Reset Fold Window');
    resetFoldBtn.type = 'button';
    const openExportBtn = el('button', 'action-btn btn-green', '📤 Export Chat (MD/JSON)');
    openExportBtn.type = 'button';

    panel.append(
        panelHeader,
        makeRow('Fold old turns (optional)', foldCheckbox),
        makeRow('Visible window', maxVisInput),
        makeRow('Restore step', restoreInput),
        el('hr', 'divider'),
        toggleBtn,
        restoreBtn,
        resetFoldBtn,
        openExportBtn
    );

    const modalOverlay = el('div', 'modal-overlay');
    const modal = el('div', 'modal');
    modal.tabIndex = -1;
    const modalTitle = el('h3', 'modal-title', 'Export Conversation');

    const formatSelect = el('select', 'select-input');
    const optMd = el('option', '', 'Markdown (.md)');
    optMd.value = 'md';
    const optJson = el('option', '', 'JSON (.json)');
    optJson.value = 'json';
    formatSelect.append(optMd, optJson);
    formatSelect.value = state.cfg.expFormat;

    const cbThoughts = el('input', 'checkbox');
    cbThoughts.type = 'checkbox';
    cbThoughts.checked = state.cfg.expIncludeThoughts;

    const cbSystem = el('input', 'checkbox');
    cbSystem.type = 'checkbox';
    cbSystem.checked = false;

    const cbEmojis = el('input', 'checkbox');
    cbEmojis.type = 'checkbox';
    cbEmojis.checked = state.cfg.expRemoveEmojis;

    const modalStatus = el('div', 'modal-status', '');
    const modalActions = el('div', 'modal-actions');
    const cancelModalBtn = el('button', 'action-btn btn-neutral', 'Cancel');
    cancelModalBtn.type = 'button';
    const startExportBtn = el('button', 'action-btn btn-green', 'Start Scan & Export');
    startExportBtn.type = 'button';

    modalActions.append(cancelModalBtn, startExportBtn);
    modal.append(
        modalTitle,
        makeRow('File Format', formatSelect),
        makeRow("Include Gemini's Thoughts", cbThoughts),
        makeRow('Include System Prompt (This export only)', cbSystem),
        makeRow('Strip Emojis (Code Safe)', cbEmojis),
        modalStatus,
        modalActions
    );
    modalOverlay.appendChild(modal);

    shadow.append(dock, panel, modalOverlay);

    function syncDockAndPanelPosition() {
        const w = Math.max(320, window.innerWidth);
        const h = Math.max(240, window.innerHeight);
        const right = clampInt(state.cfg.btnRight, 12, Math.max(12, w - 120), DEFAULTS.btnRight);
        const bottom = clampInt(state.cfg.btnBottom, 12, Math.max(12, h - 54), DEFAULTS.btnBottom);
        state.cfg.btnRight = right;
        state.cfg.btnBottom = bottom;
        dock.style.right = `${right}px`;
        dock.style.bottom = `${bottom}px`;

        const panelRight = clampInt(right, 12, Math.max(12, w - 288), 12);
        const panelBottom = clampInt(bottom + 46, 12, Math.max(12, h - 320), 64);
        panel.style.right = `${panelRight}px`;
        panel.style.bottom = `${panelBottom}px`;
    }

    function updateToggleUI() {
        toggleBtn.textContent = state.cfg.enabled ? '⚡ Render Opt: ON' : '⛔ Render Opt: OFF';
        toggleBtn.className = `action-btn ${state.cfg.enabled ? 'btn-on' : 'btn-off'}`;
        const foldEnabled = state.cfg.enabled && state.cfg.foldOldTurns;
        restoreBtn.disabled = !foldEnabled;
        resetFoldBtn.disabled = !foldEnabled;
    }

    function updateRestoreLabel(foldedCount) {
        restoreBtn.textContent = state.cfg.foldOldTurns
            ? `⬆ Restore (${foldedCount} folded)`
            : '⬆ Restore (Fold OFF)';
    }

    function setModalStatus(msg, isError) {
        modalStatus.textContent = msg;
        modalStatus.className = isError ? 'modal-status err' : 'modal-status';
    }

    function setExportBusyUI(busy) {
        startExportBtn.disabled = busy;
        startExportBtn.textContent = busy ? 'Scanning...' : 'Start Scan & Export';
        cancelModalBtn.textContent = busy ? 'Abort' : 'Cancel';
        formatSelect.disabled = busy;
        cbThoughts.disabled = busy;
        cbSystem.disabled = busy;
        cbEmojis.disabled = busy;
    }

    function closeExportModal() {
        if (state.isExporting && activeAbortCtrl) {
            activeAbortCtrl.abort();
            return;
        }
        state.cfg.expIncludeSystem = false;
        cbSystem.checked = false;
        modalOverlay.style.display = 'none';
        setModalStatus('', false);
    }

    function isolateKeyboard(e) {
        if (e.key === 'Escape') {
            if (modalOverlay.style.display === 'flex') closeExportModal();
            else if (panel.style.display === 'flex') panel.style.display = 'none';
        }
        e.stopPropagation();
    }
    panel.addEventListener('keydown', isolateKeyboard);
    modalOverlay.addEventListener('keydown', isolateKeyboard);

    let dragState = null;
    dragGrip.addEventListener('pointerdown', (e) => {
        if (!e.isTrusted || e.button !== 0) return;
        e.preventDefault();
        e.stopPropagation();
        dragGrip.setPointerCapture(e.pointerId);
        dragState = {
            pointerId: e.pointerId,
            startX: e.clientX,
            startY: e.clientY,
            startRight: state.cfg.btnRight,
            startBottom: state.cfg.btnBottom
        };
    });

    dragGrip.addEventListener('pointermove', (e) => {
        if (!dragState || e.pointerId !== dragState.pointerId) return;
        const dx = dragState.startX - e.clientX;
        const dy = dragState.startY - e.clientY;
        state.cfg.btnRight = dragState.startRight + dx;
        state.cfg.btnBottom = dragState.startBottom + dy;
        syncDockAndPanelPosition();
    });

    function endDrag(e) {
        if (!dragState || e.pointerId !== dragState.pointerId) return;
        dragState = null;
        saveConfig(state.cfg);
    }
    dragGrip.addEventListener('pointerup', endDrag);
    dragGrip.addEventListener('pointercancel', endDrag);

    collapseBtn.addEventListener('click', (e) => {
        if (!e.isTrusted) return;
        e.stopPropagation();
        collapseOpenCodeBlocks();
    });

    menuBtn.addEventListener('click', (e) => {
        if (!e.isTrusted) return;
        e.stopPropagation();
        if (modalOverlay.style.display === 'flex') {
            closeExportModal();
            return;
        }
        syncDockAndPanelPosition();
        const opening = panel.style.display === 'none' || !panel.style.display;
        panel.style.display = opening ? 'flex' : 'none';
        if (opening) panel.focus({ preventScroll: true });
    });

    foldCheckbox.addEventListener('change', (e) => {
        if (!e.isTrusted) return;
        state.cfg.foldOldTurns = foldCheckbox.checked;
        state.sessionExtraVisible = 0;
        saveConfig(state.cfg);
        updateToggleUI();
        applyOptimization();
    });

    maxVisInput.addEventListener('change', (e) => {
        if (!e.isTrusted) return;
        const val = parseInt(maxVisInput.value, 10);
        state.cfg.maxVisible = clampInt(val, LIMITS.maxVisible[0], LIMITS.maxVisible[1], DEFAULTS.maxVisible);
        maxVisInput.value = String(state.cfg.maxVisible);
        saveConfig(state.cfg);
        applyOptimization();
    });

    restoreInput.addEventListener('change', (e) => {
        if (!e.isTrusted) return;
        const val = parseInt(restoreInput.value, 10);
        state.cfg.restoreCount = clampInt(val, LIMITS.restoreCount[0], LIMITS.restoreCount[1], DEFAULTS.restoreCount);
        restoreInput.value = String(state.cfg.restoreCount);
        saveConfig(state.cfg);
    });

    toggleBtn.addEventListener('click', (e) => {
        if (!e.isTrusted) return;
        state.cfg.enabled = !state.cfg.enabled;
        saveConfig(state.cfg);
        updateToggleUI();
        applyOptimization();
    });

    restoreBtn.addEventListener('click', (e) => {
        if (!e.isTrusted) return;
        if (!state.cfg.enabled || !state.cfg.foldOldTurns) return;
        state.sessionExtraVisible = clampInt(state.sessionExtraVisible + state.cfg.restoreCount, 0, 10000, 0);
        applyOptimization();
    });

    resetFoldBtn.addEventListener('click', (e) => {
        if (!e.isTrusted) return;
        state.sessionExtraVisible = 0;
        state.unfoldedTurns = new WeakSet();
        applyOptimization();
    });

    openExportBtn.addEventListener('click', (e) => {
        if (!e.isTrusted) return;
        panel.style.display = 'none';
        state.cfg.expIncludeSystem = false;
        cbSystem.checked = false;
        setModalStatus('', false);
        modalOverlay.style.display = 'flex';
        modal.focus({ preventScroll: true });
    });

    formatSelect.addEventListener('change', (e) => {
        if (!e.isTrusted) return;
        state.cfg.expFormat = formatSelect.value === 'json' ? 'json' : 'md';
        saveConfig(state.cfg);
    });

    cbThoughts.addEventListener('change', (e) => {
        if (!e.isTrusted) return;
        state.cfg.expIncludeThoughts = cbThoughts.checked;
        saveConfig(state.cfg);
    });

    cbSystem.addEventListener('change', (e) => {
        if (!e.isTrusted) return;
        state.cfg.expIncludeSystem = cbSystem.checked;
        if (cbSystem.checked) {
            setModalStatus('Warning: Sensitive System Prompt will be included in this export only.', false);
        } else {
            setModalStatus('', false);
        }
    });

    cbEmojis.addEventListener('change', (e) => {
        if (!e.isTrusted) return;
        state.cfg.expRemoveEmojis = cbEmojis.checked;
        saveConfig(state.cfg);
    });

    cancelModalBtn.addEventListener('click', (e) => {
        if (!e.isTrusted) return;
        closeExportModal();
    });

    startExportBtn.addEventListener('click', performOnDemandExport);

    modalOverlay.addEventListener('click', (e) => {
        if (!e.isTrusted) return;
        if (e.target === modalOverlay && !state.isExporting) closeExportModal();
    });

    document.addEventListener('click', (e) => {
        if (e.target !== uiHost && !uiHost.contains(e.target)) {
            panel.style.display = 'none';
        }
    });

    window.addEventListener('resize', syncDockAndPanelPosition, { passive: true });

    function mount() {
        const root = document.documentElement;
        if (!root || !document.body) {
            window.requestAnimationFrame(mount);
            return;
        }
        if (!uiHost.isConnected) {
            root.appendChild(uiHost);
        }
        attachScopedObserver();
        syncDockAndPanelPosition();
        updateToggleUI();
        applyOptimization();
    }

    mount();
})();
