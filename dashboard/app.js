// AegisSIEM Security Dashboard - Client Application
// All dynamic content is sanitized via escapeHtml() before DOM insertion.

const API_BASE = (typeof window !== 'undefined' && window.location && window.location.origin) ? window.location.origin : 'http://localhost:8088';
const POLL_INTERVAL = 10000;

let pollTimer = null;

// ── Utilities ──

function timeAgo(dateStr) {
    if (!dateStr) return '--';
    const now = Date.now();
    // The daemon stores UTC without saying so; the browser would take that for local time.
    const hasZone = /(Z|[+-]\d\d:?\d\d)$/i.test(dateStr);
    const then = new Date(hasZone ? dateStr : dateStr + 'Z').getTime();
    if (isNaN(then)) return dateStr;
    const seconds = Math.floor((now - then) / 1000);
    if (seconds < 60) return seconds + 's ago';
    const minutes = Math.floor(seconds / 60);
    if (minutes < 60) return minutes + 'm ago';
    const hours = Math.floor(minutes / 60);
    if (hours < 24) return hours + 'h ago';
    const days = Math.floor(hours / 24);
    return days + 'd ago';
}

function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}

// ── Safe DOM Helpers ──
// These helpers build DOM elements programmatically to avoid raw innerHTML.

function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
        Object.keys(attrs).forEach(function(key) {
            if (key === 'className') node.className = attrs[key];
            else if (key === 'textContent') node.textContent = attrs[key];
            else if (key === 'title') node.title = attrs[key];
            else if (key.startsWith('on')) node.addEventListener(key.slice(2).toLowerCase(), attrs[key]);
            else node.setAttribute(key, attrs[key]);
        });
    }
    if (children) {
        if (!Array.isArray(children)) children = [children];
        children.forEach(function(child) {
            if (child === null || child === undefined) return;
            if (typeof child === 'string') node.appendChild(document.createTextNode(child));
            else node.appendChild(child);
        });
    }
    return node;
}

function clearChildren(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
}

function severityBadge(severity) {
    var s = (severity || '').toUpperCase();
    var clsMap = { CRITICAL: 'badge-critical', HIGH: 'badge-high', MEDIUM: 'badge-medium', LOW: 'badge-low' };
    var cls = clsMap[s] || '';
    return el('span', { className: 'badge ' + cls, textContent: s || 'UNKNOWN' });
}

function statusClass(status) {
    var s = (status || '').toLowerCase();
    return { open: 'status-open', blocked: 'status-blocked', resolved: 'status-resolved' }[s] || '';
}

var ESCALATION_NAMES = {
    '0': 'Monitoring',
    '1': 'Warning',
    '2': 'Aggressive',
    '2.5': 'Profiled',
    '3': 'Maximum'
};

function escalationBadge(level) {
    var lvl = parseFloat(level);
    if (lvl === 25) lvl = 2.5; // stored as 25, between Contain (2) and Maximum (3)
    var name = ESCALATION_NAMES[String(lvl)] || ('Level ' + lvl);
    var cls = 'level-0';
    if (lvl >= 3) cls = 'level-3';
    else if (lvl >= 2.5) cls = 'level-25';
    else if (lvl >= 2) cls = 'level-2';
    else if (lvl >= 1) cls = 'level-1';
    return el('span', { className: 'badge ' + cls, textContent: name });
}

function emptyRow(colspan, message) {
    return el('tr', null, [el('td', { colspan: String(colspan), className: 'empty-state', textContent: message })]);
}

// ── Toast Notifications ──

function showToast(message, type) {
    type = type || 'success';
    // Both regions are on the page from the start, so screen readers announce what is added.
    var region = document.getElementById(type === 'error' ? 'toast-alerts' : 'toast-status');
    var toast = el('div', { className: 'toast ' + type }, [el('span', { textContent: message })]);
    region.appendChild(toast);
    if (type !== 'success') {
        // Something went wrong or is unfinished: it stays until it is dismissed.
        toast.appendChild(el('button', { className: 'toast-close', type: 'button', 'aria-label': 'Dismiss', textContent: '\u00d7', onClick: function() { toast.remove(); } }));
        return;
    }
    setTimeout(function() {
        toast.style.opacity = '0';
        toast.style.transition = 'opacity 0.3s';
        setTimeout(function() { toast.remove(); }, 300);
    }, 4000);
}

// ── API Helpers ──

async function apiGet(path) {
    var resp = await fetch(API_BASE + path);
    if (!resp.ok) throw new Error('GET ' + path + ': ' + resp.status);
    return resp.json();
}

function currentTotpPayload(extra) {
    var payload = Object.assign({}, extra || {});
    var input = document.getElementById('totp-code');
    if (input && input.value && input.value.trim()) {
        payload.totp_code = input.value.trim();
    }
    return payload;
}

// A TOTP code is single-use. Clear it once the request that carried it has
// succeeded — but only if the field still holds THAT code: the operator may
// already have typed the next one while the request was in flight.
function clearTotpInput(submittedCode) {
    var input = document.getElementById('totp-code');
    if (input && submittedCode && input.value.trim() === submittedCode) {
        input.value = '';
    }
}

// POST with the TOTP currently in the field (if any) merged into `extra`, and
// clear that code on success.
async function postWithTotp(path, extra) {
    var payload = currentTotpPayload(extra);
    var result = await apiPost(path, payload);
    clearTotpInput(payload.totp_code);
    return result;
}

async function apiPost(path, body) {
    var payload = body !== undefined ? body : currentTotpPayload();
    var resp = await fetch(API_BASE + path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
    });
    if (!resp.ok) {
        var detail = '';
        try {
            var errBody = await resp.json();
            detail = errBody.detail || errBody.status || '';
        } catch (_) {}
        var err = new Error('POST ' + path + ': ' + resp.status + (detail ? ' (' + detail + ')' : ''));
        // The HTTP status, so callers can branch on it (e.g. a 401 step-up)
        // without parsing the message — a path or resource id could itself
        // contain the number.
        err.status = resp.status;
        throw err;
    }
    return resp.json();
}

// ── Connection Status ──

function setConnection(state) {
    var names = { connected: 'Connected', partial: 'Some data is missing', disconnected: 'Disconnected' };
    document.getElementById('status-indicator').className = 'status-dot ' + state;
    document.getElementById('status-text').textContent = names[state];
}

// Rebuilding a table removes the element that has the keyboard focus. Give the
// focus to its replacement, so a poll does not send the user back to the top.
// Labels can repeat, because one address can have several threats. Keys cannot.
function keepFocus(render) {
    var before = document.activeElement;
    var key = before && before.getAttribute('data-key');
    render();
    if (key && !before.isConnected) {
        var again = document.querySelector('[data-key="' + CSS.escape(key) + '"]');
        if (again) again.focus({ preventScroll: true });
    }
}

// On a phone each row is shown as a card, with the column name beside each value.
function labelCells(table) {
    var names = Array.prototype.map.call(table.querySelectorAll('thead th'), function(th) { return th.textContent; });
    // Shown as blocks, tables lose their meaning for screen readers unless it is spelled out.
    table.setAttribute('role', 'table');
    table.querySelectorAll('thead, tbody').forEach(function(part) { part.setAttribute('role', 'rowgroup'); });
    table.querySelectorAll('tr').forEach(function(row) { row.setAttribute('role', 'row'); });
    table.querySelectorAll('th').forEach(function(cell) { cell.setAttribute('role', 'columnheader'); });
    table.querySelectorAll('tbody tr').forEach(function(row) {
        Array.prototype.forEach.call(row.children, function(cell, i) {
            cell.setAttribute('role', 'cell');
            if (!cell.classList.contains('empty-state')) cell.dataset.label = names[i];
        });
    });
}

// ── Renderers ──

function renderStatus(data) {
    document.getElementById('no-router').hidden = data.router_configured !== false;
    document.getElementById('stat-open-threats').textContent = data.open_threats != null ? data.open_threats : '--';
    document.getElementById('stat-blocked-ips').textContent = data.blocked_ips != null ? data.blocked_ips : '--';
    document.getElementById('stat-active-profiles').textContent = data.active_profiles != null ? data.active_profiles : '--';
    document.getElementById('stat-honeypot-events').textContent = data.honeypot_events_24h != null ? data.honeypot_events_24h : '--';
    document.getElementById('stat-pending-approvals').textContent = data.pending_approvals != null ? data.pending_approvals : '--';
}

function sourceName(source) {
    return { aegissiem: 'AegisSIEM', udp: 'the network (UDP)', file: 'the log file' }[source] || source;
}

// Say what has been checked, so an empty list is not mistaken for "all clear".
function routerLogStatus(logs) {
    var noFile = 'The log file ' + logs.path + ' is missing or cannot be watched.';
    if (logs.last_received_at) {
        var text = 'Last router log line received ' + timeAgo(logs.last_received_at) + ' from ' + sourceName(logs.last_received_from) + '.';
        if (logs.last_received_from === 'aegissiem') {
            text += ' AegisSIEM sends security events only, so quiet times are normal.';
        }
        if (logs.source === 'file' && !logs.available) {
            text += ' ' + noFile;
            if (logs.last_received_from === 'aegissiem') {
                text += ' It is not needed while AegisSIEM sends the events.';
            }
        }
        return text;
    }
    var parts = ['No router logs received yet. The daemon started ' + timeAgo(logs.since) + '.'];
    if (logs.unreadable_lines) {
        parts.push('Lines received that are not in a known log format: ' + logs.unreadable_lines + '.');
    }
    if (logs.source === 'file') {
        parts.push(logs.available ? 'Following ' + logs.path + '.' : noFile);
    } else if (logs.source === 'udp') {
        parts.push('Listening on UDP port ' + logs.port + '.');
    }
    parts.push('If you use AegisSIEM with the ecosystem Hub, its security events arrive here by themselves.');
    return parts.join(' ');
}

// What the last successful status request said about router logs. Null until there was one.
var routerLogs = null;

function renderRouterLogs(logs) {
    routerLogs = logs;
    document.getElementById('router-log-status').textContent = routerLogStatus(logs);
}

function emptyThreatsText() {
    if (!routerLogs) return 'No threats recorded. Whether router logs arrive is not known yet';
    return routerLogs.last_received_at ? 'No threats detected' : 'No router logs received yet, so nothing has been checked';
}

function renderThreats(threats) {
    var tbody = document.querySelector('#threats-table tbody');
    clearChildren(tbody);
    if (!threats || threats.length === 0) {
        tbody.appendChild(emptyRow(7, emptyThreatsText()));
        return;
    }
    threats.forEach(function(t) {
        var actionCells = [];
        if (t.status === 'open') {
            var tIp = t.source_ip ? String(t.source_ip) : ('threat #' + t.id);
            actionCells.push(el('button', { className: 'btn btn-block', textContent: 'Block', 'aria-label': 'Block ' + tIp, 'data-key': 'block-' + t.id, onClick: function() { actionBlock(t.id, t.source_ip); } }));
            actionCells.push(el('button', { className: 'btn btn-resolve', textContent: 'Resolve', 'aria-label': 'Resolve threat from ' + tIp, 'data-key': 'resolve-' + t.id, onClick: function() { actionResolve(t.id, t.source_ip); } }));
        }
        var row = el('tr', null, [
            el('td', { textContent: String(t.source_ip || '') }),
            el('td', { textContent: String(t.threat_type || '') + (t.home_device && t.status === 'open' ? ' (home device: not blocked automatically)' : '') }),
            el('td', null, [severityBadge(t.severity)]),
            el('td', { textContent: String(t.router_name || '') }),
            el('td', { textContent: timeAgo(t.timestamp), title: String(t.timestamp || '') }),
            el('td', { className: statusClass(t.status), textContent: (t.status || '').toUpperCase() }),
            el('td', { className: 'actions' }, actionCells)
        ]);
        tbody.appendChild(row);
    });
}

function renderBlocked(blocked) {
    var tbody = document.querySelector('#blocked-table tbody');
    clearChildren(tbody);
    if (!blocked || blocked.length === 0) {
        tbody.appendChild(emptyRow(5, 'No blocked IPs'));
        return;
    }
    blocked.forEach(function(b) {
        var row = el('tr', null, [
            el('td', { textContent: String(b.ip || '') }),
            el('td', { textContent: b.enforced === false ? 'Recorded, not blocked (no router)' : String(b.router || '') }),
            el('td', { textContent: timeAgo(b.blocked_at), title: String(b.blocked_at || '') }),
            el('td', { textContent: String(b.blocked_by || '') }),
            el('td', { className: 'actions' }, [el('button', { className: 'btn btn-unblock', textContent: 'Unblock', 'aria-label': 'Unblock ' + (b.ip ? String(b.ip) : ('block #' + b.id)), 'data-key': 'unblock-' + b.id, onClick: function() { actionUnblock(b.id, b.ip); } })])
        ]);
        tbody.appendChild(row);
    });
}

function renderProfiles(profiles) {
    var tbody = document.querySelector('#profiles-table tbody');
    clearChildren(tbody);
    if (!profiles || profiles.length === 0) {
        tbody.appendChild(emptyRow(7, 'No attacker profiles'));
        return;
    }
    profiles.forEach(function(p) {
        var row = el('tr', null, [
            el('td', { textContent: String(p.ip || '') }),
            el('td', null, [escalationBadge(p.escalation_level)]),
            el('td', { textContent: String(p.total_attempts != null ? p.total_attempts : '') }),
            el('td', { textContent: String(p.country || '') }),
            p.asn_org || geoipSetting === null || geoipSetting.enabled
                ? el('td', { textContent: String(p.asn_org || '') })
                : el('td', { className: 'cell-off', textContent: 'GeoIP off' }),
            el('td', { textContent: String(p.reverse_dns || '') }),
            el('td', { textContent: timeAgo(p.last_seen), title: String(p.last_seen || '') })
        ]);
        tbody.appendChild(row);
    });
}

function renderHoneypot(events) {
    var tbody = document.querySelector('#honeypot-table tbody');
    clearChildren(tbody);
    if (!events || events.length === 0) {
        tbody.appendChild(emptyRow(5, 'No honeypot events'));
        return;
    }
    events.forEach(function(e) {
        var row = el('tr', null, [
            el('td', { textContent: timeAgo(e.timestamp), title: String(e.timestamp || '') }),
            el('td', { textContent: String(e.attacker_ip || '') }),
            el('td', { textContent: String(e.port != null ? e.port : '') }),
            el('td', { textContent: String(e.service || '') }),
            el('td', { textContent: String(e.event_type || '') })
        ]);
        tbody.appendChild(row);
    });
}

function renderApprovals(approvals) {
    var container = document.getElementById('approvals-container');
    clearChildren(container);
    if (!approvals || approvals.length === 0) {
        container.appendChild(el('div', { className: 'empty-state', textContent: 'No pending approvals' }));
        return;
    }
    approvals.forEach(function(a) {
        var summary = a.profile_summary || {};
        var summaryItems = [];
        if (summary.ip) {
            summaryItems.push(el('dt', { textContent: 'IP:' }));
            summaryItems.push(el('dd', { textContent: String(summary.ip) }));
        }
        if (summary.escalation_level !== undefined) {
            summaryItems.push(el('dt', { textContent: 'Level:' }));
            summaryItems.push(el('dd', null, [escalationBadge(summary.escalation_level)]));
        }
        if (summary.total_attempts) {
            summaryItems.push(el('dt', { textContent: 'Attempts:' }));
            summaryItems.push(el('dd', { textContent: String(summary.total_attempts) }));
        }
        if (summary.country) {
            summaryItems.push(el('dt', { textContent: 'Country:' }));
            summaryItems.push(el('dd', { textContent: String(summary.country) }));
        }
        if (a.reason) {
            summaryItems.push(el('dt', { textContent: 'Reason:' }));
            summaryItems.push(el('dd', { textContent: String(a.reason) }));
        }

        // A human-readable descriptor for the confirm dialog and button labels:
        // the checkpoint plus the attacker IP when we have it.
        var apLabelParts = [];
        if (a.checkpoint) apLabelParts.push(String(a.checkpoint));
        if (summary.ip) apLabelParts.push('IP ' + String(summary.ip));
        var apLabel = apLabelParts.join(' — ') || ('approval #' + a.id);

        var item = el('div', { className: 'approval-item' }, [
            el('div', { className: 'approval-header' }, [
                el('span', { className: 'approval-checkpoint', textContent: String(a.checkpoint || '') }),
                el('div', { className: 'approval-actions' }, [
                    el('button', { className: 'btn btn-approve', textContent: 'Approve', 'aria-label': 'Approve ' + apLabel, 'data-key': 'approve-' + a.id, onClick: function() { actionApprove(a.id, apLabel); } }),
                    el('button', { className: 'btn btn-deny', textContent: 'Deny', 'aria-label': 'Deny ' + apLabel, 'data-key': 'deny-' + a.id, onClick: function() { actionDeny(a.id, apLabel); } })
                ])
            ]),
            el('dl', { className: 'approval-summary' }, summaryItems)
        ]);
        container.appendChild(item);
    });
}

// ── Actions ──

// Route every containment/decision action through the shared confirmation
// dialog (confirm.js): it names the target, disables while the POST is in
// flight (so a double-click can't fire two requests and waste the single-use
// TOTP code), and shows failures inline for retry. If confirm.js did not load,
// fall back to a native confirm() so a destructive action is never one-click.
function uiConfirm(options) {
    if (window.confirmAction) return window.confirmAction(options);
    if (!window.confirm(options.body || 'Are you sure?')) return Promise.resolve(false);
    var fn = options.onConfirm;
    if (typeof fn !== 'function') return Promise.resolve(true);
    return Promise.resolve().then(fn).then(function () {
        return true;
    }).catch(function (err) {
        // Honour the same dismiss contract the dialog does, so a step-up 401
        // still clears + refocuses the TOTP field in the native fallback.
        if (err && err.dismiss) {
            if (typeof err.afterDismiss === 'function') { try { err.afterDismiss(); } catch (e) {} }
            return false;
        }
        showToast((options.confirmLabel || 'Action') + ' failed: ' + err.message, 'error');
        return false;
    });
}

// POST a containment action with the current TOTP. On a 401 (missing / wrong /
// expired step-up code) an inline retry is useless: the modal makes the page's
// TOTP field inert and postWithTotp would re-send the same single-use code. So
// mark the failure `dismiss` — the dialog closes — and afterDismiss clears and
// focuses the now-reachable field with guidance. Other failures throw normally
// and stay retryable inside the dialog.
async function postContainment(path, extra) {
    try {
        return await postWithTotp(path, extra);
    } catch (err) {
        if (err && err.status === 401) {
            var e = new Error(err.message);
            e.dismiss = true;
            e.afterDismiss = function () {
                var input = document.getElementById('totp-code');
                if (input) { input.value = ''; input.focus(); }
                showToast('Step-up required: enter a fresh 6-digit TOTP code above, then run the action again.', 'error');
            };
            throw e;
        }
        throw err;
    }
}

async function actionBlock(id, sourceIp) {
    var who = sourceIp ? String(sourceIp) : ('threat #' + id);
    var result = null;
    var ok = await uiConfirm({
        title: 'Block this source?',
        body: 'Block ' + who + '? The router will drop traffic from this address until you unblock it.',
        confirmLabel: 'Block',
        busyLabel: 'Blocking…',
        danger: true,
        onConfirm: async function () {
            result = await postContainment('/api/threats/' + id + '/block');
        }
    });
    if (!ok) return;
    // A block that hits the approval gate returns 202 pending_approval
    // (not an error, so apiPost does not throw). Report it as pending —
    // the threat is NOT yet contained — rather than "blocked successfully".
    if (result && result.status === 'recorded_only') {
        showToast(result.detail, 'pending');
    } else if (result && result.status === 'pending_approval') {
        showToast(
            result.detail || 'Block requires operator approval; see Pending Approvals.',
            'pending'
        );
    } else {
        showToast('Threat blocked successfully');
    }
    refreshAll();
}

async function actionResolve(id, sourceIp) {
    var who = sourceIp ? String(sourceIp) : ('threat #' + id);
    var ok = await uiConfirm({
        title: 'Resolve this threat?',
        body: 'Mark the threat from ' + who + ' resolved? It will drop out of the open-threats view.',
        confirmLabel: 'Resolve',
        busyLabel: 'Resolving…',
        danger: false,
        onConfirm: async function () {
            await postContainment('/api/threats/' + id + '/resolve');
        }
    });
    if (!ok) return;
    showToast('Threat resolved');
    refreshAll();
}

async function actionUnblock(id, ip) {
    var who = ip ? String(ip) : ('block #' + id);
    var ok = await uiConfirm({
        title: 'Unblock this IP?',
        body: 'Unblock ' + who + '? The router will allow traffic from this address again.',
        confirmLabel: 'Unblock',
        busyLabel: 'Unblocking…',
        danger: true,
        onConfirm: async function () {
            await postContainment('/api/blocked/' + id + '/unblock');
        }
    });
    if (!ok) return;
    showToast('IP unblocked');
    refreshAll();
}

async function actionApprove(id, label) {
    var who = label || ('approval #' + id);
    var result = null;
    var ok = await uiConfirm({
        title: 'Approve this action?',
        body: 'Approve ' + who + '? The pending containment action will proceed.',
        confirmLabel: 'Approve',
        busyLabel: 'Approving…',
        danger: false,
        onConfirm: async function () {
            result = await postContainment('/api/approvals/' + id + '/approve');
        }
    });
    if (!ok) return;
    if (result && result.detail) {
        showToast(result.detail, result.result === 'recorded_only' ? 'pending' : 'error');
    } else {
        var done = { blocked: 'Approved and blocked', escalated: 'Approved, now at the highest level' };
        showToast((result && done[result.result]) || 'Approval granted');
    }
    refreshAll();
}

async function actionDeny(id, label) {
    var who = label || ('approval #' + id);
    var ok = await uiConfirm({
        title: 'Deny this action?',
        body: 'Deny ' + who + '? The pending action will be stopped and not carried out.',
        confirmLabel: 'Deny',
        busyLabel: 'Denying…',
        danger: true,
        onConfirm: async function () {
            await postContainment('/api/approvals/' + id + '/deny');
        }
    });
    if (!ok) return;
    showToast('Action denied');
    refreshAll();
}

// ── GeoIP Setting ──

var geoipSetting = null;
// Counts changes, so a poll that started before one cannot show the old state.
var geoipChanges = 0;
var geoipSaving = false;

function renderGeoipSetting(setting) {
    // Clear a message about being locked or unreachable once that is over.
    var messageIsStale = geoipSetting === null || geoipSetting.locked_by_env;
    geoipSetting = setting;
    var button = document.getElementById('geoip-switch');
    button.setAttribute('aria-checked', String(setting.enabled));
    button.disabled = setting.locked_by_env;
    document.getElementById('geoip-state').textContent = setting.enabled ? 'On' : 'Off';
    if (setting.locked_by_env) {
        setGeoipMessage("Set by AEGISSIEM_GEOIP_LOOKUP in the daemon's environment. Change it there.");
    } else if (messageIsStale) {
        setGeoipMessage('');
    }
}

// The request may have been applied even though no answer arrived, so read the
// setting back. If that fails too, the switch stays off limits until a poll works.
async function recheckGeoipSetting() {
    geoipChanges++;
    try {
        var setting = await apiGet('/api/settings/geoip');
        geoipChanges++;  // also discard polls that started during this read
        renderGeoipSetting(setting);
        setGeoipMessage('The connection dropped before the change was confirmed. The switch shows the current setting.', true);
        refreshAll();
    } catch (_) {
        geoipSetting = null;
        document.getElementById('geoip-switch').disabled = true;
        document.getElementById('geoip-state').textContent = '--';
        setGeoipMessage('The connection dropped, so the change may or may not have been saved. The switch will show the current setting once the daemon can be reached.', true);
    }
}

function setGeoipMessage(text, isError) {
    var message = document.getElementById('geoip-message');
    message.className = 'setting-message' + (isError ? ' error' : '');
    if (message.textContent !== text) message.textContent = text;
}

async function actionToggleGeoip() {
    if (geoipSaving || !geoipSetting) return;
    var code = document.getElementById('totp-code');
    if (!code.value.trim()) {
        setGeoipMessage('Not changed. Enter your 6-digit code at the top of the page, then use the switch again.', true);
        code.focus();
        return;
    }
    geoipSaving = true;
    try {
        var saved = await postWithTotp('/api/settings/geoip', { enabled: !geoipSetting.enabled });
        geoipChanges++;
        renderGeoipSetting(saved);
        setGeoipMessage(saved.enabled ? 'GeoIP lookups are on.' : 'GeoIP lookups are off.');
        refreshAll();
    } catch (err) {
        if (err.status === 401) {
            code.value = '';
            code.focus();
            setGeoipMessage('Not changed. That code was not accepted. Enter a new 6-digit code, then use the switch again. If you have not set up two-factor sign-in yet, use Setup 2FA first.', true);
        } else if (err.status === undefined) {
            code.value = '';  // it may have been used
            await recheckGeoipSetting();
        } else {
            setGeoipMessage('Not changed. ' + err.message, true);
        }
    } finally {
        geoipSaving = false;
    }
}

function initGeoipSetting() {
    document.getElementById('geoip-switch').addEventListener('click', actionToggleGeoip);
}

// ── Policy Bar & Step-Up Controls ──

function initPolicyControls() {
    var bar = document.getElementById('policy-bar');
    var modal = document.getElementById('override-modal');
    var btnSetup = document.getElementById('btn-setup-totp');

    if (modal) {
        modal.availableApps = ['aegissiem_daemon'];
    }
    if (bar && modal) {
        bar.addEventListener('ecosystem-manage-restrictions', function() { modal.open(); });
        bar.addEventListener('ecosystem-restore-restrictions', async function() {
            try {
                await postWithTotp('/api/policy/restrictions/on', {});
                showToast('Conservative Restrictions: On restored');
                refreshAll();
            } catch (err) {
                showToast('Restore failed: ' + err.message, 'error');
            }
        });
        bar.addEventListener('ecosystem-freeze-request', async function() {
            try {
                // Sent even with an empty TOTP field: on the daemon host itself no
                // step-up is needed. From another machine the daemon answers 401.
                await postWithTotp('/api/policy/freeze', {
                    initiated_by: 'cyber-agents-dashboard',
                    channel: 'dashboard',
                    reason: 'Emergency Freeze triggered from AegisSIEM Daemon Dashboard'
                });
                showToast('Ecosystem Freeze engaged');
                refreshAll();
            } catch (err) {
                showToast('Freeze NOT engaged (a 6-digit TOTP code is required when not on the daemon host): ' + err.message, 'error');
            }
        });
        bar.addEventListener('ecosystem-resume-request', async function() {
            try {
                await postWithTotp('/api/policy/resume', {
                    reason: 'Operator resumed from AegisSIEM Daemon Dashboard'
                });
                showToast('Normal policy operation resumed');
                refreshAll();
            } catch (err) {
                showToast('Resume failed (enter 6-digit TOTP): ' + err.message, 'error');
            }
        });
        modal.addEventListener('ecosystem-override-submit', async function(ev) {
            var d = ev.detail || {};
            try {
                // Field names follow validateOverrideForm's payload
                // (duration_id, step_up.{method,credential}).
                var stepUp = d.step_up || {};
                var body = {
                    scope: d.scope,
                    duration: d.duration_id,
                    until_revoked: d.duration_id === 'until_revoked',
                    reason: d.reason
                };
                if (stepUp.method === 'totp') {
                    body.totp_code = stepUp.credential;
                } else if (stepUp.credential) {
                    body.step_up_token = stepUp.credential;
                }
                await apiPost('/api/policy/restrictions/off', body);
                showToast('Signed scoped Restrictions: Off grant active');
                refreshAll();
            } catch (err) {
                showToast('Override failed: ' + err.message, 'error');
            }
        });
    }
    if (btnSetup) {
        btnSetup.addEventListener('click', async function() {
            try {
                var res = await postWithTotp('/api/auth/step-up/totp/enroll', { operator_id: 'admin' });
                showEnrollSecret(res.secret);
                res = null;
            } catch (err) {
                showToast('2FA setup: ' + err.message, 'error');
            }
        });
    }
}

// The policy bar, Freeze button and override modal come from the shared
// ecosystem bundle (/ui/ecosystem-ui-controls.js). If it did not load, the
// custom elements never upgrade and render nothing — say so instead of leaving
// an operator to assume there is simply nothing to show.
function initUiAssetsNotice() {
    var notice = document.getElementById('ui-assets-missing');
    if (notice && !window.EcosystemUIControls) {
        notice.hidden = false;
    }
}

// The enrolment secret is returned exactly once. Keep it on screen until the
// operator says they have stored it; it lives only in this DOM node — never in
// a toast, a log, storage or a lingering variable.
function showEnrollSecret(secret) {
    var panel = document.getElementById('totp-enroll-panel');
    var code = document.getElementById('totp-enroll-secret');
    if (!panel || !code) {
        showToast('2FA enrolled, but the secret panel is missing from this page; re-run setup after reloading.', 'error');
        return;
    }
    code.textContent = secret;
    document.getElementById('totp-enroll-link').href =
        'otpauth://totp/' + encodeURIComponent('Cyber Agents:admin') + '?secret=' + encodeURIComponent(secret) + '&issuer=' + encodeURIComponent('Cyber Agents');
    panel.hidden = false;
    code.focus();
}

function dismissEnrollSecret() {
    var panel = document.getElementById('totp-enroll-panel');
    var code = document.getElementById('totp-enroll-secret');
    if (code) code.textContent = '';
    document.getElementById('totp-enroll-link').removeAttribute('href');
    if (panel) panel.hidden = true;
}

function initEnrollPanel() {
    var done = document.getElementById('btn-totp-enroll-done');
    if (done) done.addEventListener('click', dismissEnrollSecret);
    document.getElementById('btn-totp-copy').addEventListener('click', async function() {
        try {
            await navigator.clipboard.writeText(document.getElementById('totp-enroll-secret').textContent);
            showToast('Secret copied. Clear your clipboard when you are done.');
        } catch (_) {
            showToast('Could not copy. Select the secret and copy it yourself.', 'error');
        }
    });
    // Do not leave the secret in a page that is being hidden or cached.
    window.addEventListener('pagehide', dismissEnrollSecret);
}

// ── Polling ──

async function refreshAll() {
    var geoipChangesBefore = geoipChanges;
    var paths = ['status', 'threats', 'blocked', 'profiles', 'honeypot/events', 'approvals', 'policy/state', 'settings/geoip'];
    var results = await Promise.allSettled(paths.map(function(path) { return apiGet('/api/' + path); }));
    var failed = results.filter(function(r) { return r.status === 'rejected'; });
    failed.forEach(function(r) { console.error('Poll error:', r.reason); });

    setConnection(failed.length === 0 ? 'connected' : failed.length < paths.length ? 'partial' : 'disconnected');
    if (failed.length === paths.length) return;

    // One failed request leaves its own part as it was; the others still update.
    function show(index, render) {
        if (results[index].status === 'fulfilled') render(results[index].value);
    }
    keepFocus(function() {
        show(0, function(status) { renderStatus(status); renderRouterLogs(status.router_logs); });
        show(1, renderThreats);
        show(2, renderBlocked);
        if (geoipChanges === geoipChangesBefore) show(7, renderGeoipSetting);
        show(3, renderProfiles);
        show(4, renderHoneypot);
        show(5, renderApprovals);
        document.querySelectorAll('table').forEach(labelCells);
    });
    show(6, function(state) {
        var bar = document.getElementById('policy-bar');
        if (bar && state) bar.policyState = state;
    });
    if (failed.length === 0) {
        document.getElementById('last-update').textContent = 'Last update: ' + new Date().toLocaleTimeString();
    }
}

function startPolling() {
    initUiAssetsNotice();
    initPolicyControls();
    initEnrollPanel();
    initGeoipSetting();
    refreshAll();
    pollTimer = setInterval(refreshAll, POLL_INTERVAL);
}

// ── Init ──

document.addEventListener('DOMContentLoaded', startPolling);
