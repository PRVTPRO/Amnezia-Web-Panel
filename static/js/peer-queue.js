/* Peer action queue: enable / disable / delete / rename. One request per peer key. */
(function () {
    'use strict';

    const TIMEOUT_MS = 130000;
    const RETRY_MS = 10000;
    const DONE_MS = 2000;
    const BATCH_SIZE = 25;
    const STATES = ['queued', 'running', 'done', 'failed', 'uncertain'];
    const TIMEOUT_CODE = 'peer_queue_timeout';
    // A server worker has already accepted the operation. Re-posting it could
    // apply it twice, so these are terminal: no retry, never a success.
    const TERMINAL_UNCERTAIN = new Set(['peer_lifecycle_still_running', 'peer_lifecycle_uncertain']);

    const tasks = [];
    const states = new Map();
    let running = false;
    let runningTasks = [];
    let seq = 0;

    const keyOf = t => `${t.serverId}:${t.protocol}:${t.clientId}`;
    const actionName = a => a === 'delete'
        ? _('delete')
        : a === 'rename' ? _('rename')
        : _(a === 'enable' ? 'enable_connection_progress' : 'disable_connection_progress');
    const sleep = ms => new Promise(r => setTimeout(r, ms));

    function cssEsc(value) {
        const text = String(value);
        return window.CSS && CSS.escape ? CSS.escape(text) : text.replace(/["\\]/g, '\\$&');
    }

    function rows(t) {
        return document.querySelectorAll(
            `.client-item[data-server-id="${cssEsc(t.serverId)}"]` +
            `[data-protocol="${cssEsc(t.protocol)}"]` +
            `[data-client-id="${cssEsc(t.clientId)}"]`);
    }

    function paint(t) {
        const rec = states.get(keyOf(t));
        const state = rec ? rec.state : '';
        rows(t).forEach(row => {
            STATES.forEach(s => row.classList.toggle('peer-queue-' + s, state === s));
            // An unconfirmed operation keeps the danger styling of a failure,
            // but it is never labelled as one.
            row.classList.toggle('peer-queue-failed', state === 'uncertain');
            let badge = row.querySelector('.peer-queue-badge');
            if (!state) {
                if (badge) badge.remove();
                return;
            }
            if (!badge) {
                badge = document.createElement('span');
                badge.className = 'peer-queue-badge';
                (row.querySelector('.client-meta') || row).appendChild(badge);
            }
            badge.textContent = _('peer_queue_state_' + state);
        });
    }

    function setState(t, state) {
        const key = keyOf(t);
        const old = states.get(key);
        if (old && old.timer) clearTimeout(old.timer);
        if (!state) {
            states.delete(key);
            paint(t);
            return;
        }
        const rec = { state, task: t, timer: null };
        states.set(key, rec);
        if (state === 'done') {
            rec.timer = setTimeout(() => {
                if (states.get(key) === rec) {
                    states.delete(key);
                    paint(t);
                }
            }, DONE_MS);
        }
        paint(t);
        syncToast(t);
    }

    function reapplyRowStates() {
        states.forEach(rec => paint(rec.task));
    }

    // The toast must never claim "Running" while the task is only queued, or
    // "Failed" after the server accepted an operation we cannot confirm.
    function syncToast(t) {
        if (!t.toast) return;
        const rec = states.get(keyOf(t));
        if (!rec || !rec.state) return;
        const label = _('peer_queue_state_' + rec.state);
        t.toast.querySelector('.peer-queue-state').textContent = label;
        t.toast.querySelector('.peer-queue-track').setAttribute('aria-valuetext', label);
    }

    function makeToast(t) {
        const el = document.createElement('div');
        el.className = 'toast peer-queue-toast';
        el.setAttribute('role', 'status');
        el.setAttribute('aria-live', 'polite');
        el.innerHTML =
            '<div class="peer-queue-head"><span class="peer-queue-peer"></span>' +
            '<span class="peer-queue-state"></span></div>' +
            '<div class="peer-queue-action"></div>' +
            '<div class="peer-queue-track" role="progressbar">' +
            '<div class="peer-queue-fill"></div></div>' +
            '<div class="peer-queue-error" hidden></div>' +
            '<button class="peer-queue-close" type="button" hidden></button>';
        el.querySelector('.peer-queue-peer').textContent = t.peerName || t.clientId;
        el.querySelector('.peer-queue-action').textContent = actionName(t.action);
        // No aria-valuenow: an indeterminate progressbar. The shimmer on the
        // full-width fill shows activity without inventing a percentage.
        // The label itself comes from the current state via syncToast().
        el.querySelector('.peer-queue-fill').style.width = '100%';
        const close = el.querySelector('.peer-queue-close');
        close.textContent = '\u00d7';
        close.setAttribute('aria-label', _('peer_queue_close'));
        t.toast = el;
        (document.getElementById('toastContainer') || document.body).appendChild(el);
        syncToast(t);
    }

    function withTimeout(promise) {
        // Compute the message outside the executor: naming its resolve
        // parameter `_` would shadow the translation helper and make the
        // timeout resolve with a string instead of rejecting.
        const message = _('peer_queue_error_network');
        let timer;
        const timeout = new Promise((resolve, reject) => {
            timer = setTimeout(() => {
                const err = new Error(message);
                // A network timeout means the request may still be running on
                // the server: it is terminal uncertain, never a safe retry.
                err.code = TIMEOUT_CODE;
                reject(err);
            }, TIMEOUT_MS);
        });
        return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
    }

    function retryDelay(err, payload) {
        const raw = err && err.retryAfter !== undefined ? err.retryAfter
            : payload && payload.retryAfter !== undefined ? payload.retryAfter : null;
        const ms = Number(raw);
        return Number.isFinite(ms) && ms > 0 ? ms : RETRY_MS;
    }

    function isUncertain(err) {
        return err && (err.code === TIMEOUT_CODE ||
            TERMINAL_UNCERTAIN.has(err.payload && err.payload.code));
    }

    async function request(t, path, body, isDelete) {
        let busyRetries = 0;
        for (;;) {
            try {
                return await withTimeout(apiCall(`/api/servers/${t.serverId}${path}`, 'POST', body));
            } catch (err) {
                const payload = err && err.payload;
                const code = payload && payload.code;
                // Only a rejected admission is safe to re-post. still_running
                // means a worker already owns the operation, and uncertain means
                // the SSH outcome is unknown: both are terminal.
                if (code === 'peer_lifecycle_busy' && busyRetries < 2) {
                    busyRetries += 1;
                    await sleep(retryDelay(err, payload));
                    continue;
                }
                if (isDelete && code === 'final_counter_read_failed' && payload.can_force
                    && confirm(_('delete_unverified_confirm'))) {
                    body = Object.assign({}, body, { allow_unverified: true });
                    continue;
                }
                throw err;
            }
        }
    }

    function run(t) {
        const body = { protocol: t.protocol, client_id: t.clientId };
        if (t.action === 'delete') {
            return request(t, '/connections/remove', body, true);
        }
        if (t.action === 'rename') {
            body.new_name = t.newName;
            body.max_speed = t.maxSpeed;
            return request(t, '/connections/rename', body, false);
        }
        body.enable = t.action === 'enable';
        return request(t, '/connections/toggle', body, false);
    }

    function nextGroup() {
        const first = tasks.shift();
        const group = [first];
        if (first.action === 'rename' ||
                !/^awg(?:_legacy|2|3)?(?:__\d+)?$/.test(first.protocol)) return group;
        // Keep FIFO across actions and instances. The first click is sent
        // immediately; only work already queued when it finishes is grouped.
        while (tasks.length && group.length < BATCH_SIZE) {
            const next = tasks[0];
            if (next.serverId !== first.serverId || next.protocol !== first.protocol ||
                    next.action !== first.action) break;
            group.push(tasks.shift());
        }
        return group;
    }

    async function runBatch(group) {
        const first = group[0];
        const response = await request(first, '/connections/batch', {
            protocol: first.protocol,
            action: first.action,
            client_ids: group.map(t => t.clientId),
        }, false);
        const results = response && response.results;
        const valid = Array.isArray(results) && results.length === group.length &&
            results.every((result, index) => result &&
                result.client_id === group[index].clientId &&
                ['success', 'failed', 'uncertain'].includes(result.status));
        if (!valid) {
            const err = new Error(_('peer_queue_error_network'));
            err.code = TIMEOUT_CODE;
            throw err;
        }
        return results;
    }

    async function finish(t, perform) {
        try {
            const result = await perform();
            if (typeof t.onResult === 'function') {
                try { await t.onResult(result, t); } catch (e) { /* keep the queue usable */ }
            }
            if (t.toast) t.toast.remove();
            t.status = 'done';
            setState(t, 'done');
        } catch (err) {
            t.uncertain = Boolean(isUncertain(err));
            const state = t.uncertain ? 'uncertain' : 'failed';
            t.status = state;
            setState(t, state);
            if (typeof t.onError === 'function') {
                try { await t.onError(err, t); } catch (e) { /* keep the queue usable */ }
            }
            if (t.toast) {
                t.toast.classList.add('peer-queue-failed');
                const errEl = t.toast.querySelector('.peer-queue-error');
                const code = err && err.payload && err.payload.code;
                errEl.textContent = (code ? code + ': ' : '') +
                    ((err && err.message) || _('peer_queue_state_' + state));
                errEl.hidden = false;
                const close = t.toast.querySelector('.peer-queue-close');
                close.hidden = false;
                close.onclick = () => {
                    t.toast.remove();
                    const rec = states.get(keyOf(t));
                    if (rec && rec.task === t && rec.state === 'failed') setState(t, null);
                };
            }
        }
    }

    async function finishBatch(group) {
        let results;
        try {
            results = await runBatch(group);
        } catch (err) {
            const code = err.payload && err.payload.code;
            if (code === 'peer_batch_unsupported') {
                for (const t of group) await finish(t, () => run(t));
                return;
            }
            // A lost response or upstream error could follow a committed batch.
            if (code !== 'peer_lifecycle_busy' && (!err.status || err.status >= 500)) {
                err.code = TIMEOUT_CODE;
            }
            for (const t of group) await finish(t, () => { throw err; });
            return;
        }
        for (const [index, t] of group.entries()) {
            const result = results[index];
            await finish(t, () => {
                if (result.status === 'success') return result;
                if (t.action === 'delete' && result.status === 'failed' &&
                        result.code === 'final_counter_read_failed' && result.can_force &&
                        confirm(_('delete_unverified_confirm'))) {
                    return request(t, '/connections/remove', {
                        protocol: t.protocol, client_id: t.clientId, allow_unverified: true,
                    }, false);
                }
                const err = new Error(result.error || result.code || _('error'));
                err.payload = result;
                if (result.status === 'uncertain') err.code = TIMEOUT_CODE;
                throw err;
            });
        }
    }

    async function drain() {
        if (running) return;
        running = true;
        while (tasks.length) {
            const group = nextGroup().filter(t => {
                const previous = states.get(keyOf(t));
                if (!previous || !previous.task.uncertain) return true;
                if (t.toast) t.toast.remove();
                return false;
            });
            runningTasks = group;
            for (const t of group) {
                t.status = 'running';
                setState(t, 'running');
            }
            if (group.length > 1) {
                await finishBatch(group);
            } else if (group.length === 1) {
                await finish(group[0], () => run(group[0]));
            }
            runningTasks = [];
        }
        running = false;
        if (typeof window.peerQueueOnIdle === 'function') {
            try { window.peerQueueOnIdle(); } catch (e) { /* keep the queue usable */ }
        }
    }

    function enqueue(task) {
        if (typeof window.canAdminWrite === 'function' && !window.canAdminWrite()) {
            if (typeof _ === 'function') {
                const toastMessage = _('support_read_only_toast');
                if (typeof window.showToast === 'function') window.showToast(toastMessage, 'warning');
                else if (typeof window.showToast !== 'function') {
                    const fallback = document.getElementById('toastContainer');
                    if (fallback) fallback.textContent = toastMessage;
                }
            }
            return false;
        }
        const t = Object.assign({
            serverId: 0, protocol: 'awg', clientId: '', peerName: '', action: 'enable',
            newName: '', maxSpeed: -1, uncertain: false,
        }, task);
        t.serverId = Number(t.serverId) || 0;
        t.clientId = String(t.clientId || '');
        t.peerName = t.peerName || t.clientId;
        t.action = String(t.action || '');
        if (['enable', 'disable', 'delete', 'rename'].indexOf(t.action) < 0) return false;

        const key = keyOf(t);
        // An unconfirmed operation stays authoritative in states until a
        // reload or an explicit recovery clears it: never re-post it.
        const known = states.get(key);
        if (known && known.task && known.task.uncertain) return false;
        // One operation per peer key: a rename must never interleave with a
        // toggle, a delete or another rename.
        const active = runningTasks.find(task => keyOf(task) === key);
        if (active && (t.action !== 'delete' || active.action === 'delete')) return false;
        for (let i = tasks.length - 1; i >= 0; i--) {
            if (keyOf(tasks[i]) !== key) continue;
            if (tasks[i].action === t.action) return false;
            if (t.action !== 'delete') return false;
        }
        if (t.action === 'delete') {
            for (let i = tasks.length - 1; i >= 0; i--) {
                if (keyOf(tasks[i]) === key) {
                    const cancelled = tasks.splice(i, 1)[0];
                    if (cancelled.toast) cancelled.toast.remove();
                    setState(cancelled, null);
                }
            }
        }

        t.id = ++seq;
        t.status = 'queued';
        t.attempts = 0;
        tasks.push(t);
        setState(t, 'queued');
        makeToast(t);
        drain();
        return true;
    }

    window.PeerQueue = {
        enqueue,
        reapplyRowStates,
        size: () => tasks.length,
        isIdle: () => !running && tasks.length === 0,
    };
})();
