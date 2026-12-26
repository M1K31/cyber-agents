// cyber-agents Security Dashboard — one shared, accessible confirmation dialog.
//
// Why this exists
// ---------------
// The containment and decision actions on this SOC page — Block a source,
// Unblock an IP, Resolve a threat, Proceed/Stop a pending approval — each fired
// on a single click with no confirmation, no in-flight state and no undo (UI
// audit cyber-agents I1). A double-click sent two POSTs, and because the TOTP
// step-up code is single-use the second one failed with a confusing 401.
//
// This module mounts exactly one accessible dialog, built on the native
// <dialog> element so the browser gives us modality, a focus trap, Escape to
// cancel, a backdrop, and focus restoration for free. It hands every caller an
// imperative confirmAction() that names the target and resolves a boolean:
//
//     if (!(await confirmAction({
//         title: 'Block this source?',
//         body: 'Block 192.168.1.23? The router will drop its traffic until '
//             + 'you unblock it.',
//         confirmLabel: 'Block',
//     }))) return;
//     // ...proceed exactly as before
//
// In-flight actions
// -----------------
// Pass an async onConfirm to let the dialog own the destructive call itself.
// While it runs both buttons disable and the confirm button shows busyLabel, so
// a half-finished action can't be double-submitted (which previously wasted the
// single-use TOTP code) or abandoned by Escape or a backdrop click. If it
// throws, the thrown message shows in the dialog's role="alert" region and the
// dialog stays open for retry or cancel. On success the dialog closes and
// confirmAction() resolves true.
//
// If a thrown error carries `dismiss: true`, the dialog closes (resolving false)
// instead of offering an inline retry, and an optional `afterDismiss` callback
// runs once the dialog is closed — for a failure the operator must fix outside
// the modal, such as re-entering a single-use step-up code in a page field that
// is inert while the dialog is open.
//
// body is inserted as text, never HTML, so interpolated IPs, checkpoints and
// summaries can never inject markup.
(function () {
    'use strict';

    if (window.confirmAction) return;
    // Without native modal dialogs, leave the API out: callers then fall back
    // to the browser's own confirm().
    if (typeof HTMLDialogElement !== 'function'
        || typeof HTMLDialogElement.prototype.showModal !== 'function') return;

    var dialog = null;
    var titleEl = null;
    var bodyEl = null;
    var errorEl = null;
    var confirmBtn = null;
    var cancelBtn = null;

    // The resolver for the promise currently handed to a caller, and a flag
    // mirroring whether an async onConfirm is running. Held outside any render
    // so settling never races the DOM.
    var resolver = null;
    var busy = false;
    var currentOnConfirm = null;
    // A monotonic id for the request that currently owns the dialog. Every
    // confirmAction() bumps it. Async completions and queued events capture the
    // id they belong to and act only while it is still the owner, so a stale
    // onConfirm finishing after the dialog was reopened for a new request can
    // never settle or write an error into that new request.
    var activeId = 0;
    // Count of dialog.close() calls this module initiated. close() only queues
    // the 'close' event, so the listener cannot otherwise tell our own close
    // from a native one (Escape / light-dismiss). Each initiated close consumes
    // one queued event; a 'close' with none outstanding is a native close.
    var initiatedCloses = 0;
    // Set when a native close lands while an async onConfirm is still running.
    // We do NOT settle the promise there — the action is in flight and may still
    // succeed, so the outcome must reach the caller. The onConfirm completion
    // settles instead, and this flag tells its error path there is no open
    // dialog left to retry in.
    var dismissedWhileBusy = false;

    function build() {
        if (dialog) return;
        dialog = document.createElement('dialog');
        dialog.className = 'confirm-dialog';
        // showModal() already makes the dialog modal; aria-modal states it
        // explicitly for assistive technology.
        dialog.setAttribute('aria-modal', 'true');
        dialog.setAttribute('aria-labelledby', 'confirm-dialog-title');
        dialog.setAttribute('aria-describedby', 'confirm-dialog-body');

        var card = document.createElement('div');
        card.className = 'confirm-dialog-card';

        titleEl = document.createElement('h2');
        titleEl.id = 'confirm-dialog-title';
        titleEl.className = 'confirm-dialog-title';

        bodyEl = document.createElement('p');
        bodyEl.id = 'confirm-dialog-body';
        bodyEl.className = 'confirm-dialog-body';

        errorEl = document.createElement('p');
        errorEl.className = 'confirm-dialog-error';
        errorEl.setAttribute('role', 'alert');
        errorEl.hidden = true;

        var actions = document.createElement('div');
        actions.className = 'confirm-dialog-actions';

        cancelBtn = document.createElement('button');
        cancelBtn.type = 'button';
        cancelBtn.className = 'btn confirm-dialog-cancel';

        confirmBtn = document.createElement('button');
        confirmBtn.type = 'button';
        confirmBtn.className = 'btn';

        actions.appendChild(cancelBtn);
        actions.appendChild(confirmBtn);
        card.appendChild(titleEl);
        card.appendChild(bodyEl);
        card.appendChild(errorEl);
        card.appendChild(actions);
        dialog.appendChild(card);
        document.body.appendChild(dialog);

        cancelBtn.addEventListener('click', function () {
            if (busy) return;
            finishActive(false);
        });
        confirmBtn.addEventListener('click', onConfirmClick);

        // Escape fires a 'cancel' event before 'close'. Block it while an
        // action is mid-flight; otherwise settle the promise false ourselves.
        dialog.addEventListener('cancel', function (e) {
            if (busy) { e.preventDefault(); return; }
            e.preventDefault();
            finishActive(false);
        });

        // A click that lands on the <dialog> itself (its backdrop area) rather
        // than the card is a dismiss — but never while busy.
        dialog.addEventListener('click', function (e) {
            if (busy) return;
            if (e.target === dialog) finishActive(false);
        });

        // Every close reaches here. A close this module initiated was counted,
        // so consume it and do nothing — the request it belonged to was already
        // settled by finishActive(). A close with none outstanding is a native
        // one we did not initiate (e.g. a noncancelable Escape under the
        // close-watcher rules, which preventDefault cannot hold).
        dialog.addEventListener('close', function () {
            if (initiatedCloses > 0) {
                initiatedCloses -= 1;
                return;
            }
            // Open again already: this event belongs to an earlier request that
            // has been settled, not to the one on screen.
            if (dialog.open) return;
            if (!resolver) return;
            if (busy) {
                // An async onConfirm is in flight. Do NOT settle here: the
                // action may still succeed, and that outcome must reach the
                // caller so it can act on it. Leave busy and the resolver
                // intact; the onConfirm completion settles the promise with the
                // real result. Record that the dialog is gone so the error path
                // cannot try to retry inside it.
                dismissedWhileBusy = true;
                return;
            }
            var resolve = resolver;
            resolver = null;
            currentOnConfirm = null;
            resolve(false);
        });
    }

    function setBusy(on) {
        busy = on;
        confirmBtn.disabled = on;
        cancelBtn.disabled = on;
        confirmBtn.setAttribute('aria-busy', on ? 'true' : 'false');
        confirmBtn.textContent = on ? confirmBtn.dataset.busyLabel : confirmBtn.dataset.idleLabel;
        // Block native close requests (Escape / light-dismiss) while the action
        // runs, where the browser supports closedby; restored to the default
        // when idle so Escape can cancel again. Harmlessly ignored elsewhere.
        if (on) dialog.setAttribute('closedby', 'none');
        else dialog.removeAttribute('closedby');
    }

    function onConfirmClick() {
        if (busy) return;
        if (typeof currentOnConfirm !== 'function') {
            finishActive(true);
            return;
        }
        // The request this click belongs to. If the dialog is closed and
        // reopened for another request before the action finishes, activeId
        // changes and these completions no-op instead of touching the new one.
        var myId = activeId;
        var fn = currentOnConfirm;
        errorEl.hidden = true;
        errorEl.textContent = '';
        dismissedWhileBusy = false;
        setBusy(true);
        Promise.resolve()
            .then(fn)
            .then(function () {
                if (myId !== activeId || !busy) return;
                // Resolves true whether or not the dialog was dismissed mid-flight;
                // a successful dispatch still reaches the caller.
                finishActive(true);
            })
            .catch(function (err) {
                if (myId !== activeId || !busy) return;
                if (err && err.dismiss) {
                    // The caller marked this failure as one that can't be fixed
                    // inside the modal (e.g. a step-up code the operator must
                    // re-enter in a page field that is inert while the dialog is
                    // open). Close the dialog, then run the caller's follow-up —
                    // which can now focus that field and show guidance — instead
                    // of an inline retry that would just re-send the dead code.
                    var after = (typeof err.afterDismiss === 'function') ? err.afterDismiss : null;
                    finishActive(false);
                    if (after) { try { after(); } catch (e) {} }
                    return;
                }
                if (dismissedWhileBusy) {
                    // The dialog was closed out from under us (a native close
                    // while busy): there is nowhere to show the error or retry,
                    // so settle false rather than leave the caller hanging.
                    finishActive(false);
                    return;
                }
                // Keep the dialog open so the user can retry or cancel.
                setBusy(false);
                var message = (err && err.message) || 'Something went wrong. Please try again.';
                errorEl.textContent = message;
                errorEl.hidden = false;
                confirmBtn.focus();
            });
    }

    // Settle the active request exactly once and close the dialog. The close is
    // counted so the 'close' listener knows it was ours. Guarded on resolver so
    // a second call (e.g. a late completion) is a no-op.
    function finishActive(value) {
        if (!resolver) return;
        var resolve = resolver;
        resolver = null;
        currentOnConfirm = null;
        busy = false;
        if (dialog.open) {
            initiatedCloses += 1;
            dialog.close();
        }
        resolve(value);
    }

    window.confirmAction = function (options) {
        options = options || {};
        build();

        // An async onConfirm owns the open dialog. Refuse to replace it so its
        // completion can only ever settle the request that started it. (The
        // buttons are disabled and the dialog is modal, so this is defensive.)
        if (busy) {
            return Promise.resolve(false);
        }

        // A non-busy dialog is already open (callers should await, so this is
        // defensive): resolve the previous request false before replacing it.
        if (resolver) {
            var stale = resolver;
            resolver = null;
            if (dialog.open) {
                initiatedCloses += 1;
                dialog.close();
            }
            stale(false);
        }

        busy = false;
        dismissedWhileBusy = false;
        activeId += 1;
        currentOnConfirm = typeof options.onConfirm === 'function' ? options.onConfirm : null;

        titleEl.textContent = options.title || 'Confirm Action';
        bodyEl.textContent = options.body || '';
        bodyEl.hidden = !options.body;
        errorEl.hidden = true;
        errorEl.textContent = '';
        // Start every request from a clean dismissable state (a prior request
        // that ended while busy may have left closedby="none" on the element).
        dialog.removeAttribute('closedby');

        var danger = options.danger !== false;
        dialog.setAttribute('role', danger ? 'alertdialog' : 'dialog');
        // The dashboard has no neutral "primary" button colour, so a danger
        // confirm uses the red Deny style and an affirmative one the green
        // Approve style — both already carry accessible-contrast labels.
        confirmBtn.className = 'btn ' + (danger ? 'btn-deny' : 'btn-approve');

        var idleLabel = options.confirmLabel || 'Confirm';
        confirmBtn.dataset.idleLabel = idleLabel;
        confirmBtn.dataset.busyLabel = options.busyLabel || 'Working…';
        confirmBtn.textContent = idleLabel;
        confirmBtn.disabled = false;
        confirmBtn.setAttribute('aria-busy', 'false');

        cancelBtn.textContent = options.cancelLabel || 'Cancel';
        cancelBtn.disabled = false;

        return new Promise(function (resolve) {
            resolver = resolve;
            dialog.showModal();
            // Default focus to Cancel for destructive actions, so a stray
            // Enter does not trigger the dangerous path.
            (danger ? cancelBtn : confirmBtn).focus();
        });
    };
})();
