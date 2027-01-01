// Loaded in <head>, so the page is never drawn in the wrong theme first.
(function () {
    'use strict';
    var KEY = 'aegissiem-theme';
    var light = window.matchMedia('(prefers-color-scheme: light)');

    function saved() {
        try { return localStorage.getItem(KEY) || 'system'; } catch (_) { return 'system'; }
    }

    var choice = saved();

    function apply() {
        document.documentElement.dataset.theme = choice === 'system' ? (light.matches ? 'light' : 'dark') : choice;
    }

    apply();
    light.addEventListener('change', apply);

    document.addEventListener('DOMContentLoaded', function () {
        var select = document.getElementById('theme-select');
        select.value = choice;
        if (!select.value) { select.value = choice = 'system'; apply(); }
        select.addEventListener('change', function () {
            choice = select.value;
            try { localStorage.setItem(KEY, choice); } catch (_) { /* private window: for this visit only */ }
            apply();
        });
    });
})();
