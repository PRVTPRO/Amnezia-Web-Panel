/* Optional holiday decoration. It never changes page content or user data. */
(function () {
    'use strict';

    const rootId = 'christmas-snow';
    const prefersReducedMotion = window.matchMedia
        ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
        : false;

    function removeSnow() {
        const existing = document.getElementById(rootId);
        if (existing) existing.remove();
    }

    function createSnow() {
        if (prefersReducedMotion || document.getElementById(rootId)) return;
        const root = document.createElement('div');
        root.id = rootId;
        root.className = 'christmas-snow';
        root.setAttribute('aria-hidden', 'true');
        root.style.setProperty('--snow-count', '72');

        for (let index = 0; index < 72; index += 1) {
            const flake = document.createElement('span');
            flake.className = 'christmas-snowflake';
            flake.style.setProperty('--snow-left', `${Math.random() * 100}%`);
            flake.style.setProperty('--snow-size', `${2 + Math.random() * 5}px`);
            flake.style.setProperty('--snow-duration', `${8 + Math.random() * 12}s`);
            flake.style.setProperty('--snow-delay', `${Math.random() * -18}s`);
            flake.style.setProperty('--snow-drift', `${-32 + Math.random() * 64}px`);
            flake.style.setProperty('--snow-opacity', `${0.3 + Math.random() * 0.6}`);
            root.appendChild(flake);
        }
        document.body.appendChild(root);
    }

    function readEnabled() {
        return document.documentElement.dataset.christmasMode === 'on';
    }

    function sync() {
        if (readEnabled()) createSnow();
        else removeSnow();
    }

    window.christmasMode = { sync, createSnow, removeSnow };
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', sync, { once: true });
    } else {
        sync();
    }
}());
