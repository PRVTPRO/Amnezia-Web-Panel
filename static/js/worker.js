(() => {
    'use strict';

    const root = document.getElementById('worker');
    if (!root || !/^\d+$/.test(root.dataset.serverId)) return;

    const api = `/api/servers/${root.dataset.serverId}/worker`;
    const byId = (id) => document.getElementById(`worker-${id}`);
    const _ = (key, fallback) => Object.prototype.hasOwnProperty.call(window.I18N || {}, key)
        ? window.I18N[key] : fallback;
    const setMessage = (element, text, error = false) => {
        element.textContent = text;
        element.classList.toggle('is-error', error);
    };
    const request = (path, options = {}) => fetch(`${api}/${path}`, {
        mode: 'same-origin', credentials: 'same-origin', redirect: 'error', cache: 'no-store', ...options,
    });

    if (root.dataset.configured !== 'true') {
        const form = byId('setup-form');
        const modeInputs = [...root.querySelectorAll('input[name="worker-mode"]')];
        const installFields = byId('install-fields');
        const connectFields = byId('connect-fields');
        const submit = byId('setup-submit');
        const status = byId('setup-status');
        const installPort = byId('install-port');
        const bindIp = byId('bind-ip');
        const connectPort = byId('port');
        const certificate = byId('certificate');
        const token = byId('token');
        const installButton = () => modeInputs.find((input) => input.checked)?.value === 'install';
        const fields = [
            ...installFields.querySelectorAll('input'), ...connectFields.querySelectorAll('input, textarea'),
        ];
        const updateMode = () => {
            const installing = installButton();
            installFields.hidden = !installing;
            connectFields.hidden = installing;
            installFields.disabled = !installing;
            connectFields.disabled = installing;
            submit.textContent = installing ? _('worker_install_button', 'Install via SSH') : _('worker_connect_button', 'Verify and connect');
            for (const field of fields) field.required = !field.disabled && field.id !== 'worker-port';
        };
        if (!form || !installFields || !connectFields || !submit || !status || !installPort || !bindIp || !connectPort || !certificate || !token) {
            console.error('Worker setup form is incomplete; reload the page.');
            return;
        }
        for (const input of modeInputs) input.addEventListener('change', updateMode);
        updateMode();
        form.addEventListener('submit', async (event) => {
            event.preventDefault();
            if (submit.disabled || !form.reportValidity()) return;
            const installing = installButton();
            submit.disabled = true;
            setMessage(status, installing
                ? _('worker_installing', 'Installing over SSH and verifying HTTPS. This can take a few minutes…')
                : _('worker_connecting', 'Verifying the Worker connection…'));
            try {
                const path = installing ? 'install' : 'settings';
                const body = installing
                    ? { port: installPort.valueAsNumber, bind_ip: bindIp.value.trim() }
                    : { port: connectPort.valueAsNumber, certificate: certificate.value.trim(), token: token.value };
                const response = await request(path, {
                    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
                });
                if (!response.ok) {
                    const failure = await response.json().catch(() => null);
                    throw new Error(typeof failure?.error === 'string' && failure.error ? failure.error :
                        _(installing ? 'worker_install_failed' : 'worker_connect_failed', 'Worker setup failed.'));
                }
                setMessage(status, _('worker_connected', 'Worker connected. Loading inventory…'));
                window.location.reload();
            } catch (error) {
                setMessage(status, error.message, true);
                submit.disabled = false;
            }
        });
        return;
    }

    const columns = {
        containers: [['name', _('name', 'Name')], ['state', _('worker_state', 'State')], ['stack', _('worker_stack', 'Stack')], ['image', _('worker_image', 'Image')],
            ['created', _('worker_created', 'Created')], ['ip', 'IP'], ['ports', _('worker_ports', 'Ports')]],
        images: [['id', 'ID'], ['tags', _('worker_tags', 'Tags')], ['used', _('worker_used', 'Used')], ['size', _('worker_size', 'Size')], ['created', _('worker_created', 'Created')]],
        networks: [['name', _('name', 'Name')], ['stack', _('worker_stack', 'Stack')], ['driver', _('worker_driver', 'Driver')], ['attachable', _('worker_attachable', 'Attachable')],
            ['ipam', 'IPAM'], ['ipv4_subnet', _('worker_ipv4_subnet', 'IPv4 subnet')], ['ipv4_gateway', _('worker_ipv4_gateway', 'IPv4 gateway')],
            ['ipv6_subnet', _('worker_ipv6_subnet', 'IPv6 subnet')], ['ipv6_gateway', _('worker_ipv6_gateway', 'IPv6 gateway')], ['system', _('worker_system', 'System')]],
        volumes: [['name', _('name', 'Name')], ['driver', _('worker_driver', 'Driver')], ['scope', _('worker_scope', 'Scope')], ['stack', _('worker_stack', 'Stack')], ['created', _('worker_created', 'Created')]],
        stacks: [['name', _('name', 'Name')], ['containers', _('worker_containers', 'Containers')], ['running', _('worker_running', 'Running')]],
        events: [['time', _('worker_time', 'Time')], ['type', _('worker_type', 'Type')], ['action', _('worker_action', 'Action')], ['name', _('name', 'Name')]],
        host: [['name', _('worker_property', 'Property')], ['value', _('worker_value', 'Value')]],
    };
    const hostLabels = new Map([
        ['Name', _('worker_hostname', 'Hostname')], ['ServerVersion', _('worker_docker_version', 'Docker Version')], ['OperatingSystem', _('worker_operating_system', 'Operating System')],
        ['OSType', _('worker_os_type', 'OS Type')], ['Architecture', _('worker_architecture', 'Architecture')], ['KernelVersion', _('worker_kernel_version', 'Kernel Version')],
        ['NCPU', _('worker_cpu_cores', 'CPU Cores')], ['MemTotal', _('worker_mem_total', 'Total Memory')], ['Containers', _('worker_containers', 'Containers')],
        ['ContainersRunning', _('worker_containers_running', 'Containers Running')], ['ContainersStopped', _('worker_containers_stopped', 'Containers Stopped')],
        ['ContainersPaused', _('worker_containers_paused', 'Containers Paused')], ['Images', _('worker_images', 'Images')],
    ]);
    const stateLabels = new Map([
        ['created', _('worker_state_created', 'Created')], ['running', _('worker_state_running', 'Running')],
        ['paused', _('worker_state_paused', 'Paused')], ['restarting', _('worker_state_restarting', 'Restarting')],
        ['removing', _('worker_state_removing', 'Removing')], ['exited', _('worker_state_exited', 'Exited')],
        ['dead', _('worker_state_dead', 'Dead')],
    ]);
    const pageSize = 25;
    let locale;
    try {
        [locale] = Intl.getCanonicalLocales(document.documentElement.lang);
    } catch {
        // An invalid language cookie must not stop the inventory from loading.
    }
    const collator = new Intl.Collator(locale, { numeric: true, sensitivity: 'base' });
    const dateFormat = new Intl.DateTimeFormat(locale, {
        year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
    });
    const sizeFormat = new Intl.NumberFormat(locale, { maximumFractionDigits: 2 });
    const sectionLabels = {
        containers: _('worker_containers', 'Containers'),
        images: _('worker_images', 'Images'),
        networks: _('worker_networks', 'Networks'),
        volumes: _('worker_volumes', 'Volumes'),
        stacks: _('worker_stacks', 'Stacks'),
        events: _('worker_events', 'Events'),
        host: _('worker_host', 'Host'),
    };
    const sectionKeys = Object.keys(sectionLabels);
    const health = byId('health');
    const title = byId('section-title');
    const search = byId('search');
    const status = byId('inventory-status');
    const tableWrap = byId('table-wrap');
    const table = byId('table');
    const pagination = byId('pagination');
    const summary = byId('page-summary');
    const prev = byId('prev');
    const next = byId('next');
    const requestedSection = new URLSearchParams(window.location.search).get('section');
    let section = sectionKeys.includes(requestedSection) ? requestedSection : 'containers';
    for (const link of document.querySelectorAll('#workerSidebarNav a, #workerMobileNav a')) {
        if (link.dataset.section === section) {
            link.setAttribute('aria-current', 'page');
            link.classList.add('active');
        }
    }
    let items = null;
    let page = 1;
    let sortKey = null;
    let sortDirection = 1;
    let inventoryRequest;
    let healthRequest;

    function scalar(value, localized) {
        if (typeof value === 'boolean') {
            if (!localized) return String(value);
            return value ? _('worker_yes', 'Yes') : _('worker_no', 'No');
        }
        return typeof value === 'number' || typeof value === 'string' ? String(value) : '';
    }

    function display(value, localized = true) {
        return Array.isArray(value)
            ? value.map((entry) => scalar(entry, localized)).filter(Boolean).join(', ')
            : scalar(value, localized);
    }

    function isDateColumn(key) {
        return key === 'created' || key === 'time';
    }

    function dateMillis(value) {
        // Docker emits Unix seconds for containers/images/events and RFC 3339 for volumes.
        if (typeof value === 'number' && value > 0) return new Date(value * 1000).getTime();
        if (typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(value)) {
            return Date.parse(value.replace(/\.(\d+)/, (_, fraction) => `.${fraction.padEnd(3, '0').slice(0, 3)}`));
        }
        return NaN;
    }

    function formatBytes(value) {
        if (!Number.isFinite(value) || value < 0) return display(value);
        const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
        let unit = 0;
        let amount = value;
        while (amount >= 1024 && unit < units.length - 1) {
            amount /= 1024;
            unit++;
        }
        return `${sizeFormat.format(amount)} ${units[unit]}`;
    }

    function cellText(item, key) {
        const value = item[key];
        if (isDateColumn(key)) {
            const timestamp = dateMillis(value);
            return Number.isFinite(timestamp) ? dateFormat.format(timestamp) : '';
        }
        if (section === 'host') {
            if (key === 'name') return hostLabels.get(value) ?? display(value);
            if (key === 'value' && item.name === 'MemTotal') return formatBytes(value);
        }
        if (section === 'images' && key === 'size') return formatBytes(value);
        if (section === 'containers' && key === 'state') return stateLabels.get(value) ?? display(value);
        return display(value);
    }

    function compareRows(a, b, key) {
        if (isDateColumn(key)) {
            const left = dateMillis(a[key]);
            const right = dateMillis(b[key]);
            // Missing dates stay at the end in both sort directions.
            if (!Number.isFinite(left)) return Number.isFinite(right) ? 1 : 0;
            if (!Number.isFinite(right)) return -1;
            return sortDirection * (left - right);
        }
        const left = a[key];
        const right = b[key];
        const result = typeof left === 'number' && typeof right === 'number'
            ? left - right : collator.compare(cellText(a, key), cellText(b, key));
        return sortDirection * result;
    }

    function badgeTone(key, value) {
        if (typeof value === 'boolean') return value ? 'success' : 'secondary';
        if (key === 'type' || key === 'action') return 'info';
        if (key !== 'state') return null;
        switch (String(value).toLowerCase()) {
            case 'running': return 'success';
            case 'paused':
            case 'restarting': return 'warn';
            case 'exited':
            case 'dead': return 'danger';
            default: return 'secondary';
        }
    }

    function renderHeader() {
        const row = document.createElement('tr');
        for (const [key, label] of columns[section]) {
            const heading = document.createElement('th');
            heading.scope = 'col';
            const button = document.createElement('button');
            button.type = 'button';
            button.className = 'worker-sort';
            button.dataset.key = key;
            button.textContent = label;
            const icon = document.createElement('span');
            icon.className = 'worker-sort-icon';
            icon.setAttribute('aria-hidden', 'true');
            button.append(icon);
            button.addEventListener('click', () => {
                sortDirection = sortKey === key ? -sortDirection : 1;
                sortKey = key;
                page = 1;
                renderRows();
            });
            heading.append(button);
            row.append(heading);
        }
        table.tHead.replaceChildren(row);
    }

    function renderRows() {
        if (!items) return;
        const query = search.value.trim().toLocaleLowerCase(locale);
        const keys = columns[section].map(([key]) => key);
        const rows = query ? items.filter((item) => keys.some((key) =>
            cellText(item, key).toLocaleLowerCase(locale).includes(query) ||
            display(item[key], false).toLocaleLowerCase(locale).includes(query))) : items.slice();
        if (sortKey) rows.sort((a, b) => compareRows(a, b, sortKey));
        for (const button of table.tHead.querySelectorAll('.worker-sort')) {
            if (button.dataset.key === sortKey) {
                button.parentElement.setAttribute('aria-sort', sortDirection === 1 ? 'ascending' : 'descending');
                button.lastElementChild.textContent = sortDirection === 1 ? '▲' : '▼';
            } else {
                button.parentElement.removeAttribute('aria-sort');
                button.lastElementChild.textContent = '↕';
            }
        }
        const pages = Math.max(1, Math.ceil(rows.length / pageSize));
        page = Math.min(page, pages);
        const start = (page - 1) * pageSize;
        const end = Math.min(start + pageSize, rows.length);
        const body = document.createDocumentFragment();
        for (const item of rows.slice(start, end)) {
            const row = document.createElement('tr');
            for (const key of keys) {
                const cell = document.createElement('td');
                cell.dataset.key = key;
                const value = item[key];
                const text = cellText(item, key);
                const tone = text && badgeTone(key, value);
                if (text && isDateColumn(key)) {
                    const time = document.createElement('time');
                    time.dateTime = new Date(dateMillis(value)).toISOString();
                    time.title = time.dateTime;
                    time.textContent = text;
                    cell.append(time);
                } else if (tone) {
                    const badge = document.createElement('span');
                    badge.className = `badge badge-${tone}`;
                    badge.textContent = text;
                    cell.append(badge);
                } else {
                    cell.textContent = text || '—';
                }
                row.append(cell);
            }
            body.append(row);
        }
        table.tBodies[0].replaceChildren(body);
        tableWrap.hidden = !rows.length;
        pagination.hidden = !rows.length;
        summary.textContent = rows.length ? _('worker_page_summary', '{start}–{end} of {total}')
            .replace('{start}', sizeFormat.format(start + 1))
            .replace('{end}', sizeFormat.format(end))
            .replace('{total}', sizeFormat.format(rows.length)) : '';
        prev.disabled = page <= 1;
        next.disabled = page >= pages;
        setMessage(status, rows.length ? '' : query ? _('worker_no_matches', 'No matching items.') : _('worker_empty', 'No items in this section.'));
    }

    async function checkHealth() {
        healthRequest?.abort();
        const controller = new AbortController();
        healthRequest = controller;
        health.className = 'badge badge-info';
        health.textContent = _('worker_checking', 'Checking Worker…');
        let online = false;
        try {
            const response = await request('health', { signal: controller.signal });
            online = response.ok && (await response.json())?.status === 'ok';
        } catch {
            // A failed check does not change saved configuration or hide navigation.
        }
        if (controller.signal.aborted) return;
        health.className = `badge badge-${online ? 'success' : 'warn'}`;
        health.textContent = online ? _('worker_online', 'Worker online') : _('worker_unavailable', 'Worker unavailable');
    }

    async function loadSection() {
        inventoryRequest?.abort();
        const controller = new AbortController();
        inventoryRequest = controller;
        items = null;
        tableWrap.hidden = true;
        pagination.hidden = true;
        setMessage(status, _('worker_loading', 'Loading inventory…'));
        try {
            const response = await request(section, { signal: controller.signal });
            if (!response.ok) throw new Error('Inventory unavailable');
            const data = await response.json();
            if (!Array.isArray(data?.items)) throw new Error('Invalid inventory');
            if (controller.signal.aborted) return;
            items = data.items.filter((item) => item && typeof item === 'object' && !Array.isArray(item));
            renderRows();
        } catch {
            if (!controller.signal.aborted) {
                setMessage(status, _('worker_load_failed', 'Could not load this section. Try Refresh.'), true);
            }
        }
    }

    title.textContent = sectionLabels[section];
    search.addEventListener('input', () => { page = 1; renderRows(); });
    prev.addEventListener('click', () => { page--; renderRows(); });
    next.addEventListener('click', () => { page++; renderRows(); });
    byId('refresh').addEventListener('click', () => { checkHealth(); loadSection(); });
    renderHeader();
    checkHealth();
    loadSection();
})();
