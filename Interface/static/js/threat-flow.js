(() => {
    const SVG = 'http://www.w3.org/2000/svg';
    const registry = /^(?:CreateOrOpenKey|CreateKey|OpenKey|DeleteKey|SetValue|DeleteValue|RenameKey|RestoreKey|SetKeySecurity)\b/i;
    const execute = /^Execute\b/i;
    const basename = value => String(value || '').split(/[\\/]/).pop();
    const isBlock = entry => entry?.level === 'BLOCK';
    const padTime = number => String(number).padStart(2, '0');
    const operationTokens = new Set((
        'Write Delete Create Execute Rename Ioctl VmRead VmWrite Terminate SuspendResume DuplicateHandle ' +
        'SetInformation VmOperation CreateThread SetThreadContext SetThreadToken CreateProcess ImageLoad Impersonate ' +
        'CreateOrOpenKey OpenKey CreateKey DeleteKey SetValue DeleteValue RenameKey RestoreKey SetKeySecurity ' +
        'CreateProcessHandle DuplicateProcessHandle CreateThreadHandle DuplicateThreadHandle RenameFile CreateHardLink ' +
        'CreateOrOpenFile FileSystemControl DiskDeviceControl'
    ).split(' '));

    function driverOperation(detail) {
        if (detail === 'Driver protection event') return {tokens: ['Generic'], rule: []};
        if (typeof detail !== 'string') return null;
        const match = /^([A-Za-z0-9, ]+?)(?: \(Rule: ([A-Za-z0-9, ]+)\))?(?: \[(DesiredAccess|DeniedAccess|ControlCode): (0x[0-9a-f]+)\])?$/i.exec(detail);
        if (!match) return null;
        const [, head, rule = '', field, value] = match;
        const tokens = head.split(',').map(token => token.trim());
        const ruleTokens = rule ? rule.split(',').map(token => token.trim()) : [];
        if (![...tokens, ...ruleTokens].every(token => operationTokens.has(token) || /^0x[0-9a-f]+$/i.test(token))) return null;
        return {tokens, rule: ruleTokens, field, value};
    }

    const translateToken = (token, getMsg) => /^0x/i.test(token) ? token : getMsg(`threat_op_${token}`);

    function describeOperation(operation, getMsg, full = false) {
        let label = operation.tokens.map(token => translateToken(token, getMsg)).join(', ');
        if (full && operation.rule.length) {
            label += ` (${getMsg('threat_rule_ops')}: ${operation.rule.map(token => translateToken(token, getMsg)).join(', ')})`;
        }
        if (full && operation.field) label += ` [${translateToken(operation.field, getMsg)}: ${operation.value}]`;
        return label;
    }

    function threatContext(entry) {
        try { return JSON.parse(entry.threat_context); } catch { return null; }
    }

    function imagePath(value) {
        if (typeof value !== 'string') return null;
        const path = value.replace(/\//g, '\\');
        return /^(?:[a-z]:\\|\\\\|\\Device\\|\\\?\?\\)/i.test(path) ? value : null;
    }

    function imageKey(value) {
        return value.replace(/\//g, '\\').toLowerCase()
            .replace(/^(?:\\\\\?\\|\\\?\?\\)(?=[a-z]:\\)/, '')
            .replace(/^(?:\\\\\?\\|\\\?\?\\)unc\\/, '\\\\');
    }

    function groupThreatEntries(entries) {
        const groups = new Map();
        for (const entry of entries) {
            const context = threatContext(entry);
            const identity = /^(\d+):(\d{1,20})$/.exec(context?.actor || '');
            const actor = Array.isArray(context?.processes) ? context.processes.find(process => process?.id === context.actor) : null;
            const sourceIsActor = ['Driver Block', 'Network Block'].includes(entry.action) ||
                (entry.action === 'Process Block' && actor?.name &&
                    basename(actor.name).toLowerCase() === basename(entry.source).toLowerCase());
            const image = imagePath(context?.actor_image) || imagePath(actor?.name) || (sourceIsActor ? imagePath(entry.source) : null);
            const matching = image && identity && actor && Number(identity[1]) > 0 && String(entry.pid) === identity[1] &&
                String(actor.pid) === identity[1] && BigInt(identity[2]) > 0n;
            const id = matching ? `process:${JSON.stringify([imageKey(image), identity[1], BigInt(identity[2]).toString()])}` : String(entry.id);
            if (!groups.has(id)) groups.set(id, {id, image: matching ? image : null, entries: []});
            groups.get(id).entries.push(entry);
        }
        for (const group of groups.values()) {
            group.entries.sort((a, b) => (eventTime(a) !== null) - (eventTime(b) !== null) || compareDate(a, b, true));
        }
        return [...groups.values()];
    }

    function formatThreatTime(seconds) {
        if (!Number.isFinite(seconds)) return '—';
        const date = new Date(seconds * 1000);
        if (!Number.isFinite(date.getTime())) return '—';
        const year = String(date.getFullYear()).padStart(4, '0');
        return `[${year}-${padTime(date.getMonth() + 1)}-${padTime(date.getDate())} ` +
            `${padTime(date.getHours())}:${padTime(date.getMinutes())}:${padTime(date.getSeconds())}]`;
    }

    function savedTime(value) {
        let stamp = typeof value === 'string' ? value.trim().replace(/^\[+|\]+$/g, '').trim() : '';
        const legacy = /^(\d{1,2})\/(\d{1,2})\/(\d{4}),?\s+(\d{1,2}):([0-5]\d):([0-5]\d)\s+(AM|PM)$/i.exec(stamp);
        if (legacy) {
            const [, month, day, year, hour, minute, second, period] = legacy;
            if (Number(hour) < 1 || Number(hour) > 12) return null;
            const hours = Number(hour) % 12 + (period.toUpperCase() === 'PM' ? 12 : 0);
            stamp = `${year}-${padTime(month)}-${padTime(day)}T${padTime(hours)}:${minute}:${second}`;
        }
        const iso = /^(\d{4}-\d{2}-(\d{2}))[ T](?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})?$/.exec(stamp);
        if (!iso || new Date(`${iso[1]}T00:00:00Z`).getUTCDate() !== Number(iso[2])) return null;
        const fallback = Date.parse(stamp.replace(' ', 'T'));
        return Number.isFinite(fallback) ? fallback / 1000 : null;
    }

    function eventTime(entry) {
        if (Number.isFinite(entry.timestamp) && Number.isFinite(new Date(entry.timestamp * 1000).getTime())) return entry.timestamp;
        return savedTime(entry.time_str);
    }

    const displayEventTime = entry => savedTime(entry.time_str) ?? eventTime(entry);

    function processStartTime(identity) {
        const ticks = BigInt(identity.split(':')[1]);
        return Number((ticks - 116444736000000000n) / 10000n) / 1000;
    }

    function compareDate(a, b, ascending) {
        const first = eventTime(a);
        const second = eventTime(b);
        if (first === null || second === null) {
            if (first !== second) return first === null ? 1 : -1;
        }
        const difference = (first ?? 0) - (second ?? 0) || (a.threatOrder ?? 0) - (b.threatOrder ?? 0);
        return ascending ? difference : -difference;
    }

    function compareThreatRows(a, b, key, ascending, compareText) {
        if (key === 'time_str') return compareDate(a, b, ascending);
        const comparison = key === 'count' ? a.count - b.count : compareText(String(a[key] ?? ''), String(b[key] ?? ''), key);
        return (ascending ? comparison : -comparison) || compareDate(a, b, false);
    }

    const registryEvents = context => Array.isArray(context?.registry) ? context.registry.slice(0, 6) : [];
    const registryObservationKey = event => event.event_id ?
        JSON.stringify(['registry-event', event.event_id]) :
        JSON.stringify(['registry-observation', event.owner, event.target, event.detail, eventTime(event)]);

    function coveredRegistryObservations(entries, contexts) {
        const covered = new Set();
        const lastDriverTime = new Map();
        entries.forEach((entry, index) => {
            const context = contexts[index];
            const actor = context?.actor;
            if (!actor || entry.action !== 'Driver Block') return;
            const time = eventTime(entry);
            const earlier = lastDriverTime.get(actor);
            if (time !== null) lastDriverTime.set(actor, time);
            if (context.registry_event_id) {
                covered.add(registryObservationKey({event_id: context.registry_event_id}));
                return;
            }
            const request = context.driver?.request;
            if ((request < 1 || request > 8 || !request) && !registry.test(entry.detail || '')) return;
            if (time === null || typeof entry.target !== 'string' || typeof entry.detail !== 'string') return;

            const next = contexts.find((candidate, following) => following > index &&
                candidate?.actor === actor && entries[following].action === 'Driver Block');
            const observation = registryEvents(next).filter(event => event?.owner === actor).at(-1);
            if (!observation || observation.event_id) return;
            const observed = eventTime(observation);
            if (observed === null || observed > time || (earlier !== undefined && observed <= earlier)) return;
            if (observation.target === [...entry.target].slice(0, 260).join('') &&
                observation.detail === [...entry.detail].slice(0, 120).join('')) {
                covered.add(registryObservationKey(observation));
            }
        });
        return covered;
    }

    function buildGraph(entry, context = threatContext(entry), coveredRegistry = null) {
        const processes = Array.isArray(context?.processes) ? context.processes.slice(0, 20) : [];
        const byId = new Map(processes.filter(process => typeof process?.id === 'string' && /^\d+:\d{1,20}$/.test(process.id))
            .map(process => [process.id, process]));
        const actor = byId.get(context?.actor);
        if (!actor) byId.clear();
        const nodes = [];
        const edges = [];
        const add = (id, lane, kind, label, fields, observationKey) => nodes.push({id, lane, kind, label, fields, observationKey});
        const connect = (from, to) => edges.push({from, to});
        const time = displayEventTime(entry);
        const driver = context?.driver;
        const operation = entry.action === 'Driver Block' ? driverOperation(entry.detail) : null;
        const operationFields = operation ? {threat_operation_col: operation} : {Detail: entry.detail};
        const attemptedLaunch = entry.action === 'Driver Block' &&
            (Boolean(driver?.operations & 0x08) || execute.test(entry.detail || ''));
        const registryOperation = entry.action === 'Driver Block' &&
            ((driver?.request >= 1 && driver.request <= 8) || registry.test(entry.detail || '') ||
                /^\\Registry\\/i.test(entry.target || ''));
        const networkIncident = entry.action === 'Network Block';
        const processIncident = ['Process Block', 'Process DLL Block', 'Network Block'].includes(entry.action);
        const actorId = actor?.id || 'actor';
        const actorImage = context?.actor_image || actor?.name || entry.source;
        add(actorId, 1, actor ? 'threat_started' : 'threat_source', basename(actorImage), {
            Src: actorImage, col_pid: actor?.pid ?? entry.pid, threat_start_time: actor ? processStartTime(actorId) : null,
        });

        const parents = new Set();
        for (let parent = byId.get(actor?.parent); parent && !parents.has(parent.id) && parent.id !== actorId;
            parent = byId.get(parent.parent)) parents.add(parent.id);
        for (const [id, process] of byId) {
            if (id === actorId) continue;
            add(id, parents.has(id) ? 0 : 2, parents.has(id) ? 'threat_parent' : 'threat_child', basename(process.name), {
                Src: process.name, col_pid: process.pid,
                threat_start_time: processStartTime(id),
            });
        }
        for (const [id, process] of byId) {
            if (id !== process.parent && byId.has(process.parent)) connect(process.parent, id);
        }

        const network = Array.isArray(context?.network) ? context.network.slice(0, 12) : [];
        network.forEach((event, index) => {
            if (!event || !byId.has(event.owner) || typeof event.target !== 'string') return;
            if (networkIncident && event.owner === actorId && entry.target && event.target.startsWith(`${entry.target}:`)) return;
            const id = `connection-${index}`;
            add(id, 2, 'threat_network', event.target, {Tgt: event.target, col_date: eventTime(event)});
            connect(event.owner, id);
        });
        registryEvents(context).forEach((event, index) => {
            if (!event || !byId.has(event.owner) || typeof event.target !== 'string') return;
            const observationKey = registryObservationKey(event);
            if (coveredRegistry?.has(observationKey)) return;
            const id = `registry-${index}`;
            const priorOperation = driverOperation(event.detail);
            add(id, 2, 'threat_prior_registry', event.target, {col_type: 'threat_prior_registry', Tgt: event.target, col_date: eventTime(event),
                ...(priorOperation ? {threat_operation_col: priorOperation} : {Detail: event.detail})}, observationKey);
            connect(event.owner, id);
        });

        const kind = attemptedLaunch ? 'threat_launch_attempt' : registryOperation ? 'threat_registry' :
            networkIncident ? 'threat_network' : 'threat_operation';
        const target = entry.target || (processIncident && actor ? entry.source : null);
        if (target || attemptedLaunch || registryOperation || networkIncident || operation) {
            const label = attemptedLaunch || (!registryOperation && !networkIncident) ? basename(target) : target;
            add('event', 2, kind, label, {col_type: kind, Tgt: target, col_date: time, ...operationFields});
            connect(actorId, 'event');
        }
        const scope = entry.block_scope || (attemptedLaunch || processIncident ? 'process' : entry.action === 'Driver Block' &&
            (registryOperation || (entry.detail && entry.detail !== 'Driver protection event')) ? 'operation' : null);
        const outcome = entry.success === false ? 'threat_failed' : attemptedLaunch ? 'threat_launch_blocked' :
            scope === 'process' ? 'threat_block_process' : scope === 'operation' ? 'threat_block_action' : 'threat_block_unknown';
        add('block', 3, outcome, '', {
            col_func: entry.action, col_date: time, Code: entry.code, col_pid: entry.pid,
            Src: entry.source, Tgt: entry.target, Hash: entry.hash, ...operationFields,
        });
        connect(nodes.some(node => node.id === 'event') ? 'event' : actorId, 'block');
        return {nodes, edges, truncated: Boolean(context?.truncated), hasContext: Boolean(actor),
            receipt: Boolean(actor && context?.observation === 'driver_receipt')};
    }

    function buildCaseGraph(entries) {
        if (entries.length === 1) return buildGraph(entries[0]);
        const nodes = new Map();
        const edges = new Map();
        const contexts = entries.map(threatContext);
        const covered = coveredRegistryObservations(entries, contexts);
        const graphs = entries.map((entry, index) => buildGraph(entry, contexts[index], covered));
        let truncated = graphs.some(graph => graph.truncated);
        let contextCount = 0;
        graphs.forEach((graph, index) => {
            const identifiers = new Map();
            graph.nodes.forEach(node => {
                const incident = node.id === 'event' || node.id === 'block';
                const observation = /^(connection|registry)-/.test(node.id);
                const owner = observation && graph.edges.find(edge => edge.to === node.id)?.from;
                const id = incident ? `${index}-${node.id}` : observation ?
                    node.observationKey || JSON.stringify([node.kind, owner, node.fields.Tgt, node.fields.col_date]) : node.id;
                if (!nodes.has(id)) {
                    if (!incident && contextCount >= 24) { truncated = true; return; }
                    if (!incident) contextCount++;
                    nodes.set(id, {...node, id});
                }
                identifiers.set(node.id, id);
            });
            for (const edge of graph.edges) {
                const from = identifiers.get(edge.from), to = identifiers.get(edge.to);
                if (from && to) edges.set(JSON.stringify([from, to]), {from, to});
            }
        });
        return {nodes: [...nodes.values()], edges: [...edges.values()], truncated,
            hasContext: graphs.some(graph => graph.hasContext), receipt: graphs.some(graph => graph.receipt)};
    }

    function createThreatFlow({getMsg, renderDataGrid, getCheckedValues, requireCheckedItems, cols: logColumns}) {
        const page = document.getElementById('threat_flow_window');
        if (!page) return null;
        const $ = selector => page.querySelector(selector);
        const viewport = $('#threat_viewport');
        const status = $('#threat_status');
        const details = $('#threat_details');
        const detailsTitle = $('#threat_detail_title');
        const detailRows = $('#threat_detail_rows');
        const indexLabel = $('#threat_index');
        const previous = $('#threat_previous');
        const next = $('#threat_next');
        const logColumn = key => logColumns.find(column => column.key === key);
        const cols = [
            {...logColumn('time_str'), flex: 1.75},
            {...logColumn('action'), flex: 1.4},
            {key: 'count', label: 'threat_count', flex: 1.05},
            logColumn('source'),
        ];
        let logs = new Map();
        let cases = [];
        let index = 0;
        let pendingRefresh;
        let refreshTimer;
        let listFrame;
        let isGraph = false;
        let exporting = false;
        let svg;
        let box;
        let full;
        let drag;
        let lastStatus;
        let selectedNode;
        const active = () => page.classList.contains('active');
        const showingList = () => active() && !isGraph;
        let collator;
        let sortLanguage;
        function compareText(a, b, key) {
            const language = document.documentElement.lang;
            if (!collator || sortLanguage !== language) {
                sortLanguage = language;
                collator = new Intl.Collator(language || undefined, {numeric: true, sensitivity: 'base'});
            }
            const translate = cols.some(column => column.key === key && column.isI18n);
            return collator.compare(translate ? getMsg(a) : a, translate ? getMsg(b) : b);
        }

        const message = (key = '') => {
            lastStatus = key;
            status.hidden = !key;
            status.textContent = key ? getMsg(key) : '';
        };
        const palette = () => {
            const css = getComputedStyle(document.documentElement);
            const color = (key, fallback) => {
                const value = css.getPropertyValue(key).trim();
                return value.startsWith('rgb') || value.startsWith('#') ? value : value ? `rgb(${value})` : fallback;
            };
            return {background: color('--bg-panel', '#fff'), text: color('--text-primary', '#1d1d1f'),
                muted: color('--text-secondary', '#69696e'), accent: color('--accent-color', '#007aff'),
                border: color('--border-color', '#d2d2d7'), blocked: '#d7333e'};
        };
        const element = (name, attrs = {}, value) => {
            const node = document.createElementNS(SVG, name);
            for (const [key, val] of Object.entries(attrs)) node.setAttribute(key, val);
            if (value !== undefined) node.textContent = value;
            return node;
        };
        const shorten = (value, max = 25) => {
            const text = Array.from(String(value || ''));
            return text.length > max ? `${text.slice(0, max - 1).join('')}…` : text.join('');
        };
        const formatField = (key, value) => ['col_date', 'threat_start_time'].includes(key)
            ? formatThreatTime(value) :
            key === 'threat_operation_col' ? describeOperation(value, getMsg, true) :
            ['col_func', 'col_type'].includes(key) ? getMsg(String(value)) : String(value);
        const nodeTitle = (node, translate = getMsg) => {
            const operation = node.fields.threat_operation_col;
            return node.lane === 2 && operation ? describeOperation(operation, translate) : translate(node.kind);
        };

        function showDetails(node, focus = true) {
            selectedNode = node;
            detailsTitle.textContent = nodeTitle(node);
            detailRows.replaceChildren();
            for (const [key, value] of Object.entries(node.fields)) {
                if (value === null || value === undefined || value === '') continue;
                const term = document.createElement('dt');
                term.textContent = getMsg(key);
                const definition = document.createElement('dd');
                definition.textContent = formatField(key, value);
                detailRows.append(term, definition);
            }
            details.hidden = false;
            if (focus) $('#threat_close_detail').focus();
        }

        function draw({entries, pageNumber, pageCount}, interactive, colors, translate = getMsg) {
            const entry = entries.at(-1);
            const graph = buildCaseGraph(entries);
            const groups = Array.from({length: 4}, (_, lane) => graph.nodes.filter(node => node.lane === lane));
            const width = 1048;
            const height = 128 + Math.max(...groups.map(group => group.length)) * 83;
            const nodeWidth = 218;
            const columnStep = 260;
            const occupied = groups.filter(group => group.length).length;
            const graphWidth = nodeWidth + (occupied - 1) * columnStep;
            const positions = new Map();
            let columnX = (width - graphWidth) / 2;
            for (const [lane, group] of groups.entries()) {
                if (!group.length) continue;
                const offsetY = lane === 1 || lane === 3 ? (height - 128 - group.length * 83) / 2 : 0;
                group.forEach((node, row) => positions.set(node.id, {x: columnX, y: 80 + row * 83 + offsetY}));
                columnX += columnStep;
            }
            const processX = positions.get(groups[1][0].id).x;
            const root = element('svg', {viewBox: `0 0 ${width} ${height}`, width, height,
                'font-family': 'Segoe UI, system-ui, sans-serif', 'aria-label': translate('threat_title')});
            root.append(element('rect', {width, height, fill: colors.background}));
            if (!interactive) root.append(element('text', {x: 22, y: 31, 'font-size': 20, 'font-weight': 650, fill: colors.text}, translate('threat_title')));
            const caption = pageCount > 1 ? ` · ${translate('threat_page')} ${pageNumber}/${pageCount}` : '';
            root.append(element('text', {x: processX, y: 55, 'font-size': 14, fill: colors.muted},
                `${formatThreatTime(displayEventTime(entry))}  ·  ${translate(entries.length > 1 ? 'BLOCK' : entry.action || 'BLOCK')}${caption}`));
            for (const edge of graph.edges) {
                const a = positions.get(edge.from);
                const b = positions.get(edge.to);
                if (!a || !b) continue;
                const forward = a.x < b.x;
                const same = a.x === b.x;
                const x1 = same || forward ? a.x + nodeWidth : a.x;
                const x2 = same || !forward ? b.x + nodeWidth : b.x;
                const y1 = a.y + 30;
                const y2 = b.y + 30;
                const mid = same ? x1 + 24 : (x1 + x2) / 2;
                root.append(element('path', {d: `M ${x1} ${y1} C ${mid} ${y1}, ${mid} ${y2}, ${x2} ${y2}`,
                    fill: 'none', stroke: colors.accent, 'stroke-width': 2, opacity: 0.8}));
                const dir = forward ? -1 : 1;
                root.append(element('path', {d: `M ${x2 + dir * 7} ${y2 - 4} L ${x2} ${y2} L ${x2 + dir * 7} ${y2 + 4}`,
                    fill: 'none', stroke: colors.accent, 'stroke-width': 2}));
            }
            for (const node of graph.nodes) {
                const {x, y} = positions.get(node.id);
                const color = node.lane === 3 ? colors.blocked : colors.accent;
                const group = element('g', {transform: `translate(${x} ${y})`, class: 'threat-node'});
                const title = nodeTitle(node, translate);
                const kind = translate(node.kind);
                group.append(element('title', {}, `${title}${kind !== title ? ' · ' + kind : ''}${node.label ? ' · ' + node.label : ''}`));
                group.append(element('rect', {width: nodeWidth, height: 60, rx: 10, fill: colors.background, stroke: colors.border}));
                group.append(element('circle', {cx: 22, cy: 30, r: 6, fill: colors.background, stroke: color, 'stroke-width': 2}));
                const titleWidth = [...title].reduce((width, character) => width + (/[^\u0000-\u024f]/.test(character) ? 12 : 7), 0);
                group.append(element('text', {x: 39, y: node.label ? 24 : 35, 'font-size': 13, 'font-weight': 650, fill: color,
                    ...(titleWidth > 168 ? {textLength: 168, lengthAdjust: 'spacingAndGlyphs'} : {})}, title));
                if (node.label) group.append(element('text', {x: 39, y: 44, 'font-size': 12, fill: colors.text}, shorten(node.label)));
                if (interactive) {
                    group.setAttribute('tabindex', '0');
                    group.setAttribute('role', 'button');
                    group.setAttribute('aria-label', `${title} ${node.label || ''}`);
                    group.addEventListener('click', () => showDetails(node));
                    group.addEventListener('keydown', event => {
                        if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); showDetails(node); }
                    });
                }
                root.append(group);
            }
            const coverage = graph.truncated ? 'threat_partial' : graph.receipt ? 'threat_at_receipt' :
                graph.hasContext ? 'threat_recorded' : 'threat_legacy';
            root.append(element('text', {x: processX, y: height - 16, 'font-size': 13, fill: colors.muted}, translate(coverage)));
            return root;
        }

        function moveBox() {
            svg?.setAttribute('viewBox', `${box.x} ${box.y} ${box.w} ${box.h}`);
            $('#threat_zoom_level').textContent = full ? `${Math.round(full.w / box.w * 100)}%` : '';
        }
        function zoom(factor, x = 0.5, y = 0.5) {
            if (!svg) return;
            const w = Math.max(full.w / 4, Math.min(full.w * 3, box.w * factor));
            const h = full.h * (w / full.w);
            box = {x: box.x + (box.w - w) * x, y: box.y + (box.h - h) * y, w, h};
            moveBox();
        }
        function drawCase(reset = true) {
            if (!cases[index]) return;
            svg = draw(cases[index], true, palette());
            full = {x: 0, y: 0, w: Number(svg.getAttribute('width')), h: Number(svg.getAttribute('height'))};
            if (reset || !box) box = {...full};
            viewport.replaceChildren(svg);
            moveBox();
            if (reset) details.hidden = true;
            indexLabel.textContent = `${index + 1} / ${cases.length}`;
            previous.disabled = index === 0;
            next.disabled = index === cases.length - 1;
        }
        function listRows() {
            return groupThreatEntries(logs.values()).map(({id, image, entries}, threatOrder) => {
                const entry = entries.at(-1);
                const source = image || entry.source;
                return {...entry, id, entries, threatOrder, timestamp: eventTime(entry),
                    time_str: formatThreatTime(displayEventTime(entry)), source: source || '—',
                    path: imagePath(source), count: entries.length};
            });
        }

        function renderList(emptyMessage = 'threat_empty') {
            const rows = listRows();
            renderDataGrid('#threat_flow_window', rows, cols, 'id', false, false,
                (a, b, key, ascending) => compareThreatRows(a, b, key, ascending, compareText), emptyMessage);
            message();
        }

        function refreshListOnFrame() {
            if (listFrame) return;
            listFrame = requestAnimationFrame(() => {
                listFrame = null;
                if (showingList()) renderList();
            });
        }

        async function refreshList() {
            const api = window.pywebview?.api;
            if (!showingList() || document.hidden || pendingRefresh || !api) return;
            const incoming = new Map();
            pendingRefresh = incoming;
            try {
                const entries = await api.get_logs();
                if (pendingRefresh !== incoming || !showingList()) return;
                const snapshot = new Map(entries.filter(isBlock).map(entry => [String(entry.id), entry]));
                for (const [id, entry] of incoming) snapshot.set(id, entry);
                const latest = new Map([...snapshot].slice(-10000));
                const currentOrder = logs.keys();
                const changed = latest.size !== logs.size || [...latest].some(([id, entry]) => {
                    const current = logs.get(id);
                    return id !== currentOrder.next().value ||
                        ['timestamp', 'time_str', 'action', 'source', 'pid', 'threat_context', 'detail',
                            'target', 'block_scope', 'success', 'hash', 'code'].some(key => current[key] !== entry[key]);
                });
                logs = latest;
                if (changed || !logs.size) renderList();
            } catch {
                if (pendingRefresh === incoming && showingList() && !logs.size) {
                    renderList('');
                    message('threat_load_error');
                }
            } finally {
                if (pendingRefresh === incoming) pendingRefresh = null;
            }
        }

        function leave() {
            clearInterval(refreshTimer);
            refreshTimer = null;
            pendingRefresh = null;
        }

        function open() {
            leave();
            isGraph = false;
            for (const item of page.querySelectorAll('[data-threat-graph]')) item.hidden = true;
            for (const item of page.querySelectorAll('[data-threat-list]')) item.hidden = false;
            renderList(window.pywebview?.api?.get_logs ? 'msg_init' : 'threat_empty');
            refreshList();
            refreshTimer = setInterval(refreshList, 5000);
        }
        function startGraph() {
            const checked = new Set(getCheckedValues('#threat_flow_window'));
            const {sortKey = 'time_str', sortAsc = false} = $('#threat_list').gridState || {};
            const selected = listRows().filter(entry => checked.has(String(entry.id)))
                .sort((a, b) => compareThreatRows(a, b, sortKey, sortAsc, compareText));
            if (!requireCheckedItems('threat_list_select', selected.length)) return false;
            const pageSize = 12;
            cases = selected.flatMap(({entries}) => {
                const pageCount = Math.ceil(entries.length / pageSize);
                return Array.from({length: pageCount}, (_, page) => ({
                    entries: entries.slice(page * pageSize, (page + 1) * pageSize), pageCount, pageNumber: page + 1
                }));
            });
            isGraph = true;
            leave();
            index = 0;
            for (const item of page.querySelectorAll('[data-threat-graph]')) item.hidden = false;
            for (const item of page.querySelectorAll('[data-threat-list]')) item.hidden = true;
            message();
            drawCase();
            return true;
        }
        async function pngFor(entry, colors, translate) {
            const image = new Image();
            const data = new Blob([new XMLSerializer().serializeToString(draw(entry, false, colors, translate))], {type: 'image/svg+xml;charset=utf-8'});
            const url = URL.createObjectURL(data);
            try {
                await new Promise((resolve, reject) => { image.onload = resolve; image.onerror = reject; image.src = url; });
                const canvas = document.createElement('canvas');
                canvas.width = image.naturalWidth;
                canvas.height = image.naturalHeight;
                canvas.getContext('2d').drawImage(image, 0, 0);
                return await new Promise((resolve, reject) => canvas.toBlob(blob => blob ? resolve(blob) : reject(), 'image/png'));
            } finally { URL.revokeObjectURL(url); }
        }
        async function showExportResult(key, style = 'warning') {
            const api = window.pywebview?.api;
            const text = getMsg(key);
            if (api?.show_alert) {
                try {
                    await api.show_alert(getMsg('title_prompt'), text, style);
                    return;
                } catch {}
            }
            window.alert(text);
        }
        async function writeExportFile(directory, name, data) {
            const file = await directory.getFileHandle(name, {create: true});
            const stream = await file.createWritable();
            try {
                await stream.write(data);
                await stream.close();
            } catch (error) {
                await stream.abort().catch(() => {});
                throw error;
            }
        }
        async function exportCases() {
            if (exporting || !cases.length) return;
            exporting = true;
            const api = window.pywebview?.api;
            const selected = [...cases];
            const colors = palette();
            const messages = new Map();
            const translate = key => messages.get(key) ?? key;
            for (const key of Object.keys(window.AppI18n.dict.english_switch)) messages.set(key, getMsg(key));
            let folder, directory, directoryName;
            try {
                if (!api?.export_threat_graphs && window.showDirectoryPicker) {
                    folder = await window.showDirectoryPicker({mode: 'readwrite'});
                    directoryName = `PYAS-Threat-Flow-${Date.now()}-${crypto.randomUUID()}`;
                    directory = await folder.getDirectoryHandle(directoryName, {create: true});
                }
                if (!api?.export_threat_graphs && !directory) {
                    await showExportResult('threat_export_unavailable');
                    return;
                }
                const images = [];
                let bytes = 0;
                for (const [number, entry] of selected.entries()) {
                    const png = await pngFor(entry, colors, translate);
                    if (directory) {
                        const name = `Threat-${String(number + 1).padStart(4, '0')}`;
                        await writeExportFile(directory, `${name}.png`, png);
                        await writeExportFile(directory, `${name}.json`, JSON.stringify(entry.entries, null, 4));
                    } else {
                        bytes += Math.ceil(png.size / 3) * 4;
                        if (bytes > 48 * 1024 * 1024) {
                            await showExportResult('threat_export_limit');
                            return;
                        }
                        images.push(await new Promise((resolve, reject) => {
                            const reader = new FileReader();
                            reader.onload = () => resolve(reader.result.split(',')[1]);
                            reader.onerror = reject;
                            reader.readAsDataURL(png);
                        }));
                    }
                }
                const result = directory ? 'saved' : await api.export_threat_graphs(
                    images, selected.map(item => item.entries.map(entry => entry.id))
                );
                if (result === 'saved') await showExportResult('threat_export_saved', 'info');
                else if (result !== 'cancelled') {
                    await showExportResult(result === 'limit' ? 'threat_export_limit' : 'threat_export_error');
                }
            } catch (error) {
                if (directory) await folder.removeEntry(directoryName, {recursive: true}).catch(() => {});
                if (error?.name !== 'AbortError') await showExportResult('threat_export_error');
            }
            finally { exporting = false; }
        }

        $('#threat_back').addEventListener('click', () => {
            open();
            $('.search-box input')?.focus();
        });
        previous.addEventListener('click', () => { if (index > 0) { index--; drawCase(); } });
        next.addEventListener('click', () => { if (index + 1 < cases.length) { index++; drawCase(); } });
        $('#threat_zoom_in').addEventListener('click', () => zoom(0.8));
        $('#threat_zoom_out').addEventListener('click', () => zoom(1.25));
        $('#threat_zoom_reset').addEventListener('click', () => { if (full) { box = {...full}; moveBox(); } });
        $('#threat_close_detail').addEventListener('click', () => { details.hidden = true; viewport.focus(); });
        viewport.addEventListener('wheel', event => {
            if (!svg) return;
            event.preventDefault();
            const rect = viewport.getBoundingClientRect();
            zoom(event.deltaY > 0 ? 1.14 : 0.88, (event.clientX - rect.left) / rect.width, (event.clientY - rect.top) / rect.height);
        }, {passive: false});
        viewport.addEventListener('pointerdown', event => {
            if (!svg || event.button !== 0 || event.target.closest('.threat-node')) return;
            drag = {id: event.pointerId, x: event.clientX, y: event.clientY};
            viewport.setPointerCapture(event.pointerId);
            viewport.classList.add('dragging');
        });
        viewport.addEventListener('pointermove', event => {
            if (drag?.id !== event.pointerId) return;
            const scale = Math.max(box.w / viewport.clientWidth, box.h / viewport.clientHeight);
            box.x -= (event.clientX - drag.x) * scale;
            box.y -= (event.clientY - drag.y) * scale;
            drag.x = event.clientX;
            drag.y = event.clientY;
            moveBox();
        });
        viewport.addEventListener('lostpointercapture', () => { drag = null; viewport.classList.remove('dragging'); });
        document.addEventListener('visibilitychange', () => { if (!document.hidden) refreshList(); });
        viewport.addEventListener('keydown', event => {
            if (event.target !== viewport || !box) return;
            const step = box.w / 18;
            if (event.key === 'ArrowLeft') box.x -= step;
            else if (event.key === 'ArrowRight') box.x += step;
            else if (event.key === 'ArrowUp') box.y -= step;
            else if (event.key === 'ArrowDown') box.y += step;
            else return;
            event.preventDefault();
            moveBox();
        });

        function localizeControls() {
            const controls = [[viewport, 'threat_title'], [previous, 'threat_previous'],
                [next, 'threat_next'], [$('#threat_zoom_out'), 'threat_zoom_out'], [$('#threat_zoom_in'), 'threat_zoom_in'],
                [$('#threat_zoom_reset'), 'threat_zoom_reset'], [$('#threat_close_detail'), 'threat_close_detail']];
            for (const [control, key] of controls) {
                control?.setAttribute('aria-label', getMsg(key));
                if (control?.tagName === 'BUTTON') control.title = getMsg(key);
            }
        }

        return {
            open, leave, startGraph, exportCases,
            onLog(entry) {
                if (!showingList() || !isBlock(entry)) return;
                logs.set(String(entry.id), entry);
                pendingRefresh?.set(String(entry.id), entry);
                if (logs.size > 10000) logs.delete(logs.keys().next().value);
                refreshListOnFrame();
            },
            translate() {
                localizeControls();
                if (showingList() && logs.size) renderList();
                if (lastStatus) message(lastStatus);
                if (isGraph && active()) {
                    drawCase(false);
                    if (!details.hidden && selectedNode) showDetails(selectedNode, false);
                }
            },
            theme() { if (isGraph && active()) drawCase(false); },
        };
    }

    if (typeof module !== 'undefined' && module.exports) module.exports = {
        buildGraph, buildCaseGraph, groupThreatEntries, driverOperation, describeOperation, isBlock,
        compareThreatRows, eventTime, formatThreatTime, compareDate,
    };
    else {
        window.pyasLogDates = {eventTime, formatTime: formatThreatTime, compareDate};
        window.createThreatFlow = createThreatFlow;
    }
})();
