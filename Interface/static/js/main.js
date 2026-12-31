['dragenter', 'dragover', 'dragleave', 'drop'].forEach(eventName => {
    document.addEventListener(eventName, e => {
        e.preventDefault();
    });
});

document.addEventListener('DOMContentLoaded', () => {
    const { dict, langMap, logActionAliases } = window.AppI18n;

    const appState = {
        lang: "english_switch",
        theme: "system_switch",
        scanning: false,
        firstLaunch: false,
        virusMap: new Map(),
        virusResults: [],
        deletion: null,
        junkList: []
    };

    const reverseI18nMap = Object.entries(dict["traditional_switch"]).reduce((acc, [key, val]) => {
        acc[val] = key;
        return acc;
    }, {});

    const initI18nKeys = () => {
        document.querySelectorAll("[data-i18n]").forEach(el => {
            let key = el.getAttribute('data-i18n');
            if (!key) {
                const text = el.textContent.trim();
                key = reverseI18nMap[text] || text;
                el.setAttribute('data-i18n', key);
            }
            el.dataset.originText = el.textContent.trim();
        });
        document.querySelectorAll("[data-i18n-placeholder]").forEach(el => {
            let key = el.getAttribute('data-i18n-placeholder');
            if (reverseI18nMap[key]) {
                el.setAttribute('data-i18n-placeholder', reverseI18nMap[key]);
            }
            el.dataset.originPlaceholder = el.getAttribute('placeholder');
        });
        document.querySelectorAll("option[data-i18n]").forEach(el => {
            let key = el.getAttribute('data-i18n');
            if (!key) {
                const text = el.textContent.trim();
                key = reverseI18nMap[text] || text;
                el.setAttribute('data-i18n', key);
            }
        });
    };

    let openCustomSelect = null;

    const closeCustomSelect = () => {
        if (!openCustomSelect) return;
        const { wrapper, menu } = openCustomSelect;
        wrapper.classList.remove('open');
        menu.classList.remove('open');
        menu.removeAttribute('style');
        if (wrapper.isConnected) wrapper.appendChild(menu);
        else menu.remove();
        openCustomSelect = null;
    };

    const positionCustomSelect = () => {
        if (!openCustomSelect) return;
        const { wrapper, trigger, menu } = openCustomSelect;
        const rect = trigger.getBoundingClientRect();
        const viewport = window.visualViewport;
        const leftEdge = (viewport?.offsetLeft || 0) + 8;
        const topEdge = (viewport?.offsetTop || 0) + 8;
        const rightEdge = leftEdge + (viewport?.width || document.documentElement.clientWidth) - 16;
        const bottomEdge = topEdge + (viewport?.height || document.documentElement.clientHeight) - 16;
        if (!wrapper.isConnected || !trigger.getClientRects().length ||
            getComputedStyle(trigger).visibility === 'hidden' ||
            rect.bottom <= topEdge || rect.top >= bottomEdge ||
            rect.right <= leftEdge || rect.left >= rightEdge) {
            closeCustomSelect();
            return;
        }
        const above = Math.max(0, rect.top - topEdge - 8);
        const below = Math.max(0, bottomEdge - rect.bottom - 8);
        const opensUp = above > below;
        const available = opensUp ? above : below;
        if (available < 32) {
            closeCustomSelect();
            return;
        }
        menu.style.maxHeight = `${Math.min(260, available)}px`;
        menu.style.maxWidth = `${rightEdge - leftEdge}px`;
        menu.style.minWidth = `${Math.min(rect.width, rightEdge - leftEdge)}px`;
        menu.style.setProperty('--select-enter-offset', opensUp ? '4px' : '-4px');
        menu.style.left = `${Math.max(leftEdge, Math.min(rect.left, rightEdge - menu.offsetWidth))}px`;
        menu.style.top = `${opensUp ? rect.top - 8 - menu.offsetHeight : rect.bottom + 8}px`;
    };

    document.addEventListener('click', closeCustomSelect);
    document.addEventListener('keydown', (event) => {
        if (event.key === 'Escape') closeCustomSelect();
    });
    document.addEventListener('scroll', (event) => {
        if (openCustomSelect && !openCustomSelect.menu.contains(event.target)) closeCustomSelect();
    }, true);
    window.addEventListener('resize', positionCustomSelect);
    window.visualViewport?.addEventListener('resize', positionCustomSelect);
    window.visualViewport?.addEventListener('scroll', positionCustomSelect);

    const getMsg = (key) => {
        const messages = dict[appState.lang] || dict["english_switch"];
        const labelKey = logActionAliases.get(key) || key;
        if (Object.prototype.hasOwnProperty.call(messages, labelKey)) return messages[labelKey];
        if (String(labelKey).startsWith('threat_') || String(labelKey).startsWith('shredder_')) {
            return dict.english_switch[labelKey] ?? key;
        }
        return key;
    };

    const protectionSwitches = ["process_switch", "suspend_switch", "load_switch", "document_switch", "system_switch", "network_switch", "driver_switch"];
    const switchMap = [
        ...protectionSwitches,
        "sensitive_switch",
        "extension_switch",
        "cloud_switch",
        "suffix_switch",
        "autostart_switch",
        "context_switch"
    ];
    const switchByKey = new Map();
    const keyedInputs = Array.from(document.querySelectorAll('.toggle-switch input'))
        .some(toggle => toggle.dataset?.configKey);
    const confirmedSwitches = new Map();
    const protectionStatus = document.getElementById('home_protection_status');
    const protectionIcon = document.getElementById('home_protection_icon');

    const gameSwitches = new Set(['suspend_switch', 'system_switch']);
    let gameActive = false;
    const setConfigSwitch = (toggle, key, enabled) => {
        toggle.checked = enabled === true && !(gameActive && gameSwitches.has(key));
        confirmedSwitches.set(key, enabled);
        if (!protectionStatus || !protectionSwitches.includes(key)) return;
        let status = 'status_protection_partial';
        if (protectionSwitches.every(key => confirmedSwitches.get(key) === false)) {
            status = 'status_protection_off';
        } else if (confirmedSwitches.get('process_switch') === false) {
            status = 'status_core_protection_off';
        } else if (gameActive) {
            status = 'status_game_mode';
        } else if (protectionSwitches.every(key => confirmedSwitches.get(key) === true)) {
            status = 'status_protected';
        }

        if (protectionStatus.getAttribute('data-i18n') === status) return;
        const showCross = status === 'status_protection_off' || status === 'status_core_protection_off';
        protectionIcon.classList.toggle('is-off', showCross);
        protectionStatus.setAttribute('data-i18n', status);
        protectionStatus.textContent = getMsg(status);
    };

    window.onGameMode = (active) => {
        gameActive = active === true;
        switchByKey.forEach((toggle, key) => {
            if (!gameSwitches.has(key)) return;
            setConfigSwitch(toggle, key, confirmedSwitches.get(key));
            toggle.disabled = gameActive || appState.firstLaunch;
        });
        const repair = document.getElementById('repair_select');
        if (repair?.parentElement) repair.parentElement.inert = gameActive;
    };

    let startupOverlayClosed = false;
    const closeStartupOverlay = () => {
        if (startupOverlayClosed) return;
        startupOverlayClosed = true;

        const overlay = document.getElementById('loading_overlay');
        if (overlay && !overlay.classList.contains('fade-out')) {
            overlay.classList.add('fade-out');
        }

        setTimeout(() => {
            document.querySelector('.app-container')?.classList.add('fade-in');
        }, 400);
    };

    const showStartupError = (message) => {
        const overlay = document.getElementById('loading_overlay');
        if (!overlay || startupOverlayClosed) return;

        overlay.classList.add('startup-error');
        overlay.innerHTML = `
            <div class="startup-error-box">
                <h1>PYAS failed to open</h1>
                <p>${escapeHtml(message)}</p>
            </div>`;
    };

    setTimeout(() => {
        if (!startupOverlayClosed) {
            showStartupError("PYAS WebView2 initialization is taking too long. The application will retry automatically.");
        }
    }, 20000);

    const formatMsg = (key, ...args) => {
        let msg = getMsg(key);
        args.forEach((arg, i) => msg = msg.split(`{${i}}`).join(arg));
        return msg;
    };

    const escapeHtml = (unsafe) => {
        if (typeof unsafe !== 'string') return unsafe;
        return unsafe.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#039;");
    };

    const themes = {
        "white_switch": { "--bg-window": "245, 245, 247", "--bg-nav": "255, 255, 255", "--bg-panel": "255, 255, 255", "--bg-hover": "rgba(0,0,0,0.05)", "--text-primary": "29, 29, 31", "--text-secondary": "134, 134, 139", "--text-on-accent": "255, 255, 255", "--border-color":"210, 210, 215", "--accent-color":"0, 122, 255", "--accent-alpha":"rgba(0, 122, 255, 0.1)", "--accent-shadow":"rgba(0, 122, 255, 0.2)", "--accent-hover":"rgba(0, 122, 255, 0.3)" },
        "black_switch": { "--bg-window": "0, 0, 0", "--bg-nav": "28, 28, 30", "--bg-panel": "28, 28, 30", "--bg-hover": "rgba(255,255,255,0.1)", "--text-primary": "216, 216, 220", "--text-secondary": "134, 134, 139", "--text-on-accent": "216, 216, 220", "--border-color":"44, 44, 46", "--accent-color":"10, 132, 255", "--accent-alpha":"rgba(10, 132, 255, 0.1)", "--accent-shadow":"rgba(10, 132, 255, 0.2)", "--accent-hover":"rgba(10, 132, 255, 0.3)" },
        "red_switch": { "--bg-window": "253, 246, 246", "--bg-nav": "255, 240, 240", "--bg-panel": "255, 255, 255", "--bg-hover": "rgba(255,59,48,0.05)", "--text-primary": "29, 29, 31", "--text-secondary": "134, 134, 139", "--text-on-accent": "255, 255, 255", "--border-color":"250, 220, 220", "--accent-color":"255, 59, 48", "--accent-alpha":"rgba(255, 59, 48, 0.1)", "--accent-shadow":"rgba(255, 59, 48, 0.2)", "--accent-hover":"rgba(255, 59, 48, 0.3)" },
        "yellow_switch": { "--bg-window": "254, 251, 243", "--bg-nav": "255, 248, 230", "--bg-panel": "255, 255, 255", "--bg-hover": "rgba(255,149,0,0.05)", "--text-primary": "29, 29, 31", "--text-secondary": "134, 134, 139", "--text-on-accent": "255, 255, 255", "--border-color":"250, 240, 215", "--accent-color":"255, 149, 0", "--accent-alpha":"rgba(255, 149, 0, 0.1)", "--accent-shadow":"rgba(255, 149, 0, 0.2)", "--accent-hover":"rgba(255, 149, 0, 0.3)" },
        "green_switch": { "--bg-window": "246, 253, 248", "--bg-nav": "235, 250, 240", "--bg-panel": "255, 255, 255", "--bg-hover": "rgba(52,199,89,0.05)", "--text-primary": "29, 29, 31", "--text-secondary": "134, 134, 139", "--text-on-accent": "255, 255, 255", "--border-color":"220, 240, 225", "--accent-color":"52, 199, 89", "--accent-alpha":"rgba(52, 199, 89, 0.1)", "--accent-shadow":"rgba(52, 199, 89, 0.2)", "--accent-hover":"rgba(52, 199, 89, 0.3)" },
        "blue_switch": { "--bg-window": "246, 249, 253", "--bg-nav": "235, 244, 255", "--bg-panel": "255, 255, 255", "--bg-hover": "rgba(0,122,255,0.05)", "--text-primary": "29, 29, 31", "--text-secondary": "134, 134, 139", "--text-on-accent": "255, 255, 255", "--border-color":"220, 230, 250", "--accent-color":"0, 122, 255", "--accent-alpha":"rgba(0, 122, 255, 0.1)", "--accent-shadow":"rgba(0, 122, 255, 0.2)", "--accent-hover":"rgba(0, 122, 255, 0.3)" }
    };

    const cols = {
        log: [{key: 'time_str', label: 'col_date', flex: 1.5}, {key: 'level', label: 'col_type', flex: 0.8, isI18n: true}, {key: 'action', label: 'col_func', flex: 1.2, isI18n: true}, {key: 'source', label: 'col_path', flex: 3}],
        process: [{key: 'name', label: 'col_name', flex: 1.5}, {key: 'pid', label: 'col_pid', flex: 0.5}, {key: 'path', label: 'col_path', flex: 3}],
        startup: [{key: 'type', label: 'col_type', flex: 0.5, isI18n: true}, {key: 'name', label: 'col_name', flex: 1.5}, {key: 'status', label: 'col_status', flex: 0.5, isI18n: true}, {key: 'path', label: 'col_path', flex: 3}],
        virus: [{key: 'label', label: 'col_type', flex: 1, isI18n: true}, {key: 'path', label: 'col_path', flex: 3}],
        pathOnly: [{key: 'path', label: 'col_path', flex: 1}],
        shredder: [{key: 'path', label: 'col_path', flex: 1}],
        fileList: [{key: 'time_str', label: 'col_date', flex: 1.5}, {key: 'path', label: 'col_path', flex: 5}],
        junk: [{key: 'path', label: 'col_path', flex: 3}, {key: 'sizeStr', label: 'col_size', flex: 1}],
        popup: [{key: 'mode', label: 'col_status', flex: 0.7, isI18n: true}, {key: 'exe', label: 'col_prog', flex: 1}, {key: 'class', label: 'col_class', flex: 1}, {key: 'title', label: 'col_title', flex: 2}],
        repair: [{key: 'display', label: 'col_repair', flex: 1, isI18n: true}, {key: 'path', label: 'col_path', flex: 3}],
        netmon: [{key: 'name', label: 'col_name', flex: 1.5}, {key: 'pid', label: 'col_pid', flex: 0.5}, {key: 'downStr', label: 'col_down_speed', flex: 1}, {key: 'upStr', label: 'col_up_speed', flex: 1}, {key: 'connCount', label: 'col_conn_count', flex: 0.8}]
    };

    const buildCustomSelectElement = (select) => {
        select.style.display = 'none';
        const wrapper = document.createElement('div');
        wrapper.className = 'custom-select-wrapper';
        
        const selectedOpt = select.options[select.selectedIndex];
        const triggerKey = selectedOpt ? selectedOpt.getAttribute('data-i18n') : '';
        const triggerTextContent = selectedOpt ? getMsg(triggerKey || selectedOpt.textContent) : '';

        const triggerHTML = `
            <div class="custom-select-trigger">
                <span class="custom-select-text" ${triggerKey ? `data-i18n="${triggerKey}"` : ''}>${triggerTextContent}</span>
                <div class="custom-select-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"></polyline></svg></div>
            </div>`;
        wrapper.innerHTML = triggerHTML;
        
        const optionsContainer = document.createElement('ul');
        optionsContainer.className = 'custom-select-options';

        const phantom = document.createElement('div');
        phantom.className = 'custom-select-phantom';
        phantom.setAttribute('aria-hidden', 'true');
        
        Array.from(select.options).forEach(option => {
            if (option.disabled) return;
            const optKey = option.getAttribute('data-i18n');
            const optText = optKey ? getMsg(optKey) : option.textContent;
            
            const li = document.createElement('li');
            li.className = `custom-select-option ${option.selected ? 'selected' : ''}`;
            li.textContent = optText;
            li.dataset.value = option.value;
            if (optKey) li.setAttribute('data-i18n', optKey);
            
            li.addEventListener('click', (e) => {
                e.stopPropagation();
                select.value = option.value;
                const triggerText = wrapper.querySelector('.custom-select-text');
                triggerText.textContent = li.textContent;
                if (optKey) triggerText.setAttribute('data-i18n', optKey);
                
                closeCustomSelect();
                optionsContainer.querySelectorAll('.custom-select-option').forEach(el => el.classList.remove('selected'));
                li.classList.add('selected');
                select.dispatchEvent(new Event('change'));
            });
            optionsContainer.appendChild(li);

            const phantomSpan = document.createElement('span');
            phantomSpan.textContent = optText;
            if (optKey) phantomSpan.setAttribute('data-i18n', optKey);
            phantom.appendChild(phantomSpan);
        });
        
        wrapper.appendChild(phantom);
        wrapper.appendChild(optionsContainer);
        select.parentNode.insertBefore(wrapper, select.nextSibling);
        
        const trigger = wrapper.querySelector('.custom-select-trigger');
        trigger.addEventListener('click', (e) => {
            e.stopPropagation();
            const isOpen = wrapper.classList.contains('open');
            closeCustomSelect();
            if (!isOpen && !select.disabled) {
                wrapper.classList.add('open');
                document.body.appendChild(optionsContainer);
                optionsContainer.classList.add('open');
                openCustomSelect = { wrapper, trigger, menu: optionsContainer };
                positionCustomSelect();
            }
        });
    };

    const updateCustomSelectUI = (selectId, val) => {
        const select = document.getElementById(selectId);
        if (!select) return;
        select.value = val;
        const wrapper = select.nextElementSibling;
        if (openCustomSelect?.wrapper === wrapper) closeCustomSelect();
        if (wrapper && wrapper.classList.contains('custom-select-wrapper')) {
            const triggerText = wrapper.querySelector('.custom-select-text');
            const selectedOpt = select.options[select.selectedIndex];
            if (selectedOpt) {
                const optKey = selectedOpt.getAttribute('data-i18n');
                triggerText.textContent = optKey ? getMsg(optKey) : selectedOpt.textContent;
                if (optKey) triggerText.setAttribute('data-i18n', optKey);
            }
            wrapper.querySelectorAll('.custom-select-option').forEach(el => {
                el.classList.toggle('selected', el.dataset.value === val);
            });
        }
    };

    const translateText = (lang) => {
        appState.lang = lang;
        document.querySelectorAll("[data-i18n]").forEach(el => {
            const key = el.getAttribute('data-i18n');
            if (key) el.textContent = getMsg(key);
        });
        document.querySelectorAll("[data-i18n-placeholder]").forEach(el => {
            const key = el.getAttribute('data-i18n-placeholder');
            if (key) el.setAttribute('placeholder', getMsg(key));
        });
        document.querySelectorAll('[data-i18n-label]').forEach(el => {
            const label = getMsg(el.getAttribute('data-i18n-label'));
            el.title = label;
            el.setAttribute('aria-label', label);
        });
        document.querySelectorAll('.manage-widget, .virus-widget').forEach(widget => {
            if (widget.buildHeader) widget.buildHeader();
            if (widget.renderData) widget.renderData();
        });
        document.documentElement.lang = langMap[lang] || "en";
        window.pyasThreatFlow?.translate();

        const progressText = document.getElementById('progress_text');
        if (appState.deletion?.summary) showDeleteSummary(appState.deletion.summary);
        if (progressText && progressText.dataset.dynamicMsg) {
            try {
                const msgs = JSON.parse(progressText.dataset.dynamicMsg);
                if (msgs[lang]) progressText.textContent = msgs[lang];
            } catch (e) {}
        }
    };

    const applyTheme = (theme) => {
        appState.theme = theme;
        const actualTheme = theme === "system_switch" 
            ? (window.matchMedia('(prefers-color-scheme: dark)').matches ? "black_switch" : "white_switch") 
            : theme;

        const themeVars = themes[actualTheme];
        if (themeVars) {
            for (const [key, value] of Object.entries(themeVars)) {
                document.documentElement.style.setProperty(key, value.startsWith("rgba") ? value : `rgb(${value})`);
            }
        }
        window.pyasThreatFlow?.theme();
    };

    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
        if (appState.theme === "system_switch") applyTheme("system_switch");
    });

    const renderDataGrid = (containerSelector, dataList, columns, valKey, defaultChecked = false, resetChecked = false, compareRows = null, emptyMessage = '') => {
        const widget = document.querySelector(`${containerSelector} .manage-widget`) || document.querySelector(`${containerSelector} .virus-widget`);
        const listUl = document.querySelector(`${containerSelector} .manage-list`) || document.querySelector(`${containerSelector} .virus-list`);
        const searchInput = document.querySelector(`${containerSelector} .search-box input`);
        if (!widget || !listUl) return;

        const isInit = !widget.gridState;
        if (isInit) {
            const containerWidth = widget.clientWidth || 800;
            const availableWidth = Math.max(containerWidth - 60 - (columns.length * 16), 400); 
            const totalFlex = columns.reduce((sum, c) => sum + (c.flex || 1), 0);
            
            widget.gridState = { 
                sortKey: columns[0]?.key || '', sortAsc: !['#log_export_window', '#threat_flow_window'].includes(containerSelector), filterText: "",
                colWidths: columns.map(c => Math.max(((c.flex || 1) / totalFlex) * availableWidth, 60)),
                checkedSet: new Set()
            };
            
            widget.gridState.colWidths.forEach((w, idx) => widget.style.setProperty(`--col-${idx}`, `${w}px`));
            const header = document.createElement('div');
            header.className = 'manage-list-header';
            widget.insertBefore(header, widget.firstChild);

            widget.buildHeader = () => {
                const headerColsHtml = columns.map((col, idx) => `
                    <div class="col-header" data-key="${col.key}" data-idx="${idx}" style="width: var(--col-${idx}); flex: 0 0 auto;">
                        <span class="header-text" data-i18n="${col.label}">${getMsg(col.label)}</span>
                        <span class="sort-icon">${widget.gridState.sortKey === col.key ? (widget.gridState.sortAsc ? '▲' : '▼') : ''}</span>
                        <div class="col-resizer"></div>
                    </div>`).join('');

                header.innerHTML = `<input type="checkbox" class="select-all-cb" title="${getMsg('btn_select_all')}"><div class="header-cols-container">${headerColsHtml}</div>`;

                header.querySelectorAll('.col-header').forEach(el => {
                    el.addEventListener('click', () => {
                        const key = el.dataset.key;
                        widget.gridState.sortAsc = widget.gridState.sortKey === key ? !widget.gridState.sortAsc : true;
                        widget.gridState.sortKey = key;
                        widget.buildHeader(); 
                        widget.renderData(widget.gridState.filterText, false); 
                    });
                });

                header.querySelectorAll('.col-resizer').forEach(resizer => {
                    resizer.addEventListener('mousedown', (e) => {
                        e.stopPropagation();
                        const idx = parseInt(resizer.parentElement.dataset.idx);
                        const startX = e.clientX;
                        const startWidth = widget.gridState.colWidths[idx];

                        const onMouseMove = (me) => {
                            const newWidth = Math.max(startWidth + (me.clientX - startX), 40);
                            widget.gridState.colWidths[idx] = newWidth;
                            widget.style.setProperty(`--col-${idx}`, `${newWidth}px`);
                        };
                        const onMouseUp = () => {
                            document.body.classList.remove('resizing-active');
                            document.removeEventListener('mousemove', onMouseMove);
                            document.removeEventListener('mouseup', onMouseUp);
                        };
                        document.body.classList.add('resizing-active');
                        document.addEventListener('mousemove', onMouseMove);
                        document.addEventListener('mouseup', onMouseUp);
                    });
                    resizer.addEventListener('click', (e) => e.stopPropagation());
                });

                const selectAllCb = header.querySelector('.select-all-cb');
                if (selectAllCb) {
                    selectAllCb.addEventListener('change', (e) => {
                        const isChecked = e.target.checked;
                        listUl.querySelectorAll('.manage-list-item input[type="checkbox"]').forEach(cb => cb.checked = isChecked);
                        (widget.gridState.lastDisplayData || []).forEach(item => {
                            const valStr = String(item[valKey]);
                            if (containerSelector === '#scan_window') appState.virusMap.set(valStr, isChecked);
                            else if (isChecked) widget.gridState.checkedSet.add(valStr);
                            else widget.gridState.checkedSet.delete(valStr);
                        });
                        if (containerSelector === '#scan_window') checkVirusListEmpty();
                    });
                }
            };
            widget.buildHeader();

            listUl.addEventListener('click', (e) => {
                const li = e.target.closest('.manage-list-item');
                if (!li) return;
                const cb = li.querySelector('input[type="checkbox"]');
                if (e.target.tagName !== 'INPUT') cb.checked = !cb.checked;
                
                if (containerSelector !== '#scan_window') {
                    if (cb.checked) widget.gridState.checkedSet.add(cb.value);
                    else widget.gridState.checkedSet.delete(cb.value);
                }
                if (containerSelector === '#scan_window') {
                    appState.virusMap.set(cb.value, cb.checked);
                    checkVirusListEmpty();
                }
                if (widget.updateSelectAllState) widget.updateSelectAllState();
            });

            if (searchInput) searchInput.addEventListener('input', (e) => widget.renderData(e.target.value, false));
        }

        const state = widget.gridState;
        widget.renderData = (filterText = state.filterText, resetDataCheck = false) => {
            state.filterText = filterText;
            if (containerSelector !== '#scan_window') {
                if (resetDataCheck) {
                    state.checkedSet.clear();
                    if (defaultChecked) dataList.forEach(item => state.checkedSet.add(String(item[valKey])));
                } else {
                    const validKeys = new Set(dataList.map(item => String(item[valKey])));
                    for (const val of state.checkedSet) if (!validKeys.has(val)) state.checkedSet.delete(val);
                    if (containerSelector !== '#log_export_window' && state.checkedSet.size === 0 && defaultChecked && dataList.length > 0) {
                        if (!listUl.querySelector('input[type="checkbox"]:checked')) {
                            dataList.forEach(item => state.checkedSet.add(String(item[valKey])));
                        }
                    }
                }
            }

            const header = widget.querySelector('.manage-list-header');
            const selectAllCb = header ? header.querySelector('.select-all-cb') : null;
            if (selectAllCb) selectAllCb.disabled = dataList.length === 0;

            const ft = filterText.toLowerCase();
            let displayData = filterText ? dataList.filter(item => columns.some(col => {
                const rawVal = String(item[col.key] || '');
                if (rawVal.toLowerCase().includes(ft)) return true;
                if (col.isI18n) {
                    const transVal = getMsg(rawVal);
                    if (transVal && transVal.toLowerCase().includes(ft)) return true;
                }
                return false;
            })) : dataList.slice();

            displayData.sort((a, b) => {
                const comparison = compareRows?.(a, b, state.sortKey, state.sortAsc);
                if (comparison !== undefined) return comparison;
                const valA = a[state.sortKey] ?? '', valB = b[state.sortKey] ?? '';
                
                const rawKeyMap = { 'sizeStr': 'size', 'downStr': 'down', 'upStr': 'up' };
                if (rawKeyMap[state.sortKey] && rawKeyMap[state.sortKey] in a && rawKeyMap[state.sortKey] in b) {
                    const rawKey = rawKeyMap[state.sortKey];
                    return state.sortAsc ? a[rawKey] - b[rawKey] : b[rawKey] - a[rawKey];
                }

                const numA = parseFloat(valA), numB = parseFloat(valB);
                if (!isNaN(numA) && !isNaN(numB) && String(valA).trim() !== '' && String(valB).trim() !== '') return state.sortAsc ? numA - numB : numB - numA;
                return state.sortAsc ? String(valA).localeCompare(String(valB)) : String(valB).localeCompare(String(valA));
            });

            widget.gridState.lastDisplayData = displayData;
            widget.updateSelectAllState = () => {
                if (!selectAllCb) return;
                const cData = widget.gridState.lastDisplayData || [];
                if (cData.length === 0) { selectAllCb.checked = false; selectAllCb.indeterminate = false; return; }
                let checkedCount = 0;
                for (const item of cData) {
                    const key = String(item[valKey]);
                    if (containerSelector === '#scan_window' ? appState.virusMap.get(key) : widget.gridState.checkedSet.has(key)) checkedCount++;
                }
                selectAllCb.checked = (checkedCount > 0 && checkedCount === cData.length);
                selectAllCb.indeterminate = (checkedCount > 0 && checkedCount < cData.length);
            };

            const MAX_ITEMS = 1000;
            const itemLimit = containerSelector === '#threat_flow_window' ? dataList.length : MAX_ITEMS;
            const limitData = displayData.slice(0, itemLimit);
            
            let htmlContent = limitData.map(item => {
                const itemValStr = String(item[valKey]);
                let isChecked = containerSelector === '#scan_window' ? (appState.virusMap.get(itemValStr) ?? true) : state.checkedSet.has(itemValStr);
                if (containerSelector === '#scan_window') appState.virusMap.set(itemValStr, isChecked);
                
                const rowColsHtml = columns.map((col, idx) => {
                    const rawVal = String(item[col.key] || '');
                    let valStr = col.isI18n ? getMsg(rawVal) : rawVal;
                    if (rawVal === '未知路徑' || rawVal === 'path_unknown') valStr = getMsg('path_unknown');
                    return `<div class="row-col" style="width: var(--col-${idx}); flex: 0 0 auto;" title="${escapeHtml(valStr)}">${escapeHtml(valStr)}</div>`;
                }).join('');

                return `<li class="manage-list-item"><input type="checkbox" value="${escapeHtml(itemValStr)}" ${isChecked ? 'checked' : ''} data-path="${escapeHtml(item.path || '')}" data-created="${escapeHtml(item.created || '')}"><div class="manage-list-item-content">${rowColsHtml}</div></li>`;
            }).join('');

            if (emptyMessage && !dataList.length) {
                htmlContent = `<li class="manage-list-item" style="pointer-events: none; justify-content: center; height: 100%; border: none;"><div role="status" data-i18n="${escapeHtml(emptyMessage)}" style="color: var(--text-secondary); padding: 40px; font-size: 15px;">${escapeHtml(getMsg(emptyMessage))}</div></li>`;
            } else if (displayData.length > itemLimit) {
                htmlContent += `<li class="manage-list-item" style="pointer-events: none; justify-content: center;"><div style="color: var(--text-secondary); padding: 10px;">${escapeHtml(formatMsg("msg_too_many", MAX_ITEMS))}</div></li>`;
            }

            const scrollContainer = listUl.parentElement;
            const scrollTop = scrollContainer ? scrollContainer.scrollTop : 0;
            listUl.innerHTML = htmlContent;
            if (scrollContainer) scrollContainer.scrollTop = scrollTop;
            widget.updateSelectAllState();
        };
        widget.renderData(searchInput?.value ?? state.filterText, isInit || resetChecked);
    };

    const getCheckedValues = (selector) => {
        if (selector === '#log_export_window' || selector === '#threat_flow_window') {
            const widget = document.querySelector(`${selector} .manage-widget`);
            if (widget?.gridState) return Array.from(widget.gridState.checkedSet);
        }
        return Array.from(document.querySelectorAll(`${selector} .manage-list-item input[type="checkbox"]:checked`)).map(cb => cb.value);
    };
    const formatSize = (bytes) => {
        if (bytes === 0) return '0 B';
        const k = 1024, sizes = ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB'];
        const i = Math.min(sizes.length - 1, Math.max(0, Math.floor(Math.log(bytes) / Math.log(k))));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
    };

    const formatTrafficRate = (bytes) =>
        Number.isFinite(bytes) && bytes >= 0 ? `${formatSize(bytes)}/s` : '—';

    const rebuildCustomSelect = (selectId) => {
        const select = document.getElementById(selectId);
        if (!select) return;
        if (openCustomSelect?.wrapper === select.nextElementSibling) closeCustomSelect();
        let sibling = select.nextElementSibling;
        while (sibling && sibling.classList.contains('custom-select-wrapper')) {
            const toRemove = sibling;
            sibling = sibling.nextElementSibling;
            toRemove.remove();
        }
        buildCustomSelectElement(select);
    };

    const changeScanSelectMode = (mode) => {
        const select = document.getElementById('scan_method_select');
        if (!select) return;
        select.innerHTML = `<option value="none" selected disabled data-i18n="btn_select">${getMsg('btn_select')}</option>`;
        if (mode === 'scan') {
            select.innerHTML += `
                <option value="smart" data-i18n="scan_smart">${getMsg('scan_smart')}</option>
                <option value="file" data-i18n="scan_file">${getMsg('scan_file')}</option>
                <option value="path" data-i18n="scan_path">${getMsg('scan_path')}</option>
                <option value="full" data-i18n="scan_full">${getMsg('scan_full')}</option>`;
        } else if (mode === 'action') {
            select.innerHTML += `
                <option value="delete" data-i18n="act_del">${getMsg('act_del')}</option>
                <option value="ignore" data-i18n="act_ignore">${getMsg('act_ignore')}</option>
                <option value="quarantine" data-i18n="act_quarantine">${getMsg('act_quarantine')}</option>
                <option value="whitelist" data-i18n="act_white">${getMsg('act_white')}</option>`;
        }
        rebuildCustomSelect('scan_method_select');
    };

    const checkVirusListEmpty = () => {
        if (appState.deletion?.running) return;
        updateCustomSelectUI('scan_method_select', 'none');
        if (appState.virusResults.length === 0) {
            appState.virusMap.clear();
            changeScanSelectMode('scan');
            const title = document.querySelector('#scan_window .section-title');
            const text = document.getElementById('progress_text');
            if (title) { 
                title.setAttribute('data-i18n', 'scan_virus'); 
                title.textContent = getMsg('scan_virus'); 
            }
            if (text) {
                text.setAttribute('data-i18n', 'scan_virus_desc');
                text.removeAttribute('data-dynamic-msg');
                text.textContent = getMsg('scan_virus_desc');
            }
        }
    };

    let deletionSession = null;
    let nextDeletionBatch = 0;
    let deferredRemovalFrame = null;
    const deferredRemovals = new Set();
    const resetDeletionState = () => {
        clearTimeout(resultTimer);
        resultTimer = null;
        appState.deletion = null;
        deletionSession = null;
        deferredRemovals.clear();
        if (deferredRemovalFrame !== null) cancelAnimationFrame(deferredRemovalFrame);
        deferredRemovalFrame = null;
    };

    let scanRequest = 0;
    const triggerScan = async (method, paths) => {
        if (appState.scanning || !window.pywebview || appState.deletion?.running) return;
        const request = ++scanRequest;
        resetDeletionState();
        appState.scanning = true;
        appState.virusMap.clear();
        appState.virusResults = [];
        renderDataGrid('#scan_window', appState.virusResults, cols.virus, 'path', true);
        changeScanSelectMode('scan');
        document.getElementById('scan_method_select')?.classList.add('hidden');
        const stopBtn = document.getElementById('stop_btn');
        if (stopBtn) {
            stopBtn.classList.remove('hidden');
            stopBtn.disabled = false;
            delete stopBtn.dataset.stopping;
        }

        const title = document.querySelector('#scan_window .section-title');
        const text = document.getElementById('progress_text');
        if (title) {
            title.setAttribute('data-i18n', 'status_scanning');
            title.textContent = getMsg('status_scanning');
        }
        if (text) {
            text.setAttribute('data-i18n', 'msg_init');
            text.removeAttribute('data-dynamic-msg');
            text.textContent = getMsg('msg_init');
        }
        try {
            const api = window.pywebview.api;
            const accepted = await (paths ? api.start_scan(paths) : api.trigger_scan(method));
            if (accepted === false && request === scanRequest && appState.scanning) {
                window.finishScan('scan_virus_desc', appState.virusResults.length);
            }
        } catch (error) {
            console.error(error);
            if (request === scanRequest && appState.scanning) {
                window.finishScan('scan_virus_desc', appState.virusResults.length);
            }
        }
    };

    const requireCheckedItems = (selectId, count) => {
        if (count > 0) return true;
        updateCustomSelectUI(selectId, 'none');
        window.pywebview?.api.show_alert(getMsg('title_prompt'), getMsg('msg_select_items_first'), 'info');
        return false;
    };

    const removeVirusItems = (paths) => {
        const removed = new Set(paths.filter(path => appState.virusMap.delete(path)));
        if (!removed.size) return;
        appState.virusResults = appState.virusResults.filter(result => !removed.has(result.path));
        renderDataGrid('#scan_window', appState.virusResults, cols.virus, 'path', false);
    };

    const showDeleteSummary = (summary) => {
        const title = document.querySelector('#scan_window .section-title');
        const text = document.getElementById('progress_text');
        if (title) { title.setAttribute('data-i18n', 'scan_virus'); title.textContent = getMsg('scan_virus'); }
        if (text) {
            text.removeAttribute('data-dynamic-msg');
            if (summary) {
                text.removeAttribute('data-i18n');
                text.textContent = formatMsg('scan_delete_summary', appState.virusResults.length, summary.deleted);
            } else {
                text.setAttribute('data-i18n', 'scan_virus_desc');
                text.textContent = getMsg('scan_virus_desc');
            }
        }
    };

    const applyDeleteRetries = (batch, removed) => {
        for (const [path, success] of batch.retries) {
            if (!batch.summary.pending.delete(path)) continue;
            if (success) {
                batch.summary.deleted++;
                removed.push(path);
            }
        }
        batch.retries.clear();
    };

    const deleteScanResults = async (paths) => {
        const select = document.getElementById('scan_method_select');
        deletionSession ??= crypto.randomUUID();
        const id = `${deletionSession}:${++nextDeletionBatch}`;
        const batch = {id, running: true, progress: '', removed: [], retries: new Map(), frame: null};
        appState.deletion = batch;
        select.disabled = true;
        window.updateDeleteProgress('', batch.id, 0, paths.length, []);
        try {
            const result = await window.pywebview.api.solve_scan(paths, batch.id);
            const removed = [...result.deleted];
            batch.summary = {deleted: removed.length, pending: new Set(result.deferred)};
            applyDeleteRetries(batch, removed);
            removeVirusItems(removed);
        } catch (error) {
            console.error('Scan result deletion failed:', error);
        } finally {
            if (batch.frame !== null) cancelAnimationFrame(batch.frame);
            batch.running = false;
            select.disabled = false;
            changeScanSelectMode(appState.virusResults.length ? 'action' : 'scan');
            showDeleteSummary(batch.summary);
        }
    };

    const actionSummary = (done, failed) => getMsg('shredder_result')
        .replace('{done}', done)
        .replace('{failed}', failed);

    const addSelectedFiles = async (action, paths) => {
        const listKey = action === 'quarantine' ? 'quarantine' : 'white_list';
        const api = window.pywebview.api;
        const results = await api.add_list_files(listKey, [...new Set(paths)]);
        return paths.filter(path => results?.[path] === 'applied');
    };

    const handleVirusActions = async (action) => {
        if (!window.pywebview) return;
        const paths = Array.from(appState.virusMap.entries()).filter(([_, checked]) => checked).map(([p]) => p);
        if (!requireCheckedItems('scan_method_select', paths.length)) return;
        if (action === 'delete') return deleteScanResults(paths);
        if (!appState.deletion?.summary?.pending.size) appState.deletion = null;

        const wrapper = document.getElementById('scan_method_select').nextElementSibling;
        if (wrapper) wrapper.style.pointerEvents = 'none';

        const finalize = () => {
            if (wrapper) wrapper.style.pointerEvents = '';
            checkVirusListEmpty();
        };

        try {
            if (action === 'ignore') {
                await window.pywebview.api.remove_virus_result(paths);
                removeVirusItems(paths);
            } else if (action === 'quarantine' || action === 'whitelist') {
                const applied = await addSelectedFiles(action, paths);
                if (applied.length) {
                    await window.pywebview.api.remove_virus_result(applied);
                    removeVirusItems(applied);
                }
            }
        } catch (error) {
            console.error('Scan result action failed:', error);
        } finally {
            finalize();
        }
    };

    const liveLists = {
        taskmgr_window: {
            request: api => api.get_process_list(),
            columns: cols.process,
            map: rows => rows.map(p => ({ name: p.name, pid: p.pid, created: p.created, path: (p.path && p.path !== "None" && p.path !== "Unknown") ? p.path : "path_unknown" }))
        },
        netmon_window: {
            request: api => api.get_traffic_list(),
            columns: cols.netmon,
            map: rows => rows.map(item => ({
                name: item.name,
                pid: item.pid,
                created: item.created,
                downStr: formatTrafficRate(item.down),
                down: item.down,
                upStr: formatTrafficRate(item.up),
                up: item.up,
                connCount: item.conn,
                path: (item.path && item.path !== "None" && item.path !== "Unknown") ? item.path : "path_unknown"
            }))
        }
    };
    let nativeVisible = true;
    let listTimer = null;
    let listGeneration = 0;

    const refreshActiveList = () => {
        clearTimeout(listTimer);
        listTimer = null;
        const generation = ++listGeneration;
        const page = document.querySelector('.page.active');
        const list = liveLists[page?.id];
        if (!list || !nativeVisible || document.hidden || !window.pywebview) return;
        const current = () => generation === listGeneration && nativeVisible &&
            !document.hidden && page.classList.contains('active');
        const busy = () => page.querySelector('.manage-widget')?.gridState?.checkedSet.size > 0 ||
            document.querySelector('.custom-context-menu.show') || document.body.classList.contains('resizing-active');

        const poll = async () => {
            if (!current()) return;
            try {
                if (busy()) return;
                const rows = await list.request(window.pywebview.api);
                if (current() && !busy()) renderDataGrid('#' + page.id, list.map(rows), list.columns, 'pid', false);
            } catch (error) {
                console.error('Tool list refresh failed', error);
            } finally {
                if (current()) listTimer = setTimeout(poll, 1000);
            }
        };
        poll();
    };

    window.onListVisibility = visible => {
        if (nativeVisible === visible) return;
        nativeVisible = visible;
        refreshActiveList();
    };
    document.addEventListener('visibilitychange', refreshActiveList);

    let toolListRequest = 0;
    const loadToolGrid = async (selector, columns, key, defaultChecked, request, mapRows) => {
        const page = document.querySelector(selector);
        if (!page?.classList.contains('active')) return;

        const id = ++toolListRequest;
        const current = () => id === toolListRequest && page.classList.contains('active');
        let stage = 'init';
        try {
            renderDataGrid(selector, [], columns, key, defaultChecked, false, null, 'msg_init');
            if (!window.pywebview?.api) {
                window.addEventListener('pywebviewready', () => {
                    if (current()) loadToolGrid(selector, columns, key, defaultChecked, request, mapRows);
                }, {once: true});
                return;
            }
            stage = 'request';
            const rows = await request(window.pywebview.api);
            if (!current()) return;
            if (!Array.isArray(rows)) throw new TypeError('Invalid tool list response');
            stage = 'render';
            renderDataGrid(selector, mapRows ? mapRows(rows) : rows, columns, key, defaultChecked);
        } catch (error) {
            console.error('Tool list refresh failed', selector, error);
            window.pywebview?.api?.report_ui_error?.(selector + '.' + stage, error?.name || 'Error').catch(() => {});
            if (current() && stage !== 'init') renderDataGrid(selector, [], columns, key, defaultChecked);
        }
    };

    const fetchStartup = () => loadToolGrid('#startup_window', cols.startup, 'id', false,
        api => api.get_startup_list(), items => items.map(item => ({
            id: item.id, type: item.type, name: item.name,
            status: item.status === 'enabled' ? 'status_enabled' : 'status_disabled',
            path: item.path || 'path_unknown'
        })));

    const fetchJunk = () => loadToolGrid('#junk_window', cols.junk, 'path', true,
        api => api.scan_system_junk(), list => {
            appState.junkList = list.map(item => ({ path: item.path, sizeStr: formatSize(item.size), size: item.size }));
            return appState.junkList;
        });

    const fetchRepair = () => loadToolGrid('#repair_window', cols.repair, 'id', true,
        api => api.scan_system_repair());

    const configLists = {
        game_window: 'game_list',
        whitelist_window: 'white_list',
        quarantine_window: 'quarantine',
        popup_window: 'block_list',
        custom_protect_window: 'custom_rule'
    };

    const refreshConfigLists = () => {
        if (!window.pywebview) return;
        return window.pywebview.api.get_config().then(cfg => {
            const formatTime = (ts) => {
                if (!ts) return '-';
                const d = new Date(ts * 1000);
                const pad = n => n.toString().padStart(2, '0');
                return `[${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}]`;
            };
            const mapList = (arr) => (arr || []).map(i => ({
                path: i.file || (typeof i === 'string' ? i : ''),
                time_str: formatTime(i.time)
            }));
            renderDataGrid('#game_window', mapList(cfg.game_list), cols.fileList, 'path');
            renderDataGrid('#whitelist_window', mapList(cfg.white_list), cols.fileList, 'path');
            renderDataGrid('#quarantine_window', mapList(cfg.quarantine), cols.fileList, 'path');
            renderDataGrid('#custom_protect_window', mapList(cfg.custom_rule), cols.fileList, 'path');
            const popupRules = (cfg.block_list || []).map((item, index) => ({ mode: item.schema_version === 2 ? (item.match_mode === 'title' ? 'popup_fallback' : 'popup_adaptive') : 'popup_fallback', exe: item.exe || '*', class: item.class || '*', title: item.title || '*', value: item.id || `legacy:${index}` }));
            renderDataGrid('#popup_window', popupRules, cols.popup, 'value');
        });
    };

    let logExportRequest = 0;
    let logExportResetPending = false;

    let logRefreshTimer = null;
    let logRefreshRunning = false;
    let logRefreshPending = false;
    const scheduleLogRefresh = () => {
        if (!document.getElementById('log_export_window')?.classList.contains('active')) return;
        logRefreshPending = true;
        if (logRefreshTimer !== null || logRefreshRunning) return;
        logRefreshTimer = setTimeout(async () => {
            logRefreshTimer = null;
            logRefreshPending = false;
            logRefreshRunning = true;
            try {
                await refreshLogExport();
            } finally {
                logRefreshRunning = false;
                if (logRefreshPending) scheduleLogRefresh();
            }
        }, 250);
    };

    const refreshLogExport = async (onEntry = false) => {
        const api = window.pywebview?.api;
        const page = document.getElementById('log_export_window');
        if (!api || !page?.classList.contains('active')) return;

        const request = ++logExportRequest;
        if (onEntry) {
            logExportResetPending = true;
            renderDataGrid('#log_export_window', [], cols.log, 'id', true, true);
        }
        try {
            const logs = await api.get_logs();
            if (request !== logExportRequest || !page.classList.contains('active')) return;
            const dates = window.pyasLogDates;
            const entries = logs.slice().reverse().map(log => {
                const timestamp = dates.eventTime(log);
                return {
                    time_str: dates.formatTime(timestamp), timestamp, level: log.level, action: log.action,
                    source: log.source || '-', id: log.id,
                };
            });
            renderDataGrid('#log_export_window', entries, cols.log, 'id', true, logExportResetPending,
                (a, b, key, ascending) => key === 'time_str' ? dates.compareDate(a, b, ascending) : undefined);
            logExportResetPending = false;
        } catch (error) {
            console.error('PYAS log export:', error);
        }
    };

    const switchPage = (targetId) => {
        const oldActive = document.querySelector('.page.active');
        if (oldActive && oldActive.id !== targetId) {
            if (oldActive.id === 'threat_flow_window') {
                window.pyasThreatFlow?.leave();
            } else if (oldActive.id === 'log_export_window') {
                ++logExportRequest;
                clearTimeout(logRefreshTimer);
                logRefreshTimer = null;
                logRefreshPending = false;
                renderDataGrid('#log_export_window', [], cols.log, 'id', true, true);
            } else if (oldActive.id === 'startup_window' || oldActive.id === 'junk_window') {
                const input = oldActive.querySelector('.search-box input');
                if (input) input.value = '';
                if (oldActive.id === 'junk_window') {
                    appState.junkList = [];
                    renderDataGrid('#junk_window', [], cols.junk, 'path', true);
                }
            } else if (oldActive.id === 'repair_window') {
                renderDataGrid('#repair_window', [], cols.repair, 'id', true);
            }
        }

        closeCustomSelect();
        document.querySelectorAll('.page, .nav-btn').forEach(el => el.classList.remove('active'));
        document.getElementById(targetId)?.classList.add('active');
        document.querySelector(`aside .nav-btn[data-target="${targetId}"]`)?.classList.add('active');
        
        refreshActiveList();

        if (targetId === 'startup_window') fetchStartup();
        if (targetId === 'junk_window') fetchJunk();
        if (targetId === 'shredder_window') refreshShredder();
        if (targetId === 'repair_window') fetchRepair();

        if (Object.hasOwn(configLists, targetId)) refreshConfigLists();

        if (targetId === 'log_export_window' && oldActive?.id !== targetId) refreshLogExport(true);
        if (targetId === 'threat_flow_window' && oldActive?.id !== targetId) window.pyasThreatFlow?.open();
    };

    let resultTimer = null;
    const flushScanResults = () => {
        if (resultTimer === null) return;
        clearTimeout(resultTimer);
        resultTimer = null;
        const widget = document.querySelector('#scan_window .virus-widget');
        widget?.renderData?.(widget.gridState.filterText, false);
    };

    window.addVirusResult = (label, path) => {
        if (appState.virusMap.has(path)) return;
        appState.virusResults.push({ label, path });
        appState.virusMap.set(path, true);
        if (resultTimer === null) resultTimer = setTimeout(flushScanResults, 150);
    };

    window.updateScanProgress = (path) => {
        if (appState.deletion) return;
        const title = document.querySelector('#scan_window .section-title');
        const text = document.getElementById('progress_text');
        if (title && title.getAttribute('data-i18n') !== 'status_scanning') {
            title.setAttribute('data-i18n', 'status_scanning');
            title.textContent = getMsg('status_scanning');
        }
        if (text) {
            if (text.hasAttribute('data-i18n')) text.removeAttribute('data-i18n');
            if (text.hasAttribute('data-dynamic-msg')) text.removeAttribute('data-dynamic-msg');
            text.textContent = path;
        }
    };

    window.updateDeleteProgress = (path, operationId, _processed, _total, removed) => {
        const batch = appState.deletion;
        if (!batch?.running || batch.id !== operationId) return;
        batch.progress = path;
        batch.removed.push(...removed);
        if (batch.frame !== null) return;
        batch.frame = requestAnimationFrame(() => {
            batch.frame = null;
            const title = document.querySelector('#scan_window .section-title');
            const text = document.getElementById('progress_text');
            if (title) { title.setAttribute('data-i18n', 'status_deleting'); title.textContent = getMsg('status_deleting'); }
            if (text) { text.removeAttribute('data-i18n'); text.removeAttribute('data-dynamic-msg'); text.textContent = batch.progress; }
            removeVirusItems(batch.removed.splice(0));
        });
    };

    window.finishDeleteRetry = (operationId, path, success) => {
        if (!deletionSession || typeof operationId !== 'string' || !operationId.startsWith(`${deletionSession}:`)) return;
        const batch = appState.deletion;
        if (batch?.id === operationId && (batch.running || batch.summary)) {
            if (!batch.running && !batch.summary.pending.has(path)) return;
            batch.retries.set(path, success);
            if (batch.running) return;
        } else if (!success) return;
        if (success) deferredRemovals.add(path);
        if (deferredRemovalFrame !== null) return;
        deferredRemovalFrame = requestAnimationFrame(() => {
            deferredRemovalFrame = null;
            const current = appState.deletion;
            const removed = [...deferredRemovals];
            deferredRemovals.clear();
            if (current?.summary) applyDeleteRetries(current, removed);
            removeVirusItems(removed);
            if (!current?.running) {
                if (appState.virusResults.length === 0) changeScanSelectMode('scan');
                if (current?.summary) showDeleteSummary(current.summary);
            }
        });
    };

    window.finishScan = (msgData, count) => {
        if (appState.deletion) return;
        flushScanResults();
        appState.scanning = false;
        const title = document.querySelector('#scan_window .section-title');
        const text = document.getElementById('progress_text');
        if (title) { title.setAttribute('data-i18n', 'scan_virus'); title.textContent = getMsg('scan_virus'); }
        if (text) {
            if (typeof msgData === 'object' && msgData !== null) {
                text.removeAttribute('data-i18n');
                text.dataset.dynamicMsg = JSON.stringify(msgData);
                text.textContent = msgData[appState.lang] || msgData["english_switch"];
            } else {
                text.removeAttribute('data-dynamic-msg');
                text.setAttribute('data-i18n', msgData);
                text.textContent = getMsg(msgData);
            }
        }
        const stopBtn = document.getElementById('stop_btn');
        if (stopBtn) {
            stopBtn.classList.add('hidden');
            stopBtn.disabled = false;
            delete stopBtn.dataset.stopping;
        }
        document.getElementById('scan_method_select')?.classList.remove('hidden');
        changeScanSelectMode(count > 0 ? 'action' : 'scan');
        updateCustomSelectUI('scan_method_select', 'none');
    };

    let pendingLogLines = [];
    window.updateLogs = (entry) => {
        const logWidget = document.querySelector('.log-text');
        if (logWidget) {
            let parts = [`[${entry.time_str}]`, getMsg(entry.level || ''), getMsg(entry.action || '')];
            if (entry.source) parts.push(`${getMsg('Src')}: ${entry.source}`);
            if (entry.target) parts.push(`${getMsg('Tgt')}: ${entry.target}`);
            if (entry.code) parts.push(`${getMsg('Code')}: ${entry.code}`);
            if (entry.pid) parts.push(`PID: ${entry.pid}`);
            if (entry.hash) parts.push(`${getMsg('Hash')}: ${entry.hash}`);
            
            if (entry.detail) {
                const transDetail = getMsg(entry.detail);
                parts.push(`${getMsg('Detail')}: ${typeof transDetail === 'string' ? transDetail : entry.detail}`);
            }
            if (entry.operate != null) parts.push(`${getMsg('Op')}: ${getMsg(String(entry.operate))}`);
            parts.push(`${getMsg('Success')}: ${getMsg(String(entry.success))}`);
            pendingLogLines.push(parts.join(' | '));
            if (pendingLogLines.length === 1) queueMicrotask(() => {
                let val = logWidget.value + pendingLogLines.join('\n') + '\n';
                pendingLogLines = [];
                if (val.length > 100000) {
                    const newline = val.indexOf('\n', val.length - 90000);
                    val = newline >= 0 && newline < val.length - 1 ? val.slice(newline + 1) : val.slice(-90000);
                }
                logWidget.value = val;
                logWidget.scrollTop = logWidget.scrollHeight;
            });
        }

        scheduleLogRefresh();
        window.pyasThreatFlow?.onLog(entry);

    };

    const uiHandlers = new Map([
        ['updateScanProgress', window.updateScanProgress],
        ['addVirusResult', window.addVirusResult],
        ['finishScan', window.finishScan],
        ['updateDeleteProgress', window.updateDeleteProgress],
        ['finishDeleteRetry', window.finishDeleteRetry],
        ['updateLogs', window.updateLogs],
        ['onGameMode', window.onGameMode],
        ['onListVisibility', window.onListVisibility],
    ]);

    window.receivePyasEvents = (events) => {
        if (!Array.isArray(events)) return;
        for (const event of events) {
            if (!Array.isArray(event)) continue;
            const handler = uiHandlers.get(event[0]);
            if (!handler) continue;
            try {
                handler(...event.slice(1));
            } catch (error) {
                console.error('PYAS UI event failed', event[0], error);
            }
        }
    };
    window.chrome?.webview?.addEventListener('message', event => {
        window.receivePyasEvents(event.data);
    });

    window.triggerContextScan = (targets) => {
        if (appState.scanning || appState.deletion?.running) return;
        switchPage('scan_window');
        triggerScan(null, Array.isArray(targets) ? targets : [targets]);
    };

    document.querySelectorAll('[data-target]').forEach(btn => btn.addEventListener('click', (e) => switchPage(e.currentTarget.getAttribute('data-target'))));
    document.getElementById('quick_scan_btn')?.addEventListener('click', () => { if (!appState.scanning) { switchPage('scan_window'); triggerScan('smart'); }});
    document.getElementById('stop_btn')?.addEventListener('click', async (e) => {
        const stopBtn = e.currentTarget;
        if (!window.pywebview || stopBtn.dataset.stopping === '1') return;
        stopBtn.dataset.stopping = '1';
        try {
            await window.pywebview.api.stop_scan();
        } finally {
            delete stopBtn.dataset.stopping;
        }
    });
    window.revertSwitch = key => {
        const toggle = switchByKey.get(key);
        if (toggle && confirmedSwitches.has(key)) {
            setConfigSwitch(toggle, key, confirmedSwitches.get(key));
        }
    };

    const bindPreference = (id, key, current, apply) => {
        const select = document.getElementById(id);
        select?.addEventListener('change', async () => {
            if (select.dataset.saving) {
                updateCustomSelectUI(id, current());
                return;
            }
            const previous = current();
            const value = select.value;
            select.dataset.saving = '1';
            try {
                const saved = await window.pywebview.api.update_config(key, value);
                apply(saved === value ? value : previous);
            } catch (error) {
                console.error(error);
                apply(previous);
            } finally {
                delete select.dataset.saving;
                updateCustomSelectUI(id, current());
            }
        });
    };
    bindPreference('theme_select', 'theme', () => appState.theme, applyTheme);
    bindPreference('lang_select', 'language', () => appState.lang, translateText);
    
    document.getElementById('scan_method_select')?.addEventListener('change', (e) => {
        const val = e.target.value;
        if (val === 'none' || appState.scanning || appState.deletion?.running) return;
        if (['smart', 'file', 'path', 'full'].includes(val)) triggerScan(val);
        else if (['delete', 'ignore', 'quarantine', 'whitelist'].includes(val)) handleVirusActions(val);
    });

    document.querySelectorAll('.toggle-switch input').forEach((toggle, index) => {
        const key = keyedInputs ? toggle.dataset.configKey : switchMap[index];
        if (!switchMap.includes(key) || switchByKey.has(key)) return;
        switchByKey.set(key, toggle);
        toggle.addEventListener('change', async () => {
            const previous = confirmedSwitches.get(key) ?? !toggle.checked;
            toggle.disabled = true;
            try {
                const result = await window.pywebview?.api.update_config(key, toggle.checked);
                setConfigSwitch(toggle, key, typeof result === 'boolean' ? result : previous);
            } catch {
                setConfigSwitch(toggle, key, previous);
            } finally {
                toggle.disabled = gameActive && gameSwitches.has(key);
            }
        });
    });

    let shredderBusy = false;

    const refreshShredder = async (action = 'list', selected = []) => {
        const api = window.pywebview?.api;
        if (!api || shredderBusy) return;
        shredderBusy = true;
        const page = document.getElementById('shredder_window');
        page.setAttribute('aria-busy', 'true');
        try {
            const result = await api.manage_shredder(action, selected);
            if (!result || result.cancelled || result.busy) return;
            if (result.items) {
                renderDataGrid('#shredder_window', result.items, cols.shredder, 'id', false);
            }
            if (result.failure_count || ['shred', 'unlock'].includes(action)) {
                const summary = actionSummary(result.completed, result.failure_count);
                const failures = result.failures.slice(0, 5);
                const details = failures.map(item => {
                    const stageKey = {
                        add: 'shredder_stage_add', open: 'shredder_stage_open',
                        streams: 'shredder_stage_streams', overwrite: 'shredder_stage_overwrite',
                        delete: 'shredder_stage_delete', unlock: 'btn_unlock_item'
                    }[item.stage];
                    const stage = stageKey ? getMsg(stageKey) : '';
                    const hint = item.winerror === 5 ? getMsg('shredder_access_denied') :
                        [32, 33, 1224].includes(item.winerror) ? getMsg('shredder_file_busy') : '';
                    const partial = item.overwriting ? getMsg('shredder_partial') : '';
                    const restore = item.restore_error ?
                        getMsg('shredder_restore_failed').replace('{error}', item.restore_error) : '';
                    const message = item.file_changed ? getMsg('shredder_file_changed') : item.message;
                    return [item.path, [stage, message].filter(Boolean).join(' - '), hint, partial, restore]
                        .filter(Boolean).join('\n');
                });
                if (result.failure_count > failures.length) {
                    details.push(getMsg('shredder_more_failures').replace('{count}', result.failure_count - failures.length));
                }
                await api.show_alert(getMsg('manage_shredder'), [summary, ...details].join('\n\n'),
                    result.failure_count ? 'warning' : 'info');
            }
        } catch (error) {
            console.error('File shredder operation failed', error);
            await api.show_alert(getMsg('manage_shredder'), getMsg('shredder_error'), 'warning');
        } finally {
            page.removeAttribute('aria-busy');
            shredderBusy = false;
        }
    };

    document.getElementById('shredder_select')?.addEventListener('change', async (e) => {
        const action = e.target.value;
        if (action === 'none' || shredderBusy || !window.pywebview) {
            updateCustomSelectUI('shredder_select', 'none');
            return;
        }

        const selected = getCheckedValues('#shredder_window');
        if (!['add_file', 'add_path'].includes(action) &&
            !requireCheckedItems('shredder_select', selected.length)) return;
        updateCustomSelectUI('shredder_select', 'none');
        if (action === 'view' && selected.length > 1 && !await window.pywebview.api.show_confirm(
            getMsg('title_prompt'), getMsg('msg_view_items_confirm')
        )) return;
        await refreshShredder(action, selected);
    });

    const viewSelectedItems = async (paths, selectedCount) => {
        try {
            if (selectedCount > 1 && !await window.pywebview.api.show_confirm(
                getMsg("title_prompt"), getMsg("msg_view_items_confirm")
            )) return;
            paths.forEach(path => window.pywebview.api.open_file_location(path));
        } catch (error) {
            console.error('Failed to view selected items:', error);
        }
    };

    const bindProcessActions = (page, allowListActions = false) => {
        const selectId = page + '_select';
        const select = document.getElementById(selectId);
        select?.addEventListener('change', async () => {
            const action = select.value;
            const api = window.pywebview?.api;
            if (!api || action === 'none' || select.dataset.busy) return;
            const rows = document.querySelectorAll(
                '#' + page + '_window .manage-list-item input[type="checkbox"]:checked'
            );
            if (!requireCheckedItems(selectId, rows.length)) return;

            const items = Array.from(rows, cb => ({
                pid: Number(cb.value),
                created: cb.dataset.created,
                path: cb.dataset.path
            }));
            const known = items.filter(item => item.path && item.path !== "path_unknown");
            const paths = known.map(item => item.path);
            select.dataset.busy = '1';
            updateCustomSelectUI(selectId, 'none');
            try {
                if (action === 'view') {
                    await viewSelectedItems(paths, items.length);
                    return;
                }

                let selected = items;
                if (action === 'end') {
                    if (!await api.show_confirm(getMsg("msg_end_proc_title"), getMsg("msg_end_proc_confirm"))) return;
                } else if (allowListActions && ['quarantine', 'whitelist'].includes(action)) {
                    const applied = new Set(paths.length ? await addSelectedFiles(action, paths) : []);
                    selected = known.filter(item => applied.has(item.path));
                } else {
                    return;
                }

                const results = await Promise.allSettled(
                    selected.map(({pid, created}) => api.kill_process(pid, created))
                );
                for (const result of results) {
                    if (result.status === 'rejected') console.error(result.reason);
                }
            } catch (error) {
                console.error(error);
            } finally {
                delete select.dataset.busy;
                refreshActiveList();
            }
        });
    };
    bindProcessActions('taskmgr', true);
    bindProcessActions('netmon');

    document.getElementById('startup_select')?.addEventListener('change', async (e) => {
        const val = e.target.value;
        const checked = getCheckedValues('#startup_window');
        if (val === 'none' || !window.pywebview || !requireCheckedItems('startup_select', checked.length)) return;
        updateCustomSelectUI('startup_select', 'none');
        try {
            await window.pywebview.api.manage_startup(checked, val);
        } catch (error) {
            console.error('Startup item action failed:', error);
        } finally {
            await fetchStartup();
        }
    });

    document.getElementById('junk_select')?.addEventListener('change', async (e) => {
        const val = e.target.value;
        const checked = getCheckedValues('#junk_window');
        if (val === 'none' || !window.pywebview || !requireCheckedItems('junk_select', checked.length)) return;

        const select = e.target;
        updateCustomSelectUI('junk_select', 'none');
        if (select.dataset.busy) return;
        if (val === 'view') {
            return viewSelectedItems(checked, checked.length);
        }
        if (val !== 'delete') return;

        select.dataset.busy = '1';
        try {
            const size = await window.pywebview.api.clean_system_junk(checked);
            if (!Number.isFinite(size) || size < 0) throw new TypeError();
            await window.pywebview.api.show_alert(getMsg("title_prompt"), `${getMsg("msg_cleaned")}${formatSize(size)}`, "info");
        } catch (error) {
            console.error(error);
        } finally {
            delete select.dataset.busy;
            await fetchJunk();
        }
    });


    document.getElementById('repair_select')?.addEventListener('change', (e) => {
        const val = e.target.value;
        if (val === 'repair') {
            const checked = getCheckedValues('#repair_window');
            if (window.pywebview && requireCheckedItems('repair_select', checked.length)) {
                window.pywebview.api.execute_system_repair(checked).then(applied => {
                    if (applied) return fetchRepair();
                }).catch(error => console.error('PYAS system repair:', error));
            }
        }
        updateCustomSelectUI('repair_select', 'none');
    });

    Object.entries(configLists).forEach(([id, listKey]) => {
        const selectId = id.replace('_window', '_select');

        document.getElementById(selectId)?.addEventListener('change', (e) => {
            const val = e.target.value;
            if (!window.pywebview) return;

            const pickFiles = () => {
                let fTypes = null;
                if (id === 'game_window') fTypes = ['EXE (*.exe)'];
                if (id === 'custom_protect_window') fTypes = ['JSON Files (*.json)'];
                window.pywebview.api.select_files(fTypes).then(files => {
                    if (files?.length > 0) window.pywebview.api.manage_named_list(listKey, files, 'add').then(refreshConfigLists);
                });
            };

            if (val === 'add') {
                if (id === 'popup_window') {
                    const select = document.getElementById(selectId);
                    if (select.dataset.capturing === 'true') return;
                    select.dataset.capturing = 'true';
                    const triggerText = select.nextElementSibling?.querySelector('.custom-select-text');
                    const originalI18n = triggerText?.getAttribute('data-i18n');
                    const originalText = triggerText?.textContent;
                    if (triggerText) {
                        triggerText.setAttribute('data-i18n', 'msg_click_target');
                        triggerText.textContent = getMsg('msg_click_target');
                    }
                    let failureMessage = 'popup_capture_failed';
                    Promise.resolve().then(() => window.pywebview.api.capture_popup_window()).then(async rule => {
                        if (rule?.error) throw new Error(rule.error);
                        if (!rule) return;
                        failureMessage = 'popup_add_failed';
                        const ok = await window.pywebview.api.add_popup_rule(rule);
                        if (!ok) throw new Error('Popup rule was not saved');
                        await refreshConfigLists();
                    }).catch(error => {
                        console.error('Popup capture/add failed', error);
                        return window.pywebview.api.show_alert(getMsg('title_prompt'), getMsg(failureMessage), 'warning');
                    }).catch(error => console.error('Popup error notification failed', error)).finally(() => {
                        select.dataset.capturing = 'false';
                        if (triggerText) {
                            triggerText.setAttribute('data-i18n', originalI18n || 'btn_select');
                            triggerText.textContent = originalText;
                        }
                        updateCustomSelectUI(selectId, 'none');
                    });
                    return;
                } else {
                    pickFiles();
                }
            } else if (val === 'add_file') {
                pickFiles();
            } else if (val === 'add_path') {
                window.pywebview.api.select_folder().then(folder => {
                    if (folder?.length > 0) window.pywebview.api.manage_named_list(listKey, folder, 'add').then(refreshConfigLists);
                });
            } else if (val === 'view') {
                const checked = getCheckedValues(`#${id}`);
                if (requireCheckedItems(selectId, checked.length)) viewSelectedItems(checked, checked.length);
            } else if (val === 'extract') {
                const checked = getCheckedValues(`#${id}`);
                if (requireCheckedItems(selectId, checked.length)) {
                    window.pywebview.api.extract_list_items(listKey, checked).then(success => {
                        if (success) window.pywebview.api.show_alert(getMsg("title_prompt"), getMsg("msg_extract_success"), "info");
                    });
                }
            } else if (val === 'remove') {
                const checked = getCheckedValues(`#${id}`);
                if (requireCheckedItems(selectId, checked.length)) {
                    const remove = id === 'popup_window' ? window.pywebview.api.remove_popup_rules(checked) : window.pywebview.api.remove_list_items(listKey, checked);
                    remove.then(refreshConfigLists);
                }
            } else if (val === 'quarantine' || val === 'whitelist') {
                const checked = getCheckedValues(`#${id}`);
                if (requireCheckedItems(selectId, checked.length)) {
                    const targetKey = val === 'quarantine' ? 'quarantine' : 'white_list';
                    window.pywebview.api.manage_named_list(targetKey, checked, 'add').then(() => refreshConfigLists());
                }
            }
            updateCustomSelectUI(selectId, 'none');
        });
    });

    document.getElementById('log_export_select')?.addEventListener('change', (e) => {
        const val = e.target.value;
        const checked = getCheckedValues('#log_export_window');
        if (val === 'none' || !window.pywebview || !requireCheckedItems('log_export_select', checked.length)) return;
        if (val === 'export') {
            window.pywebview.api.export_logs(checked).then(res => res && window.pywebview.api.show_alert(getMsg("title_prompt"), getMsg("msg_export_success"), "info"));
        } else if (val === 'delete') {
            window.pywebview.api.show_confirm(getMsg("title_prompt"), getMsg("msg_del_log_confirm")).then(res => {
                if (res) window.pywebview.api.clear_logs(checked).then(() => {
                    refreshLogExport();
                    window.pywebview.api.show_alert(getMsg("title_prompt"), getMsg("msg_log_deleted"), "info");
                });
            });
        }
        updateCustomSelectUI('log_export_select', 'none');
    });

    document.getElementById('minimize_button')?.addEventListener('click', () => window.pywebview?.api.minimize());
    document.getElementById('close_button')?.addEventListener('click', () => window.pywebview?.api.hide_window());

    const contextMenu = document.createElement('div');
    contextMenu.className = 'custom-context-menu';
    contextMenu.innerHTML = `
        <div class="custom-context-menu-item" id="ctx_open_location"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path></svg><span data-i18n="ctx_open_loc"></span></div>
        <div class="custom-context-menu-item" id="ctx_copy_cell"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span data-i18n="ctx_copy_cell"></span></div>`;
    document.body.appendChild(contextMenu);
    let ctxTarget = null;
    let ctxCellText = null;

    const copyTextToClipboard = async (text) => {
        if (navigator.clipboard?.writeText) {
            try {
                await navigator.clipboard.writeText(text);
                return;
            } catch (e) {}
        }

        const textarea = document.createElement('textarea');
        textarea.value = text;
        textarea.style.position = 'fixed';
        textarea.style.opacity = '0';
        textarea.style.pointerEvents = 'none';
        document.body.appendChild(textarea);
        textarea.focus();
        textarea.select();
        document.execCommand('copy');
        textarea.remove();
    };

    document.addEventListener('contextmenu', (e) => {
        const li = e.target.closest('.manage-list-item');
        const rowCol = e.target.closest('.row-col');
        if (li && rowCol) {
            const cb = li.querySelector('input[type="checkbox"]');
            if (cb && cb.dataset.path && cb.dataset.path !== "path_unknown") {
                e.preventDefault();
                ctxTarget = cb.dataset.path;
                ctxCellText = rowCol.textContent;
                contextMenu.querySelector('#ctx_open_location span').textContent = getMsg('ctx_open_loc');
                contextMenu.querySelector('#ctx_copy_cell span').textContent = getMsg('ctx_copy_cell');
                contextMenu.style.left = `${e.clientX}px`;
                contextMenu.style.top = `${e.clientY}px`;
                contextMenu.classList.add('show');
                const rect = contextMenu.getBoundingClientRect();
                if (rect.right > window.innerWidth) contextMenu.style.left = `${window.innerWidth - rect.width - 5}px`;
                if (rect.bottom > window.innerHeight) contextMenu.style.top = `${window.innerHeight - rect.height - 5}px`;
                return;
            }
        }
        contextMenu.classList.remove('show');
    });
    document.addEventListener('click', (e) => { if (!e.target.closest('.custom-context-menu')) contextMenu.classList.remove('show'); });
    document.addEventListener('scroll', () => contextMenu.classList.remove('show'), true);
    document.getElementById('ctx_open_location').addEventListener('click', () => {
        if (window.pywebview && ctxTarget) window.pywebview.api.open_file_location(ctxTarget);
        contextMenu.classList.remove('show');
    });
    document.getElementById('ctx_copy_cell').addEventListener('click', async () => {
        const text = ctxCellText;
        contextMenu.classList.remove('show');
        if (text !== null) await copyTextToClipboard(text);
    });

    initI18nKeys();

    const bindSettingAction = (key, action) => {
        const item = Array.from(document.querySelectorAll('#about_window .list-item, #setting_window .list-item')).find(el => {
            const h2 = el.querySelector('h2');
            return h2 && h2.getAttribute('data-i18n') === key;
        });
        
        if (item) {
            const btn = item.querySelector('button');
            const isAboutItem = item.closest('#about_window') !== null;

            if (isAboutItem) {
                item.style.cursor = 'pointer';
                item.dataset.action = key;
                item.addEventListener('click', action);
                return;
            }
            
            if (btn) {
                btn.addEventListener('click', action);
            } else {
                item.style.cursor = 'pointer';
                item.dataset.action = key;
                item.addEventListener('click', action);
            }
        }
    };

    bindSettingAction('key_product', async () => {
        if (!window.pywebview) return;
        try {
            const cfg = await window.pywebview.api.get_config();
            if (cfg?.api_key_configured ?? (typeof cfg?.api_key === "string" && cfg.api_key.trim() !== "")) {
                window.pywebview.api.show_alert(getMsg("title_prompt"), getMsg("msg_key_activated"), "info");
            }
        } catch (e) {}
    });

    bindSettingAction('web_official', () => window.pywebview?.api.open_website());
    
    bindSettingAction('update_check', () => {
        window.pywebview?.api.check_update().then(res => {
            if (res.error) window.pywebview.api.show_alert(getMsg("title_error"), getMsg("msg_update_fail"), "error");
            else if (res.has_update) window.pywebview.api.show_confirm(getMsg("title_prompt"), `${getMsg("msg_new_version")} ${res.latest}\n(${res.current} -> ${res.latest})`).then(ok => ok && window.pywebview.api.open_url(res.url));
            else window.pywebview.api.show_alert(getMsg("title_prompt"), `${getMsg("msg_latest_version")} ${res.current}`, "info");
        });
    });
    
    bindSettingAction('opt_reset', async () => {
        const api = window.pywebview?.api;
        if (!api) return;
        let saved = false;
        try {
            if (!await api.show_confirm(getMsg("title_prompt"), getMsg("opt_reset_desc"))) return;
            saved = await api.reset_config() === true;
        } catch (error) {
            console.error("PYAS reset:", error);
        }
        await api.show_alert(
            getMsg(saved ? "title_prompt" : "title_error"),
            getMsg(saved ? "msg_reset_success" : "msg_reset_failed"),
            saved ? "info" : "error"
        );
    });

    document.querySelectorAll('select.modern-select').forEach(buildCustomSelectElement);
    window.pyasThreatFlow = window.createThreatFlow?.({getMsg, renderDataGrid, getCheckedValues, requireCheckedItems, cols: cols.log});
    document.getElementById('threat_list_select')?.addEventListener('change', event => {
        if (event.target.value === 'view' && window.pyasThreatFlow?.startGraph()) {
            updateCustomSelectUI('threat_list_select', 'none');
        }
    });
    document.getElementById('threat_graph_select')?.addEventListener('change', event => {
        if (event.target.value === 'export') window.pyasThreatFlow?.exportCases();
        updateCustomSelectUI('threat_graph_select', 'none');
    });
    renderDataGrid('#scan_window', appState.virusResults, cols.virus, 'path', true);
    renderDataGrid('#taskmgr_window', [], cols.process, 'pid', false);
    renderDataGrid('#startup_window', [], cols.startup, 'id', false);
    renderDataGrid('#junk_window', [], cols.junk, 'path', true);
    renderDataGrid('#repair_window', [], cols.repair, 'id', true);
    renderDataGrid('#shredder_window', [], cols.shredder, 'id', false);
    renderDataGrid('#game_window', [], cols.fileList, 'path', false);
    renderDataGrid('#whitelist_window', [], cols.fileList, 'path', false);
    renderDataGrid('#quarantine_window', [], cols.fileList, 'path', false);
    renderDataGrid('#custom_protect_window', [], cols.fileList, 'path', false);
    renderDataGrid('#popup_window', [], cols.popup, 'value', false);
    renderDataGrid('#log_export_window', [], cols.log, 'id', true);
    renderDataGrid('#netmon_window', [], cols.netmon, 'pid', false);

    let pywebviewInitStarted = false;
    let pywebviewInitReady = false;
    let pywebviewInitAttempts = 0;
    let pywebviewInitTimer = null;
    const pywebviewInitDeadline = Date.now() + 30000;

    const reportStartupError = (stage, message) => {
        const text = String(message);
        console.error(`PYAS startup ${stage}:`, text);
        if (window.pywebview?.api?.report_ui_error) {
            window.pywebview.api.report_ui_error(stage, text).catch(() => {});
        }
    };

    const schedulePywebviewInit = (delay) => {
        clearTimeout(pywebviewInitTimer);
        pywebviewInitTimer = setTimeout(initializePywebview, delay);
    };

    const initializePywebview = async () => {
        if (pywebviewInitStarted || pywebviewInitReady || pywebviewInitAttempts >= 3) return;
        if (!window.pywebview?.api) {
            if (Date.now() < pywebviewInitDeadline) schedulePywebviewInit(250);
            else showStartupError("The Python interface bridge is unavailable. PYAS will attempt recovery.");
            return;
        }
        pywebviewInitStarted = true;
        pywebviewInitAttempts += 1;
        clearTimeout(pywebviewInitTimer);
        let timeoutId;
        let timedOut = false;
        let stage = 'get_config';
        const timeout = new Promise((_, reject) => {
            timeoutId = setTimeout(() => {
                timedOut = true;
                reject(new Error("Python interface initialization timed out"));
            }, 8000);
        });
        try {
            for (const error of (window.pyasStartupErrors || []).splice(0)) {
                reportStartupError(error.stage, error.message);
            }
            await Promise.race([(async () => {
                const cfg = await window.pywebview.api.get_config();
                if (timedOut) return;
                if (!cfg || typeof cfg !== 'object') throw new Error("Invalid configuration response");
                stage = 'ui_apply';
                const theme = cfg.theme || "white_switch";
                const lang = cfg.language || "english_switch";
                appState.firstLaunch = cfg.first_launch;
                applyTheme(theme);
                translateText(lang);
                updateCustomSelectUI('theme_select', theme);
                updateCustomSelectUI('lang_select', lang);
                switchByKey.forEach((toggle, key) => {
                    setConfigSwitch(toggle, key, cfg[key]);
                    if (appState.firstLaunch) toggle.disabled = true;
                });
                window.onGameMode(cfg.game_active);
                stage = 'init_ui_ready';
                const engineReady = await window.pywebview.api.init_ui_ready();
                if (!timedOut && typeof engineReady === "boolean") {
                    window.onEngineReady?.(engineReady);
                }
            })(), timeout]);
            pywebviewInitReady = true;
            closeStartupOverlay();
        } catch (err) {
            reportStartupError(stage, err?.message || err);
            showStartupError(`Interface initialization failed (${stage}): ${err?.message || err}`);
            if (pywebviewInitAttempts < 3) schedulePywebviewInit(500 * pywebviewInitAttempts);
        } finally {
            clearTimeout(timeoutId);
            pywebviewInitStarted = false;
        }
    };

    window.addEventListener('pywebviewready', initializePywebview);
    initializePywebview();


    let firstLaunchAttempted = false;
    let engineFailureShown = false;

    window.onEngineReady = async (ready) => {
        const api = window.pywebview.api;
        const toggles = switchByKey;
        if (ready !== true) {
            toggles.forEach((toggle, key) => toggle.disabled = gameActive && gameSwitches.has(key));
            if (!engineFailureShown) {
                engineFailureShown = true;
                await api.show_alert(getMsg("title_error"), getMsg("msg_engine_init_failed"), "error");
            }
            return;
        }
        if (!appState.firstLaunch || firstLaunchAttempted) return;
        firstLaunchAttempted = true;
        const sequence = ["autostart_switch", "suffix_switch", "process_switch", "suspend_switch", "load_switch", "document_switch", "system_switch", "network_switch", "driver_switch", "context_switch"];
        let complete = true;
        try {
            for (const key of sequence) {
                const toggle = toggles.get(key);
                let enabled = false;
                try {
                    enabled = await api.update_config(key, true) === true;
                } catch (error) {
                    console.error("PYAS first launch:", error);
                }
                if (toggle) {
                    setConfigSwitch(toggle, key, enabled);
                    toggle.disabled = gameActive && gameSwitches.has(key);
                }
                complete = complete && enabled;
                await new Promise(resolve => setTimeout(resolve, 100));
            }
            if (complete) {
                complete = await api.update_config("first_launch", false) === false;
            }
            if (complete) appState.firstLaunch = false;
        } catch (error) {
            complete = false;
            console.error("PYAS first launch:", error);
        } finally {
            toggles.forEach((toggle, key) => toggle.disabled = gameActive && gameSwitches.has(key));
        }
        if (!complete) {
            await api.show_alert(getMsg("title_error"), getMsg("msg_first_launch_incomplete"), "error");
        }
    };

});
