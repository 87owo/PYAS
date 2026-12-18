const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const root = process.argv[2] || path.join(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'Interface/static/js/main.js'), 'utf8');
const {AppI18n} = vm.runInNewContext(
    fs.readFileSync(path.join(root, 'Interface/static/js/i18n.js'), 'utf8') + '\nwindow',
    {window: {}}
);
const section = (start, end) => source.slice(source.indexOf(start), source.indexOf(end, source.indexOf(start)));
const protectionSource = section('    const protectionSwitches = ', '    let startupOverlayClosed');
const toggleSource = section("    document.querySelectorAll('.toggle-switch input').forEach", '    let shredderBusy');
const translationSource = section('    const translateText = ', '    const applyTheme = ');
const start = source.indexOf('    let pywebviewInitStarted = false;');
const end = source.indexOf('    let firstLaunchAttempted = false;', start);
const initSource = source.slice(start, end);
const firstLaunchSource = source.slice(end, source.lastIndexOf('\n});'));
const flush = async () => { for (let i = 0; i < 20; i++) await Promise.resolve(); };

function environment(api, firstLaunch = false) {
    const timers = [];
    const toggles = Array.from({length: 13}, () => ({checked: false, disabled: false}));
    const status = {
        key: 'status_protection_partial', textContent: '部分防護已關閉',
        getAttribute() { return this.key; },
        setAttribute(_, key) { this.key = key; }
    };
    const errors = [];
    const calls = [];
    const context = {
        window: {pywebview: {api}, pyasStartupErrors: [], addEventListener: (name, handler) => { context.readyHandler = handler; }},
        document: {
            querySelectorAll: selector => ({'.toggle-switch input': toggles, '[data-i18n]': [status]})[selector] ?? [],
            getElementById: id => id === 'home_protection_status' ? status : null,
            documentElement: {}
        },
        langMap: AppI18n.langMap,
        appState: {firstLaunch},
        applyTheme: value => calls.push(['theme', value]),
        updateCustomSelectUI: () => {},
        closeStartupOverlay: () => calls.push(['ready']),
        showStartupError: message => errors.push(message),
        console: {error: () => {}},
        getMsg: key => AppI18n.dict[context.appState.lang ?? 'english_switch'][key] ?? key,
        Date,
        setTimeout: (callback, delay) => {
            const timer = {callback, delay, cancelled: false};
            timers.push(timer);
            return timer;
        },
        clearTimeout: timer => { if (timer) timer.cancelled = true; }
    };
    vm.createContext(context);
    for (const toggle of toggles) toggle.addEventListener = (_, change) => { toggle.change = change; };
    vm.runInContext(protectionSource + toggleSource + translationSource + initSource, context);
    return {context, timers, toggles, status, errors, calls, fire(delay) {
        const timer = timers.find(timer => !timer.cancelled && timer.delay === delay);
        assert.ok(timer, `Expected timer ${delay}`);
        timer.cancelled = true;
        timer.callback();
    }};
}

async function run() {
    let configCalls = 0;
    const ready = environment({
        get_config: async () => { configCalls++; return {first_launch: false, cloud_switch: false}; },
        init_ui_ready: async () => {}, report_ui_error: async () => {}
    });
    await flush();
    ready.context.readyHandler();
    await flush();
    assert.equal(configCalls, 1);
    assert.equal(ready.calls.filter(call => call[0] === 'ready').length, 1);
    assert.equal(ready.toggles[9].checked, false);

    assert.equal(ready.status.textContent, 'Some protection features are turned off');

    const protectionKeys = ['process_switch', 'suspend_switch', 'load_switch', 'document_switch',
        'system_switch', 'network_switch', 'driver_switch'];
    const protectedConfig = Object.fromEntries(protectionKeys.map(key => [key, true]));
    let update = async (_, value) => value;
    const protectedApp = environment({
        get_config: async () => ({...protectedConfig, language: 'traditional_switch'}),
        init_ui_ready: async () => {}, update_config: (...args) => update(...args)
    });
    await flush();
    assert.equal(protectedApp.status.textContent, '此裝置已受到保護');
    for (const toggle of protectedApp.toggles.slice(0, protectionKeys.length)) {
        toggle.checked = false;
        await toggle.change();
        assert.equal(protectedApp.status.textContent, '部分防護已關閉');
        toggle.checked = true;
        await toggle.change();
        assert.equal(protectedApp.status.textContent, '此裝置已受到保護');
    }
    const processToggle = protectedApp.toggles[0];
    let settle;
    update = () => new Promise(resolve => { settle = resolve; });
    processToggle.checked = false;
    const pending = processToggle.change();
    assert.equal(protectedApp.status.key, 'status_protected');
    settle(true);
    await pending;
    assert.equal(processToggle.checked, true);
    assert.equal(protectedApp.status.key, 'status_protected');

    update = async (_, value) => value;
    processToggle.checked = false;
    await processToggle.change();
    update = async () => { throw new Error('Update failed'); };
    processToggle.checked = true;
    await processToggle.change();
    assert.equal(processToggle.checked, false);
    assert.equal(protectedApp.status.key, 'status_protection_partial');

    for (const [language, messages] of Object.entries(AppI18n.dict)) {
        assert.ok(messages.status_protection_partial);
        vm.runInContext(`translateText(${JSON.stringify(language)})`, protectedApp.context);
        assert.equal(protectedApp.status.textContent, messages.status_protection_partial);
    }

    let attempts = 0;
    const failed = environment({
        get_config: async () => { attempts++; throw new Error('Config unavailable'); },
        init_ui_ready: async () => {}, report_ui_error: async () => {}
    });
    await flush();
    failed.fire(500);
    await flush();
    failed.fire(1000);
    await flush();
    failed.context.readyHandler();
    await flush();
    assert.equal(attempts, 3);
    assert.equal(failed.calls.length, 0);
    assert.equal(failed.errors.length, 3);

    let resolveOld;
    let lateCalls = 0;
    const late = environment({
        get_config: () => {
            lateCalls++;
            if (lateCalls === 1) return new Promise(resolve => { resolveOld = resolve; });
            return Promise.resolve({first_launch: false, cloud_switch: false, theme: 'fresh'});
        },
        init_ui_ready: async () => {}, report_ui_error: async () => {}
    });
    late.fire(8000);
    await flush();
    resolveOld({first_launch: true, theme: 'stale'});
    await flush();
    assert.equal(late.calls.length, 0);
    late.fire(500);
    await flush();
    assert.deepEqual(late.calls.filter(call => call[0] === 'theme'), [['theme', 'fresh']]);

    const updates = [];
    const first = environment({
        get_config: async () => ({first_launch: true, cloud_switch: false}),
        init_ui_ready: async () => {}, report_ui_error: async () => {},
        update_config: async (key, value) => { updates.push([key, value]); return value; },
        show_alert: async () => {}
    }, true);
    await flush();
    vm.runInContext(firstLaunchSource, first.context);
    let finished = false;
    const launch = first.context.window.onEngineReady(true).then(() => { finished = true; });
    for (let i = 0; i < 30 && !finished; i++) {
        await flush();
        if (!finished) first.fire(100);
    }
    await launch;
    assert.equal(updates.some(([key, value]) => key === 'cloud_switch' && value), false);
    assert.equal(first.toggles[9].checked, false);
    assert.equal(first.toggles[9].disabled, false);
    assert.deepEqual(updates.at(-1), ['first_launch', false]);
    assert.equal(first.status.key, 'status_protected');

    const incompleteUpdates = [];
    const alerts = [];
    const incomplete = environment({
        get_config: async () => ({first_launch: true, document_switch: true}),
        init_ui_ready: async () => {},
        update_config: async (key, value) => {
            incompleteUpdates.push([key, value]);
            return key !== 'driver_switch';
        },
        show_alert: async (...args) => { alerts.push(args); }
    }, true);
    await flush();
    assert.equal(incomplete.toggles[3].checked, true);
    vm.runInContext(firstLaunchSource, incomplete.context);
    await incomplete.context.window.onEngineReady(false);
    assert.equal(incompleteUpdates.length, 0);
    assert.equal(alerts[0][1], AppI18n.dict.english_switch.msg_engine_init_failed);
    let setupDone = false;
    const setup = incomplete.context.window.onEngineReady(true).then(() => { setupDone = true; });
    for (let i = 0; i < 30 && !setupDone; i++) {
        await flush();
        if (!setupDone) incomplete.fire(100);
    }
    await setup;
    assert.equal(incompleteUpdates.some(([key]) => key === 'first_launch'), false);
    assert.equal(incomplete.context.appState.firstLaunch, true);
    assert.equal(alerts[1][1], AppI18n.dict.english_switch.msg_first_launch_incomplete);
    assert.equal(incomplete.status.key, 'status_protection_partial');

    const startReset = source.indexOf("    bindSettingAction('opt_reset'");
    const endReset = source.indexOf('    document.querySelectorAll(', startReset);
    let reset;
    const resetAlerts = [];
    const api = {
        show_confirm: async () => true,
        reset_config: async () => false,
        show_alert: async (...args) => { resetAlerts.push(args); }
    };
    vm.runInNewContext(source.slice(startReset, endReset), {
        bindSettingAction: (_, callback) => { reset = callback; },
        getMsg: key => key,
        window: {pywebview: {api}},
        console: {error: () => {}}
    });
    await reset();
    assert.equal(resetAlerts[0][1], 'msg_reset_failed');
    api.reset_config = async () => true;
    await reset();
    assert.equal(resetAlerts[1][1], 'msg_reset_success');
    console.log('UI startup and settings: bootstrap, partial first launch, engine failure and reset checks passed');
}

run().catch(error => { console.error(error); process.exitCode = 1; });
