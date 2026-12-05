const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const root = process.argv[2] || path.join(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'Interface/static/js/main.js'), 'utf8');
const start = source.indexOf('    let pywebviewInitStarted = false;');
const end = source.indexOf('    window.onEngineReady = async () =>', start);
const initSource = source.slice(start, end);
const firstLaunchSource = source.slice(end, source.lastIndexOf('\n});'));
const flush = async () => { for (let i = 0; i < 20; i++) await Promise.resolve(); };

function environment(api, firstLaunch = false) {
    const timers = [];
    const toggles = Array.from({length: 13}, () => ({checked: false, disabled: false}));
    const errors = [];
    const calls = [];
    const context = {
        window: {pywebview: {api}, pyasStartupErrors: [], addEventListener: (name, handler) => { context.readyHandler = handler; }},
        document: {querySelectorAll: () => toggles},
        appState: {firstLaunch},
        applyTheme: value => calls.push(['theme', value]),
        translateText: value => calls.push(['lang', value]),
        updateCustomSelectUI: () => {},
        closeStartupOverlay: () => calls.push(['ready']),
        showStartupError: message => errors.push(message),
        console: {error: () => {}},
        Date,
        setTimeout: (callback, delay) => {
            const timer = {callback, delay, cancelled: false};
            timers.push(timer);
            return timer;
        },
        clearTimeout: timer => { if (timer) timer.cancelled = true; }
    };
    vm.createContext(context);
    vm.runInContext(initSource, context);
    return {context, timers, toggles, errors, calls, fire(delay) {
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
        update_config: async (key, value) => { updates.push([key, value]); return value; }
    }, true);
    await flush();
    vm.runInContext(firstLaunchSource, first.context);
    let finished = false;
    const launch = first.context.window.onEngineReady().then(() => { finished = true; });
    for (let i = 0; i < 30 && !finished; i++) {
        await flush();
        if (!finished) first.fire(100);
    }
    await launch;
    assert.equal(updates.some(([key, value]) => key === 'cloud_switch' && value), false);
    assert.equal(first.toggles[9].checked, false);
    assert.equal(first.toggles[9].disabled, false);
    console.log('UI startup: 4 scenarios passed (bridge deduplication, bounded retry, stale response, cloud first launch)');
}

run().catch(error => { console.error(error); process.exitCode = 1; });
