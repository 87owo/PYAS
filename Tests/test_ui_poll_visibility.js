const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = process.argv[2] || path.join(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'Interface/static/js/main.js'), 'utf8');
const start = source.indexOf('    let windowHidden = false;');
const end = source.indexOf('    const showInitializingGrid =', start);
assert.ok(start >= 0 && end > start, 'polling section not found in main.js');
const flush = async () => { for (let i = 0; i < 20; i++) await Promise.resolve(); };

function environment() {
    let nextId = 1;
    const timers = [];
    const listeners = [];
    const calls = {processes: 0, traffic: 0};
    const renders = [];
    const context = {
        window: {pywebview: {api: {
            get_process_list: () => {
                calls.processes++;
                return Promise.resolve([{name: 'p', pid: 1, created: 1, path: 'C:\\a.exe'}]);
            },
            get_traffic_list: () => {
                calls.traffic++;
                return Promise.resolve([]);
            }
        }}},
        document: {
            hidden: false,
            addEventListener: (name, handler) => { if (name === 'visibilitychange') listeners.push(handler); },
            querySelector: () => null,
            body: {classList: {contains: () => false}}
        },
        appState: {taskmgrActive: false, netmonActive: false, taskmgrTimer: null, netmonTimer: null},
        cols: {process: [], netmon: []},
        renderDataGrid: selector => renders.push(selector),
        formatTrafficRate: value => String(value),
        setTimeout: (callback, delay) => {
            const timer = {id: nextId++, callback, delay, cancelled: false};
            timers.push(timer);
            return timer;
        },
        clearTimeout: timer => { if (timer) timer.cancelled = true; },
        console
    };
    vm.createContext(context);
    vm.runInContext(
        source.slice(start, end) + '\nwindow.__ui = {fetchProcs, fetchNetmon};',
        context
    );
    const active = () => timers.filter(timer => !timer.cancelled);
    const fire = timer => { timer.cancelled = true; timer.callback(); };
    const visibility = hidden => {
        context.document.hidden = hidden;
        listeners.forEach(listener => listener());
    };
    const windowHidden = hidden => context.window.pyasWindowHidden(hidden);
    return {context, api: context.window.__ui, calls, renders, active, fire, visibility, windowHidden, listeners};
}

async function run() {
    assert.equal(environment().listeners.length, 1, 'expected one visibilitychange listener');
    assert.equal(typeof environment().context.window.pyasWindowHidden, 'function');

    // 窗口可见：进程列表保持原有的每秒轮询。
    const procs = environment();
    procs.context.appState.taskmgrActive = true;
    procs.api.fetchProcs();
    await flush();
    assert.equal(procs.calls.processes, 1);
    assert.deepEqual(procs.renders, ['#taskmgr_window']);
    assert.equal(procs.active().length, 1);
    assert.equal(procs.active()[0].delay, 1000);
    procs.fire(procs.active()[0]);
    await flush();
    assert.equal(procs.calls.processes, 2);
    assert.equal(procs.active().length, 1);

    // 窗口隐藏：清掉已排的定时器，直接调用也不再请求或重排定时器。
    procs.visibility(true);
    assert.equal(procs.active().length, 0);
    procs.api.fetchProcs();
    await flush();
    assert.equal(procs.calls.processes, 2);
    assert.equal(procs.active().length, 0);

    // 隐藏期间返回的在途请求不渲染、不重排定时器；窗口重新可见时立即刷新并只留一个定时器。
    const inFlight = environment();
    let resolveProcesses;
    inFlight.context.window.pywebview.api.get_process_list = () => {
        inFlight.calls.processes++;
        return new Promise(resolve => { resolveProcesses = resolve; });
    };
    inFlight.context.appState.taskmgrActive = true;
    inFlight.api.fetchProcs();
    assert.equal(inFlight.calls.processes, 1);
    inFlight.visibility(true);
    resolveProcesses([]);
    await flush();
    assert.equal(inFlight.active().length, 0);
    assert.equal(inFlight.renders.length, 0);
    inFlight.context.window.pywebview.api.get_process_list = () => {
        inFlight.calls.processes++;
        return Promise.resolve([]);
    };
    inFlight.visibility(false);
    await flush();
    assert.equal(inFlight.calls.processes, 2);
    assert.equal(inFlight.active().length, 1);

    // 连续可见事件不会叠加出第二个定时器。
    inFlight.visibility(false);
    await flush();
    assert.equal(inFlight.calls.processes, 3);
    assert.equal(inFlight.active().length, 1);

    // 托盘隐藏/恢复由 PYAS 主程序通知（此时 document.hidden 可能仍为 false），走同一套暂停/恢复逻辑。
    const tray = environment();
    tray.context.appState.taskmgrActive = true;
    tray.api.fetchProcs();
    await flush();
    assert.equal(tray.calls.processes, 1);
    assert.equal(tray.active().length, 1);
    tray.windowHidden(true);
    assert.equal(tray.active().length, 0);
    tray.api.fetchProcs();
    await flush();
    assert.equal(tray.calls.processes, 1);
    assert.equal(tray.active().length, 0);
    tray.windowHidden(true);
    assert.equal(tray.active().length, 0);
    tray.windowHidden(false);
    await flush();
    assert.equal(tray.calls.processes, 2);
    assert.equal(tray.active().length, 1);
    tray.windowHidden(false);
    await flush();
    assert.equal(tray.calls.processes, 2);
    assert.equal(tray.active().length, 1);

    // 托盘隐藏与页面隐藏叠加时，任一为隐藏都不恢复轮询。
    tray.context.document.hidden = true;
    tray.listeners.forEach(listener => listener());
    assert.equal(tray.active().length, 0);
    tray.context.document.hidden = false;
    tray.listeners.forEach(listener => listener());
    await flush();
    assert.equal(tray.calls.processes, 3);
    assert.equal(tray.active().length, 1);

    // 网络监控页同样响应托盘隐藏通知。
    const trayNet = environment();
    trayNet.context.appState.netmonActive = true;
    trayNet.api.fetchNetmon();
    await flush();
    assert.equal(trayNet.calls.traffic, 1);
    trayNet.windowHidden(true);
    assert.equal(trayNet.active().length, 0);
    trayNet.windowHidden(false);
    await flush();
    assert.equal(trayNet.calls.traffic, 2);
    assert.equal(trayNet.active().length, 1);

    // 勾选、右键菜单或拖拽列宽时的暂停刷新行为保持不变。
    const blocked = environment();
    blocked.context.document.querySelector = selector => selector === '#taskmgr_window .manage-widget'
        ? {gridState: {checkedSet: new Set(['1'])}} : null;
    blocked.context.appState.taskmgrActive = true;
    blocked.api.fetchProcs();
    await flush();
    assert.equal(blocked.calls.processes, 0);
    assert.equal(blocked.active().length, 1);

    // 切走页面后，已在途的响应不会再排下一次轮询。
    const switched = environment();
    switched.context.appState.taskmgrActive = true;
    switched.api.fetchProcs();
    await flush();
    switched.context.appState.taskmgrActive = false;
    switched.fire(switched.active()[0]);
    await flush();
    assert.equal(switched.calls.processes, 1);
    assert.equal(switched.active().length, 0);

    // 网络监控页遵循同一行为。
    const netmon = environment();
    netmon.context.appState.netmonActive = true;
    netmon.api.fetchNetmon();
    await flush();
    assert.equal(netmon.calls.traffic, 1);
    assert.equal(netmon.active().length, 1);
    netmon.visibility(true);
    assert.equal(netmon.active().length, 0);
    netmon.api.fetchNetmon();
    await flush();
    assert.equal(netmon.calls.traffic, 1);
    netmon.visibility(false);
    await flush();
    assert.equal(netmon.calls.traffic, 2);
    assert.equal(netmon.active().length, 1);

    console.log('UI polling visibility: hidden window pauses and visible window resumes checks passed');
}

run().catch(error => { console.error(error); process.exitCode = 1; });