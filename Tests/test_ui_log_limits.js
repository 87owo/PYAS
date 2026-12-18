const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const source = fs.readFileSync(path.join(__dirname, '../Interface/static/js/main.js'), 'utf8');
const start = source.indexOf('    window.updateLogs = (entry) => {');
const end = source.indexOf('    window.triggerContextScan', start);
assert(start >= 0 && end > start);

const widget = {value: '', scrollTop: 0, scrollHeight: 1};
const context = {
    window: {},
    document: {querySelector: () => widget, getElementById: () => null},
    getMsg: value => value,
    closeStartupOverlay: () => {},
    refreshLogExport: () => {},
};
vm.createContext(context);
vm.runInContext(source.slice(start, end), context);
const entry = {time_str: 'now', level: 'INFO', action: 'sample', detail: 'new', operate: null, success: true};

widget.value = 'x'.repeat(95000) + '\n';
context.window.updateLogs(entry);
assert(widget.value.length > 90000 && widget.value.length <= 100000);

widget.value = ('x'.repeat(99) + '\n').repeat(1100);
context.window.updateLogs(entry);
assert(widget.value.length <= 90000 && widget.value.length > 89000);
assert(widget.value.includes('Detail: new'));

widget.value = '';
context.window.updateLogs({...entry, detail: 'a'.repeat(150000)});
assert(widget.value.length <= 90000 && widget.value.length > 0);

assert(source.includes('const MAX_ITEMS = 1000;'));
const selected = new Set(Array.from({length: 10000}, (_, index) => String(index)));
context.document.querySelector = () => ({gridState: {checkedSet: selected}});
context.document.querySelectorAll = () => [];
const getterStart = source.indexOf('    const getCheckedValues =');
const getterEnd = source.indexOf('    const formatSize =', getterStart);
vm.runInContext(source.slice(getterStart, getterEnd) + '\nwindow.getCheckedValues = getCheckedValues;', context);
assert.strictEqual(context.window.getCheckedValues('#log_export_window').length, 10000);

async function testEntrySelection() {
    const list = {parentElement: {scrollTop: 0}, addEventListener() {}};
    const checkbox = {addEventListener() {}};
    const header = {querySelector: () => checkbox, querySelectorAll: () => []};
    const grid = {
        style: {setProperty() {}}, insertBefore() {}, querySelector: () => header
    };
    let active = true;
    const requests = [];
    const entry = id => ({
        id, time_str: id === 'new' ? '2026-12-18 10:01:00' : '2026-12-18 10:00:59',
        level: 'INFO', action: 'test'
    });
    const gridStart = source.indexOf('    const renderDataGrid =');
    const gridEnd = source.indexOf('    const getCheckedValues =', gridStart);
    const refreshStart = source.indexOf('    let logExportRequest =');
    const refreshEnd = source.indexOf('    const switchPage =', refreshStart);
    const context = {
        window: {pywebview: {api: {get_logs: () => new Promise(resolve => requests.push(resolve))}}},
        document: {
            getElementById: () => ({classList: {contains: () => active}}),
            createElement: () => header,
            querySelector: selector => ({
                '#log_export_window .manage-list': list, '#log_export_window .manage-widget': grid
            })[selector]
        },
        cols: {log: [{key: 'time_str', label: 'col_date'}]},
        escapeHtml: String, getMsg: String, formatMsg: String,
        console
    };
    vm.createContext(context);
    vm.runInContext(source.slice(gridStart, gridEnd) + source.slice(refreshStart, refreshEnd) +
        '\nwindow.refresh = refreshLogExport;', context);

    const enter = context.window.refresh(true);
    const ids = grid.gridState.checkedSet;
    assert.strictEqual(grid.gridState.sortKey, 'time_str');
    assert.strictEqual(grid.gridState.sortAsc, false);
    assert(header.innerHTML.includes('▼'));
    assert.deepStrictEqual([...ids], []);
    requests.shift()([entry('old')]);
    await enter;
    assert.deepStrictEqual([...ids], ['old']);
    assert.strictEqual(checkbox.checked, true);
    ids.delete('old');
    grid.renderData();
    const live = context.window.refresh();
    requests.shift()([entry('old'), entry('new')]);
    await live;
    assert.deepStrictEqual([...ids], []);

    const oldRequest = context.window.refresh();
    active = false;
    await context.window.refresh();
    assert.strictEqual(requests.length, 1);
    active = true;
    const reenter = context.window.refresh(true);
    const newest = context.window.refresh();
    const [resolveOld, resolveEntry, resolveNewest] = requests.splice(0);
    resolveNewest([entry('new'), entry('old'), ...Array.from({length: 1000}, (_, i) => entry(i))]);
    await newest;
    resolveOld([entry('old')]);
    resolveEntry([entry('old'), entry('new')]);
    await Promise.all([oldRequest, reenter]);
    assert.strictEqual(ids.size, 1002);
    assert(ids.has('new'));
    assert.strictEqual(grid.gridState.lastDisplayData[0].id, 'new');
    assert.strictEqual(checkbox.checked, true);
}

testEntrySelection().then(() => console.log('Log limits, re-entry selection and live refresh checks passed'))
    .catch(error => { console.error(error); process.exitCode = 1; });
