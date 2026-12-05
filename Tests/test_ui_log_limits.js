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
console.log('5 log UI cases passed (threshold, line trimming, oversized entry, table limit, export hidden selections)');
