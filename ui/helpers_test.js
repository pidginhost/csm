// Run with: node --test ui/helpers_test.js
// Pages put the output of these helpers straight into markup, so each one
// must return escaped or empty text whatever it is given.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage, SHARED } = require('./pagekit.js');

test('escaping keeps zero and false', () => {
    const CSM = loadPage('', SHARED).window.CSM;
    assert.equal(CSM.esc(0), '0');
    assert.equal(CSM.esc(false), 'false');
    assert.equal(CSM.esc(null), '');
    assert.equal(CSM.esc(undefined), '');
    assert.equal(CSM.attr(0), '0');
    assert.equal(CSM.esc('<a href="x">'), '&lt;a href=&quot;x&quot;&gt;');
});

test('an unreadable time shows nothing rather than the raw value', () => {
    const CSM = loadPage('', SHARED).window.CSM;
    assert.equal(CSM.timeAgo('<img src=x onerror=alert(1)>'), '');
    assert.equal(CSM.timeAgo('not a time'), '');
    assert.equal(CSM.timeAgo(''), '');
    assert.equal(CSM.timeAgo(new Date(Date.now() - 120000).toISOString()), '2m ago');
});

test('text order is the default sort order, whatever the locale', () => {
    const CSM = loadPage('', SHARED).window.CSM;
    const words = ['beta', 'Zulu', 'alpha', '_x', 'Alpha', 'é', 'e', '(unknown)', '10', '9', 'alpha'];
    assert.deepEqual(words.sort(CSM.compareText),
        ['(unknown)', '10', '9', 'Alpha', 'Zulu', '_x', 'alpha', 'alpha', 'beta', 'e', 'é']);
    assert.equal(CSM.compareText('a', 'a'), 0);
    assert.ok(CSM.compareText('Z', 'a') < 0, 'upper case sorts before lower case');
    assert.ok(CSM.compareText('é', 'f') > 0, 'accented letters sort after ASCII');
});

test('digit runs group in threes from the right', () => {
    const CSM = loadPage('', SHARED).window.CSM;
    const cases = [['', ''], ['7', '7'], ['999', '999'], ['1000', '1,000'], ['123456', '123,456'],
        ['1234567', '1,234,567'], ['12345678901234567890123', '12,345,678,901,234,567,890,123']];
    for (const [digits, want] of cases) assert.equal(CSM.groupDigits(digits), want, digits);
    const long = '1'.repeat(50000);
    assert.match(CSM.groupDigits(long), /^11(?:,111)+$/);
    assert.equal(CSM.groupDigits(long).replace(/,/g, ''), long);
});

test('numbers group by hand when the browser cannot format them', () => {
    const page = loadPage('', SHARED);
    // The page's own number prototype; the window's Number is the host's.
    page.run('(0).constructor.prototype.toLocaleString = function () { throw new RangeError("no locale data"); }');
    const CSM = page.window.CSM;
    const cases = [[0, '0'], [999, '999'], [1000, '1,000'], [-1234, '-1,234'], [1234567.891, '1,234,567.891'],
        [-0.5, '-0.5'], [123456789012345680000, '123,456,789,012,345,680,000'], [1e21, '1e+21'], [-1.5e300, '-1.5e+300']];
    for (const [n, want] of cases) assert.equal(CSM.formatNumber(n), want, String(n));
});

test('middle truncation takes a whole-number budget and leaves text whole without one', () => {
    const CSM = loadPage('', SHARED).window.CSM;
    const text = 'abcdefghij';
    assert.equal(CSM.truncateMiddle(text, 5), 'ab\u2026ij');
    assert.equal(CSM.truncateMiddle(text, 5.9), 'ab\u2026ij');
    assert.equal(CSM.truncateMiddle(text, '5'), 'ab\u2026ij');
    assert.equal(CSM.truncateMiddle(text, 1), '\u2026');
    assert.equal(CSM.truncateMiddle(text, 10), text);
    for (const none of [undefined, null, '', 'x', Number.NaN, 0, -3, Infinity, -Infinity, 2 ** 31, 2 ** 32 + 5, 1e20]) {
        assert.equal(CSM.truncateMiddle(text, none), text, String(none));
    }
    assert.equal(CSM.truncateMiddle(null, 5), '');
});

test('a value that is not a number formats as blank', () => {
    const CSM = loadPage('', SHARED).window.CSM;
    assert.equal(CSM.formatNumber('<b>1</b>'), '');
    assert.equal(CSM.formatNumber(Number.NaN), '');
    assert.equal(CSM.formatNumber(Infinity), '');
    assert.equal(CSM.formatNumber(null), '');
    assert.equal(CSM.formatNumber(0), '0');
    assert.equal(CSM.formatNumber('12'), (12).toLocaleString());
});
