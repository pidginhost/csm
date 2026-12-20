// Run with: node --test ui/login_test.js
// The login page themes itself and locks its submit button even when the
// browser blocks site storage.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPage } = require('./pagekit.js');

const blockedStorage = {
    getItem() { throw new Error('SecurityError'); },
    setItem() { throw new Error('SecurityError'); },
    removeItem() { throw new Error('SecurityError'); }
};

const FORM = '<form id="login-form" method="POST" action="/login"><input id="login-token" name="token">' +
    '<button type="submit" id="login-submit">Sign In</button></form>';

test('blocked storage still themes the login page and locks submit', () => {
    const page = loadPage(FORM, ['theme-init.js', 'login.js'], { globals: { localStorage: blockedStorage } });
    assert.match(page.document.body.className, /^theme-(light|dark) d-flex flex-column$/);
    page.document.getElementById('login-form').dispatchEvent(new page.window.Event('submit', { cancelable: true }));
    assert.equal(page.document.getElementById('login-submit').disabled, true);
});

test('the login page body follows the saved theme', () => {
    const page = loadPage(FORM, ['theme-init.js', 'login.js'], { storage: { 'csm-theme': 'light' } });
    assert.equal(page.document.documentElement.getAttribute('data-bs-theme'), 'light');
    assert.equal(page.document.body.className, 'theme-light d-flex flex-column');
});

test('login has a main landmark, a page heading and an announced error', () => {
    const html = require('node:fs').readFileSync(require('node:path').join(__dirname, 'templates/login.html'), 'utf8');
    const page = loadPage(html.replace(/\{\{[^{}]*\}\}/g, ''), []);
    assert.ok(page.document.querySelector('main h1'));
    assert.ok(page.document.querySelector('main .alert-danger[role="alert"]'));
});
