#!/usr/bin/env python3
"""Exercise the shipped rules with a real ModSecurity and PHP.

Apache with ModSecurity 2 (default, Debian) requires apache2,
libapache2-mod-security2, libapache2-mod-php and python3. Nginx with
ModSecurity 3 (--nginx) requires nginx, its ModSecurity module, php-cli and
python3. Run in a disposable Linux environment; no host web server
configuration is used. --conf also takes the rules file CSM installs.
"""

import argparse
from functools import partial
import http.client
import json
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time
from urllib.parse import quote, urlencode


ROOT = Path(__file__).resolve().parents[1]
WEAK = "litespeed_role=1; litespeed_hash=Ab3Xz9"
STRONG = "litespeed_role=1; litespeed_hash=" + "Ab3Xz9" * 5 + "a1"


def role_simulation_cases():
    for method in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"):
        yield method + " users", method, "/wp-json/wp/v2/users", WEAK, {}, True
        yield method + " public", method, "/shop/", WEAK, {}, method not in ("GET", "HEAD")
        yield method + " fixed hash", method, "/shop/", STRONG, {}, False
        yield method + " fixed hash users", method, "/wp-json/wp/v2/users", STRONG, {}, False
        yield method + " no cookies", method, "/shop/", "", {}, False
    for role in ("%31", "+1", "1.0", "1e0", "%201", "1%20"):
        yield "role " + role, "POST", "/", "litespeed_role=" + role + "; litespeed_hash=Ab3Xz9", {}, True
    for name in ("litespeed.role", "litespeed role", "litespeed[role"):
        yield "role alias " + name, "POST", "/", name + "=1; litespeed_hash=Ab3Xz9", {}, True
    for name in ("litespeed.hash", "litespeed hash", "litespeed[hash"):
        yield "hash alias " + name, "POST", "/", "litespeed_role=1; " + name + "=Ab3Xz9", {}, True
    for value in ("%41b3Xz9", "%41%62%33%58%7a%39", "+123456", "123456.0", "1.23456e5", "1.23456e+5", "1.23456e%2b5", "00000000000000000000000000123456", "%20123456%20"):
        yield "hash " + value, "POST", "/", "litespeed_role=1; litespeed_hash=" + value, {}, True
    for suffix in ("_method=POST", "%5fmethod=POST", ".method=POST", "+_method=POST", "_method=post"):
        yield "query override " + suffix, "GET", "/wp-json/wp/v2/plugins?" + suffix, WEAK, {}, True
    for header in ("X-HTTP-Method-Override", "X_HTTP_Method_Override", "X.HTTP.Method.Override"):
        yield "header override " + header, "GET", "/wp-json/wp/v2/plugins", WEAK, {header: "POST"}, True
    for uri in ("/wp-admin", "/wp-admin?x=1", "/blog/wp-admin/", "/wp-admin/../wp-admin/users.php", "/wp-json/wp/v2/users/me", "/?rest_route=wp/v2/users", "/?rest.route=/wp/v2/users", "/?+rest_route=/wp/v2/users", "/?rest_route=%2Fwp%2Fv2%2Fusers"):
        yield "privileged " + uri, "GET", uri, WEAK, {}, True
    for uri in ("/", "/shop/product/", "/wp-json/wp/v2/posts", "/?next=/wp-admin/", "/?next=/wp-json/wp/v2/users", "/?next=rest_route=/wp/v2/users", "/wp-json/wp/v2/users-guide", "/?rest_route=/wp/v2/users-guide", "/?rest_route=/wp/v2/posts"):
        yield "crawler " + uri, "GET", uri, WEAK, {}, False
    for cookie in ("litespeed_role=1", "litespeed_hash=Ab3Xz9", "other_role=1; litespeed_hash=Ab3Xz9", "litespeed_role=1; other_hash=Ab3Xz9", STRONG):
        yield "unrelated " + cookie, "POST", "/", cookie, {}, False


SESSION = "wordpress_logged_in_0123456789abcdef=admin%7C1789000000%7Ctoken%7Chmac"


def user_enumeration_cases():
    for uri in ("/wp-json/wp/v2/users", "/wp-json/wp/v2/users/", "//wp-json/wp/v2/users/", "/wp-json/wp/v2/users/1", "/wp-json/wp/v2/users?per_page=100", "/WP-JSON/WP/V2/USERS", "/blog/wp-json/wp/v2/users", "/wp-json/wp/v2/%75sers"):
        yield "anonymous " + uri, "GET", uri, "", {}, True
    for uri in ("/?rest_route=/wp/v2/users", "/?rest_route=wp/v2/users", "/?rest_route=%2Fwp%2Fv2%2Fusers", "/?rest_route=/wp/v2/users/1", "/?rest_route=/WP/V2/Users"):
        yield "anonymous query " + uri, "GET", uri, "", {}, True
    for name in ("rest.route", "rest%20route", "+rest_route", "rest[route"):
        yield "rest_route alias " + name, "GET", "/?" + name + "=/wp/v2/users", "", {}, True
    for uri in ("/wp-json/wp/v2/users%5C", "/?rest_route=/wp/v2/users%5C", "/?rest_route=/wp/v2/users%5C%5C/"):
        yield "trailing backslash " + uri, "GET", uri, "", {}, True
    yield "anonymous write", "POST", "/wp-json/wp/v2/users/me/application-passwords", "", {}, True
    # Only the logged-in cookie exempts: WordPress sets the others for visitors
    # and a cookie value is not a cookie name.
    for cookie in ("wp-settings-1=libraryContent%3Dbrowse", "wordpress_test_cookie=WP%20Cookie%20check", "a=wordpress_logged_in_0123456789abcdef", "wordpress_sec_0123456789abcdef=x"):
        yield "visitor cookie " + cookie, "GET", "/wp-json/wp/v2/users", cookie, {}, True
    nonce = {"X-WP-Nonce": "0123456789"}
    yield "admin application password", "POST", "/wp-json/wp/v2/users/me/application-passwords?_locale=user", SESSION, nonce, False
    yield "admin profile", "GET", "/wp-json/wp/v2/users/me?context=edit&_locale=user", "wp-settings-1=x; " + SESSION + "; wp-settings-time-1=1", nonce, False
    yield "editor author list", "GET", "/wp-json/wp/v2/users?who=authors&per_page=100", SESSION, nonce, False
    yield "admin query route", "GET", "/?rest_route=/wp/v2/users/me", SESSION, nonce, False
    yield "application password client", "GET", "/wp-json/wp/v2/users/me", "", {"Authorization": "Basic YWRtaW46eHh4eA=="}, False
    yield "session without nonce", "GET", "/wp-json/wp/v2/users", SESSION, {}, False
    yield "empty session presence", "GET", "/wp-json/wp/v2/users", "wordpress_logged_in_fixture=", {}, False
    # Exercise ModSecurity's parsing of separate Cookie fields, including a
    # session after other fields. This probes the collection, not HTTP/2 framing
    # or PHP's separate handling of repeated HTTP/1.1 headers.
    for cookies in (("wp-settings-1=x", SESSION), (SESSION, "wp-settings-1=x"), ("a=b", "c=d", SESSION)):
        yield "split session " + repr(cookies), "GET", "/wp-json/wp/v2/users", cookies, {}, False
    yield "split visitor cookies", "GET", "/wp-json/wp/v2/users", ("a=b", "c=d"), {}, True
    yield "anonymous after session", "GET", "/wp-json/wp/v2/users", "", {}, True
    for uri in ("/", "/shop/", "/wp-json/wp/v2/posts", "/wp-json/wp/v2/users-guide", "/wp-json/wp/v2/usersx", "/?rest_route=/wp/v2/users-guide", "/?rest_route=/wp/v2/posts", "/?next=/wp-json/wp/v2/users", "/?redirect_to=/wp/v2/users", "/wp-login.php?redirect_to=%2Fwp-json%2Fwp%2Fv2%2Fusers", "/wp/v2/users", "/docs/wp/v2/users", "/?rest_route=/custom/wp/v2/users", "/?rest_route=/wp-json/wp/v2/users", "/?rest_route=/custom/../wp/v2/users", "/?rest_route=%252Fwp%252Fv2%252Fusers", "/?rest_route=/wp/v2/users%252Fguide", "/?rest_route=/wp/v2/users%5Cguide"):
        yield "unrelated " + uri, "GET", uri, "", {}, False


def user_enumeration_disabled_cases():
    # Removing the public deny ID must still disable both route forms, even
    # when its non-disruptive helper rules remain installed.
    for name, method, uri, cookie, headers, _ in user_enumeration_cases():
        yield name, method, uri, cookie, headers, False


def combined_cases():
    # A session exemption must not disable the independent virtual patches.
    for cookie in (SESSION, "wordpress_logged_in_fixture="):
        for uri in ("/wp-json/wp/v2/users", "/?rest_route=/wp/v2/users"):
            yield "session with weak simulation", "GET", uri, cookie + "; " + WEAK, {}, True
    yield "visitor with strong simulation", "GET", "/wp-json/wp/v2/users", STRONG, {}, True
    yield "session with strong simulation", "GET", "/wp-json/wp/v2/users", SESSION + "; " + STRONG, {}, False


META_CRAWLER = "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)"
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


def crawler_action_cases():
    crawlers = (META_CRAWLER, "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)", "mozilla/5.0 (compatible; claudebot/1.0)", "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)", BROWSER + " (compatible; meta-webindexer/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler))", "Mozilla/5.0 (compatible; SERankingBacklinksBot/1.0; +https://seranking.com/backlinks-crawler)")
    actions = ("/shop/?add-to-cart=123", "/shop/page/2/?filter_color=white&query_type_color=or&add-to-cart=123", "/?ADD-TO-CART=1", "/shop/?add_to_wishlist=9&_wpnonce=0123456789", "/wishlist/?remove_from_wishlist=9", "/cart/?remove_item=0123456789abcdef&_wpnonce=0123456789", "/cart/?paged=2&undo_item=0123456789abcdef")
    for agent in crawlers:
        for uri in actions:
            yield "crawler action " + uri, "GET", uri, "", {"User-Agent": agent}, True
    yield "crawler action HEAD", "HEAD", actions[0], "", {"User-Agent": META_CRAWLER}, True
    for uri in ("/", "/shop/", "/shop/?filter_color=white&query_type_color=or", "/?s=add-to-cart=1", "/shop/?quick-add-to-cart=1", "/shop/?next=%26add-to-cart%3D1", "/add-to-cart=1/"):
        yield "crawler page " + uri, "GET", uri, "", {"User-Agent": META_CRAWLER}, False
    others = (BROWSER, "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "AdsBot-Google (+http://www.google.com/adsbot.html)", "Mozilla/5.0 (compatible; ChatGPT-User/1.0; +https://openai.com/bot)", "Mozilla/5.0 (Linux; Android 11; CUBOT NOTE 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36")
    for agent in others:
        for uri in actions:
            yield "other client action " + uri, "GET", uri, "", {"User-Agent": agent}, False
    for agent in ("ChatGPTBot/1.0", "GPTBot-Preview/1.0", "Preview/1.0 (+https://example.org/gptbot)"):
        yield "unrelated client " + agent, "GET", actions[0], "", {"User-Agent": agent}, False
    yield "no client name", "GET", actions[0], "", {}, False


AJAX = "/wp-admin/admin-ajax.php"
CSV = "/wp-content/plugins/wp-automatic/inc/csv.php"
CACHE = "/wp-content/plugins/litespeed-cache/guest.vary.php"
PLUGIN_PATCHES = ("9900100", "9900101", "9900103", "9900104", "9900106")


def spellings(path):
    """The path as sent, with one encoded letter, a further path and doubled or dotted slashes.

    Dot segments encoded twice are plain names to the server, so the script in
    front of them still runs.
    """
    last = path.rindex("/") + 1
    tail = "/%252e%252e" * path.count("/") + "/x"
    yield path
    yield path[:last] + "%%%02x" % ord(path[last]) + path[last + 1:]
    yield "/%%%02x" % ord(path[1]) + path[2:]
    yield path + "/x"
    yield path[:last] + "/" + path[last:]
    yield path[:last] + "./" + path[last:]
    yield path + tail
    yield path[:last] + "%%%02x" % ord(path[last]) + path[last + 1:] + tail
    yield path[:last] + "/" + path[last:] + tail
    yield path[:last] + "./" + path[last:] + tail
    yield path[:last] + "x/../" + path[last:] + tail


def encoded_slash_cases():
    # AllowEncodedSlashes NoDecode passes %2f on, so the dot segments stay part
    # of one name and the script in front of them runs.
    for path in ("/wp-content/uploads/evil.php", "/wp-content/upgrade/x/evil.php", "/wp-content/languages/evil.php", "/vendor/phpunit/x/eval-stdin.php",
                 "/wp-content/plugins/backup-backup/includes/backup-heart.php", "/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php"):
        tail = "/" + "..%2f" * path.count("/") + "x"
        yield "encoded slash " + path, "GET", path + tail, "", {}, True
        yield "encoded slash and letter " + path, "GET", "/%%%02x" % ord(path[1]) + path[2:] + tail, "", {}, True
        # Apache resolves these to the script with "/x" behind it.
        yield "mixed dots " + path, "GET", path + "//.%2f../../%2e%252e//../x", "", {}, True


def plugin_patch_probes(port, error_log):
    popup = {"action": "ls_get_popup_markup"}
    members = {"action": "um_get_members", "directory_id": "b9238", "page": "1", "nonce": "0123456789"}
    cases = [(CSV, {"q": q}, "9900100") for q in (
        "1 UNION SELECT user_pass FROM wp_users", "1 union select user_pass from wp_users", "1 uNiOn\tSeLeCt 1",
        "select 1 INTO OUTFILE '/tmp/x'", "select LOAD_FILE('/etc/passwd')", "select 1 from INFORMATION_SCHEMA.tables")]
    cases += [(AJAX, {**popup, key: value}, "9900101") for key, value in (
        ("id", "1) UNION SELECT 1"), ("id", "1)/**/union/**/select/**/1"), ("id[where]", "1)and+(SELECT 6416 FROM (SELECT(SLEEP(5)))nEiK)-- vqlq"),
        ("id[where]", "1) and (select sleep(5))"), ("id", "1;DROP TABLE wp_users"), ("id", "1;delete from wp_users"),
        ("id", "1;update`wp_users`set user_pass=1"), ("id", "1;insert into wp_users values(1)"), ("id", "information_schema"))]
    cases += [(AJAX, {**members, key: value}, "9900104") for key, value in (
        ("sorting", "user_login UNION SELECT 1"), ("sorting", "user_login union/**/all/**/select 1"),
        ("sorting", "1 /*!50000UNION*/ /*!50000SELECT*/ 1"), ("search", "x') UNION(SELECT 1)"),
        ("sorting", "x UNION" + " " * 40000 + "SELECT 1"), ("sorting", "x ORDER BY a,b,c"), ("sorting", "x order by a,b,c"), ("sorting", "INFORMATION_SCHEMA"),
        ("sorting", "user_login' AND SLEEP(5)-- -"), ("sorting", "x' AND (SELECT 6416 FROM (SELECT(SLEEP(5)))nEiK)-- vqlq"), ("sorting", "x' or sleep/**/(5)#"),
        ("sorting", "x' or sleep/*a*/(5)#"), ("sorting", "x' or /*!50000sleep*/(5)#"), ("sorting", "x' OR IF(1=1,BENCHMARK(5000000,MD5(1)),0)#"), ("sorting", "x' or\tget_lock ('a',5)#"),
        ("sorting", "x' or sleep" + " " * 40000 + "(5)#"), ("sorting", "sleep " * 6000 + "sleep(5)"))]
    # Every spelling of the address that reaches the script.
    cases += [(path, fields, rule) for target, fields, rule in (
        (CSV, {"q": "1 union select 1"}, "9900100"), (AJAX, {**popup, "id": "1) union select 1"}, "9900101"), (CACHE, {"file": "../../wp-config"}, "9900103"),
        (AJAX, {**members, "sorting": "x' or sleep(5)#"}, "9900104")) for path in spellings(target)]
    cases += [("/blog" + AJAX, {**members, "sorting": "x' or sleep(5)#"}, "9900104")]
    # What the plugins themselves send, and visitors searching for these words.
    cases += [(CSV, {"q": "SELECT * FROM wp_automatic_log", "auth": "0123456789abcdef"}, None)]
    cases += [(AJAX, {**popup, "id": slug}, None) for slug in (
        "5", "newsletter", "select-shop", "black-friday-update", "dropdown", "reunion-2026", "spring_update", "union")]
    cases += [(AJAX, {**members, "search": text, "sorting": "user_registered_desc"}, None) for text in (
        "", "Union College", "European Union", "credit union, select members", "Reunion", "order by phone, email",
        "Sleep Clinic (Boston)", "asleep(", "sleep", "benchmark, sales", "John (Jack) Sleep")]
    cases += [(AJAX, {**members, "sorting": key}, None) for key in (
        "user_registered_desc", "username", "last_first_name", "last_login", "sleep_hours_desc", "benchmark", "my field")]
    cases += [("/", {"redirect_to": CSV, "s": "1 union select 1"}, None), ("/", {"redirect_to": AJAX, **popup, "id": "1) union select 1"}, None),
              (CACHE, {"ver": "6.2"}, None), (AJAX, {"action": "give_process_donation", "give_title": "O: 8"}, None)]
    cases += [(AJAX, {"action": "heartbeat", "data": "UNION SELECT"}, None),
              ("/", {"s": "union select committee"}, None)]
    failures = []
    count = 0
    for path, fields, rule in cases:
        data = urlencode(fields)
        for location in ("query", "body") if len(data) < 8000 else ("body",):
            count += 1
            offset = error_log.stat().st_size
            if location == "query":
                status, _ = request(port, "GET", path + "?" + data, "", {})
            else:
                status, _ = request(port, "POST", path, "", {"Content-Type": "application/x-www-form-urlencoded"}, data.encode())
            with error_log.open() as log:
                log.seek(offset)
                ids = re.findall(r'\[id "(\d+)"\]', log.read())
            if status != (403 if rule else 200) or ids != ([rule] if rule else []):
                failures.append(f"{location} {path} {data[:200]}: HTTP {status}, IDs {ids}, expected {rule or 'pass'}")
    donation = urlencode({"action": "give_process_donation", "give_title": 'O:8:"stdClass":0:{}'}).encode()
    for path in spellings(AJAX):
        count += 1
        status, _ = request(port, "POST", path, "", {"Content-Type": "application/x-www-form-urlencoded"}, donation)
        if status != 403:
            failures.append(f"donation {path}: HTTP {status}, expected 403")
    return count, failures


def path_cases():
    yield from path_only_cases()
    # Scripts that read a file named in the query.
    for query in ("file=../../../wp-config.php", "file=..%2F..%2Fwp-config.php", "a=1&file=/home/x/wp-config.php&b=2", "../../wp-config.php",
                  "file=../.env", "file=../../wp-content/uploads/evil.php", "file=wp-content%2Fupgrade%2Fx%2Fevil.php",
                  "file=../.git/config", "file=..%2F.svn%2Fentries", "../../.git/config"):
        yield "file in query " + query, "GET", "/download.php?" + query, "", {}, True


def path_only_cases():
    paths = ("/shell.php", "/tools/c99.php", "/x.haxor", "/cgi/x.cgix", "/wp-content/languages/evil.php", "/wp-content/languages/evil..php",
             "/wp-content/uploads/evil.php", "/wp-content/uploads/2026/12/evil.php", "/blog/wp-content/uploads/evil.php",
             "/wp-content/upgrade/plugin/evil.php", "/wp-config.php", "/blog/wp-config.php", "/wp-config.php.bak", "/.env", "/app/.env.local")
    for path in paths:
        last = "%%%02x" % ord(path[-1])
        for uri in (path, path + "?cmd=id", path + "/x", path + "/x?cmd=id", path[:-1] + last, path[:-1] + last + "?cmd=id"):
            yield "path " + uri, "GET", uri, "", {}, True
    for uri in ("/wp-content//uploads/evil.php", "/wp-content/./uploads/evil.php", "/wp-content/x/../uploads/evil.php", "/%77p-content/languages/evil.php",
                "/wp-content/languages/evil.php/x.l10n.php", "/wp-content/languages/evil.php/wp-content/languages/ro_RO.l10n.php"):
        yield "spelling " + uri, "GET", uri, "", {}, True
    # Padding must not exhaust the PCRE match limits, which skips the rule.
    for path in ("/wp-content/uploads/evil.php", "/wp-content/upgrade/x/evil.php", "/wp-content/languages/evil.php", "/wp-content/languages/" + "a." * 120 + "php"):
        for tail in ("/" + "a" * 6000, "/" + "a." * 3000, "?x=" + "a" * 6000):
            yield "padded " + (path + tail)[:60], "GET", path + tail, "", {}, True
    for path in ("/wp-content/uploads/evil.php", "/wp-content/upgrade/evil.php", "/wp-content/languages/evil.php"):
        for uri in spellings(path):
            yield "script " + uri, "GET", uri, "", {}, True
        for part in path.split("/")[1:]:
            for junk in ("x/../", "a/b/../../", "/" * 6000, "./" * 3000, "x/../" * 1200, "a" * 6000 + "/../", "a." * 3000 + "/../"):
                yield "padded " + junk[:12] + " before " + part + " " + path, "GET", path.replace(part, junk + part), "", {}, True
        for junk in ("a" * 3000, "a." * 1500, ".php" * 700):
            yield "padded around " + junk[:12] + " " + path, "GET", path.replace("evil", junk + "/../evil") + "/%252e%252e/%252e%252e/" + junk, "", {}, True
    # A name holding an encoded slash is one file name to the server.
    yield "spelling encoded name", "GET", "/wp-content/languages/a%252fb.php", "", {}, True
    for path in ("/LEVIATHAN/x", "/blog/LEVIATHAN/index.php", "/wp-json/reallysimplessl/v1/two_fa/skip_onboarding", "/wp-json/wpcoder/v1/preview",
                 "/blog/wp-json/wpcoder/v1/attributes", "/wp-content/plugins/backup-backup/includes/backup-heart.php",
                 "/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php", "/.git/config", "/.svn/entries", "/.hg/store",
                 "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/debug/default/view", "/telescope/requests"):
        for uri in spellings(path):
            yield "patch " + uri, "GET", uri, "", {}, True
            yield "patch " + uri + "?x=1", "GET", uri + "?x=1", "", {}, True
    for uri in ("/?s=/telescope/", "/wp-login.php?redirect_to=https%3A%2F%2Fexample.com%2Fshop%2Ftelescope%2F", "/shop/telescopes/", "/shop/telescope-90mm/",
                "/?next=/LEVIATHAN/", "/leviathan-book/", "/wp-json/", "/wp-json/wp/v2/posts?per_page=5", "/wp-json/contact-form-7/v1/contact-forms/5/feedback",
                "/wp-json/wc/store/v1/cart", "/wp-json/reallysimplessl/v1/tests", "/wp-content/plugins/wp-automatic/css/wp-automatic.css?ver=3",
                "/wp-content/plugins/litespeed-cache/assets/js/guest.min.js?ver=6.2", "/wp-content/plugins/backup-backup/readme.txt",
                "/wp-content/plugins/wp-file-manager/lib/js/elfinder.min.js?ver=7", "/wp-content/plugins/wp-coder/assets/css/front.css",
                "/.github/", "/.gitignore", "/blog/git/config", "/wp-content/themes/shop/vendor/autoload.php", "/?url=https%3A%2F%2Fexample.com%2Fvendor%2Fphpunit%2F",
                "/.well-known/acme-challenge/abc"):
        yield "ordinary " + uri, "GET", uri, "", {}, False
    for uri in ("/wp-content/languages/ro_RO.l10n.php", "/wp-content/languages/ro_RO.l10n.php?ver=1", "/wp-content//languages/ro_RO.l10n.php",
                "/wp-content/plugins/shop/languages/index.php", "/wp-content/plugins/shop/uploads/form.php", "/wp-content/plugins/shop/upgrade/index.php",
                "/wp-content/languages/loco/plugins/shop-ro_RO.l10n.php", "/download.php/wp-content/uploads/2026/12/doc.pdf", "/skins/default/style.css", "/debug/", "/phpunit/",
                "/wp-content/plugins/backup-backup/includes/x.css", "/lib/connector.minimal.php", "/example.com/wp-content/languages/ro_RO.l10n.php",
                "/wp-content/languages/ro_RO.mo", "/wp-content/languages/plugins/shop-ro_RO.l10n.php", "/wp-content/uploads/2026/12/photo.jpg?ver=1",
                "/wp-content/uploads/2026/12/photo.jpg?back=/index.php", "/wp-content/uploads/php-guide.pdf", "/wp-content/uploads/%C8%99coal%C4%83+1.jpg",
                "/wp-login.php?redirect_to=https%3A%2F%2Fexample.com%2Fwp-content%2Fuploads%2Fdoc.pdf&ref=%2Findex.php",
                "/wp-admin/upload.php?item=5&url=https%3A%2F%2Fexample.com%2Fwp-content%2Fuploads%2Fa.jpg", "/wp-admin/admin-ajax.php?action=heartbeat",
                "/wp-admin/load-scripts.php?c=1&load%5B%5D=jquery-core", "/wp-content/plugins/shop/assets/shell.php.css?ver=2", "/product/shell-necklace/?color=red",
                "/shop/cmd.phpx", "/?s=wp-config.php", "/?s=.env", "/environment/", "/wp-cron.php?doing_wp_cron=1", "/wp-json/wp/v2/media?per_page=10"):
        yield "ordinary " + uri, "GET", uri, "", {}, False


FORM = {"Content-Type": "application/x-www-form-urlencoded"}
REST_PATCHES = {"9900102": "/reallysimplessl/v1/two_fa/skip_onboarding", "9900120": "/wpcoder/v1/preview", "9900121": "/wpcoder/v1/attributes"}


def rest_patch_probes(port, error_log, query=True, body=True):
    """The routes in a path, in the query and in a form body, as WordPress reads them."""
    boundary = "csm-rest-probe"

    def multipart(name, value):
        return (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n--{boundary}--\r\n").encode()

    names = ("rest_route", "rest.route", "rest route", " rest_route", "rest[route", "rest%5Froute", "rest_route%00x")
    cases = []
    for rule, route in REST_PATCHES.items():
        for form in (route, route.upper(), route.title()):
            for prefix in ("/wp-json", "/blog/wp-json", "/index.php/wp-json"):
                cases += [("GET", prefix + form, {}, None, rule), ("POST", prefix + form + "/", FORM, b"x=1", rule)]
            for value in (form, form[1:], form + "/", form + "\\", form + "\n", form + "//"):
                cases += [("GET", "/?rest_route=" + quote(value, safe=""), {}, None, rule if query else None),
                          ("POST", "/", FORM, urlencode({"rest_route": value}).encode(), rule if body else None)]
        for name in names:
            encoded = name if "%" in name else quote(name, safe="")
            cases += [("GET", f"/index.php?a=1&{encoded}={route}", {}, None, rule if query else None),
                      ("POST", "/index.php?a=1", FORM, f"a=1&{encoded}={route}&b=2".encode(), rule if body else None)]
        cases += [("POST", "/", {"Content-Type": f"multipart/form-data; boundary={boundary}"}, multipart("rest_route", route), rule if body else None),
                  ("POST", "/?rest_route=" + route, {"Content-Type": "application/json"}, b'{"content":"x"}', rule if query else None),
                  # The route as text, in another field or below another namespace.
                  ("GET", "/?s=" + quote(route), {}, None, None), ("GET", "/?next=/wp-json" + route, {}, None, None),
                  ("GET", "/?rest_route=/shop" + route, {}, None, None), ("GET", route, {}, None, None),
                  ("POST", "/wp-comments-post.php", FORM, urlencode({"comment": "see " + route}).encode(), None),
                  ("POST", "/", FORM, urlencode({"note": route, "my_rest_route": route}).encode(), None)]
    # What the block editor, WooCommerce and Contact Form 7 send, with both kinds of permalinks.
    for route in ("/wp/v2/posts/5?_locale=user", "/wp/v2/types/post?context=edit&_locale=user", "/wp/v2/block-renderer/core/archives?context=edit",
                  "/wp/v2/media?per_page=10", "/batch/v1?_locale=user", "/wp-block-editor/v1/navigation-fallback?_locale=user", "/wp/v2/templates/lookup?slug=front-page",
                  "/oembed/1.0/embed?url=https%3A%2F%2Fexample.com%2F", "/wp/v2/block-directory/search?term=wpcoder", "/wc/store/v1/cart",
                  "/reallysimplessl/v1/fields/get", "/reallysimplessl/v1/two_fa/save_default_method_email", "/wpcoder/v1", "/"):
        for uri in ("/wp-json" + route, "/index.php?rest_route=" + quote(route.partition("?")[0], safe="") + "&" + route.partition("?")[2]):
            cases += [("GET", uri, {}, None, None), ("POST", uri, {"Content-Type": "application/json", "X-HTTP-Method-Override": "PUT"}, b'{"content":"/wpcoder/v1/preview"}', None)]
    cases += [("POST", "/", FORM, urlencode({"rest_route": "/contact-form-7/v1/contact-forms/5/feedback", "your-name": "Ann"}).encode(), None)]
    failures = []
    # PHP folds these spellings into the name WordPress reads.
    for name in names:
        encoded = name if "%" in name else quote(name, safe="")
        for method, uri, headers, data in (("GET", f"/?{encoded}=/wp/v2/posts", {}, None), ("POST", "/", FORM, f"{encoded}=/wp/v2/posts".encode())):
            status, reply = request(port, method, uri, "", headers, data)
            if status != 200 or json.loads(reply)["rest_route"] != "/wp/v2/posts":
                failures.append(f"{method} {name}: PHP does not read the parameter as rest_route")
    for method, uri, headers, data, rule in cases:
        offset = error_log.stat().st_size
        status, _ = request(port, method, uri, "", headers, data)
        with error_log.open() as log:
            log.seek(offset)
            ids = re.findall(r'\[id "(\d+)"\]', log.read())
        if status != (403 if rule else 200) or ids != ([rule] if rule else []):
            failures.append(f"{method} {uri} {data}: HTTP {status}, IDs {ids}, expected {rule or 'pass'}")
    return len(cases), failures


def rate_limit_probes(port, _, method, uri, limited, limit=10):
    # Each URI gets a fresh server, so only its own requests are counted. The
    # changing User-Agent must not open a new count: OWASP CRS keys its own by it.
    def send(count):
        return [request(port, method, uri, "", {"User-Agent": f"probe {i}"}, b"x=1" if method == "POST" else None)[0] for i in range(count)]

    wait_for_window()
    statuses = send(limit + 3)
    expected = [200] * limit + ([429] if limited else [200]) * 3
    failures = [] if statuses == expected else [f"{method} {uri}: {statuses}, expected {expected}"]
    count = len(statuses)
    # Requests that go on during the window must not make it longer.
    deadline = time.monotonic() + RATE_WINDOW + 3
    while limited and not failures:
        count += 1
        if send(1) == [200]:
            break
        if time.monotonic() > deadline:
            failures.append(f"{method} {uri}: still refused after the window")
        time.sleep(0.5)
    return count, failures


def held_request_probes(port, _, held, uri, limit, later):
    """Requests whose body is still open must not take counted requests back.

    ModSecurity 2 loads the count with the headers and writes it back when the
    request ends. later ends the held requests in the window after their own.
    """
    def send(count):
        statuses = []
        for _ in range(count):
            statuses.append(request(port, "POST", uri, "", {}, b"x=1")[0])
            time.sleep(0.02)  # the count is stored after the response
        return statuses

    wait_for_window()
    conns = []
    for _ in range(3):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
        conn.putrequest("POST", held)
        conn.putheader("Content-Length", "3")
        conn.endheaders()
        conns.append(conn)
    time.sleep(0.3)
    if later:
        wait_for_window()
    failures = []
    statuses = send(limit + 3)
    if statuses != [200] * limit + [429] * 3:
        failures.append(f"{uri} while {held} is open: {statuses}")
    for conn in conns:
        conn.send(b"x=1")
        conn.getresponse().read()
        conn.close()
        time.sleep(0.1)
        statuses = send(2)
        if statuses != [429] * 2:
            failures.append(f"{uri} after {held} ended: {statuses}, expected 429")
    return limit + 12, failures


# Seconds that replace the shipped windows of 1 to 5 minutes.
RATE_WINDOW = 5


def wait_for_window():
    time.sleep(RATE_WINDOW - time.time() % RATE_WINDOW + 0.1)


def short_windows(conf):
    """The rules with every clock window cut to seconds."""
    text, count = re.subn(r"(expirevar:ip\.\w+)=\d+", rf"\1={RATE_WINDOW}", conf.read_text())
    text = text.replace("%{TIME_HOUR}:%{TIME_MIN}", "%{tx.csm_window}").replace("%{TIME_HOUR}:%{tx.1}", "%{TIME_HOUR}:%{TIME_MIN}:%{tx.1}").replace("SecRule TIME_MIN", "SecRule TIME_SEC")
    return text if count else None


WINDOW_HELPERS = ("9900160", "9900161")
LIMIT_RULES = (*WINDOW_HELPERS, "9900006", "9900007", "9900113", "9900114", "9900123", "9900124")
ENUM_HELPERS = ("9900130", "9900131", "9900132")
PATH_RULES = ("9900001", "9900002", "9900003", "9900004", "9900005", "9900008", "9900102", "9900105", "9900107", "9900111",
              "9900115", "9900116", "9900120", "9900121")
PATH_HELPERS = ("9900138", "9900140", "9900142", "9900144", "9900146", "9900148", "9900149", "9900150", "9900151", "9900154", "9900157")
REST_BODY_HELPERS = ("9900153", "9900156", "9900159")
QUERY_HELPERS = ("9900139", "9900141", "9900143", "9900145", "9900147", "9900152", "9900155", "9900158")
GROUPS = (
    ("role simulation", ("9900128", "9900129"), role_simulation_cases),
    ("user enumeration", ("9900112", *ENUM_HELPERS), user_enumeration_cases),
    ("user enumeration disabled", ENUM_HELPERS, user_enumeration_disabled_cases),
    ("combined protections", ("9900112", "9900128", "9900129", *ENUM_HELPERS), combined_cases),
    ("crawler action links", ("9900137",), crawler_action_cases),
    ("paths", (*PATH_RULES, *PATH_HELPERS, *QUERY_HELPERS), path_cases),
    ("encoded slashes", (*PATH_RULES, *PATH_HELPERS), encoded_slash_cases),
    # An engine that refuses the query helpers must still match the paths.
    ("paths without the query helpers", (*PATH_RULES, *PATH_HELPERS), path_only_cases),
)


def request(port, method, uri, cookie, headers, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.putrequest(method, uri)
        for value in cookie if isinstance(cookie, tuple) else (cookie,):
            if value:
                conn.putheader("Cookie", value)
        for key, value in headers.items():
            conn.putheader(key, value)
        if body is not None:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def upload_progress_probes(port, error_log):
    # Assert the deny ID as well as HTTP status: a 403 from the first-hit rule
    # would still let a third-party page ban the visitor sending the request.
    failures = []
    count = 0
    boundary = "csm-upload-probe"
    for field in ("PHP_SESSION_UPLOAD_PROGRESS", "'PHP_SESSION_UPLOAD_PROGRESS'", "php_session_upload_progress", "ordinary_field"):
        body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\"\r\n\r\nprobe\r\n"
                f"--{boundary}\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"probe.txt\"\r\n"
                f"Content-Type: text/plain\r\n\r\nprobe\r\n--{boundary}--\r\n").encode()
        for method in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
            for browser_headers in ({}, {"Origin": "null"}, {"Origin": "http://192.0.2.1"}, {"Sec-Fetch-Site": "cross-site"}):
                for location in ("body", "query"):
                    count += 1
                    uri = f"/?{quote(field)}=probe" if location == "query" else "/"
                    payload = body if location == "body" else None
                    headers = {"Content-Type": f"multipart/form-data; boundary={boundary}", **browser_headers}
                    matched = field != "ordinary_field"
                    expected = None
                    if matched and method not in ("GET", "HEAD"):
                        expected = "9900134" if browser_headers else "9900133"
                    offset = error_log.stat().st_size
                    status, _ = request(port, method, uri, "", headers, payload)
                    with error_log.open() as log:
                        log.seek(offset)
                        ids = re.findall(r'\[id "(\d+)"\]', log.read())
                    if status != (403 if expected else 200) or ids != ([expected] if expected else []):
                        failures.append(f"{method} {location} {field} {browser_headers}: HTTP {status}, IDs {ids}, expected {expected}")
    return count, failures



# Comment payloads and ordinary comments, rebuilt by hand. The Go tests in
# internal/daemon/modsec_comment_payload_test.go hold the same corpus.
COMMENT_PAYLOADS = (
    "<SCRIPT>alert(1)</script>",
    "nice<script src=https://example.com/x.js></script>",
    'x" autofocus onfocus=alert(1) y="',
    "x' onmouseover='alert(1)",
    'x"/onfocus=alert(1)//',
    'great product"onfocus=alert(1) autofocus x="',
    "<img src=x onerror=alert(1)>",
    "<svg/onload=alert(1)>",
    '<a href="javascript:alert(1)">x</a>',
    "<a href = ' javascript:alert(1)'>x</a>",
    "<button formaction=javascript:alert(1)>x</button>",
    "<img src=x\n onerror\n=alert(1)>",
    " autofocus tabindex=0 required onfocus=label",
    "autofocus onfocus=label",
    " onfocus=rating/scale tabindex=0 autofocus",
    ' onfocus="label" autofocus',
    "onfocus=label autofocus",
    " /onfocus=label autofocus",
    ' onfocus=label autofocus=""',
    'x" title=y onmouseover=alert(1) x="',
    'x" title = label onfocus=label',
    'x" zz onmouseover=alert(1) x="',
    'x" style=animation-name:spin onanimationstart=alert(1) x="',
    '<img alt=">" src=x onerror=alert(1)>',
    '<iframe srcdoc="&lt;script&gt;alert(1)&lt;/script&gt;"></iframe>',
    "<iframe\nsrcdoc = '&lt;script&gt;alert(1)&lt;/script&gt;'>",
    '<object data="javascript:alert(1)"></object>',
    "<object data = ' javascript:alert(1)'>",
    "<object DATA = '\x1fJaVaScRiPt:'>",
    "<object data=\t\x01javascript:>",
    "<iframe/SRCDOC='plain text'>",
)
ORDINARY_COMMENTS = (
    "Don't buy it. It's \"great\" until it breaks, and the seller's reply was 'meh'.",
    "The onfocus event fires when the field gets focus; autofocus sets it on load.",
    "Type javascript: in the address bar to see what happens.",
    "https://example.com/product/?ref=online&utm=1",
    '<blockquote cite="https://example.com/">quoted</blockquote> and <code>x = y</code>',
    'She said "only=1" and "one = two".',
    '<a href="https://example.com/" title="once">link</a>',
    "5 < 6 and online = always",
    "The camera manual is at https://example.com/oncall=team/autofocus",
    "Set online=yes autofocusable in the preferences.",
    "Set mode=compact online=yes in the preferences.",
    "Use online = always; the manual is at https://example.com/docs/autofocus now.",
    "The manual is at https://example.com/docs/autofocus and says set online=yes.",
    "O'Neil wrote: one=1",
    "<strong>On sale</strong> <em>onto</em>",
    "The XML uses <scripture> and <script-name> elements.",
    "The example link is https://example.com/?transaction=javascript:book",
    "<span\vonclick=label>text</span>",
    "The XML element is <SCR\u0130PT>.",
    "The iframe srcdoc attribute takes inline HTML instead of a URL.",
    "The export is at https://example.com/?data=javascript:book",
    "Our metadata=javascript: setting is off.",
    "<object data=\v'javascript:'>",
    "<object data=\x1f javascript:>",
    '<object data="https://example.com/"></object>',
    '<iframe data-srcdoc="plain text"></iframe>',
)


def comment_payload_probes(port, error_log, enabled):
    # Assert the deny ID as well as HTTP status, so a 403 from another rule
    # cannot stand in for 9900135 or 9900136.
    form = FORM
    boundary = "csm-comment-probe"
    multipart = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\n{COMMENT_PAYLOADS[6]}\r\n"
                 f"--{boundary}\r\nContent-Disposition: form-data; name=\"review_photo\"; filename=\"photo.jpg\"\r\n"
                 f"Content-Type: image/jpeg\r\n\r\nprobe\r\n--{boundary}--\r\n").encode()

    def post(fields):
        return urlencode({"author": "Ann", "email": "ann@example.com", **fields}).encode()

    cases = [(f"payload {i}", "POST", "/wp-comments-post.php", form, post({"comment": p}), "9900135")
             for i, p in enumerate(COMMENT_PAYLOADS)]
    cases += [(f"payload in {f}", "POST", "/wp-comments-post.php", form, post({"comment": "ok", f: COMMENT_PAYLOADS[7]}), "9900135")
              for f in ("author", "url", "review_title")]
    cases += [
        ("ordinary candidate in earlier field", "POST", "/wp-comments-post.php", form,
         post({"author": "<scripture>", "comment": COMMENT_PAYLOADS[0]}), "9900135"),
        ("markup and settings in separate fields", "POST", "/wp-comments-post.php", form,
         post({"author": "<scripture>", "comment": "mode=compact online=yes"}), None),
        ("multipart review", "POST", "/wp-comments-post.php",
         {"Content-Type": f"multipart/form-data; boundary={boundary}"}, multipart, "9900135"),
        ("subdirectory install", "POST", "/blog/wp-comments-post.php", form, post({"comment": COMMENT_PAYLOADS[0]}), "9900135"),
        ("path info", "POST", "/wp-comments-post.php/x", form, post({"comment": COMMENT_PAYLOADS[0]}), "9900135"),
        ("path info with encoded dots", "POST", "/wp-comments-post.php/%252e%252e/x", form, post({"comment": COMMENT_PAYLOADS[0]}), "9900135"),
    ]
    cases += [(f"ordinary {i}", "POST", "/wp-comments-post.php", form, post({"comment": c}), None)
              for i, c in enumerate(ORDINARY_COMMENTS)]
    cases += [
        ("GET with payload", "GET", "/wp-comments-post.php?comment=" + quote(COMMENT_PAYLOADS[0]), {}, None, None),
        ("GET with body", "GET", "/wp-comments-post.php", form, post({"comment": "<script></script>"}), None),
        ("POST with query field", "POST", "/wp-comments-post.php?" + urlencode({"sample": "<script></script>"}),
         form, post({"comment": "ok"}), "9900135"),
        ("other script", "POST", "/index.php", form, post({"comment": COMMENT_PAYLOADS[0]}), None),
        ("encoded endpoint", "POST", "/wp-comments%2Dpost.php", form, post({"comment": "<script></script>"}), "9900135"),
        # The rule decodes the path once more, because LiteSpeed's decoding is
        # unproven. On Apache that also denies a double-encoded handler name
        # carrying a payload, which no genuine commenter sends.
        ("double-encoded endpoint", "POST", "/wp-comments%252Dpost.php", form, post({"comment": "<script></script>"}), "9900135"),
        ("lookalike name", "POST", "/my-wp-comments-post.php", form, post({"comment": COMMENT_PAYLOADS[0]}), None),
    ]
    # Padding must not exhaust the PCRE match limits, which skips the rule.
    breakout = 'x" onfocus=alert(1) autofocus x="'
    for pad_name, pad in (("tag", "<a "), ("autofocus", "autofocus "), ("handler", " onabc=1"), ("angle", "a<b ")):
        for size in (1500, 40000):
            cases.append((f"padded {pad_name} {size}", "POST", "/wp-comments-post.php", form,
                          post({"comment": pad * (size // len(pad)) + ">" + breakout}), "9900135"))
    for size in (1500, 40000):
        value = " onfocus=rating" + "/" * size
        cases.append((f"slash run {size}", "POST", "/wp-comments-post.php", form,
                      post({"comment": value}), None))
        cases.append((f"slash run before markup {size}", "POST", "/wp-comments-post.php", form,
                      post({"comment": value + ">" + breakout}), "9900135"))
    for name, value in (("attribute list", 'x" ' + "title=x " * 5000),
                        ("tag whitespace", "<span" + " " * 40000)):
        cases.append((name, "POST", "/wp-comments-post.php", form,
                      post({"comment": value}), None))
        cases.append((name + " before markup", "POST", "/wp-comments-post.php", form,
                      post({"comment": value + ">" + breakout}), "9900135"))
    cases.append(("padded script", "POST", "/wp-comments-post.php", form,
                  post({"comment": "autofocus " * 500 + "<script>alert(1)</script>"}), "9900135"))
    cases.append(("long ordinary comment", "POST", "/wp-comments-post.php", form,
                  post({"comment": " ".join(ORDINARY_COMMENTS) * 60}), None))
    # A browser submission, which a third-party page can steer, is denied by
    # 9900136, whose escalation is off by default.
    for marker, headers in (("Origin", {"Origin": "https://example.com"}),
                            ("Sec-Fetch-Site", {"Sec-Fetch-Site": "cross-site"}),
                            ("empty Origin", {"Origin": ""}),
                            ("empty Sec-Fetch-Site", {"Sec-Fetch-Site": ""}),
                            ("both headers", {"Origin": "https://example.com", "Sec-Fetch-Site": "same-origin"})):
        cases.append((f"{marker} payload", "POST", "/wp-comments-post.php", {**form, **headers},
                      post({"comment": COMMENT_PAYLOADS[0]}), "9900136"))
        cases.append((f"{marker} ordinary", "POST", "/wp-comments-post.php", {**form, **headers},
                      post({"comment": ORDINARY_COMMENTS[0]}), None))
    failures = []
    for name, method, uri, headers, body, rule in cases:
        offset = error_log.stat().st_size
        status, _ = request(port, method, uri, "", headers, body)
        with error_log.open() as log:
            log.seek(offset)
            text = log.read()
        ids = re.findall(r'\[id "(\d+)"\]', text)
        want = rule if rule in enabled else None
        if status != (403 if want else 200) or ids != ([want] if want else []):
            failures.append(f"{name}: HTTP {status}, IDs {ids}, expected {want or 'pass'}")
        if "limits exceeded" in text.lower():
            failures.append(f"{name}: PCRE match limits exceeded")
    return len(cases), failures

def apache_servers(base, port, conf, other_ids, parallel=False):
    modules = Path("/usr/lib/apache2/modules")
    php_module = next(modules.glob("libphp*.so"))
    apache_conf = base / "httpd.conf"
    apache_conf.write_text(f'''
ServerRoot "{base}"
ServerName localhost
Listen 127.0.0.1:{port}
PidFile "{base}/httpd.pid"
ErrorLog "{base}/error.log"
LoadModule mpm_prefork_module {modules}/mod_mpm_prefork.so
LoadModule authz_core_module {modules}/mod_authz_core.so
LoadModule rewrite_module {modules}/mod_rewrite.so
LoadModule unique_id_module {modules}/mod_unique_id.so
LoadModule security2_module {modules}/mod_security2.so
LoadModule php_module {php_module}
User www-data
Group www-data
DocumentRoot "{base}"
<Directory "{base}">
    Require all granted
    <Files "index.php">
        SetHandler application/x-httpd-php
    </Files>
</Directory>
AllowEncodedSlashes NoDecode
RewriteEngine On
RewriteRule ^ /index.php [END]
SecRuleEngine On
SecRequestBodyAccess On
SecAuditEngine Off
SecDataDir "{base}/data"
Include "{conf}"
SecAction "id:1,phase:1,pass,nolog,initcol:ip=%{{REMOTE_ADDR}}_%{{REQUEST_HEADERS.User-Agent}}"
SecRuleRemoveById {' '.join(other_ids)}
''')
    subprocess.run(["apache2", "-t", "-f", str(apache_conf)], check=True)
    return [subprocess.Popen(["apache2", "-DFOREGROUND" if parallel else "-X", "-f", str(apache_conf)])]


def nginx_servers(base, port, conf, other_ids):
    """Start Nginx with ModSecurity 3 in front of PHP's own web server."""
    module = next(p for d in ("/usr/lib/nginx/modules", "/usr/share/nginx/modules", "/usr/lib64/nginx/modules")
                  for p in Path(d).glob("*modsecurity*.so"))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        php_port = sock.getsockname()[1]
    removed = "\n".join("SecRuleRemoveById " + i for i in other_ids)
    (base / "modsec.conf").write_text(f"""SecRuleEngine On
SecRequestBodyAccess On
SecAuditEngine Off
Include {conf}
SecAction "id:1,phase:1,pass,nolog,initcol:ip=%{{REMOTE_ADDR}}_%{{REQUEST_HEADERS.User-Agent}}"
{removed}
""")
    temp = " ".join(f"{kind}_temp_path {base}/{kind};" for kind in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    nginx_conf = base / "nginx.conf"
    nginx_conf.write_text(f"""load_module {module};
worker_processes 1;
daemon off;
pid {base}/nginx.pid;
error_log {base}/error.log info;
events {{}}
http {{
    access_log off;
    client_max_body_size 50m;
    client_body_buffer_size 1m;
    {temp}
    server {{
        listen 127.0.0.1:{port};
        modsecurity on;
        modsecurity_rules_file {base}/modsec.conf;
        location / {{ proxy_pass http://127.0.0.1:{php_port}; }}
    }}
}}
""")
    subprocess.run(["nginx", "-t", "-q", "-c", str(nginx_conf)], check=True)
    php = subprocess.Popen(["php", "-S", f"127.0.0.1:{php_port}", str(base / "index.php")],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return [subprocess.Popen(["nginx", "-c", str(nginx_conf)], stderr=subprocess.DEVNULL), php]


def run_group(conf, enabled, cases, probe_fn=None, nginx=False, parallel=False):
    # Parse the complete file before excluding unrelated denies, so a bad
    # directive anywhere still fails the configuration-load gate.
    other_ids = [i for i in re.findall(r"\bid:(\d+)", conf.read_text()) if i not in enabled]
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="csm-modsec-") as tmp:
        base = Path(tmp)
        base.chmod(0o755)
        (base / "data").mkdir()
        (base / "data").chmod(0o777)
        (base / "index.php").write_text('''<?php
// Mirror the relevant PHP/WordPress coercions, without a database or WordPress
// installation. The integration assertions below pin PHP's real cookie parser.
// LiteSpeed Cache 6.3 router.cls.php::is_role_simulation compares with !=;
// WordPress 6.6.1 WP_User::get_data_by requires is_numeric before casting IDs.
$role = $_COOKIE['litespeed_role'] ?? '';
$hash = $_COOKIE['litespeed_hash'] ?? '';
header('Content-Type: application/json');
echo json_encode([
    'user' => is_numeric($role) ? (int) $role : 0,
    'hash_matches' => $hash == 'Ab3Xz9' || $hash == '123456',
    'method' => strtoupper($_GET['_method'] ?? $_SERVER['HTTP_X_HTTP_METHOD_OVERRIDE'] ?? $_SERVER['REQUEST_METHOD']),
    'rest_route' => $_POST['rest_route'] ?? $_GET['rest_route'] ?? null,
    // rest_api_loaded() trims both slash forms before REST dispatch.
    'trimmed_route' => rtrim($_GET['rest_route'] ?? '', "/\\\\"),
]);
''')
        servers = nginx_servers(base, port, conf, other_ids) if nginx else apache_servers(base, port, conf, other_ids, parallel)
        failures = []
        try:
            for _ in range(100):
                if any(server.poll() is not None for server in servers):
                    raise RuntimeError((base / "error.log").read_text())
                try:
                    if request(port, "GET", "/", "", {})[0] == 200:
                        break
                except ConnectionRefusedError:
                    pass
                time.sleep(0.05)
            else:
                raise RuntimeError("the web server did not start")
            if probe_fn is not None:
                return probe_fn(port, base / "error.log")
            # Verify PHP's real query/header parsing independently of cookies.
            for _, _, uri, _, headers, _ in cases():
                if "_method=" in uri or "%5fmethod=" in uri or ".method=" in uri or "X-HTTP-Method-Override" in headers:
                    status, body = request(port, "GET", uri, "", headers)
                    if status != 200 or json.loads(body)["method"] != "POST":
                        failures.append(f"invalid method override fixture: {uri}, {headers}")
            count = 0
            for name, method, uri, cookie, headers, blocked in cases():
                count += 1
                if nginx and any(not re.fullmatch(r"[A-Za-z0-9-]+", header) for header in headers):
                    blocked = False  # Nginx drops the header before PHP sees it
                status, body = request(port, method, uri, cookie, headers)
                if status != (403 if blocked else 200):
                    failures.append(f"{name}: HTTP {status}, expected {'403' if blocked else '200'}")
                # On an allowed public GET, PHP must still interpret these
                # spellings as the same simulation. This catches invented
                # bypass fixtures that the application never accepts.
                if name.startswith(("role ", "hash ", "query override ", "header override ")):
                    # Omit method overrides from this parser-only probe.
                    _, probe = request(port, "GET", "/", cookie, {})
                    parsed = json.loads(probe)
                    if parsed["user"] != 1 or not parsed["hash_matches"]:
                        failures.append(f"{name}: PHP does not accept the simulation fixture: {parsed}")
                # WordPress reads rest_route through PHP, which folds these
                # spellings into the canonical name. Probe a harmless route
                # with the same parameter name to prove each alias is real.
                if name.startswith("rest_route alias "):
                    probe_status, probe = request(port, "GET", uri.replace("users", "posts"), "", {})
                    if probe_status != 200 or json.loads(probe)["rest_route"] != "/wp/v2/posts":
                        failures.append(f"{name}: PHP does not read the parameter as rest_route")
                if name.startswith("trailing backslash ") and "rest_route=" in uri:
                    probe_status, probe = request(port, "GET", uri.replace("users", "posts"), "", {})
                    if probe_status != 200 or json.loads(probe)["trimmed_route"] != "/wp/v2/posts":
                        failures.append(f"{name}: WordPress does not trim the route to the collection")
            if failures:
                print((base / "error.log").read_text()[-5000:])
            return count, failures
        finally:
            for server in servers:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()  # Apache in one process can miss the signal
                    server.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--conf", type=Path, default=ROOT / "configs/csm_modsec_custom.conf")
    parser.add_argument("--nginx", action="store_true", help="use Nginx and ModSecurity 3")
    args = parser.parse_args()
    conf = args.conf.resolve()
    failed = False
    for label, enabled, cases in GROUPS:
        if args.nginx and cases is encoded_slash_cases:
            continue  # Nginx resolves these to another path
        count, failures = run_group(conf, enabled, cases, nginx=args.nginx)
        for failure in failures:
            print(f"FAIL [{label}]:", failure)
        print(f"{label}: {count} ModSecurity request cases; {len(failures)} failures")
        failed = failed or bool(failures)
    count, failures = run_group(conf, ("9900133", "9900134"), lambda: (), upload_progress_probes, args.nginx)
    for failure in failures:
        print("FAIL [upload progress]:", failure)
    print(f"upload progress: {count} ModSecurity request cases; {len(failures)} failures")
    failed = failed or bool(failures)
    count, failures = run_group(conf, PLUGIN_PATCHES, lambda: (), plugin_patch_probes, args.nginx)
    for failure in failures:
        print("FAIL [plugin patches]:", failure)
    print(f"plugin patches: {count} ModSecurity request cases; {len(failures)} failures")
    failed = failed or bool(failures)
    # An engine that refuses the query or the body helpers must keep the rest.
    for query, body in ((True, True), (False, True), (True, False)):
        enabled = (*REST_PATCHES, *PATH_HELPERS, *(QUERY_HELPERS if query else ()), *(REST_BODY_HELPERS if body else ()))
        count, failures = run_group(conf, enabled, lambda: (), partial(rest_patch_probes, query=query, body=body), args.nginx)
        for failure in failures:
            print("FAIL [REST patches]:", failure)
        print(f"REST patches, query {query}, body {body}: {count} ModSecurity request cases; {len(failures)} failures")
        failed = failed or bool(failures)
    # CSM installs the limits only with Apache on cPanel. The test configuration
    # opens the same collection after CSM's rules and with another key, as
    # OWASP CRS does.
    limits = ()
    windows = short_windows(conf)
    if windows is None:
        print("rate limits: not in this rules file")
    else:
        limits = (
            ((*WINDOW_HELPERS, "9900006", "9900007"), 100, (
                ("POST", "/xmlrpc.php", True), ("POST", "/xmlrpc.php?x=1", True), ("POST", "/xmlrpc.ph%70", True), ("POST", "/blog/xmlrpc.php/x", True),
                ("POST", "/xmlrpc.php?for=jetpack&token=a&timestamp=1", False), ("POST", "/xmlrpc.php?a=for=jetpack", True))),
            ((*WINDOW_HELPERS, "9900113", "9900114"), 10, (
                ("POST", "/wp-login.php", True), ("POST", "/wp-login.php?x=1", True), ("POST", "/wp-login.ph%70", True), ("POST", "/wp-login.php/x", True),
                ("GET", "/wp-login.php?action=lostpassword", False), ("POST", "/?next=/wp-login.php", False), ("POST", "/checkout/?x=1", False))),
            ((*WINDOW_HELPERS, "9900123", "9900124"), 20, (
                ("POST", "/wp-json/batch/v1", True), ("POST", "/WP-JSON/Batch/V1?_locale=user", True), ("POST", "/?rest_route=/Batch/v1", True),
                ("POST", "/?a=1&rest.route=%2Fbatch%2Fv1", True), ("POST", "/?+rest%5Broute=/batch/v1/", True), ("POST", "/?rest%20route=batch/v1&x=1", True), ("POST", "/?rest_route%00x=/batch/v1", True),
                ("GET", "/wp-json/batch/v1", False), ("POST", "/wp-json/batch/v10", False), ("POST", "/?rest_route=/wp/v2/posts", False),
                ("POST", "/?next=/batch/v1", False), ("POST", "/?my_rest_route=/batch/v1", False))),
        )
    with tempfile.TemporaryDirectory(prefix="csm-modsec-windows-") as tmp:
        Path(tmp).chmod(0o755)
        short = Path(tmp) / "rules.conf"
        short.write_text(windows or "")
        for enabled, limit, cases in limits:
            for method, uri, limited in cases:
                count, failures = run_group(short, enabled, lambda: (),
                                            partial(rate_limit_probes, method=method, uri=uri, limited=limited, limit=limit), args.nginx)
                for failure in failures:
                    print("FAIL [rate limit]:", failure)
                print(f"rate limit {method} {uri}: {count} ModSecurity request cases; {len(failures)} failures")
                failed = failed or bool(failures)
        # A path can name two scripts, so one request can belong to two limits.
        batch, login, both = "/wp-json/batch/v1", "/wp-login.php", "/wp-login.php/xmlrpc.php"
        for held, uri, limit, later in (
                (batch, login, 10, False), ("/xmlrpc.php", login, 10, False), ("/xmlrpc.php", both, 10, False), (both, login, 10, True),
                (login, login, 10, True), (login, batch, 20, False), ("/xmlrpc.php", batch, 20, False), (batch, batch, 20, True),
                ("/xmlrpc.php", "/index.php/xmlrpc.php?rest_route=/batch/v1", 20, False)):
            if windows is None or args.nginx:
                break  # ModSecurity 3 stores each count at once
            count, failures = run_group(short, LIMIT_RULES, lambda: (),
                                        partial(held_request_probes, held=held, uri=uri, limit=limit, later=later), parallel=True)
            for failure in failures:
                print("FAIL [held request]:", failure)
            print(f"held {held}, then {uri}, next window {later}: {count} ModSecurity request cases; {len(failures)} failures")
            failed = failed or bool(failures)
    for enabled in (("9900135", "9900136"), ("9900135",), ("9900136",)):
        count, failures = run_group(conf, enabled, lambda: (), partial(comment_payload_probes, enabled=enabled), args.nginx)
        for failure in failures:
            print(f"FAIL [comment payload {enabled}]:", failure)
        print(f"comment payload {enabled}: {count} ModSecurity request cases; {len(failures)} failures")
        failed = failed or bool(failures)
    return failed


if __name__ == "__main__":
    raise SystemExit(main())
