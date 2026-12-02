package alert

import "testing"

// Process findings embed /proc cmdlines in Details, and the text redaction
// only understood password= fields. A mysqldump -pSECRET argument, a
// PGPASSWORD=... environment assignment on the command line, a separated
// --password value or a URL with user:pass@ all reached alert channels and
// the finding store verbatim.
func TestRedactCommandLine(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"mysql attached -p", "mysqldump -u shop -pS3cr3t! shop_db", "mysqldump -u shop -p[REDACTED] shop_db"},
		{"mariadb attached -p", "/usr/bin/mariadb-dump -pS3cr3t --all-databases", "/usr/bin/mariadb-dump -p[REDACTED] --all-databases"},
		{"long option equals", "mysqldump --password=S3cr3t shop_db", "mysqldump --password=[REDACTED] shop_db"},
		{"long option separated", "pg_dump --password S3cr3t -h db", "pg_dump --password [REDACTED] -h db"},
		{"env assignment", "PGPASSWORD=S3cr3t pg_dump shop", "PGPASSWORD=[REDACTED] pg_dump shop"},
		{"mysql pwd env", "env MYSQL_PWD=S3cr3t mysql shop", "env MYSQL_PWD=[REDACTED] mysql shop"},
		{"sshpass", "sshpass -p S3cr3t ssh backup@203.0.113.9", "sshpass -p [REDACTED] ssh backup@203.0.113.9"},
		{"sshpass attached", "sshpass -pS3cr3t ssh backup@203.0.113.9", "sshpass -p[REDACTED] ssh backup@203.0.113.9"},
		{"curl user colon", "curl -u shop:S3cr3t https://example.com/api", "curl -u shop:[REDACTED] https://example.com/api"},
		{"curl user equals", "curl --user=shop:S3cr3t https://example.com/api", "curl --user=shop:[REDACTED] https://example.com/api"},
		{"token option", "curl --token=abcdef123456 https://example.com", "curl --token=[REDACTED] https://example.com"},
		{"api key env", "API_KEY=abcdef123456 ./sync", "API_KEY=[REDACTED] ./sync"},
		{"camelcase token env", "authToken=abcdef123456 ./sync", "authToken=[REDACTED] ./sync"},
		{"joined secret env", "CLIENTSECRET=abcdef123456 ./sync", "CLIENTSECRET=[REDACTED] ./sync"},
		{"url userinfo", "wget https://shop:S3cr3t@example.com/dump.sql", "wget https://shop:[REDACTED]@example.com/dump.sql"},
		{"url authority is not an assignment", "curl https://shop:fixture@token=0", "curl https://shop:[REDACTED]@token=0"},
		{"secret URL assignment", "API_KEY=https://example.com/fixture", "API_KEY=[REDACTED]"},
		{"url token query", "curl https://example.com/hook?token=abcdef&x=1", "curl https://example.com/hook?token=[REDACTED]&x=1"},
		{"ssh port untouched", "ssh -p 2222 backup@203.0.113.9", "ssh -p 2222 backup@203.0.113.9"},
		{"ssh attached port untouched", "ssh -p2222 backup@203.0.113.9", "ssh -p2222 backup@203.0.113.9"},
		{"mysql capital P port untouched", "mysql -P 3306 -h db shop", "mysql -P 3306 -h db shop"},
		{"mysql quoted attached password", `mysql -p'S3 cr3t' shop`, "mysql -p[REDACTED] shop"},
		{"quoted mysql executable", `"/usr/bin/mysql" -pS3cr3t shop`, `"/usr/bin/mysql" -p[REDACTED] shop`},
		{"quoted long option value", `pg_dump --password="S3 cr3t" shop`, "pg_dump --password=[REDACTED] shop"},
		{"proc argv preserves spaces", "pg_dump\x00--password=S3 cr3t\x00shop\x00", "pg_dump --password=[REDACTED] shop"},
		{"proc separated value preserves spaces", "pg_dump\x00--password\x00S3 cr3t\x00shop\x00", "pg_dump --password [REDACTED] shop"},
		{"proc shell command argument", "sh\x00-c\x00mysql -pS3cr3t shop\x00", "sh -c mysql -p[REDACTED] shop"},
		{"proc quoted URL crosses argument boundary", "curl\x00https://user:fixture\"\x00@example.com", "curl https://user:[REDACTED]@example.com"},
		{"git author untouched", "git commit --author=Alice", "git commit --author=Alice"},
		{"ordinary tokenize option untouched", "tool --tokenize=words", "tool --tokenize=words"},
		{"ordinary pass-through option untouched", "tool --pass-through=data", "tool --pass-through=data"},
		{"ordinary secretary option untouched", "tool --secretary=alice", "tool --secretary=alice"},
		{"php process untouched", "php-fpm: pool shop", "php-fpm: pool shop"},
		{"empty", "", ""},
		{"trailing separated flag", "mysql --password", "mysql --password"},
		{"quoted header name", `curl -H Autho'rization':\ Basic\ fixture`, `curl -H Autho'rization':\ Basic\ [REDACTED]`},
		{"nested script header", `sh -c 'curl -H "Authorization: Basic fixture" ./input'`, `sh -c 'curl -H "Authorization: Basic [REDACTED]" ./input'`},
		{"header scheme before separate password", "curl -H Authorization: Bearer --password fixture", "curl -H Authorization: Bearer --password [REDACTED]"},
		{"escaped header spaces", `curl -H Authorization:\ Bearer\ fixture`, `curl -H Authorization:\ Bearer\ [REDACTED]`},
		{"split quoted value", `curl -H 'Authorization: Basic part'one`, `curl -H 'Authorization: Basic [REDACTED]'`},
		{"quoted cookie fields", `curl -H 'Cookie: a="one"; b=two'`, `curl -H 'Cookie: [REDACTED]'`},
		{"argv cookie short attached", "curl\x00-bsession=fixture\x00", "curl -b[REDACTED]"},
		{"false curl operand", "tar curl -b 20", "tar curl -b 20"},
		{"quoted label and separate password", `curl -H 'Authorization:' --password fixture`, `curl -H 'Authorization:' --password [REDACTED]`},
		{"empty argv header before password", "curl\x00-H\x00Authorization:\x00--password\x00fixture\x00", "curl -H Authorization: --password [REDACTED]"},
		{"argv auth header", "curl\x00-sf\x00-H\x00Authorization: Bearer fixture123\x00https://203.0.113.5/api\x00", "curl -sf -H Authorization: Bearer [REDACTED] https://203.0.113.5/api"},
		{"quoted token header", "curl -H 'PRIVATE-TOKEN: fixture123' https://203.0.113.5/api", "curl -H 'PRIVATE-TOKEN: [REDACTED]' https://203.0.113.5/api"},
		{"attached header argv", "wget\x00--header=Authorization: Bearer fixture123\x00https://203.0.113.5/x\x00", "wget --header=Authorization: Bearer [REDACTED] https://203.0.113.5/x"},
		{"api key header", `curl -H "X-Api-Key: fixture123" https://203.0.113.5/api`, `curl -H "X-Api-Key: [REDACTED]" https://203.0.113.5/api`},
		{"oauth2 bearer", "curl --oauth2-bearer fixture123 https://203.0.113.5/api", "curl --oauth2-bearer [REDACTED] https://203.0.113.5/api"},
		{"cookie header argv", "curl\x00-H\x00Cookie: session=fixture123\x00https://203.0.113.5/\x00", "curl -H Cookie: [REDACTED] https://203.0.113.5/"},
		{"curl cookie flag", "curl -b session=fixture123 https://203.0.113.5/", "curl -b [REDACTED] https://203.0.113.5/"},
		{"shell script header", "sh\x00-c\x00curl -H 'Authorization: Basic fixture123' https://203.0.113.5/\x00", "sh -c curl -H 'Authorization: Basic [REDACTED]' https://203.0.113.5/"},
		{"free label", "Authorization: Bearer fixture123", "Authorization: Bearer [REDACTED]"},
		{"accept header untouched", "curl -H 'Accept: application/json' https://203.0.113.5/api", "curl -H 'Accept: application/json' https://203.0.113.5/api"},
		{"grep -H untouched", "grep -H pattern file.txt", "grep -H pattern file.txt"},
		{"tar -b untouched", "tar -b 20 -cf out.tar dir", "tar -b 20 -cf out.tar dir"},
		{"token prose untouched", "Token bucket full for 203.0.113.5", "Token bucket full for 203.0.113.5"},
		{"basic prose untouched", "Basic auth failed for alice", "Basic auth failed for alice"},
		{"attached -H argv", "curl\x00-HX-Auth-Token: fixture123\x00https://203.0.113.5/\x00", "curl -HX-Auth-Token: [REDACTED] https://203.0.113.5/"},
		{"proxy header", "curl --proxy-header 'Proxy-Authorization: Basic fixture123' https://203.0.113.5/", "curl --proxy-header 'Proxy-Authorization: Basic [REDACTED]' https://203.0.113.5/"},
		{"unquoted header words", "curl -H Authorization: Token fixture123 https://203.0.113.5/", "curl -H Authorization: Token [REDACTED] https://203.0.113.5/"},
		{"curl cookie long flag", "curl --cookie session=fixture123 https://203.0.113.5/", "curl --cookie [REDACTED] https://203.0.113.5/"},
		{"curl cookie attached", "curl --cookie=session=fixture123 https://203.0.113.5/", "curl --cookie=[REDACTED] https://203.0.113.5/"},
		{"oauth2 bearer attached", "curl --oauth2-bearer=fixture123 https://203.0.113.5/", "curl --oauth2-bearer=[REDACTED] https://203.0.113.5/"},
		{"lowercase bearer prose untouched", "missing bearer token for 203.0.113.5", "missing bearer token for 203.0.113.5"},
		{"quoted value inside header", `curl -H "PRIVATE-TOKEN: 'fixture123'" https://203.0.113.5/api`, `curl -H "PRIVATE-TOKEN: '[REDACTED]'" https://203.0.113.5/api`},
		{"quoted bearer value", `curl -H 'X-Upstream: Bearer "fixture123"' https://203.0.113.5/`, `curl -H 'X-Upstream: Bearer "[REDACTED]"' https://203.0.113.5/`},
		{"bearer inside quoted header", `curl -H "X-Upstream: Bearer fixture123" https://203.0.113.5/`, `curl -H "X-Upstream: Bearer [REDACTED]" https://203.0.113.5/`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := RedactCommandLine(tc.in); got != tc.want {
				t.Fatalf("RedactCommandLine(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
			if got := RedactCommandLine(tc.want); got != tc.want {
				t.Fatalf("redacting sanitized command changed it: got %q, want %q", got, tc.want)
			}
		})
	}
}

// The text redaction used for alert bodies picks up the command-line rules
// too, so log excerpts that quote a command are covered as well.
func TestRedactSensitiveCoversCommandLineSecrets(t *testing.T) {
	in := "cmdline: mysqldump -pS3cr3t shop_db"
	if got := redactSensitive(in); got != "cmdline: mysqldump -p[REDACTED] shop_db" {
		t.Fatalf("redactSensitive(%q) = %q", in, got)
	}
}
