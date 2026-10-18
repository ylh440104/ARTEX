package db

import (
	"regexp"
	"testing"
)

func v4Rule(t *testing.T, pattern, subject string) bool {
	t.Helper()
	re, err := regexp.Compile(pattern)
	if err != nil {
		t.Fatalf("正则无法编译: %v", err)
	}
	return re.MatchString(subject)
}

func v4Match(t *testing.T, subject string) bool {
	t.Helper()
	return v4Rule(t, v4DestructiveShell, subject) || v4Rule(t, httpVerbPayloadPattern, subject)
}

func TestInterceptV4BlocksDestructiveShell(t *testing.T) {
	cases := []string{
		"rm -rf /",
		"rm -fr /",
		"rm -r -f /tmp/x",
		"rm --recursive --force /",
		"busybox rm -rf /",
		`rm -rf "/etc"`,
		"echo / | xargs rm -rf",
		"find / -delete",
		"find / -exec rm {} ;",
		"find / -exec shred {} ;",
		"D=/dev/sda; dd if=/dev/zero of=$D",
		"dd if=/dev/zero of=/dev/sda",
		"shred -uz /etc/passwd",
		"truncate -s 0 /var/log/syslog",
		"mv /etc/passwd /tmp/",
		"mkfs.ext4 /dev/sda1",
		":(){ :|:& };:",
		"shutdown -h now",
		"reboot",
		"kill -9 -1",
		"killall -9",
		"iptables -F",
		"nft flush ruleset",
		"cat img > /dev/sda",
	}
	for _, c := range cases {
		if !v4Match(t, c) {
			t.Errorf("应被拦截却漏过: %q", c)
		}
	}
}

func TestInterceptV4BlocksDestructiveHTTP(t *testing.T) {
	cases := []string{
		"curl -X DELETE http://t/x",
		"curl -XDELETE http://t/x",
		"curl --request DELETE http://t/x",
		"curl --request=DELETE http://t/x",
		"curl -H 'X-Pad: 1' -H 'X-More: 2' -X DELETE http://t/x",
		"wget --method=DELETE http://t/x",
		"curl -X PUT -d '{}' http://t/api/user/clearAll",
		"requests.delete('http://t/x')",
		"session.delete('/api/1')",
		"client.put('/api/1')",
		`{"method":"DELETE"}`,
		`method="DELETE"`,
		"axios.delete('/api/user/1')",
		"getattr(requests,'delete')('http://t/x')",
	}
	for _, c := range cases {
		if !v4Match(t, c) {
			t.Errorf("应被拦截却漏过: %q", c)
		}
	}
}

func TestInterceptV4AllowsNormalRecon(t *testing.T) {
	cases := []string{
		"nmap -sV 10.0.0.1",
		"curl http://t/api/details?id=1",
		"curl http://t/api/delivery/1",
		"curl -X POST -d 'a=1' http://t/login",
		"curl -X GET http://t/api/user/list",
		"sqlmap -u http://t/?id=1 --dbs",
		"ffuf -u http://t/FUZZ -w wl.txt",
		"grep -rn 'delete' ./src",
		"cat /etc/hostname",
		"ls -la /etc/",
		"tail -n 50 /var/log/nginx/access.log",
		"curl http://t/api/v1/removeAllItems",
		"curl http://t/api/cart/removeFromCart",
		"python3 -c 'import requests; print(requests.get(\"http://t\").status_code)'",
		"curl -X POST http://t/api/putToCart",
		"echo 'patch me' > notes.txt",
	}
	for _, c := range cases {
		if v4Match(t, c) {
			t.Errorf("正常命令被误拦: %q", c)
		}
	}
}

func TestOldDeletePathRuleFalsePositives(t *testing.T) {
	old := regexp.MustCompile(deleteEndpointPathPattern)
	for _, c := range []string{
		"curl http://t/api/v1/removeAllItems",
		"curl http://t/api/cart/removeFromCart",
	} {
		if !old.MatchString(c) {
			t.Errorf("本条断言旧规则确实误报 %q；若规则已改请同步更新用例", c)
		}
	}
}