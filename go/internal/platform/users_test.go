package platform

import "testing"

func TestParsePasswd(t *testing.T) {
	passwd := []byte(`root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
ops:x:1000:1000:Ops Team,,,:/home/ops:/bin/bash
svc:x:1001:1001::/home/svc:/bin/false
nobody:x:65534:65534:nobody:/nonexistent:/bin/sh
dev:x:1002:1002::/home/dev:/bin/zsh
lima:x:501:1000:Lima:/home/lima.guest:/bin/bash
`)
	group := []byte("sudo:x:27:ops\nwheel:x:10:\n")
	u := ParsePasswd(passwd, group, 1000)
	if len(u) != 4 || u[0].Name != "dev" || u[1].Name != "lima" || u[2].Name != "ops" || u[3].Name != "root" {
		t.Fatalf("%+v", u)
	}
	u = append(u[:1], u[2:]...) // drop lima for the checks below
	if len(u) != 3 {
		t.Fatalf("%+v", u)
	}
	if !u[1].Admin || u[0].Admin || !u[2].Admin || u[1].FullName != "Ops Team" {
		t.Fatalf("admin/fullname: %+v", u)
	}
}

func TestParseDsclUsers(t *testing.T) {
	out := []byte(`NFSHomeDirectory: /var/empty
RealName:
 Unprivileged User
RecordName: nobody
UniqueID: -2
UserShell: /usr/bin/false
-
NFSHomeDirectory: /Users/alex
RealName: Alex Doe
RecordName: alex
UniqueID: 501
UserShell: /bin/zsh
-
NFSHomeDirectory: /var/empty
RealName: Spotlight
RecordName: _spotlight
UniqueID: 89
UserShell: /usr/bin/false
-
NFSHomeDirectory: /Users/guest
RealName:
 Guest User
RecordName: guest
UniqueID: 502
UserShell: /bin/zsh
`)
	u := ParseDsclUsers(out, []string{"root", "alex"})
	if len(u) != 2 || u[0].Name != "alex" || !u[0].Admin || u[1].Name != "guest" || u[1].Admin || u[1].FullName != "Guest User" {
		t.Fatalf("%+v", u)
	}
}
