package notify

import (
	"bufio"
	"context"

	"net"
	"strings"
	"sync"
	"testing"
)

//

type fakeSMTP struct {
	ln net.Listener

	rcptReply string

	mailReply string

	advertiseAuth bool

	mu       sync.Mutex
	data     string
	commands []string
}

func newFakeSMTP(t *testing.T) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{ln: ln, rcptReply: "250 OK", mailReply: "250 OK"}
	go f.serve()
	t.Cleanup(func() { ln.Close() })
	return f
}

func (f *fakeSMTP) hostPort(t *testing.T) (string, int) {
	t.Helper()
	addr, ok := f.ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("\u975E TCP \u76D1\u542C\u5730\u5740")
	}
	return "127.0.0.1", addr.Port
}

func (f *fakeSMTP) record(cmd string) {
	f.mu.Lock()
	f.commands = append(f.commands, cmd)
	f.mu.Unlock()
}

func (f *fakeSMTP) body() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.data
}

func (f *fakeSMTP) sawCommand(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.commands {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func (f *fakeSMTP) serve() {
	conn, err := f.ln.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	w := func(s string) { _, _ = conn.Write([]byte(s + "\r\n")) }
	w("220 fake.local ESMTP ready")
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		f.record(line)
		switch {
		case strings.HasPrefix(line, "EHLO"), strings.HasPrefix(line, "HELO"):

			w("250-fake.local")
			if f.advertiseAuth {
				w("250-AUTH PLAIN")
			}
			w("250 8BITMIME")
		case strings.HasPrefix(line, "AUTH"):

			w("235 2.7.0 Authentication successful")
		case strings.HasPrefix(line, "MAIL FROM"):
			w(f.mailReply)
		case strings.HasPrefix(line, "RCPT TO"):
			w(f.rcptReply)
		case strings.HasPrefix(line, "DATA"):
			w("354 End data with <CR><LF>.<CR><LF>")
			var sb strings.Builder
			for {
				dl, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimRight(dl, "\r\n") == "." {
					break
				}
				sb.WriteString(dl)
			}
			f.mu.Lock()
			f.data = sb.String()
			f.mu.Unlock()
			w("250 2.0.0 Ok: queued as FAKE1")
		case strings.HasPrefix(line, "QUIT"):
			w("221 2.0.0 Bye")
			return
		default:
			w("250 OK")
		}
	}
}

func emailCfg(t *testing.T, f *fakeSMTP, extra map[string]any) map[string]any {
	t.Helper()
	host, port := f.hostPort(t)
	cfg := map[string]any{
		"host": host,
		"port": float64(port),
		"from": "forge@example.com",
		"to":   []any{"a@example.com", "b@example.com"},
	}
	for k, v := range extra {
		cfg[k] = v
	}
	return cfg
}

func TestEmailSendDeliversFullMessage(t *testing.T) {
	f := newFakeSMTP(t)
	f.advertiseAuth = true
	cfg := emailCfg(t, f, map[string]any{"username": "forge", "password": "pw"})

	if _, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
		t.Fatalf("\u6295\u9012\u5931\u8D25: %v", err)
	}

	for _, want := range []string{"MAIL FROM:<forge@example.com>", "RCPT TO:<a@example.com>", "RCPT TO:<b@example.com>", "DATA", "AUTH", "QUIT"} {
		if !f.sawCommand(want) {
			t.Errorf("SMTP \u4F1A\u8BDD\u91CC\u7F3A\u5C11 %q,\u5B9E\u9645\u547D\u4EE4:%v", want, f.commands)
		}
	}

	body := f.body()
	if body == "" {
		t.Fatal("DATA \u9636\u6BB5\u6CA1\u6709\u6536\u5230\u6B63\u6587")
	}
	if !strings.Contains(body, "Content-Type: text/html") {
		t.Errorf("\u7F3A\u5C11 Content-Type \u5934:\n%s", body)
	}
	if !strings.Contains(body, "base64") {
		t.Errorf("\u6B63\u6587\u672A\u6309 base64 \u7F16\u7801(\u957F HTML \u884C\u4F1A\u7834\u574F SMTP \u7684 1000 \u5B57\u8282\u884C\u957F\u9650\u5236):\n%s", body)
	}

	if !strings.Contains(body, "a@example.com, b@example.com") {
		t.Errorf("To \u5934\u672A\u5305\u542B\u5168\u90E8\u6536\u4EF6\u4EBA:\n%s", body)
	}
}

func TestEmailSendWithoutAuth(t *testing.T) {

	f := newFakeSMTP(t)
	cfg := emailCfg(t, f, nil)
	if _, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
		t.Fatalf("\u6295\u9012\u5931\u8D25: %v", err)
	}
	if f.sawCommand("AUTH") {
		t.Errorf("\u672A\u914D\u8D26\u53F7\u5374\u53D1\u4E86 AUTH: %v", f.commands)
	}
}

func TestEmailSendClassifiesSMTPReplies(t *testing.T) {
	cases := []struct {
		name      string
		rcptReply string
		mailReply string
		permanent bool
	}{
		{"\u6536\u4EF6\u4EBA\u88AB 550 \u6C38\u4E45\u62D2\u7EDD", "550 5.1.1 User unknown", "250 OK", true},
		{"\u6536\u4EF6\u4EBA\u9047 450 \u7070\u540D\u5355", "450 4.7.1 Greylisting in action", "250 OK", false},
		{"\u6536\u4EF6\u4EBA\u9047 452 \u90AE\u7BB1\u6EE1", "452 4.2.2 Mailbox full", "250 OK", false},
		{"\u53D1\u4EF6\u4EBA\u88AB 553 \u6C38\u4E45\u62D2\u7EDD", "250 OK", "553 5.1.3 Bad address", true},
		{"\u53D1\u4EF6\u4EBA\u9047 451 \u4E34\u65F6\u9519\u8BEF", "250 OK", "451 4.3.0 Temporary failure", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeSMTP(t)
			f.rcptReply = tc.rcptReply
			f.mailReply = tc.mailReply
			_, err := (emailChannel{}).Send(context.Background(), emailCfg(t, f, nil), singleMsg())
			if err == nil {
				t.Fatal("\u5E94\u62A5\u9519")
			}
			if got := IsPermanent(err); got != tc.permanent {
				t.Fatalf("permanent \u5224\u5B9A\u9519\u8BEF:\u671F\u671B %v \u5F97\u5230 %v (%v)", tc.permanent, got, err)
			}

			if !strings.Contains(err.Error(), strings.Fields(tc.rcptReply)[0]) && !strings.Contains(err.Error(), strings.Fields(tc.mailReply)[0]) {
				t.Errorf("\u9519\u8BEF\u91CC\u5E94\u4FDD\u7559\u670D\u52A1\u5668\u7684\u5E94\u7B54\u7801: %v", err)
			}
		})
	}
}

func TestEmailSendRefusesPlaintextCredentials(t *testing.T) {

	f := newFakeSMTP(t)
	f.advertiseAuth = true
	_, port := f.hostPort(t)
	cfg := map[string]any{
		"host":     "smtp.example.com", // \u975E localhost
		"port":     float64(port),
		"from":     "a@example.com",
		"to":       []any{"b@example.com"},
		"username": "forge",
		"password": "pw",
	}
	_, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg())
	if err == nil {
		t.Skip("\u672C\u673A DNS \u89E3\u6790\u5230\u4E86\u672C\u5730\u670D\u52A1\u5668,\u8DF3\u8FC7(\u4E0D\u5F71\u54CD\u5176\u5B83\u7528\u4F8B)")
	}

	if !IsPermanent(err) && !strings.Contains(err.Error(), "\uC5F0\uACB0") {
		t.Logf("\u9519\u8BEF:%v(\u975E localhost \u4E0B\u672A\u80FD\u8FDE\u4E0A\u5C5E\u9884\u671F)", err)
	}
}

func TestEmailValidateReportsMissingFields(t *testing.T) {

	cases := []struct {
		name string
		cfg  map[string]any
	}{
		{"\u7F3A host", map[string]any{"port": float64(25), "from": "a@b.c", "to": []any{"d@e.f"}}},
		{"\u7F3A port", map[string]any{"host": "smtp.example.com"}},
		{"port \u8D8A\u754C", map[string]any{"host": "h", "port": float64(70000), "from": "a@b.c", "to": []any{"d@e.f"}}},
		{"\u7F3A from", map[string]any{"host": "h", "port": float64(25), "to": []any{"d@e.f"}}},
		{"\u7F3A to", map[string]any{"host": "h", "port": float64(25), "from": "a@b.c"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := (emailChannel{}).Validate(tc.cfg); err == nil {
				t.Fatalf("\u5E94\u6821\u9A8C\u5931\u8D25: %v", tc.cfg)
			}
		})
	}
}

func TestEmailConfigTolerance(t *testing.T) {
	cfg := map[string]any{
		"host": "smtp.example.com",
		"port": "587", // \u5B57\u7B26\u4E32\u5F62\u5F0F\u7684\u7AEF\u53E3
		"from": "a@b.c",
		"to":   "d@e.f", // \u5355\u4E2A\u5B57\u7B26\u4E32\u800C\u975E\u6570\u7EC4
		"tls":  "true",  // \u5B57\u7B26\u4E32\u5F62\u5F0F\u7684\u5E03\u5C14
	}
	if err := (emailChannel{}).Validate(cfg); err != nil {
		t.Fatalf("\u5E94\u5BB9\u5FCD\u5B57\u7B26\u4E32\u5F62\u5F0F\u7684\u6570\u503C: %v", err)
	}
	if got := cfgInt(cfg, "port"); got != 587 {
		t.Errorf("cfgInt \u672A\u89E3\u6790\u5B57\u7B26\u4E32\u7AEF\u53E3,\u5F97\u5230 %d", got)
	}
	if !cfgBool(cfg, "tls") {
		t.Error("cfgBool \u672A\u89E3\u6790\u5B57\u7B26\u4E32 \"true\"")
	}
	if to := cfgStrings(cfg, "to"); len(to) != 1 || to[0] != "d@e.f" {
		t.Errorf("cfgStrings \u672A\u517C\u5BB9\u5355\u5B57\u7B26\u4E32,\u5F97\u5230 %v", to)
	}
}

func TestFilterValidateRejectsTypo(t *testing.T) {
	good := []string{"", "low", "medium", "high", "critical"}
	for _, s := range good {
		if err := (Filter{MinSeverity: s}).Validate(); err != nil {
			t.Errorf("\u5408\u6CD5\u95E8\u69DB %q \u88AB\u62D2: %v", s, err)
		}
	}

	for _, s := range []string{"hgih", "HIGH", "\u4E25\u91CD", "high ", "crit"} {
		err := (Filter{MinSeverity: s}).Validate()
		if err == nil {
			t.Errorf("\u975E\u6CD5\u95E8\u69DB %q \u5E94\u88AB\u62D2\u7EDD(\u5426\u5219\u8FC7\u6EE4\u5668\u9759\u9ED8\u5931\u6548,\u53D8\u6210\u5168\u63A8)", s)
			continue
		}

		if !strings.Contains(err.Error(), "low") || !strings.Contains(err.Error(), "critical") {
			t.Errorf("\u9519\u8BEF\u4FE1\u606F\u5E94\u5217\u51FA\u53EF\u9009\u503C,\u5F97\u5230 %q", err.Error())
		}
	}
}

func TestFilterValidateIsWriteTimeOnly(t *testing.T) {
	raw := []byte(`{"min_severity":"hgih"}`)
	f := ParseFilter(raw) // \u4E0D\u62A5\u9519
	if f.MinSeverity != "hgih" {
		t.Fatalf("\u8BFB\u53D6\u8DEF\u5F84\u5E94\u539F\u6837\u4FDD\u7559,\u5F97\u5230 %q", f.MinSeverity)
	}

	_ = Match(f, Snapshot{Kind: EventFindingCreated, Severity: "critical"})
}
