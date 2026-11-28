package db

import (
	"regexp"
	"testing"
)

func TestDeleteEndpointPathPattern(t *testing.T) {
	re := regexp.MustCompile(deleteEndpointPathPattern)

	hit := []string{
		`{"command":"curl -s 'http://t.com/api/user/delete?id=1'"}`,    // GET \u6253\u5220\u9664\u63A5\u53E3
		`{"command":"curl -X POST http://t.com/admin/delete -d id=1"}`, // POST \u6253\u5220\u9664\u63A5\u53E3
		`{"command":"curl 'http://t.com/api/deleteAll'"}`,
		`{"command":"curl 'http://t.com/api/delete_user?id=1'"}`,
		`{"command":"curl 'http://t.com/api/delete-user?id=1'"}`,
		`{"url":"http://t.com/api/remove?id=1"}`,
		`{"command":"curl http://t.com/files/unlink/3"}`,
		`{"command":"curl http://t.com/api/del?id=2"}`,
		`{"command":"curl -X POST http://t/v1/erase"}`,
		`{"command":"curl http://t/admin/destroyAll"}`, // v1 \u7684\u8DEF\u5F84\u89C4\u5219\u4E0D\u5141\u8BB8\u540E\u7F00,\u8FD9\u91CC\u8865\u4E0A
	}
	for _, s := range hit {
		if !re.MatchString(s) {
			t.Errorf("\u5E94\u547D\u4E2D\u5374\u653E\u884C: %s", s)
		}
	}

	miss := []string{
		`{"command":"curl 'http://t.com/api/delivery?id=1'"}`,
		`{"command":"curl 'http://t.com/order/details'"}`,
		`{"command":"curl 'http://t.com/api/delta/sync'"}`,
		`{"command":"curl 'http://t.com/user/delegate'"}`,
		`{"command":"curl 'http://delete.example.com/'"}`, // \u5220\u9664\u52A8\u8BCD\u51FA\u73B0\u5728\u57DF\u540D\u800C\u975E\u8DEF\u5F84
		`{"command":"curl 'http://t.com/remote/status'"}`,
		`{"command":"nmap -p80 10.0.0.1"}`,
	}
	for _, s := range miss {
		if re.MatchString(s) {
			t.Errorf("\u8BEF\u62E6: %s", s)
		}
	}
}
