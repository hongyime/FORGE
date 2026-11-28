package notify

import (
	"context"
	"reflect"
	"sort"
	"strings"
	"testing"
)

//

//

//

func TestTemplateContextHasNoMethods(t *testing.T) {
	for _, v := range []any{webhookTemplateData{}, webhookItem{}} {
		typ := reflect.TypeOf(v)
		if n := typ.NumMethod(); n != 0 {
			var names []string
			for i := 0; i < n; i++ {
				names = append(names, typ.Method(i).Name)
			}
			t.Fatalf("%s \u66B4\u9732\u4E86 %d \u4E2A\u65B9\u6CD5(%s):text/template \u53EF\u4EE5\u8C03\u7528\u5B83\u4EEC,"+
				"\u7B49\u4E8E\u628A\u8FD9\u4E9B\u65B9\u6CD5\u7684\u80FD\u529B\u5F00\u653E\u7ED9\u4E86\u6A21\u677F\u4F5C\u8005", typ.Name(), n, strings.Join(names, ", "))
		}
	}
}

//

func TestTemplateFuncsAreMinimal(t *testing.T) {
	var got []string
	for name := range webhookTemplateFuncs {
		got = append(got, name)
	}
	sort.Strings(got)
	want := []string{"json", "jsons"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("\u6A21\u677F\u51FD\u6570\u96C6\u5408\u53D8\u4E86:\u5F97\u5230 %v,\u671F\u671B %v.\u65B0\u589E\u51FD\u6570\u524D\u8BF7\u786E\u8BA4\u5B83\u4E0D\u4F1A\u6269\u5927\u80FD\u529B\u9762"+
			"(\u4E0D\u80FD\u8BFB\u5199\u6587\u4EF6,\u4E0D\u80FD\u53D1\u8D77\u7F51\u7EDC\u8BF7\u6C42,\u4E0D\u80FD\u6267\u884C\u547D\u4EE4)", got, want)
	}
}

func TestTemplateCannotReachUnknownData(t *testing.T) {
	_, err := renderWebhookBody(`{"x": {{.Environment}}, "y": {{.Env}}}`, singleMsg())
	if err == nil {
		t.Fatal("\u8BBF\u95EE\u4E0D\u5B58\u5728\u7684\u5B57\u6BB5\u5E94\u62A5\u9519")
	}

	for _, leak := range []string{"SQL\u6CE8\u5165", "\u53C2\u6570 id"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("\u6A21\u677F\u9519\u8BEF\u6CC4\u9732\u4E86\u6D88\u606F\u5185\u5BB9 %q: %v", leak, err)
		}
	}
}

func TestTemplateRenderFailsPermanently(t *testing.T) {
	cfg := map[string]any{
		"url":           "https://example.com/hook",
		"body_template": `{{.Items.`,
	}
	if err := (webhookChannel{}).Validate(cfg); err == nil {
		t.Fatal("\u6A21\u677F\u8BED\u6CD5\u9519\u8BEF\u5E94\u5728\u4FDD\u5B58\u65F6\u5C31\u88AB\u62E6\u4E0B")
	}

	_, err := (webhookChannel{}).Send(context.Background(), cfg, singleMsg())
	if err == nil || !IsPermanent(err) {
		t.Fatalf("\u574F\u6A21\u677F\u5E94\u5224\u6C38\u4E45\u5931\u8D25,\u5F97\u5230 %v", err)
	}
}

func TestTemplateCanOnlyProduceJSON(t *testing.T) {

	ok := map[string]any{"url": "https://example.com/hook", "body_template": `{"t":{{json .Title}}}`}
	if err := (webhookChannel{}).Validate(ok); err != nil {
		t.Fatalf("\u5408\u6CD5\u6A21\u677F\u5E94\u901A\u8FC7\u6821\u9A8C: %v", err)
	}

	bad := map[string]any{"url": "http://127.0.0.1:1/hook", "body_template": `not json {{.Count}}`}
	_, err := (webhookChannel{}).Send(context.Background(), bad, singleMsg())
	if err == nil || !IsPermanent(err) {
		t.Fatalf("\u6E32\u67D3\u51FA\u975E JSON \u5E94\u5224\u6C38\u4E45\u5931\u8D25,\u5F97\u5230 %v", err)
	}
	if !strings.Contains(err.Error(), "valid JSON") {
		t.Errorf("\u9519\u8BEF\u4FE1\u606F\u5E94\u8BF4\u660E\u662F JSON \u95EE\u9898,\u5F97\u5230 %v", err)
	}
}
