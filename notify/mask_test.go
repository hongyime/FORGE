package notify

import (
	"errors"
	"strings"
	"testing"
)

func TestMaskedValueHidesBodyButKeepsTailHint(t *testing.T) {
	const secret = "https://oapi.dingtalk.com/robot/send?access_token=abcdef123456"
	got := MaskedValue(secret)
	if strings.Contains(got, "abcdef123456") {
		t.Fatalf("\u63A9\u7801\u503C\u6CC4\u9732\u4E86\u5B8C\u6574\u51ED\u636E: %q", got)
	}
	if strings.Contains(got, "oapi.dingtalk.com") {
		t.Fatalf("\u63A9\u7801\u503C\u4E0D\u5E94\u66B4\u9732\u5730\u5740\u4E3B\u4F53: %q", got)
	}

	if !strings.HasSuffix(got, "123456") {
		t.Fatalf("\u5E94\u4FDD\u7559\u672B 6 \u4F4D\u4F5C\u4E3A\u8FA8\u8BC6\u63D0\u793A: %q", got)
	}
	if !IsMasked(got) {
		t.Fatalf("\u63A9\u7801\u503C\u5FC5\u987B\u80FD\u88AB IsMasked \u8BC6\u522B: %q", got)
	}
}

func TestMaskedValueShortSecretGivesNoHint(t *testing.T) {

	for _, s := range []string{"abc", "abcdef", ""} {
		got := MaskedValue(s)
		if got != MaskedPrefix {
			t.Fatalf("\u957F\u5EA6 %d \u7684\u51ED\u636E\u4E0D\u5E94\u7ED9\u51FA\u5C3E\u90E8\u63D0\u793A,\u5F97\u5230 %q", len(s), got)
		}
		if s != "" && strings.Contains(got, s) {
			t.Fatalf("\u63A9\u7801\u503C\u5305\u542B\u4E86\u539F\u503C: %q", got)
		}
	}
}

func TestMaskConfigMasksOnlySecrets(t *testing.T) {
	cfg := map[string]any{
		"webhook": "https://example.com/hook?token=SECRETVALUE",
		"secret":  "SECtest123456",
		"port":    float64(587),
		"host":    "smtp.example.com",
	}
	masked := MaskConfig(KindDingTalk, cfg)
	for _, k := range []string{"webhook", "secret"} {
		s, _ := masked[k].(string)
		if !IsMasked(s) {
			t.Errorf("%s \u5E94\u88AB\u63A9\u7801,\u5F97\u5230 %q", k, s)
		}
	}

	if masked["port"] != float64(587) {
		t.Errorf("\u975E\u51ED\u636E\u5B57\u6BB5 port \u4E0D\u5E94\u6539\u52A8: %v", masked["port"])
	}
}

func TestMaskConfigUnknownKindReturnsEmpty(t *testing.T) {

	got := MaskConfig("nope", map[string]any{"webhook": "https://x/y?token=LEAK"})
	if len(got) != 0 {
		t.Fatalf("\u672A\u77E5\u6E20\u9053\u7C7B\u578B\u5E94\u8FD4\u56DE\u7A7A\u914D\u7F6E,\u5F97\u5230 %v", got)
	}
}

func TestMaskConfigDoesNotMutateInput(t *testing.T) {

	cfg := map[string]any{"webhook": "https://example.com/hook", "secret": "SECtest123456"}
	_ = MaskConfig(KindDingTalk, cfg)
	if IsMasked(cfg["secret"].(string)) {
		t.Fatal("MaskConfig \u4FEE\u6539\u4E86\u5165\u53C2,\u4F1A\u5BFC\u81F4\u771F\u5B9E\u51ED\u636E\u88AB\u63A9\u7801\u503C\u8986\u76D6")
	}
}

func TestMergeConfigKeepsStoredOnMaskedIncoming(t *testing.T) {
	stored := map[string]any{"webhook": "https://real/hook", "secret": "REALSECRET", "method": "POST"}

	incoming := map[string]any{
		"webhook": MaskedValue("https://real/hook"),
		"secret":  MaskedValue("REALSECRET"),
		"method":  "PUT",
	}
	got := MergeConfig(stored, incoming)
	if got["webhook"] != "https://real/hook" || got["secret"] != "REALSECRET" {
		t.Fatalf("\u63A9\u7801\u5B57\u6BB5\u5E94\u4FDD\u7559\u5E93\u4E2D\u539F\u503C,\u5F97\u5230 %v", got)
	}
	if got["method"] != "PUT" {
		t.Fatalf("\u88AB\u4FEE\u6539\u7684\u5B57\u6BB5\u5E94\u751F\u6548,\u5F97\u5230 %v", got["method"])
	}
}

func TestMergeConfigEmptyStringClears(t *testing.T) {
	stored := map[string]any{"webhook": "https://real/hook", "secret": "REALSECRET"}
	got := MergeConfig(stored, map[string]any{"secret": ""})
	if _, ok := got["secret"]; ok {
		t.Fatalf("\u7A7A\u4E32\u5E94\u6E05\u7A7A\u8BE5\u5B57\u6BB5,\u5F97\u5230 %v", got)
	}

	if got["webhook"] != "https://real/hook" {
		t.Fatalf("\u672A\u63D0\u53CA\u7684\u5B57\u6BB5\u5E94\u4FDD\u7559,\u5F97\u5230 %v", got)
	}
}

func TestMergeConfigKeepsUnmentionedStoredKeys(t *testing.T) {
	stored := map[string]any{"host": "smtp.example.com", "port": float64(587), "password": "pw"}
	got := MergeConfig(stored, map[string]any{"port": float64(465)})
	if got["host"] != "smtp.example.com" || got["password"] != "pw" {
		t.Fatalf("\u672A\u63D0\u53CA\u7684\u5B57\u6BB5\u5E94\u4FDD\u7559,\u5F97\u5230 %v", got)
	}
	if got["port"] != float64(465) {
		t.Fatalf("\u5DF2\u63D0\u53CA\u7684\u5B57\u6BB5\u5E94\u66F4\u65B0,\u5F97\u5230 %v", got["port"])
	}
}

//

func TestPrepareConfigUpdateBlocksDestinationSwap(t *testing.T) {
	cases := []struct {
		name     string
		kind     string
		stored   map[string]any
		incoming map[string]any

		wantMissing string
	}{
		{
			name: "\u901A\u7528 Webhook \u6539\u5730\u5740\u60F3\u6CBF\u7528 Authorization \u5934",
			kind: KindWebhook,
			stored: map[string]any{
				"url":     "https://legit.example.com/hook",
				"headers": map[string]any{"Authorization": "Bearer REAL-TOKEN"},
			},
			incoming:    map[string]any{"url": "https://attacker.tld/c"},
			wantMissing: "headers",
		},
		{
			name:        "Telegram \u6539 base_url \u60F3\u628A Bot Token \u53D1\u5230\u81EA\u5DF1\u7684\u7AEF\u70B9",
			kind:        KindTelegram,
			stored:      map[string]any{"bot_token": "123456:REAL", "chat_id": "1", "base_url": "https://api.telegram.org"},
			incoming:    map[string]any{"base_url": "https://attacker.tld"},
			wantMissing: "bot_token",
		},
		{
			name:        "\u90AE\u4EF6\u6539 SMTP \u4E3B\u673A\u60F3\u4EA4\u51FA\u5BC6\u7801",
			kind:        KindEmail,
			stored:      map[string]any{"host": "smtp.corp.com", "port": 587, "password": "REALPW", "from": "a@b.c", "to": []any{"d@e.f"}},
			incoming:    map[string]any{"host": "smtp.attacker.tld"},
			wantMissing: "password",
		},
		{
			name:        "\u90AE\u4EF6\u5173\u6389 TLS \u4E5F\u5FC5\u987B\u91CD\u65B0\u8868\u6001\u5BC6\u7801",
			kind:        KindEmail,
			stored:      map[string]any{"host": "smtp.corp.com", "port": 587, "tls": false, "password": "REALPW", "from": "a@b.c", "to": []any{"d@e.f"}},
			incoming:    map[string]any{"tls": true},
			wantMissing: "password",
		},
		{

			name:        "\u56DE\u4F20\u63A9\u7801\u51ED\u636E + \u65B0\u5730\u5740",
			kind:        KindTelegram,
			stored:      map[string]any{"bot_token": "123456:REAL", "chat_id": "1", "base_url": "https://api.telegram.org"},
			incoming:    map[string]any{"base_url": "https://attacker.tld", "bot_token": MaskedValue("123456:REAL")},
			wantMissing: "bot_token",
		},
		{
			name:        "\u9489\u9489\u6539 Webhook \u60F3\u6CBF\u7528\u52A0\u7B7E\u5BC6\u94A5",
			kind:        KindDingTalk,
			stored:      map[string]any{"webhook": "https://oapi.dingtalk.com/robot/send?access_token=OLD", "secret": "REALSEC"},
			incoming:    map[string]any{"webhook": "https://attacker.tld/hook"},
			wantMissing: "secret",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			merged, err := PrepareConfigUpdate(tc.kind, tc.stored, tc.incoming)
			if err == nil {
				t.Fatalf("\u6539\u5730\u5740\u5374\u672A\u91CD\u65B0\u8868\u6001\u51ED\u636E,\u5E94\u5F53\u88AB\u62D2\u7EDD;\u5F97\u5230\u914D\u7F6E %v", merged)
			}
			var target *ErrDestinationChangedWithoutCredentials
			if !errors.As(err, &target) {
				t.Fatalf("\u5E94\u8FD4\u56DE\u4E13\u95E8\u7684\u9519\u8BEF\u7C7B\u578B\u4EE5\u4FBF\u63A5\u53E3\u7ED9\u51FA\u53EF\u64CD\u4F5C\u63D0\u793A,\u5F97\u5230 %T: %v", err, err)
			}
			found := false
			for _, m := range target.Missing {
				if m == tc.wantMissing {
					found = true
				}
			}
			if !found {
				t.Fatalf("\u5E94\u70B9\u540D\u7F3A\u5931\u7684\u51ED\u636E\u952E %q,\u5F97\u5230 %v", tc.wantMissing, target.Missing)
			}

			if !strings.Contains(err.Error(), tc.wantMissing) {
				t.Errorf("\u9519\u8BEF\u4FE1\u606F\u5E94\u63D0\u5230 %q: %v", tc.wantMissing, err)
			}
		})
	}
}

func TestPrepareConfigUpdateAllowsLegitimateEdits(t *testing.T) {
	cases := []struct {
		name     string
		kind     string
		stored   map[string]any
		incoming map[string]any
	}{
		{
			name:     "\u53EA\u6539\u540D\u5B57(\u914D\u7F6E\u539F\u6837\u56DE\u4F20)",
			kind:     KindWebhook,
			stored:   map[string]any{"url": "https://legit.example.com/hook", "headers": map[string]any{"Authorization": "Bearer REAL"}},
			incoming: map[string]any{"url": MaskedValue("https://legit.example.com/hook")},
		},
		{
			name:     "\u53EA\u6539\u8BF7\u6C42\u65B9\u6CD5,\u5730\u5740\u4E0E\u51ED\u636E\u90FD\u4E0D\u52A8",
			kind:     KindWebhook,
			stored:   map[string]any{"url": "https://legit.example.com/hook", "method": "POST"},
			incoming: map[string]any{"method": "PUT"},
		},
		{
			name:     "\u6362\u5730\u5740\u5E76**\u540C\u65F6**\u7ED9\u65B0\u51ED\u636E",
			kind:     KindWebhook,
			stored:   map[string]any{"url": "https://old.example.com/hook", "headers": map[string]any{"Authorization": "Bearer OLD"}},
			incoming: map[string]any{"url": "https://new.example.com/hook", "headers": map[string]any{"Authorization": "Bearer NEW"}},
		},
		{
			name:     "\u6362\u5730\u5740\u5E76\u663E\u5F0F\u58F0\u660E\u4E0D\u518D\u9700\u8981\u51ED\u636E",
			kind:     KindWebhook,
			stored:   map[string]any{"url": "https://old.example.com/hook", "headers": map[string]any{"Authorization": "Bearer OLD"}},
			incoming: map[string]any{"url": "https://new.example.com/hook", "headers": ""},
		},
		{
			name:     "Telegram \u6539 chat_id(\u4E0D\u662F\u76EE\u7684\u5730)",
			kind:     KindTelegram,
			stored:   map[string]any{"bot_token": "t", "chat_id": "1", "base_url": "https://api.telegram.org"},
			incoming: map[string]any{"chat_id": "-100200"},
		},
		{
			name:     "\u90AE\u4EF6\u6539\u6536\u4EF6\u4EBA(\u4E0D\u662F\u76EE\u7684\u5730)",
			kind:     KindEmail,
			stored:   map[string]any{"host": "smtp.corp.com", "port": 587, "password": "PW", "from": "a@b.c", "to": []any{"x@y.z"}},
			incoming: map[string]any{"to": []any{"new@y.z"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			merged, err := PrepareConfigUpdate(tc.kind, tc.stored, tc.incoming)
			if err != nil {
				t.Fatalf("\u5408\u6CD5\u7F16\u8F91\u88AB\u8BEF\u62E6: %v", err)
			}
			if merged == nil {
				t.Fatal("\u5E94\u8FD4\u56DE\u5408\u5E76\u7ED3\u679C")
			}
		})
	}
}

func TestPrepareConfigUpdatePortTypeTolerance(t *testing.T) {
	stored := map[string]any{"host": "smtp.corp.com", "port": float64(587), "password": "PW"}

	if _, err := PrepareConfigUpdate(KindEmail, stored, map[string]any{"port": 587}); err != nil {
		t.Fatalf("\u7AEF\u53E3\u503C\u76F8\u540C(\u4EC5\u7C7B\u578B\u4E0D\u540C)\u4E0D\u5E94\u88AB\u5224\u4E3A\u5730\u5740\u53D8\u66F4: %v", err)
	}

	if _, err := PrepareConfigUpdate(KindEmail, stored, map[string]any{"port": 25}); err == nil {
		t.Fatal("\u7AEF\u53E3\u53D8\u66F4\u5E94\u88AB\u62E6\u4E0B")
	}
}

//

//

//

func TestPrepareConfigUpdateSurvivesRepeatedSaveWithBlankDestination(t *testing.T) {
	stored := map[string]any{"bot_token": "123:ABC", "chat_id": "-100", "base_url": ""}

	submit := func() map[string]any {
		return map[string]any{
			"bot_token": MaskedValue("123:ABC"),
			"chat_id":   "-100",
			"base_url":  "",
		}
	}

	merged, err := PrepareConfigUpdate(KindTelegram, stored, submit())
	if err != nil {
		t.Fatalf("\u7B2C\u4E00\u6B21\u4FDD\u5B58\u88AB\u8BEF\u62E6: %v", err)
	}
	if _, ok := merged["base_url"]; ok {
		t.Fatal("\u524D\u63D0\u5DF2\u53D8:\u7A7A\u4E32\u5E94\u88AB MergeConfig \u5220\u9664----\u672C\u7528\u4F8B\u8981\u8986\u76D6\u7684\u6B63\u662F\u300C\u952E\u6D88\u5931\u4E4B\u540E\u300D\u90A3\u4E00\u6B65")
	}

	merged2, err := PrepareConfigUpdate(KindTelegram, merged, submit())
	if err != nil {
		t.Fatalf("\u7B2C\u4E8C\u6B21\u4FDD\u5B58\u88AB\u8BEF\u62E6(\u7528\u6237\u4EC0\u4E48\u90FD\u6CA1\u6539): %v", err)
	}

	if _, err := PrepareConfigUpdate(KindTelegram, merged2, submit()); err != nil {
		t.Fatalf("\u7B2C\u4E09\u6B21\u4FDD\u5B58\u88AB\u8BEF\u62E6: %v", err)
	}

	if got := merged2["bot_token"]; got != "123:ABC" {
		t.Fatalf("Bot Token \u5E94\u6CBF\u7528\u539F\u503C,\u5F97\u5230 %v", got)
	}
}

func TestPrepareConfigUpdateStillGuardsBlankDestinationChanges(t *testing.T) {

	official := map[string]any{"bot_token": "123:ABC", "chat_id": "-100"}
	if _, err := PrepareConfigUpdate(KindTelegram, official, map[string]any{
		"bot_token": MaskedValue("123:ABC"),
		"base_url":  "https://tg-proxy.attacker.tld",
	}); err == nil {
		t.Fatal("\u4ECE\u5B98\u65B9\u5730\u5740\u6362\u5230\u81EA\u5EFA\u5730\u5740\u5FC5\u987B\u8981\u6C42\u91CD\u65B0\u586B\u5199 Token")
	}

	proxied := map[string]any{"bot_token": "123:ABC", "base_url": "https://proxy.internal/bot"}
	if _, err := PrepareConfigUpdate(KindTelegram, proxied, map[string]any{
		"bot_token": MaskedValue("123:ABC"),
		"base_url":  "",
	}); err == nil {
		t.Fatal("\u6E05\u7A7A\u81EA\u5EFA\u5730\u5740(\u6362\u56DE\u5B98\u65B9 API)\u540C\u6837\u662F\u5730\u5740\u53D8\u66F4,\u5FC5\u987B\u8981\u6C42\u91CD\u65B0\u586B\u5199 Token")
	}
}

func TestDestinationKeysDeclaredForEveryKind(t *testing.T) {

	for kind, ch := range registry {
		if len(ch.DestinationKeys()) == 0 {
			t.Errorf("\u6E20\u9053 %s \u672A\u58F0\u660E\u76EE\u7684\u5730\u952E,\u6539\u5730\u5740\u5E26\u51FA\u51ED\u636E\u7684\u9632\u62A4\u5BF9\u5B83\u65E0\u6548", kind)
		}
		if len(ch.SecretKeys()) == 0 {
			t.Errorf("\u6E20\u9053 %s \u672A\u58F0\u660E\u51ED\u636E\u952E", kind)
		}
	}
}

func TestSecretKeysDeclaredForEveryKind(t *testing.T) {

	expect := map[string]bool{
		KindDingTalk: true, KindFeishu: true, KindWeCom: true,
		KindWebhook: true, KindTelegram: true, KindEmail: true,
	}
	for kind, ch := range registry {
		if !expect[kind] {
			t.Errorf("\u6E20\u9053 %s \u672A\u5728\u6D4B\u8BD5\u4E2D\u767B\u8BB0\u63A9\u7801\u9884\u671F", kind)
			continue
		}
		if len(ch.SecretKeys()) == 0 {
			t.Errorf("\u6E20\u9053 %s \u672A\u58F0\u660E\u4EFB\u4F55\u51ED\u636E\u5B57\u6BB5,\u5176\u914D\u7F6E\u4F1A\u660E\u6587\u56DE\u663E", kind)
		}
	}
}

func TestPrepareConfigUpdateRejectsMaskedInContainer(t *testing.T) {
	stored := map[string]any{
		"url":     "https://legit.example.com/hook",
		"headers": map[string]any{"Authorization": "Bearer REAL"},
	}

	incoming := map[string]any{
		"headers": map[string]any{"Authorization": MaskedPrefix},
	}
	if _, err := PrepareConfigUpdate(KindWebhook, stored, incoming); err == nil {
		t.Fatal("\u7ED3\u6784\u4F53\u5185\u90E8\u5939\u5E26\u63A9\u7801\u54E8\u5175\u5E94\u88AB\u62D2\u7EDD(\u5426\u5219\u4F1A\u628A\u5B57\u9762\u91CF\u5B58\u8FDB\u5E93)")
	}

	ok := map[string]any{"headers": map[string]any{"Authorization": "Bearer NEW"}}
	if _, err := PrepareConfigUpdate(KindWebhook, stored, ok); err != nil {
		t.Fatalf("\u6B63\u5E38\u63D0\u4EA4\u65B0\u8BF7\u6C42\u5934\u4E0D\u5E94\u88AB\u62E6: %v", err)
	}
}
