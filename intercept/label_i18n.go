package intercept

import "forge/config"

var judgeActionLabels = map[string]map[string]string{
	"en": {"allow": "allow", "deny": "deny", "ask": "ask"},
	"ko": {"allow": "\ud5c8\uc6a9", "deny": "\ucc28\ub2e8", "ask": "\ud655\uc778 \uc694\uccad"},
	"zh": {"allow": "\u5141\u8bb8", "deny": "\u62e6\u622a", "ask": "\u8be2\u95ee"},
	"es": {"allow": "permitir", "deny": "bloquear", "ask": "preguntar"},
	"ja": {"allow": "\u8a31\u53ef", "deny": "\u30d6\u30ed\u30c3\u30af", "ask": "\u78ba\u8a8d"},
}

func judgeActionLang() string {
	lang := config.ActiveLanguage()
	if _, ok := judgeActionLabels[lang]; ok {
		return lang
	}
	return config.DefaultLanguage
}
