package agent

// The selected language applies only to user-facing natural language, not
// commands, code, paths, or captured evidence.

// OutputLanguage is wired by the server to return the selected output language
// code. An unset or empty hook uses the default, as with PromptOverride.
var OutputLanguage func() string

// defaultOutputLang is used when the server has not wired OutputLanguage.
const defaultOutputLang = "en"

// SupportedOutputLangs lists the output language codes accepted by the prompt builder.
var SupportedOutputLangs = []string{"en", "ko", "zh", "es", "ja"}

// normalizeLang maps unsupported codes to the default.
func normalizeLang(code string) string {
	for _, c := range SupportedOutputLangs {
		if c == code {
			return code
		}
	}
	return defaultOutputLang
}

// resolveOutputLang returns the wired language code or the default.
func resolveOutputLang() string {
	if OutputLanguage != nil {
		if code := OutputLanguage(); code != "" {
			return normalizeLang(code)
		}
	}
	return defaultOutputLang
}

// langPhrase uses English language names in the system instruction.
var langPhrase = map[string]string{
	"ko": "Korean",
	"en": "English",
	"zh": "Simplified Chinese",
	"es": "Spanish",
	"ja": "Japanese",
}
