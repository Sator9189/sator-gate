package app

import (
	"os"
	"strings"
	"sync/atomic"
)

var activeLang atomic.Value // string ("ru" or "en")

// SetActiveLanguage updates the active UI language used by background helpers such as Telegram.
func SetActiveLanguage(lang string) {
	if lang == "ru" || lang == "en" {
		activeLang.Store(lang)
	}
}

// ActiveLanguage returns the active UI language ("ru" or "en").
func ActiveLanguage() string {
	if v, ok := activeLang.Load().(string); ok && (v == "ru" || v == "en") {
		return v
	}
	return Language("auto")
}

func langFromEnv() string {
	for _, k := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := os.Getenv(k); len(v) >= 2 {
			return strings.ToLower(v[:2])
		}
	}
	return "en"
}

// Language resolves the config value ("auto", "ru", "en") to "ru" or "en".
func Language(setting string) string {
	l := setting
	if l == "auto" || l == "" {
		l = SystemLanguage()
	}
	switch l {
	case "ru", "uk", "be", "kk":
		return "ru"
	}
	return "en"
}
