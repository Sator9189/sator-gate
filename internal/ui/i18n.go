// Package ui is the menu-bar / tray app and everything the user reads.
package ui

import (
	"fmt"
	"runtime"
	"strings"
	"time"

	"golang.org/x/text/language"
	"golang.org/x/text/language/display"

	"github.com/sator/sator-gate/internal/app"
	"github.com/sator/sator-gate/internal/guard"
)

// Lang is "ru" or "en", set once at start.
var Lang = "ru"

var msgs = map[string]map[string]string{
	"ru": {
		"starting":            "Проверяю IP…",
		"ok":                  "Защита включена",
		"netchanged":          "Сеть изменилась, проверяю IP…",
		"frozen.ip":           "IP не разрешён: на паузе, закрою через %s",
		"frozen.offline":      "Нет интернета: на паузе, закрою через %s",
		"frozen.ip.nc":        "IP не разрешён: на паузе (без закрытия)",
		"frozen.offline.nc":   "Нет интернета: на паузе (без закрытия)",
		"blocked.ip":          "Закрыто: IP не разрешён",
		"blocked.offline":     "Закрыто: нет интернета",
		"frozen.v6":           "IPv6 идёт мимо VPN: на паузе, закрою через %s",
		"frozen.unconf":       "IP не подтверждён: на паузе, закрою через %s",
		"frozen.v6.nc":        "IPv6 идёт мимо VPN: на паузе (без закрытия)",
		"frozen.unconf.nc":    "IP не подтверждён: на паузе (без закрытия)",
		"blocked.v6":          "Закрыто: IPv6 идёт мимо VPN",
		"blocked.unconf":      "Закрыто: IP не подтверждён",
		"frozen.route":        "Маршрут к ИИ мимо VPN: на паузе, закрою через %s",
		"frozen.route.nc":     "Маршрут к ИИ мимо VPN: на паузе (без закрытия)",
		"blocked.route":       "Закрыто: маршрут к ИИ мимо VPN",
		"frozen.intel":        "Риск IP или часового пояса: на паузе, закрою через %s",
		"frozen.intel.nc":     "Риск IP или часового пояса: на паузе (без закрытия)",
		"blocked.intel":       "Закрыто: риск IP или часового пояса",
		"frozen.direct":       "Терминал идёт мимо прокси VPN: на паузе, закрою через %s",
		"frozen.direct.nc":    "Терминал идёт мимо прокси VPN: на паузе (без закрытия)",
		"blocked.direct":      "Закрыто: терминал идёт мимо прокси VPN",
		"now6":                "IPv6: %s",
		"others":              "Другие сервисы видят: %s",
		"reason.v6":           "IPv6 мимо VPN",
		"reason.unconf":       "IP не подтверждён",
		"reason.route":        "Маршрут к ИИ мимо VPN",
		"reason.intel":        "риск IP или часового пояса",
		"reason.direct":       "терминал идёт мимо прокси VPN",
		"direct.unverified":   "прямой маршрут не подтверждён",
		"ev.frozen.v6.b":      "IPv4 через VPN, но IPv6 %s идёт напрямую. Если не исправится за %s, закрою.",
		"ev.frozen.unconf.b":  "Сервисы называют разные адреса (%s), похоже на утечку. Если не прояснится за %s, закрою.",
		"ev.frozen.route.b":   "Маршрут до %s (%s) идёт мимо разрешённого VPN. Если не исправится за %s, закрою.",
		"ev.frozen.intel.b":   "Выход %s не прошёл проверку репутации (%s). Если не исправится за %s, закрою.",
		"ev.frozen.direct.b":  "Прямой адрес %s не разрешён. Включите режим TUN в VPN-клиенте. Если не исправится за %s, закрою.",
		"ev.frozen.nc.b":      "Ожидание возврата разрешённого VPN (%s). Программа остаётся на паузе.",
		"ev.blocked.v6.b":     "IPv6 %s идёт мимо VPN. Включите IPv6 в VPN или отключите его в системе.",
		"ev.blocked.unconf.b": "Не удалось подтвердить IP: сервисы называют разные адреса (%s).",
		"ev.blocked.route.b":  "Маршрут до %s (%s) идёт мимо VPN.",
		"ev.blocked.intel.b":  "Выход %s не прошёл проверку репутации (%s). Проверьте VPN или часовой пояс.",
		"ev.blocked.direct.b": "Прямой адрес %s не разрешён. Включите режим TUN в VPN-клиенте.",
		"direct.presets":      "Пресеты Claude, Codex и Kimi включают и команды терминала, и окна приложений. Защита может заморозить окна тоже.",
		"paused.until":        "Пауза до %s",
		"paused.forever":      "Пауза до перезапуска SATOR Gate",
		"now":                 "Сейчас: %s",
		"now.offline":         "Сейчас: нет интернета",
		"now.unknown":         "Сейчас: проверяю…",
		"allowed.summary":     "Разрешено: %s",
		"allowed.none":        "ничего",
		"n.ips":               "%d IP",
		"n.countries":         "страны %s",
		"allow.ip":            "Разрешить этот IP (%s)",
		"allow.country":       "Разрешить всю страну: %s",
		"check":               "Проверить IP сейчас",
		"pause":               "Пауза",
		"pause.15m":           "На 15 минут",
		"pause.1h":            "На 1 час",
		"pause.forever":       "До перезапуска",
		"unpause":             "Снять паузу",
		"apps":                "Защищаемые приложения",
		"apps.running":        "Защищаемые приложения (запущено: %s)",
		"apps.custom":         "%s (свои, в настройках)",
		"apps.edit":           "Добавить своё приложение…",
		"history":             "История",
		"history.empty":       "Пока ничего не случилось",
		"settings":            "Настройки…",
		"log":                 "Открыть журнал",
		"autostart":           "Запускать при входе в систему",
		"menubar":             "Показывать рядом со значком",
		"menubar.ip":          "Страну и IP",
		"menubar.country":     "Только страну",
		"menubar.icon":        "Ничего (для созвонов)",
		"about":               "SATOR Gate %s на GitHub",
		"studio":              "SATOR Gate · Open Source (GPL-3.0)",
		"quit":                "Выйти (защита выключится)",
		"tip.ok":              "SATOR Gate: защита включена",
		"tip.frozen":          "SATOR Gate: приложения на паузе",
		"tip.blocked":         "SATOR Gate: закрыто",
		"tip.paused":          "SATOR Gate: пауза",
		"sec":                 "%d с",
		"min":                 "%d мин",

		"ev.autoallowed":    "Разрешён текущий IP %s",
		"ev.autoallowed.t":  "SATOR Gate запущен",
		"ev.autoallowed.b":  "Разрешён текущий IP: %s. Если VPN меняет адреса, разрешите всю страну в меню.",
		"ev.netchanged":     "Сеть изменилась",
		"ev.ipchanged":      "Новый IP: %s",
		"ev.offline":        "Пропал интернет",
		"ev.online":         "Интернет вернулся: %s",
		"ev.frozen":         "На паузе (%s): %s",
		"ev.frozen.t":       "%s: на паузе",
		"ev.frozen.ip.b":    "IP %s не разрешён. Если разрешённый не вернётся за %s, закрою.",
		"ev.frozen.off.b":   "Пропал интернет. Если не вернётся за %s, закрою.",
		"ev.resumed":        "Снова работает: %s",
		"ev.resumed.t":      "%s: снова работает",
		"ev.resumed.b":      "IP %s разрешён.",
		"ev.blocked":        "Закрыто: %s",
		"ev.blocked.t":      "%s: закрыто",
		"ev.blocked.ip.b":   "IP %s не разрешён. Открыть можно, когда вернётся разрешённый IP.",
		"ev.blocked.off.b":  "Нет интернета. Открыть можно, когда он вернётся с разрешённым IP.",
		"ev.killednew":      "Не дал запуститься: %s",
		"ev.killednew.t":    "%s не запустится",
		"ev.killednew.b":    "Сейчас IP %s не разрешён.",
		"ev.unblocked":      "IP снова разрешён: %s",
		"ev.unblocked.t":    "Можно работать",
		"ev.unblocked.b":    "IP %s разрешён, приложения можно открывать.",
		"ev.paused":         "Пауза: %s",
		"ev.unpaused":       "Пауза закончилась",
		"ev.allowedip":      "Разрешён IP %s",
		"ev.allowedcountry": "Разрешена страна: %s",
		"reason.ip":         "IP не разрешён",
		"reason.offline":    "нет интернета",
		"reason.net":        "сеть изменилась",
		"cfg.error.t":       "Ошибка в настройках",
		"cfg.error.b":       "%v. Работаю со старыми настройками.",
		"panel":             "Открыть панель SATOR Gate…",
		"open.pop":          "Открыть SATOR Gate",
		"panel.err.tg":      "Облако отключено в локальной сборке. Задайте bot_token и chat_id в telegram.json",
		"tg.test":           "✅ Проверка: уведомления SATOR Gate приходят сюда.",
		"tg.hello":          "✅ SATOR Gate подключён к этому чату.",
		"panel.close":       "Закрыть окно",
		"panel.quit":        "Закрыть панель",
		"trusted.on":        "Доверенная сеть: %s",
		"dns.leak":          "⚠ DNS идёт мимо VPN: %s",
		"report":            "Сообщить о проблеме…",
		"frozen.dns":        "DNS мимо VPN: на паузе, закрою через %s",
		"frozen.dns.nc":     "DNS мимо VPN: на паузе (без закрытия)",
		"blocked.dns":       "Закрыто: DNS идёт мимо VPN",
		"reason.dns":        "DNS мимо VPN",
		"ev.dnsleak":        "DNS идёт мимо VPN: %s",
		"ev.dnsleak.t":      "DNS идёт мимо VPN",
		"ev.dnsleak.b":      "Запросы к сайтам уходят через %s, а не через VPN. Сайты, которые вы открываете, видны провайдеру. Включите DNS в настройках VPN.",
		"ev.trusted":        "Доверенная сеть: %s",
		"ev.intelwarn":      "Предупреждение о репутации IP (%s): %s",
		"ev.intelwarn.t":    "Проверьте репутацию IP",
		"ev.intelwarn.b":    "Текущий выход %s отмечен как рискованный (%s). ИИ-сервисы могут ограничить доступ.",
		"ev.pacwarn":        "Обнаружен автопрокси PAC: %s",
		"ev.pacwarn.t":      "Обнаружен автопрокси PAC",
		"ev.pacwarn.b":      "В системе включён автопрокси PAC (%s). Браузеры идут по скрипту, а терминал обходит его напрямую. Для надёжной защиты включите в VPN режим TUN.",
		"ev.directwarn":     "Обнаружен неразрешённый прямой адрес: %s",
		"ev.directwarn.t":   "Обнаружен прямой выход мимо прокси VPN",
		"intel.sanctioned":  "подсанкционный регион",
		"intel.datacenter":  "датацентр или хостинг",
		"intel.tz":          "часовой пояс не совпадает",
		"intel.risk":        "повышенный риск",
		"ev.frozen.dns.b":   "IP через VPN, но DNS идёт через %s. Если не исправится за %s, закрою.",
		"ev.blocked.dns.b":  "DNS идёт через %s мимо VPN. Включите DNS в настройках VPN.",
		"panel.err.custom":  "Нужны название и хотя бы одно правило поиска",
		"panel.err.trust":   "Сеть изменилась или её не удалось сохранить. Проверьте роутер и повторите попытку.",

		"panel.err.trust.vpn":        "Перед добавлением сети отключите VPN, системный прокси и раздельную маршрутизацию.",
		"panel.err.trust.geo":        "Для этой страны доверие к роутеру отключено. Действуют обычные правила.",
		"panel.err.trust.unverified": "Сначала дождитесь подтверждения реального IP и страны этой сети без VPN.",

		"panel.err.country": "Нужен двухбуквенный код страны",
		"update.available":  "Обновить до %s",
		"update.installing": "Устанавливаю %s…",
		"update.t":          "Вышел SATOR Gate %s",
		"update.b":          "Обновить можно в меню SATOR Gate, пункт «Обновить до %s». Настройки сохранятся.",
		"update.failed.t":   "Обновление не установилось",
		"update.failed.b":   "%v. Открываю страницу релиза.",
		"crash.t":           "SATOR Gate остановился",
		"crash.b":           "Он упал несколько раз подряд. Подробности в журнале: %s. Запустите SATOR Gate заново и напишите нам в GitHub Issues.",
		"already.t":         "SATOR Gate уже запущен",
		"already.b":         "Значок в строке меню (на Windows у часов, может прятаться под стрелкой ^).",
	},
	"en": {
		"starting":            "Checking IP…",
		"ok":                  "Protection is on",
		"netchanged":          "Network changed, checking IP…",
		"frozen.ip":           "IP not allowed: frozen, closing in %s",
		"frozen.offline":      "No internet: frozen, closing in %s",
		"frozen.ip.nc":        "IP not allowed: paused (no auto-close)",
		"frozen.offline.nc":   "No internet: paused (no auto-close)",
		"blocked.ip":          "Blocked: IP not allowed",
		"blocked.offline":     "Blocked: no internet",
		"frozen.v6":           "IPv6 bypasses the VPN: frozen, closing in %s",
		"frozen.unconf":       "IP not confirmed: frozen, closing in %s",
		"frozen.v6.nc":        "IPv6 bypasses the VPN: paused (no auto-close)",
		"frozen.unconf.nc":    "IP not confirmed: paused (no auto-close)",
		"blocked.v6":          "Blocked: IPv6 bypasses the VPN",
		"blocked.unconf":      "Blocked: IP not confirmed",
		"frozen.route":        "AI route bypasses VPN: frozen, closing in %s",
		"frozen.route.nc":     "AI route bypasses VPN: paused (no auto-close)",
		"blocked.route":       "Blocked: AI route bypasses VPN",
		"frozen.intel":        "IP or timezone risk: paused, closing in %s",
		"frozen.intel.nc":     "IP or timezone risk: paused (no auto-close)",
		"blocked.intel":       "Blocked: IP or timezone risk",
		"frozen.direct":       "Terminal bypasses VPN proxy: frozen, closing in %s",
		"frozen.direct.nc":    "Terminal bypasses VPN proxy: paused (no auto-close)",
		"blocked.direct":      "Blocked: terminal bypasses VPN proxy",
		"now6":                "IPv6: %s",
		"others":              "Other services see: %s",
		"reason.v6":           "IPv6 bypasses the VPN",
		"reason.unconf":       "IP not confirmed",
		"reason.route":        "AI route bypasses the VPN",
		"reason.intel":        "IP or timezone risk",
		"reason.direct":       "terminal bypasses VPN proxy",
		"direct.unverified":   "direct route unconfirmed",
		"ev.frozen.v6.b":      "IPv4 goes through the VPN, but IPv6 %s goes direct. If it isn't fixed within %s, I'll close it.",
		"ev.frozen.unconf.b":  "Services report different addresses (%s), which looks like a leak. If it doesn't clear up within %s, I'll close it.",
		"ev.frozen.route.b":   "Route to %s (%s) bypasses the allowed VPN. If it isn't fixed within %s, I'll close it.",
		"ev.frozen.intel.b":   "Exit %s failed the IP quality check (%s). If it isn't fixed within %s, I'll close it.",
		"ev.frozen.direct.b":  "Direct address %s is not allowed. Enable TUN mode in your VPN client. If it isn't fixed within %s, I'll close it.",
		"ev.frozen.nc.b":      "Waiting for an allowed VPN (%s). The app remains paused.",
		"ev.blocked.v6.b":     "IPv6 %s bypasses the VPN. Enable IPv6 in your VPN or turn it off in the system.",
		"ev.blocked.unconf.b": "Couldn't confirm the IP: services report different addresses (%s).",
		"ev.blocked.route.b":  "Route to %s (%s) bypasses the VPN.",
		"ev.blocked.intel.b":  "Exit %s failed the IP quality check (%s). Check your VPN or system timezone.",
		"ev.blocked.direct.b": "Direct address %s is not allowed. Enable TUN mode in your VPN client.",
		"direct.presets":      "The Claude, Codex, and Kimi presets include terminal commands and desktop apps. Protection may freeze their windows too.",
		"paused.until":        "Paused until %s",
		"paused.forever":      "Paused until SATOR Gate restarts",
		"now":                 "Now: %s",
		"now.offline":         "Now: no internet",
		"now.unknown":         "Now: checking…",
		"allowed.summary":     "Allowed: %s",
		"allowed.none":        "nothing",
		"n.ips":               "%d IP",
		"n.countries":         "countries %s",
		"allow.ip":            "Allow this IP (%s)",
		"allow.country":       "Allow the whole country: %s",
		"check":               "Check IP now",
		"pause":               "Pause",
		"pause.15m":           "For 15 minutes",
		"pause.1h":            "For 1 hour",
		"pause.forever":       "Until restart",
		"unpause":             "Resume protection",
		"apps":                "Protected apps",
		"apps.running":        "Protected apps (running: %s)",
		"apps.custom":         "%s (custom, in settings)",
		"apps.edit":           "Add your own app…",
		"history":             "History",
		"history.empty":       "Nothing has happened yet",
		"settings":            "Settings…",
		"log":                 "Open log",
		"autostart":           "Start at login",
		"menubar":             "Show next to the icon",
		"menubar.ip":          "Country and IP",
		"menubar.country":     "Country only",
		"menubar.icon":        "Nothing (for screen sharing)",
		"about":               "SATOR Gate %s on GitHub",
		"studio":              "SATOR Gate · Open Source (GPL-3.0)",
		"quit":                "Quit (turns protection off)",
		"tip.ok":              "SATOR Gate: protection is on",
		"tip.frozen":          "SATOR Gate: apps frozen",
		"tip.blocked":         "SATOR Gate: blocked",
		"tip.paused":          "SATOR Gate: paused",
		"sec":                 "%ds",
		"min":                 "%d min",

		"ev.autoallowed":    "Allowed the current IP %s",
		"ev.autoallowed.t":  "SATOR Gate is running",
		"ev.autoallowed.b":  "Allowed the current IP: %s. If your VPN rotates addresses, allow the whole country in the menu.",
		"ev.netchanged":     "Network changed",
		"ev.ipchanged":      "New IP: %s",
		"ev.offline":        "Internet is gone",
		"ev.online":         "Internet is back: %s",
		"ev.frozen":         "Frozen (%s): %s",
		"ev.frozen.t":       "%s: frozen",
		"ev.frozen.ip.b":    "IP %s is not allowed. If an allowed one isn't back within %s, I'll close it.",
		"ev.frozen.off.b":   "No internet. If it isn't back within %s, I'll close it.",
		"ev.resumed":        "Resumed: %s",
		"ev.resumed.t":      "%s: running again",
		"ev.resumed.b":      "IP %s is allowed.",
		"ev.blocked":        "Closed: %s",
		"ev.blocked.t":      "%s: closed",
		"ev.blocked.ip.b":   "IP %s is not allowed. You can reopen it once an allowed IP is back.",
		"ev.blocked.off.b":  "No internet. You can reopen it once it's back with an allowed IP.",
		"ev.killednew":      "Didn't let start: %s",
		"ev.killednew.t":    "%s won't start",
		"ev.killednew.b":    "IP %s is not allowed right now.",
		"ev.unblocked":      "IP allowed again: %s",
		"ev.unblocked.t":    "Good to go",
		"ev.unblocked.b":    "IP %s is allowed, you can open your apps.",
		"ev.paused":         "Paused: %s",
		"ev.unpaused":       "Pause is over",
		"ev.allowedip":      "Allowed IP %s",
		"ev.allowedcountry": "Allowed country: %s",
		"reason.ip":         "IP not allowed",
		"reason.offline":    "no internet",
		"reason.net":        "network changed",
		"cfg.error.t":       "Settings error",
		"cfg.error.b":       "%v. Keeping the previous settings.",
		"panel":             "Open SATOR Gate panel…",
		"open.pop":          "Open SATOR Gate",
		"panel.err.tg":      "Cloud service is disabled in local build. Set bot_token and chat_id in telegram.json",
		"tg.test":           "✅ Test: SATOR Gate alerts arrive here.",
		"tg.hello":          "✅ SATOR Gate is connected to this chat.",
		"panel.close":       "Close Window",
		"panel.quit":        "Quit Panel",
		"trusted.on":        "Trusted network: %s",
		"dns.leak":          "⚠ DNS bypasses the VPN: %s",
		"report":            "Report a problem…",
		"frozen.dns":        "DNS bypasses the VPN: frozen, closing in %s",
		"frozen.dns.nc":     "DNS bypasses the VPN: paused (no auto-close)",
		"blocked.dns":       "Blocked: DNS bypasses the VPN",
		"reason.dns":        "DNS bypasses the VPN",
		"ev.dnsleak":        "DNS bypasses the VPN: %s",
		"ev.dnsleak.t":      "DNS bypasses the VPN",
		"ev.dnsleak.b":      "Lookups go through %s instead of the VPN, so your ISP sees which sites you open. Turn on DNS in your VPN settings.",
		"ev.trusted":        "Trusted network: %s",
		"ev.intelwarn":      "IP reputation warning (%s): %s",
		"ev.intelwarn.t":    "Check IP reputation",
		"ev.intelwarn.b":    "Current exit %s is flagged as risky (%s). AI services may restrict access.",
		"ev.pacwarn":        "PAC auto-proxy detected: %s",
		"ev.pacwarn.t":      "PAC auto-proxy detected",
		"ev.pacwarn.b":      "OS PAC auto-proxy is active (%s). Browsers follow the script while terminal apps go direct. Enable TUN mode in your VPN for reliable protection.",
		"ev.directwarn":     "Unallowed direct address detected: %s",
		"ev.directwarn.t":   "Direct egress bypasses the VPN proxy",
		"intel.sanctioned":  "restricted region",
		"intel.datacenter":  "datacenter or hosting",
		"intel.tz":          "timezone mismatch",
		"intel.risk":        "elevated risk",
		"ev.frozen.dns.b":   "The IP goes through the VPN, but DNS goes through %s. If it isn't fixed within %s, I'll close it.",
		"ev.blocked.dns.b":  "DNS goes through %s, around the VPN. Turn on DNS in your VPN settings.",
		"panel.err.custom":  "A name and at least one match rule are needed",
		"panel.err.trust":   "Network changed or could not be saved. Check the router and try again.",

		"panel.err.trust.vpn":        "Turn off VPN, system proxy and split routing before adding a network.",
		"panel.err.trust.geo":        "Router trust is disabled for this country. Normal rules apply.",
		"panel.err.trust.unverified": "Wait until the real non-VPN IP and country of this network are confirmed first.",

		"panel.err.country": "A two-letter country code is needed",
		"update.available":  "Update to %s",
		"update.installing": "Installing %s…",
		"update.t":          "SATOR Gate %s is out",
		"update.b":          "Update from the SATOR Gate menu: \"Update to %s\". Your settings stay.",
		"update.failed.t":   "Update failed",
		"update.failed.b":   "%v. Opening the release page.",
		"crash.t":           "SATOR Gate stopped",
		"crash.b":           "It crashed several times in a row. Details in the log: %s. Start SATOR Gate again and please report it on GitHub Issues.",
		"already.t":         "SATOR Gate is already running",
		"already.b":         "Look for the icon in the menu bar (on Windows: by the clock, maybe under the ^ arrow).",
	},
}

// T formats a message in the current language.
func T(key string, args ...any) string {
	m := msgs[Lang][key]
	if m == "" {
		m = msgs["en"][key]
	}
	if len(args) == 0 {
		return m
	}
	return fmt.Sprintf(m, args...)
}

// Flags render on macOS and most Linux desktops, but Windows shows them as two letters.
var useFlags = runtime.GOOS != "windows"

// Flag turns "NL" into 🇳🇱.
func Flag(cc string) string {
	if len(cc) != 2 || !useFlags {
		return ""
	}
	cc = strings.ToUpper(cc)
	return string(rune(0x1F1E6+rune(cc[0]-'A'))) + string(rune(0x1F1E6+rune(cc[1]-'A')))
}

// CountryName gives "Нидерланды" / "Netherlands".
func CountryName(cc string) string {
	r, err := language.ParseRegion(cc)
	if err != nil {
		return cc
	}
	n := display.Regions(language.Make(Lang)).Name(r)
	if n == "" {
		return cc
	}
	return n
}

// Country is "🇳🇱 Нидерланды" on macOS and "Нидерланды (NL)" on Windows.
func Country(cc string) string {
	if cc == "" {
		return ""
	}
	if f := Flag(cc); f != "" {
		return f + " " + CountryName(cc)
	}
	return CountryName(cc) + " (" + cc + ")"
}

// IPWithCountry is "64.137.54.87, 🇳🇱 Нидерланды".
func IPWithCountry(ip, cc string) string {
	if cc == "" {
		return ip
	}
	if ip == "" {
		return Country(cc)
	}
	return ip + ", " + Country(cc)
}

func Dur(d time.Duration) string {
	if d >= time.Minute && d%time.Minute == 0 {
		return T("min", int(d/time.Minute))
	}
	return T("sec", int((d+time.Second-1)/time.Second))
}

func appsText(apps []string) string {
	if len(apps) == 0 {
		return "-"
	}
	return strings.Join(apps, ", ")
}

// StatusLine is the first line of the menu.
func StatusLine(s guard.Snapshot) string {
	if s.Paused() {
		if s.PausedUntil.Sub(time.Now()) > 24*time.Hour {
			return T("paused.forever")
		}
		return T("paused.until", s.PausedUntil.Format("15:04"))
	}
	switch s.Status {
	case guard.Starting:
		return T("starting")
	case guard.OK:
		return T("ok")
	case guard.Suspect:
		nc := s.Config != nil && s.Config.NeverClose
		switch s.Reason {
		case guard.NetChanged:
			return T("netchanged")
		case guard.Offline:
			if nc {
				return T("frozen.offline.nc")
			}
			return T("frozen.offline", Dur(s.GraceLeft))
		case guard.IPv6Leak:
			if nc {
				return T("frozen.v6.nc")
			}
			return T("frozen.v6", Dur(s.GraceLeft))
		case guard.Unconfirmed:
			if nc {
				return T("frozen.unconf.nc")
			}
			return T("frozen.unconf", Dur(s.GraceLeft))
		case guard.DNSLeak:
			if nc {
				return T("frozen.dns.nc")
			}
			return T("frozen.dns", Dur(s.GraceLeft))
		case guard.RouteBypass:
			if nc {
				return T("frozen.route.nc")
			}
			return T("frozen.route", Dur(s.GraceLeft))
		case guard.IntelRisk:
			if nc {
				return T("frozen.intel.nc")
			}
			return T("frozen.intel", Dur(s.GraceLeft))
		case guard.DirectLeak:
			if nc {
				return T("frozen.direct.nc")
			}
			return T("frozen.direct", Dur(s.GraceLeft))
		}
		if nc {
			return T("frozen.ip.nc")
		}
		return T("frozen.ip", Dur(s.GraceLeft))
	case guard.Blocked:
		switch s.Reason {
		case guard.Offline:
			return T("blocked.offline")
		case guard.IPv6Leak:
			return T("blocked.v6")
		case guard.Unconfirmed:
			return T("blocked.unconf")
		case guard.DNSLeak:
			return T("blocked.dns")
		case guard.RouteBypass:
			return T("blocked.route")
		case guard.IntelRisk:
			return T("blocked.intel")
		case guard.DirectLeak:
			return T("blocked.direct")
		}
		return T("blocked.ip")
	}
	return ""
}

func reasonText(r guard.Reason) string {
	switch r {
	case guard.Offline:
		return T("reason.offline")
	case guard.NetChanged:
		return T("reason.net")
	case guard.IPv6Leak:
		return T("reason.v6")
	case guard.Unconfirmed:
		return T("reason.unconf")
	case guard.DNSLeak:
		return T("reason.dns")
	case guard.RouteBypass:
		return T("reason.route")
	case guard.IntelRisk:
		return T("reason.intel")
	case guard.DirectLeak:
		return T("reason.direct")
	}
	return T("reason.ip")
}

func intelDetail(in guard.IntelInfo) string {
	var parts []string
	switch in.RiskReason {
	case "sanctioned":
		parts = append(parts, T("intel.sanctioned"))
	case "datacenter":
		parts = append(parts, T("intel.datacenter"))
	}
	if in.TZMismatch {
		parts = append(parts, T("intel.tz"))
	}
	if len(parts) == 0 {
		return T("intel.risk")
	}
	return strings.Join(parts, ", ")
}

// EventLine is one line of the history.
func EventLine(e guard.Event) string {
	ipc := IPWithCountry(e.IP, e.Country)
	var s string
	switch e.Kind {
	case guard.EvAutoAllowed:
		s = T("ev.autoallowed", ipc)
	case guard.EvNetChanged:
		s = T("ev.netchanged")
	case guard.EvIPChanged:
		s = T("ev.ipchanged", ipc)
	case guard.EvOffline:
		s = T("ev.offline")
	case guard.EvOnline:
		s = T("ev.online", ipc)
	case guard.EvFrozen:
		s = T("ev.frozen", reasonText(e.Reason), appsText(e.Apps))
	case guard.EvResumed:
		s = T("ev.resumed", appsText(e.Apps))
	case guard.EvBlocked:
		s = T("ev.blocked", appsText(e.Apps))
	case guard.EvKilledNew:
		s = T("ev.killednew", appsText(e.Apps))
	case guard.EvUnblocked:
		s = T("ev.unblocked", ipc)
	case guard.EvPaused:
		if e.Dur == guard.Forever {
			s = T("ev.paused", T("pause.forever"))
		} else {
			s = T("ev.paused", Dur(e.Dur))
		}
	case guard.EvUnpaused:
		s = T("ev.unpaused")
	case guard.EvAllowedIP:
		s = T("ev.allowedip", ipc)
	case guard.EvAllowedCountry:
		s = T("ev.allowedcountry", Country(e.Country))
	case guard.EvDNSLeak:
		s = T("ev.dnsleak", IPWithCountry(e.IP, e.Country))
	case guard.EvTrusted:
		s = T("ev.trusted", e.Network)
	case guard.EvIntelWarn:
		s = T("ev.intelwarn", intelDetail(e.Intel), ipc)
	case guard.EvDirectWarn:
		s = T("ev.directwarn", IPWithCountry(e.DirectIP, e.DirectCountry))
	case guard.EvPACWarn:
		pac := e.PAC
		if pac == "" {
			pac = "PAC"
		}
		s = T("ev.pacwarn", pac)
	}
	return e.At.Local().Format("15:04:05") + "  " + s
}

// Notification returns the title and body for events worth a notification.
func Notification(e guard.Event) (title, body string, ok bool) {
	if !e.Notify {
		return "", "", false
	}
	ipc := IPWithCountry(e.IP, e.Country)
	apps := appsText(e.Apps)
	switch e.Kind {
	case guard.EvAutoAllowed:
		return T("ev.autoallowed.t"), T("ev.autoallowed.b", ipc), true
	case guard.EvFrozen:
		switch e.Reason {
		case guard.Offline:
			return T("ev.frozen.t", apps), T("ev.frozen.off.b", Dur(e.Dur)), true
		case guard.IPv6Leak:
			return T("ev.frozen.t", apps), T("ev.frozen.v6.b", IPWithCountry(e.IP6, e.Country6), Dur(e.Dur)), true
		case guard.Unconfirmed:
			return T("ev.frozen.t", apps), T("ev.frozen.unconf.b", seen(e), Dur(e.Dur)), true
		case guard.DNSLeak:
			return T("ev.frozen.t", apps), T("ev.frozen.dns.b", IPWithCountry(e.DNS, e.DNSCountry), Dur(e.Dur)), true
		case guard.RouteBypass:
			svc := e.RouteService
			if svc == "" {
				svc = "AI"
			}
			return T("ev.frozen.t", apps), T("ev.frozen.route.b", svc, IPWithCountry(e.RouteIP, e.RouteCountry), Dur(e.Dur)), true
		case guard.IntelRisk:
			return T("ev.frozen.t", apps), T("ev.frozen.intel.b", ipc, intelDetail(e.Intel), Dur(e.Dur)), true
		case guard.DirectLeak:
			dir := IPWithCountry(e.DirectIP, e.DirectCountry)
			if dir == "" {
				dir = T("direct.unverified")
			}
			return T("ev.frozen.t", apps), T("ev.frozen.direct.b", dir, Dur(e.Dur)) + " " + T("direct.presets"), true
		}
		return T("ev.frozen.t", apps), T("ev.frozen.ip.b", ipc, Dur(e.Dur)), true
	case guard.EvResumed:
		return T("ev.resumed.t", apps), T("ev.resumed.b", ipc), true
	case guard.EvBlocked:
		switch e.Reason {
		case guard.Offline:
			return T("ev.blocked.t", apps), T("ev.blocked.off.b"), true
		case guard.IPv6Leak:
			return T("ev.blocked.t", apps), T("ev.blocked.v6.b", IPWithCountry(e.IP6, e.Country6)), true
		case guard.Unconfirmed:
			return T("ev.blocked.t", apps), T("ev.blocked.unconf.b", seen(e)), true
		case guard.DNSLeak:
			return T("ev.blocked.t", apps), T("ev.blocked.dns.b", IPWithCountry(e.DNS, e.DNSCountry)), true
		case guard.RouteBypass:
			svc := e.RouteService
			if svc == "" {
				svc = "AI"
			}
			return T("ev.blocked.t", apps), T("ev.blocked.route.b", svc, IPWithCountry(e.RouteIP, e.RouteCountry)), true
		case guard.IntelRisk:
			return T("ev.blocked.t", apps), T("ev.blocked.intel.b", ipc, intelDetail(e.Intel)), true
		case guard.DirectLeak:
			dir := IPWithCountry(e.DirectIP, e.DirectCountry)
			if dir == "" {
				dir = T("direct.unverified")
			}
			return T("ev.blocked.t", apps), T("ev.blocked.direct.b", dir) + " " + T("direct.presets"), true
		}
		return T("ev.blocked.t", apps), T("ev.blocked.ip.b", ipc), true
	case guard.EvKilledNew:
		return T("ev.killednew.t", apps), T("ev.killednew.b", ipc), true
	case guard.EvUnblocked:
		return T("ev.unblocked.t"), T("ev.unblocked.b", ipc), true
	case guard.EvDNSLeak:
		return T("ev.dnsleak.t"), T("ev.dnsleak.b", ipc), true
	case guard.EvIntelWarn:
		return T("ev.intelwarn.t"), T("ev.intelwarn.b", ipc, intelDetail(e.Intel)), true
	case guard.EvDirectWarn:
		dir := IPWithCountry(e.DirectIP, e.DirectCountry)
		if dir == "" {
			dir = T("direct.unverified")
		}
		return T("ev.directwarn.t"), T("ev.blocked.direct.b", dir), true
	case guard.EvPACWarn:
		pac := e.PAC
		if pac == "" {
			pac = "PAC"
		}
		return T("ev.pacwarn.t"), T("ev.pacwarn.b", pac), true
	}
	return "", "", false
}

// seen lists every address the IP services reported.
func seen(e guard.Event) string {
	return strings.Join(append([]string{e.IP}, e.Others...), ", ")
}

// TelegramText is the alert for the SATOR Gate bot: the notification text without
// addresses (they are sent directly via the user's own Telegram bot), with a status mark.
func TelegramText(e guard.Event) (string, bool) {
	title, body, ok := Notification(e)
	if !ok {
		return "", false
	}
	mark := map[guard.EventKind]string{
		guard.EvFrozen: "🟠", guard.EvBlocked: "🔴", guard.EvKilledNew: "🔴",
		guard.EvResumed: "🟢", guard.EvUnblocked: "🟢", guard.EvDNSLeak: "⚠️", guard.EvIntelWarn: "⚠️", guard.EvPACWarn: "⚠️", guard.EvDirectWarn: "⚠️",
	}[e.Kind]
	if mark == "" {
		return "", false // first-run and "allowed by you" events aren't alerts
	}
	body = app.Mask(body)
	body = strings.NewReplacer("x.x.x.x, ", "", "x:x::x, ", "", "x.x.x.x", "-", "x:x::x", "-").Replace(body)
	return mark + " " + title + "\n" + body, true
}
