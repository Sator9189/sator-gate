package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// CommentLang picks the language of the comments in config.yaml ("ru" or "en").
// main sets it from the detected UI language before the first Save.
var CommentLang = "ru"

type tpl struct {
	rules, trusted, dns string
	header, apps, appsList, custom, allow, ips, countries, ping,
	freeze, offline, grace, closeT, neverClose, interval, services, agree, ipv6, routeCheck, splitMode, ipIntel, ipIntelMode, services6, menubar, update, lang, notify, sound, tgActions string
}

var templates = map[string]tpl{
	"ru": {
		rules:   "# Свои правила для отдельных приложений вместо общих allow. Ключ: id из apps\n# или имя своего приложения. Пример:\n#   cursor:\n#     countries: [NL, DE, US]",
		trusted: "# Доверенные сети: здесь приложения работают без проверки IP (дом, офис).\n# Сеть узнаётся по её роутеру. Проще добавлять из панели SATOR Gate: «Доверять этой сети».",
		dns:     "# Утечка DNS (запросы к сайтам идут мимо VPN): warn (предупредить),\n# block (поставить на паузу, как при чужом IP), off (не проверять).",
		header:  "# SATOR Gate: настройки. Сохраните файл, и SATOR Gate подхватит изменения сам, перезапуск не нужен.",
		apps: "# Какие приложения защищать. Готовые: claude, chatgpt, codex, cursor, windsurf,\n" +
			"# copilot, gemini, antigravity, kimi, perplexity, telegram, discord, slack, zoom.\n" +
			"# Браузеры (замирают целиком, со всеми вкладками): chrome, yandex, edge, brave, firefox.",
		appsList: "# Список и как их ищет SATOR Gate: в панели на странице «Приложения».",
		ping:     "# Телеметрия полностью отключена в SATOR Gate (off).",
		custom: "# Свои приложения. match: имя файла (myapp, myapp.exe) или часть пути (/MyApp.app/),\n" +
			"# для скриптов: часть командной строки с префиксом args: (args:my-cli.js).\n" +
			"# Пример:\n#   - name: My App\n#     match: [\"/MyApp.app/\", \"myapp.exe\"]",
		allow: "# Где приложениям можно работать. Подходит хоть что-то одно, значит можно.",
		ips:   "# IP или подсети: \"64.137.54.87\", \"64.137.54.0/24\"",
		countries: "# Коды стран: NL, DE, US. VPN часто меняет IP внутри страны:\n" +
			"# разрешите страну, и не придётся подтверждать каждый новый адрес.",
		freeze: "# Сменилась сеть (VPN, Wi-Fi): поставить приложения на паузу, пока не проверим IP.\n" +
			"# Обычно это доля секунды, и если IP прежний, приложение даже не заметит.",
		offline:     "# Пропал интернет: тоже поставить на паузу.",
		grace:       "# Сколько держать приложения на паузе в ожидании разрешённого IP (если never_close: false).",
		closeT:      "# Сколько ждать, пока приложение закроется само, прежде чем завершить принудительно.",
		neverClose:  "# Не закрывать приложения: держать их на паузе до возврата разрешённого IP.",
		interval:    "# Как часто сверять внешний IP, когда всё в порядке (не меньше 3s).",
		services:    "# Откуда узнавать внешний IP. Можно поставить свой сервер, отдающий IP текстом.",
		agree:       "# Сколько сервисов должны назвать один и тот же IP, чтобы ему поверить.\n# Если хоть один называет другой адрес, это похоже на утечку, приложения останутся на паузе.",
		ipv6:        "# Проверять и внешний IPv6. Многие VPN заворачивают только IPv4, а по IPv6\n# программы продолжают ходить напрямую с вашим настоящим адресом.",
		routeCheck:  "# Проверять реальный маршрут до ИИ-сервисов (Claude, ChatGPT, Perplexity): если трафик к ИИ\n# идёт мимо разрешённого VPN, приложения сразу встают на паузу.",
		splitMode:   "# Режим раздельного туннеля (Happ / Clash Verge): проверяет IP именно по маршрутам ИИ,\n# разрешая обычным сайтам (банки, РФ, Китай) ходить напрямую.",
		ipIntel:     "# Анти-бан проверка IP и часового пояса: определяет датацентр/провайдера и сверяет часовой пояс системы.",
		ipIntelMode: "# Реакция на риск IP и часового пояса: info (только показывать в панели), warn (уведомить один раз), block (поставить на паузу).",
		services6:   "# Откуда узнавать внешний IPv6.",
		menubar:     "# Что показывать рядом со значком (строка меню macOS, подсказка в Windows):\n# ip (страну и IP), country (только страну), icon (ничего, удобно на созвонах).",
		lang:        "# Язык: auto, ru, en.",
		notify:      "# Показывать уведомления.",
		sound:       "# Звуковой сигнал при постановке приложений на паузу.",
		tgActions:   "# Кнопки быстрых действий в уведомлениях Telegram (Проверить IP, Пауза 15 мин).",
	},
	"en": {
		rules:   "# Per-app rules instead of the shared allow list. The key is an id from apps\n# or a custom app's name. Example:\n#   cursor:\n#     countries: [NL, DE, US]",
		trusted: "# Trusted networks: apps run here without the IP check (home, office).\n# A network is recognised by its router. Easier from the SATOR Gate panel: \"Trust this network\".",
		dns:     "# DNS leaks (lookups bypass the VPN): warn (notify), block (pause like a\n# foreign IP), off (don't check).",
		header:  "# SATOR Gate settings. Save the file and SATOR Gate picks the changes up, no restart needed.",
		apps: "# Which apps to protect. Built-in: claude, chatgpt, codex, cursor, windsurf,\n" +
			"# copilot, gemini, antigravity, kimi, perplexity, telegram, discord, slack, zoom.\n" +
			"# Browsers (frozen whole, with every tab): chrome, yandex, edge, brave, firefox.",
		appsList: "# See the Apps page of the SATOR Gate panel for how each one is matched.",
		ping:     "# Telemetry is disabled in SATOR Gate (off).",
		custom: "# Your own apps. match is a file name (myapp, myapp.exe) or part of a path (/MyApp.app/),\n" +
			"# for scripts: part of the command line prefixed with args: (args:my-cli.js).\n" +
			"# Example:\n#   - name: My App\n#     match: [\"/MyApp.app/\", \"myapp.exe\"]",
		allow: "# Where apps may run. Matching any one entry is enough.",
		ips:   "# IPs or subnets: \"64.137.54.87\", \"64.137.54.0/24\"",
		countries: "# Country codes: NL, DE, US. VPNs often rotate IPs within a country:\n" +
			"# allow the country so you don't have to confirm every new address.",
		freeze: "# Network changed (VPN, Wi-Fi): pause the apps until the IP is checked.\n" +
			"# Usually a fraction of a second; if the IP is the same, the app won't notice.",
		offline:     "# Internet is gone: pause too.",
		grace:       "# How long to keep apps paused waiting for an allowed IP before closing them (if never_close: false).",
		closeT:      "# How long to wait for an app to quit on its own before force-closing it.",
		neverClose:  "# Never close apps: keep them paused until an allowed IP returns.",
		interval:    "# How often to re-check the public IP while everything is fine (3s minimum).",
		services:    "# Where to get the public IP from. Any server that returns the IP as plain text works.",
		agree:       "# How many services must report the same IP to trust it.\n# If any one reports a different address it looks like a leak, and apps stay paused.",
		ipv6:        "# Check the public IPv6 too. Many VPNs only tunnel IPv4, and apps keep\n# going out over IPv6 with your real address.",
		routeCheck:  "# Check the real route to AI services (Claude, ChatGPT, Perplexity): pauses apps if AI traffic bypasses the VPN.",
		splitMode:   "# Split-tunnel mode (Happ / Clash Verge): verifies egress IP via AI routes directly,\n# allowing regular sites to go direct without pausing.",
		ipIntel:     "# Anti-ban IP quality and timezone check: detects hosting/datacenter ISPs and compares system timezone.",
		ipIntelMode: "# How to react to IP or timezone risk: info (show in panel only), warn (notify once), block (pause apps).",
		services6:   "# Where to get the public IPv6 from.",
		menubar:     "# What to show next to the icon (macOS menu bar, Windows tooltip):\n# ip (country and IP), country (country only), icon (nothing, handy when sharing your screen).",
		lang:        "# Language: auto, ru, en.",
		notify:      "# Show notifications.",
		sound:       "# Play an alert sound when apps are paused.",
		tgActions:   "# Inline action buttons in Telegram alerts (Check IP, Pause 15m).",
	},
}

func list(items []string) string {
	if len(items) == 0 {
		return " []"
	}
	var b strings.Builder
	for _, it := range items {
		b.WriteString("\n  - ")
		b.WriteString(strconv.Quote(it))
	}
	return b.String()
}

func indentList(items []string) string {
	if len(items) == 0 {
		return " []"
	}
	var b strings.Builder
	for _, it := range items {
		b.WriteString("\n    - ")
		b.WriteString(strconv.Quote(it))
	}
	return b.String()
}

func indent3(items []string) string {
	if len(items) == 0 {
		return " []"
	}
	var b strings.Builder
	for _, it := range items {
		b.WriteString("\n      - ")
		b.WriteString(strconv.Quote(it))
	}
	return b.String()
}

// Render writes the config as commented YAML.
func Render(c *Config) string {
	lang := CommentLang
	if c != nil && (c.Language == "ru" || c.Language == "en") {
		lang = c.Language
	}
	t, ok := templates[lang]
	if !ok {
		t = templates["en"]
	}
	var custom strings.Builder
	if len(c.CustomApps) == 0 {
		custom.WriteString(" []")
	}
	for _, a := range c.CustomApps {
		fmt.Fprintf(&custom, "\n  - name: %s\n    match:", strconv.Quote(a.Name))
		custom.WriteString(indentList(a.Match))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\n", t.header)
	fmt.Fprintf(&b, "%s\n%s\napps:%s\n\n", t.apps, t.appsList, list(c.Apps))
	fmt.Fprintf(&b, "%s\ncustom_apps:%s\n\n", t.custom, custom.String())
	fmt.Fprintf(&b, "%s\nallow:\n  %s\n  ips:%s\n  %s\n  countries:%s\nallow_initialized: %t\n\n",
		t.allow, t.ips, indentList(c.Allow.IPs), strings.ReplaceAll(t.countries, "\n", "\n  "), indentList(c.Allow.Countries), c.AllowInitialized || !c.Allow.IsEmpty())
	b.WriteString("# Compatibility fields preserved from older config schemas (not active in 0.2.0).\n")
	fmt.Fprintf(&b, "rule_set: %s\n", strconv.Quote(c.RuleSet))
	b.WriteString("rule_sets:")
	if len(c.RuleSets) == 0 {
		b.WriteString(" []")
	} else {
		for _, rs := range c.RuleSets {
			fmt.Fprintf(&b, "\n  - name: %s\n    ips:%s\n    countries:%s",
				strconv.Quote(rs.Name), indent3(rs.IPs), indent3(rs.Countries))
		}
	}
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "%s\napp_rules:", t.rules)
	if len(c.AppRules) == 0 {
		b.WriteString(" {}")
	}
	keys := make([]string, 0, len(c.AppRules))
	for k := range c.AppRules {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a := c.AppRules[k]
		fmt.Fprintf(&b, "\n  %s:\n    ips:%s\n    countries:%s", strconv.Quote(k), indent3(a.IPs), indent3(a.Countries))
	}
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "%s\ntrusted_networks:", t.trusted)
	if len(c.TrustedNetworks) == 0 {
		b.WriteString(" []")
	}
	for _, n := range c.TrustedNetworks {
		fmt.Fprintf(&b, "\n  - name: %s\n    id: %s", strconv.Quote(n.Name), strconv.Quote(n.ID))
	}
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "%s\nfreeze_on_network_change: %t\n\n", t.freeze, c.FreezeOnNetworkChange)
	fmt.Fprintf(&b, "%s\nblock_when_offline: %t\n\n", t.offline, c.BlockWhenOffline)
	fmt.Fprintf(&b, "%s\ngrace: %s\n\n", t.grace, c.Grace)
	fmt.Fprintf(&b, "%s\nclose_timeout: %s\n\n", t.closeT, c.CloseTimeout)
	fmt.Fprintf(&b, "%s\nnever_close: %t\n\n", t.neverClose, c.NeverClose)
	fmt.Fprintf(&b, "ip_watch: %t\n\n", c.IPWatch)
	fmt.Fprintf(&b, "%s\nusage_ping: %s\n\n", t.ping, c.UsagePing)
	fmt.Fprintf(&b, "%s\ncheck_interval: %s\n\n", t.interval, c.CheckInterval)
	fmt.Fprintf(&b, "geo_services:%s\n\n", list(c.GeoServices))
	fmt.Fprintf(&b, "%s\nip_services:%s\n\n", t.services, list(c.IPServices))
	fmt.Fprintf(&b, "%s\nmin_agree: %d\n\n", t.agree, c.MinAgree)
	fmt.Fprintf(&b, "%s\ncheck_ipv6: %t\n\n", t.ipv6, c.CheckIPv6)
	fmt.Fprintf(&b, "%s\nroute_check: %t\n\n", t.routeCheck, c.RouteCheck)
	fmt.Fprintf(&b, "%s\nsplit_mode: %t\n\n", t.splitMode, c.SplitMode)
	fmt.Fprintf(&b, "%s\nip_intel_check: %t\n\n", t.ipIntel, c.IPIntelCheck)
	fmt.Fprintf(&b, "%s\nip_intel_mode: %s\n\n", t.ipIntelMode, c.IPIntelMode)
	fmt.Fprintf(&b, "agent_alerts: %t\n\n", c.AgentAlerts)
	fmt.Fprintf(&b, "web_sets:%s\n\n", list(c.WebSets))
	fmt.Fprintf(&b, "%s\ndns_check: %s\n\n", t.dns, c.DNSCheck)
	directComment := "# Direct egress with a system proxy: block (pause apps), warn (notify), off (skip the check)."
	if lang == "ru" {
		directComment = "# Прямой выход при системном прокси: block (заморозить), warn (предупредить), off (не проверять)."
	}
	fmt.Fprintf(&b, "%s\ndirect_check: %s\n\n", directComment, c.DirectCheck)
	fmt.Fprintf(&b, "%s\nipv6_services:%s\n\n", t.services6, list(c.IPv6Services))
	fmt.Fprintf(&b, "tray_interface: %s\n\n", c.TrayInterface)
	fmt.Fprintf(&b, "%s\nmenubar: %s\n\n", t.menubar, c.MenuBar)
	fmt.Fprintf(&b, "update_check: %t\n", c.UpdateCheck)
	fmt.Fprintf(&b, "auto_update: %t\n", c.AutoUpdate)
	fmt.Fprintf(&b, "auto_update_hour: %d\n\n", c.AutoUpdateHour)
	fmt.Fprintf(&b, "%s\nlanguage: %s\n\n", t.lang, c.Language)
	fmt.Fprintf(&b, "%s\nnotifications: %t\n\n", t.notify, c.Notifications)
	fmt.Fprintf(&b, "%s\nsound: %t\n\n", t.sound, c.Sound)
	fmt.Fprintf(&b, "%s\ntelegram_actions: %t\n", t.tgActions, c.TelegramActions)
	return b.String()
}
