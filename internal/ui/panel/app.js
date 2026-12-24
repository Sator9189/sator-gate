"use strict";

// SATOR Gate panel. Talks to the local SATOR Gate over /api using a port-scoped
// token stored in sessionStorage (never a host-wide cookie). Every value from it
// is escaped before it goes into the page.
const PANEL_TOKEN = (() => {
  const qs = new URLSearchParams(location.search);
  const t = qs.get("t");
  if (t) {
    try { sessionStorage.setItem("sator_token", t); } catch (_) {}
    try { history.replaceState(null, "", location.pathname + location.hash); } catch (_) {}
    return t;
  }
  try { return sessionStorage.getItem("sator_token") || ""; } catch (_) { return ""; }
})();

async function authFetch(url, opts = {}, timeoutMs = 5000) {
  const ac = new AbortController();
  const tid = setTimeout(() => ac.abort(), timeoutMs);
  const headers = { ...(opts.headers || {}) };
  if (PANEL_TOKEN) headers["X-Sator-Token"] = PANEL_TOKEN;
  try {
    const r = await fetch(url, { ...opts, headers, signal: ac.signal });
    const txt = await r.text();
    return {
      ok: r.ok,
      status: r.status,
      statusText: r.statusText,
      text: async () => txt,
      json: async () => JSON.parse(txt),
    };
  } finally {
    clearTimeout(tid);
  }
}

const L = {
  ru: {
    overview: "Ворота", apps: "Приложения", allow: "Разрешено", networks: "Сети", stats: "Журнал",
    history: "Журнал", settings: "Настройки", about: "О программе", leaks: "Проверка",
    lead_leaks: "Глубокая проверка: каждый сервис по отдельности, IPv6, DNS и программы, которые не смотрят на системный прокси. Занимает несколько секунд.",
    lk_run: "Проверить на утечки", lk_again: "Проверить ещё раз", lk_running: "Проверяю… несколько секунд", lk_at: "Проверено в",
    lk_ok: "Всё чисто", lk_warn: "Есть на что посмотреть", lk_bad: "Найдена утечка",
    lk_v4: "Внешний IP", lk_v4_ok: "Все сервисы видят один адрес, и он разрешён.", lk_v4_split: "Сервисы видят разные адреса, часть трафика идёт мимо VPN.",
    lk_v4_notallowed: "Адрес не разрешён: защищаемые программы будут на паузе.", lk_v4_split_mode: "Режим раздельного туннеля и Smart DNS: обычный трафик идёт напрямую, главная проверка в «Карте маршрутов» и «Маршруты ИИ» выше.", lk_v4_none: "Ни один сервис не ответил, нет интернета?",
    lk_routes: "Маршруты ИИ", lk_routes_ok: "Все ИИ-сервисы видят один разрешённый адрес.", lk_routes_partial: "Ответили не все маршруты ИИ: часть сервисов недоступна.", lk_routes_split: "ИИ-сервисы видят разные адреса: проверьте правила маршрутизации.", lk_routes_unverified: "Точный IP скрыт сервисом: подтверждена только страна выхода.", lk_routes_bad: "Часть ИИ-запросов идёт мимо разрешённого VPN.", lk_routes_none: "Не удалось проверить маршруты к ИИ-сервисам.",
    rm_title: "Карта маршрутов (Прямой vs Зарубежный)",
    rm_split_ok: "Разделение / Smart DNS работает",
    rm_split_unverified: "Маршруты активны (IP скрыт: {n})",
    rm_split_bad: "Часть ИИ идёт напрямую",
    rm_partial: "Частично: {ok}/{all}",
    rm_direct: "Обычный трафик (банки, сайты)",
    rm_direct_badge: "Прямой выход",
    rm_via: "Через VPN / Smart DNS",
    rm_allowed: "Разрешённый IP",
    rm_country_hidden: "Страна {cc} (IP скрыт)",
    rm_bypass: "Идёт напрямую!",
    rm_not_allowed: "Не разрешён",
    rm_noans: "Нет ответа",
    rm_by_country: "по стране (googleapis.com)",
    rm_preview_note: "Показаны текущие замеры. Нажмите «Проверить на утечки» для полного опроса 7 сервисов ИИ и DNS.",
    lk_dns_split_ok: "Системный DNS в домашней стране, маршруты ИИ при этом идут через разрешённый зарубежный IP.",
    lk_dns_doh_bypass: "Возможен обход Smart DNS",
    lk_dns_doh_text: "Системный DNS совпадает с домашней страной, а маршруты {svcs} ушли мимо разрешённого выхода. Проверьте привязку IP в Smart DNS и три причины на устройстве:",
    lk_dns_doh_memo: "1) Безопасный DNS (DoH) в браузере (chrome://settings/security) · 2) IPv6-DNS от роутера · 3) iCloud Private Relay",
    smartdns_ip_t: "Домашний IP сменился:",
    smartdns_ip_d: "если используете Smart DNS с привязкой IP, обновите его в кабинете сервиса.",
    pac_warn_t: "Включён автопрокси PAC:",
    pac_warn_d: "браузеры идут по правилам скрипта, а терминал и проверка SATOR Gate идут напрямую. Для надёжной защиты включите режим TUN.",
    lk_direct: "Программы без прокси", lk_direct_none: "Системный прокси не задан, все программы идут одним путём.",
    lk_direct_pac: "Включён автопрокси PAC ({pac}): браузеры идут по скрипту, а терминал обходит его напрямую. Включите в VPN режим TUN.",
    lk_direct_ok: "Через прокси и напрямую один адрес: VPN заворачивает весь трафик.",
    lk_direct_unknown: "Не удалось проверить прямой маршрут: сервисы не ответили.",
    lk_direct_off: "Проверка прямого выхода отключена в настройках.",
    direct_warning: "Прямой адрес мимо прокси VPN отсутствует в списке разрешённых.",
    lk_direct_bad: "Программы, которые не смотрят на системный прокси (терминал, Claude Code, git, многие CLI), выходят с другого адреса. Включите в VPN-клиенте режим TUN («весь трафик»).",
    lk_direct_tun: "Памятка TUN: Happ → включите TUN · Clash Verge → Tun Mode",
    lk_direct_warn: "Без прокси трафик идёт с другого адреса, но он тоже разрешён.",
    lk_v6: "IPv6", lk_v6_off: "Проверка IPv6 выключена в настройках.", lk_v6_none: "IPv6 не ответил (отключён в сети или заблокированы сервисы проверки).",
    lk_v6_ok: "IPv6 идёт через разрешённый адрес.", lk_v6_bad: "По IPv6 программы выходят мимо VPN. Выключите IPv6 в системе или включите его поддержку в VPN.",
    lk_dns: "DNS", lk_dns_none: "Не удалось определить DNS-сервер.", lk_dns_nocc: "DNS-сервер найден, но его страну определить не удалось.", lk_dns_ok: "DNS-сервер в той же стране, что и IP.",
    lk_dns_warn: "Запросы к сайтам идут через DNS в другой стране, скорее всего у провайдера. Включите в VPN «DNS через туннель».",
    lk_web: "Браузер", lk_web_d: "Утечку через WebRTC проверяет расширение SATOR Gate для браузера.",
    lk_web_on: "Расширение SATOR Gate для Chrome на связи: вкладки ИИ и WebRTC под защитой.",
    lk_web_off: "Расширение для браузера не подключено. Установите расширение SATOR Gate для Chrome для защиты вкладок ИИ и WebRTC.",
    lk_act_allow_ip: "Разрешить этот IP", lk_act_dns_block: "Блокировать при утечке DNS",
    lk_services: "Ответы сервисов", lk_noans: "нет ответа",
    tr_title: "Доверие IP для ИИ", tr_high: "Чистый адрес, подходит для ИИ", tr_medium: "Есть факторы риска, возможны проверки", tr_low: "Высокий риск капчи или ограничений", tr_unknown: "Нет данных о провайдере",
    tr_net: "Тип сети", tr_net_isp: "Домашний ISP", tr_net_mobile: "Мобильный", tr_net_biz: "Корпоративный", tr_net_host: "Датацентр / VPS",
    tr_anon: "Анонимайзеры", tr_clean: "Не обнаружено",
    tr_abuse: "Жалобы (Abuse)", tr_abuse_ok: "Чисто", tr_abuse_warn: "Есть жалобы",
    tr_region: "Юрисдикция ИИ", tr_region_ok: "Поддерживается", tr_region_bad: "Ограничена",
    tr_tz: "Часовой пояс", tr_tz_ok: "Совпадает с IP", tr_tz_diff: "Отличается на {d}ч",
    tr_routes: "Маршруты ИИ и WebRTC",
    tr_note: "Ориентир по открытым базам репутации (ipapi.is / ipwho.is), не закрытый скоринг Anthropic или OpenAI.",
    lead_overview: "Что сейчас с сетью, качеством IP и защищёнными приложениями",
    lead_apps: "SATOR Gate ставит выбранные программы на паузу, когда сеть или маршрут ИИ не те. У каждой могут быть свои правила.",
    lead_allow: "Где приложениям можно работать. Подходит хоть что-то одно, значит можно.",
    lead_networks: "Доверие сохраняется для физического роутера. Пока оно действует, приложения могут работать без VPN. SATOR Gate пропускает проверку списков IP и стран, маршрутов ИИ, DNS и риска IP.",
    trust_vpn_active: "Доверие недоступно при VPN, системном прокси или раздельной маршрутизации.",
    trust_geo_blocked: "Для этой страны доверие к роутеру отключено.",
    trust_unverified_ip: "Дождитесь подтверждения внешнего IP и страны.",
    trust_ignored: "Сохранённое доверие временно не действует. Применяются обычные правила.",
    lead_stats: "Что происходило у ворот: паузы, закрытия, возвраты VPN за 14 дней.",
    lead_history: "Что происходило у ворот: паузы, закрытия, возвраты VPN за 14 дней.",
    lead_settings: "Изменения сохраняются сразу",
    ip: "Внешний IP", ip_split: "IP для ИИ (раздельный)", direct_ip: "Прямой выход",
    ipv6: "IPv6", dns: "DNS", network: "Сеть", none: "нет", offline: "нет интернета", checking: "проверяю…",
    ip_quality: "Качество IP и пояс", ip_clean: "Домашний ISP", ip_unknown: "Нет данных", ip_dc: "Датацентр · риск", ip_sanctioned: "Риск страны",
    lost_conn: "Связь с SATOR Gate потеряна. Статус устарел, проверьте, запущено ли приложение.",
    cfg_ro: "config.yaml повреждён: сохранена резервная копия, автосохранение отключено, защита держит паузу.",
    cfg_restore: "Восстановить рабочую копию", cfg_restored: "Рабочая копия восстановлена",
    enforce_err: "Ошибка управления процессами",
    tz_ok: "Часовой пояс совпадает", tz_mismatch: "Пояс ≠ IP",
    tz_badge_mac: "Пояс Mac {d}ч от IP", tz_badge_sys: "Пояс {d}ч от IP",
    tz_title: "Часовой пояс системы расходится со страной IP, сайты ИИ это видят",
    ipv6_off_v: "выключен", ipv6_none: "нет в сети", ipv6_unverified: "не проверен", dns_ok: "та же страна, что у IP", dns_leak: "идёт мимо VPN", dns_nocc: "страна скрыта",
    h_ok: "Защита включена", h_frozen: "Приложения на паузе", h_blocked: "Приложения закрыты", h_starting: "Проверяю IP…", close_in: "закрою через",
    no_apps: "Защищаемые приложения не запущены", dns_unknown: "нет данных",
    trusted_net: "Доверенная сеть", usual_net: "Обычная сеть", unknown_net: "Роутер не виден",
    trust: "Доверять этой сети", trusted_toast: "Сеть добавлена в доверенные", allow_ip: "Разрешить этот IP", allow_country: "Разрешить страну", check: "Проверить",
    pause: "Пауза", pause15: "15 минут", pause60: "1 час", pauseF: "До перезапуска", unpause: "Снять паузу",
    others: "Другие сервисы видят", running: "запущено", not_running: "не запущено", frozen: "пауза", blocked: "закрыто", app_err: "ошибка паузы", ok: "работает",
    own_rules: "Свои правила", shared_rules: "Общие правила", make_own_rules: "Свои правила…",
    rule_hint: "Где можно работать именно этому приложению. Остальные программы используют общие правила.",
    rule_hint_antigravity: "Для Antigravity Google сообщает только страну (X-Country): в раздельном режиме правило по точному IP подтвердить нельзя, укажите страну.",
    rule_quick_country: "+ Текущая страна:", rule_quick_ip: "+ Текущий IP ({ip})",
    remove_rule: "Вернуть общие правила", browsers: "Браузеры", browsers_hint: "Для ИИ в браузере. Удобнее поставить расширение SATOR Gate для Chrome, чтобы ставились на паузу только вкладки ИИ, а не весь браузер.", browsers_safari: " Safari защитить нельзя: его вкладки работают в общих системных процессах macOS.",
    custom: "Свои приложения", add_custom: "Добавить", custom_name: "Название", custom_match: "Имя файла или часть пути, через запятую",
    custom_match_hint: "Можно указать имя программы (myapp), папку (/MyApp.app/) или часть команды скрипта (args:my-cli.js).",
    pick_procs: "Выбрать из запущенных…", hide_procs: "Скрыть запущенные", reload_procs: "Обновить",
    procs_loading: "Ищу запущенные программы…", procs_empty: "Новых запущенных программ сейчас не видно: активные уже под защитой.",
    proc_added: "Добавлено под защиту: {name}",
    remove: "Удалить", ips: "IP и подсети", countries: "Страны", add: "Добавить", ip_ph: "64.137.54.87 или 64.137.54.0/24",
    country_ph: "Начните вводить страну", no_ips: "Нет разрешённых IP", no_countries: "Нет разрешённых стран",
    al_now_t: "Сейчас на выходе", al_verdict_net: "доверенная сеть «{net}»", al_verdict_off: "нет интернета",
    al_verdict_ok: "разрешено сейчас", al_verdict_no: "не разрешено",
    al_match_country: "страна", al_match_sub: "подсеть", al_match_ip: "IP",
    al_quick_ip: "+ Разрешить этот IP ({ip})", al_quick_sub24: "+ Подсеть {sub}", al_quick_country: "+ Всю страну:",
    al_countries_t: "Страны (для обычного VPN)",
    al_countries_d: "Коммерческие VPN часто меняют цифры адреса внутри выбранной страны. Разрешите страну целиком, чтобы программы не вставали на паузу при смене сервера.",
    al_ips_t: "Точные IP и подсети (для своего VPS)",
    al_ips_d: "Для личного сервера с постоянным адресом. Диапазон /24 (например, 64.49.12.0/24) покрывает соседние адреса той же площадки.",
    chip_active: "Сейчас используется",
    al_risk_warn: "ИИ-сервисы часто ограничивают доступ или блокируют аккаунты при выходе из этой юрисдикции ({codes}). Проверьте, действительно ли здесь нужен прямой доступ.",
    current_net: "Текущая сеть", router: "Роутер", net_name: "Название, например «Дом»", no_trusted: "Доверенных сетей пока нет",
    here: "вы здесь", rename: "Переименовать",
    s_saves: "раз VPN вернулся вовремя", s_freezes: "раз ставил на паузу", s_blocks: "раз закрыл приложения", s_time: "на паузе всего",
    legend_saves: "вернулся вовремя", legend_blocks: "закрыто", legend_other: "пауза", trusted_list: "Доверенные сети", session: "С запуска SATOR Gate",
    g_protect: "Защита", g_iface: "Интерфейс", g_system: "Система", g_files: "Файлы и помощь",
    mode_vpn_t: "Обычный VPN (весь трафик)", mode_vpn_d: "Проверяет общий IP, IPv6, DNS и маршруты ИИ",
    mode_split_t: "Раздельный туннель / Smart DNS", mode_split_d: "Happ, Clash Verge, Pereval и др.: обычные сайты и банки идут напрямую, защита строится по маршрутам ИИ",
    mode_split_note: "В раздельном режиме и со Smart DNS общий IPv6 и системный DNS намеренно идут напрямую, защита строится по маршрутам ИИ.",
    g_smartdns: "Сеть и Smart DNS / DoH",
    dns_prof_t: "Профиль шифрованного DNS (.mobileconfig)",
    dns_prof_sum: "macOS / iOS · DoH / DoT",
    dns_prof_d: "Генерирует локальный файл sator-smart-dns.mobileconfig (com.apple.dnsSettings.managed) и открывает его в Finder. Автоматически ничего не устанавливается, права root не нужны.",
    dns_pre_cf: "Cloudflare DoH", dns_pre_q9: "Quad9 DoH", dns_pre_custom: "Свой DoH / Smart DNS",
    dns_pub_warn: "Профиль шифрует весь системный DNS для всех доменов и отключает работу обычного Smart DNS на порту 53.",
    dns_url_ph: "https://doh.example.com/dns-query или tls://dns.example.com",
    dns_url_hint: "Подходит для Pereval Pro DoH, ControlD, NextDNS или своего DoH/DoT-адреса.",
    dns_prof_btn: "Сохранить профиль .mobileconfig",
    dns_prof_saved: "Профиль сохранён и показан в Finder:",
    dns_prof_saving: "Сохраняю…",
    vps_kit_t: "Конструктор своего Smart DNS на VPS",
    vps_kit_sum: "Docker · sniproxy · dnsmasq",
    vps_kit_d: "Локально собирает архив sator-smart-dns-vps.zip (docker-compose.yml, sniproxy.conf, dnsmasq.conf, скрипт файрвола UFW и инструкцию). SATOR Gate не подключается к вашему VPS по SSH.",
    vps_ip_l: "IP вашего VPS",
    vps_ip_ph: "203.0.113.10",
    vps_client_l: "Ваш домашний IP (для файрвола)",
    vps_client_ph: "95.165.12.44 или /24",
    vps_fill_direct: "Подставить прямой IP: {ip}",
    vps_client_hint: "Укажите ваш домашний IP провайдера (без общего VPN), иначе файрвол не пустит вас к серверу.",
    vps_groups_l: "Группы доменов",
    vps_dom_cnt: "выбрано доменов: {n}",
    vps_kit_btn: "Сохранить комплект для VPS (.zip)",
    vps_kit_saving: "Собираю архив…",
    vps_kit_saved: "Комплект ({n} дом.) сохранён и показан в Finder:",
    vps_sec_note: "Доступ к портам 53, 80 и 443 закрывается скриптом setup-firewall.sh строго на указанный домашний IP. Открытый прокси и открытый DNS-резолвер запрещены.",
    lost_ip_t: "Если разрешённый адрес пропал",
    lost_hold_t: "Держать на паузе до возврата VPN", lost_hold_d: "Программы ждут на паузе и сами продолжают работу",
    lost_close_t: "Подождать и закрыть программы", lost_close_d: "Если адрес не вернулся за таймер, программы закроются",
    adv_poll: "Тонкая настройка опроса", adv_summary: "каждые {sec}\u00A0с · кворум {n}", adv_net_on: "пауза при смене сети",
    o_freeze: "Ставить на паузу при смене сети", o_freeze_d: "Пока SATOR Gate проверяет IP, обычно доля секунды",
    o_offline: "Ставить на паузу без интернета", o_offline_d: "Когда интернет пропал целиком",
    o_ipv6: "Проверять IPv6", o_ipv6_d: "Ловит VPN, которые заворачивают только IPv4",
    o_route_check: "Проверять маршруты к ИИ", o_route_check_d: "Сверяет выход для Claude, ChatGPT, Cursor, Antigravity, Perplexity, Kimi и Grok",
    o_split_mode: "Раздельный туннель / Smart DNS", o_split_mode_d: "Проверять IP именно по маршрутам ИИ, разрешая обычным сайтам идти напрямую",
    o_ip_intel: "Проверка провайдера IP и часового пояса", o_ip_intel_d: "Показывает, похож ли адрес на датацентр и совпадает ли время компьютера со страной выхода",
    o_ip_intel_mode: "Реакция на датацентр или чужой пояс", o_ip_intel_mode_d: "Как реагировать, если выход оказался хостингом или пояс расходится",
    intel_info: "Только показывать", intel_warn: "Предупреждать", intel_block: "Ставить на паузу",
    o_never_close: "Не закрывать программы", o_never_close_d: "Держать на паузе до возврата разрешённого VPN",
    o_dns: "Утечка DNS", o_dns_d: "Запросы к сайтам идут мимо VPN", dns_warn: "Предупреждать", dns_block: "Ставить на паузу", dns_off: "Не проверять",
    o_direct: "Прямой выход", o_direct_d: "Проверка адреса мимо системного прокси в обычном режиме VPN.",
    o_grace: "Ждать разрешённый IP", o_grace_d: "Затем программы закроются", o_close: "Ждать закрытия", o_close_d: "Затем закрыть принудительно",
    o_interval: "Сверять IP раз в", o_interval_d: "Когда всё в порядке", o_agree: "Сервисов должны совпасть", o_agree_d: "Чтобы поверить IP",
    o_menubar: "Рядом со значком", mb_ip: "Страна и IP", mb_country: "Только страна", mb_icon: "Ничего",
    o_lang: "Язык", lang_auto: "Как в системе", o_notify: "Уведомления",
    o_sound: "Звуковой отклик ворот", o_sound_d: "Короткий синтезированный сигнал при паузе, закрытии и возврате VPN",
    o_autostart: "Запускать при входе в систему", o_update: "Проверять обновления", o_update_d: "Отключено в автономной сборке",
    tg_t: "Уведомления через своего Telegram-бота", tg_d: "Никакого стороннего облака: сообщения идут напрямую с вашего Mac через вашего бота (@BotFather).", tg_on: "Подключено. Сообщения приходят напрямую в ваш Telegram-бот.", tg_wait: "Ожидание…", tg_token_ph: "Bot Token (123456:ABC...)", tg_chat_ph: "Chat ID (например 123456789)", tg_save: "Сохранить", tg_test: "Проверить", tg_off: "Отключить",
    tg_detect: "Найти мой Chat ID", tg_detect_wait: "Ищу…", tg_detect_hint: "Сначала напишите вашему боту /start в Telegram, затем нажмите «Найти мой Chat ID».", tg_need_token: "Сначала введите Bot Token", tg_found: "Chat ID найден: {id}",
    o_tg_actions: "Кнопки управления в Telegram", o_tg_actions_d: "Кнопки «Проверить IP» и «Пауза 15 мин» в сообщениях строго для вашего чата",
    o_ping: "Телеметрия", o_ping_d: "Отключена", on: "Да", off: "Нет",
    open_config: "Открыть config.yaml", open_log: "Открыть журнал", report: "Сообщить о проблеме", sec: "с",
    update_avail: "Доступна версия", update_btn: "Обновить", saved: "Сохранено", whats_new: "Что нового в", all_changes: "Все версии",
    about_text: "Автономный щит и контроль маршрутов ИИ-инструментов (Claude, ChatGPT, Codex, Cursor, Antigravity, Kimi). Работает поверх любого VPN, поддерживает раздельные туннели (Happ / Clash Verge), устойчив к сетям РФ и Китая, проверяет чистоту IP и часовой пояс. Никакого чужого облака.",
    made: "SATOR Gate", github: "Репозиторий на GitHub", site_sator: "Сайт SATOR", license: "Лицензия GPL-3.0 (открытый код, атрибуция в NOTICE)", telegram: "",
    history_empty: "Пока ничего не случилось", paused_until: "Пауза до", paused_forever: "Пауза до перезапуска",
    gate_ok: "Ворота открыты", gate_frozen: "Ворота закрыты", gate_blocked: "Ворота заперты", gate_starting: "Проверяю выход", gate_paused: "Охрана отдыхает",
    say_ok: "Программы выходят в интернет через разрешённый адрес. Проверка каждые {n}\u00A0с.", say_close: "Закрою программы через {n}\u00A0с, если адрес не вернётся.", say_wait: "Программы ждут на паузе, пока не вернётся разрешённый адрес.",
    say_blocked: "Программы закрыты, пока не вернётся разрешённый адрес.", say_starting: "Сверяю адрес с несколькими сервисами, это доля секунды.", say_paused: "Программы работают без проверки", say_until: "до",
    exit_t: "Выход", verdict_ok: "адрес разрешён", verdict_no: "адрес не разрешён", verdict_intel: "риск IP или пояса", verdict_route: "маршрут мимо VPN", verdict_dns: "утечка DNS", verdict_direct: "терминал мимо прокси",
    intel_tune: "Режим проверки",
    cp_net: "Сеть", cp_rep: "Репутация", cp_v6_off: "не проверяю", cp_routes: "Маршруты ИИ", cp_off: "выключено",
    cp_rt_via: "{ok}/{all} через VPN", cp_rt_silent: "молчит", cp_rt_bypass: "мимо", cp_rt_split: "разные IP", cp_rt_single: "единый выход",
    ext_chip: "Chrome · вкладки ИИ", ext_on: "на связи",
    mask_ip: "Скрыть IP на экране", unmask_ip: "Показать IP",
    behind_t: "За воротами", week_t: "14 дней", week_l: "раз VPN вернулся вовремя", journal: "Журнал", nothing_yet: "Пока тихо",
    guarding: "Под защитой", route_exit: "Выход в интернет", allowed_now: "разрешено", not_allowed_now: "не разрешено",
    m_saves: "Спасения", m_pauses: "Паузы", m_closed: "Закрыто", m_time: "На паузе", m_14: "14 дней",
    routes_t: "Маршруты ИИ", routes_off: "Проверка маршрутов выключена в настройках", routes_wait: "Маршруты ещё проверяются", protected_t: "Защищаемые приложения", all_apps: "Все приложения",
    st_ok: "защищено", st_frozen: "пауза", st_starting: "проверка", st_blocked: "закрыто", st_paused: "защита на паузе", secs_left: "до закрытия",
  },
  en: {
    overview: "Gate", apps: "Apps", allow: "Allowed", networks: "Networks", stats: "Journal",
    history: "Journal", settings: "Settings", about: "About", leaks: "Leak check",
    lead_leaks: "A deep check: every service on its own, IPv6, DNS, and programs that ignore the system proxy. Takes a few seconds.",
    lk_run: "Check for leaks", lk_again: "Check again", lk_running: "Checking… a few seconds", lk_at: "Checked at",
    lk_ok: "All clean", lk_warn: "Worth a look", lk_bad: "A leak found",
    lk_v4: "Public IP", lk_v4_ok: "All services see one address, and it is allowed.", lk_v4_split: "Services see different addresses, some traffic bypasses the VPN.",
    lk_v4_notallowed: "The address isn't allowed: protected apps will be paused.", lk_v4_split_mode: "Split-tunnel / Smart DNS mode: regular traffic goes direct; the primary check is the Route Map and AI Routes above.", lk_v4_none: "No service answered, no internet?",
    lk_routes: "AI Routes", lk_routes_ok: "All AI services see the same allowed address.", lk_routes_partial: "Not all AI routes responded: some services could not be verified.", lk_routes_split: "AI services see different addresses: check your split-tunnel routing rules.", lk_routes_unverified: "Exact IP is hidden by the service: only the exit country could be verified.", lk_routes_bad: "Some AI traffic bypasses the allowed VPN.", lk_routes_none: "Could not reach AI route probes.",
    rm_title: "Route Map (Direct vs AI Exit)",
    rm_split_ok: "Split tunnel / Smart DNS active",
    rm_split_unverified: "Routes active (IP hidden: {n})",
    rm_split_bad: "Some AI traffic goes direct",
    rm_partial: "Partial: {ok}/{all}",
    rm_direct: "Regular traffic (banks, sites)",
    rm_direct_badge: "Direct exit",
    rm_via: "Via VPN / Smart DNS",
    rm_allowed: "Allowed IP",
    rm_country_hidden: "Country {cc} (IP hidden)",
    rm_bypass: "Going direct!",
    rm_not_allowed: "Not allowed",
    rm_noans: "No answer",
    rm_by_country: "by country (googleapis.com)",
    rm_preview_note: "Showing live measurements. Click \"Check for leaks\" for a full check of 7 AI services and DNS.",
    lk_dns_split_ok: "System DNS is in your home country while AI routes go through an allowed foreign IP.",
    lk_dns_doh_bypass: "Possible Smart DNS bypass",
    lk_dns_doh_text: "System DNS matches your home country while routes {svcs} bypassed the allowed exit. Check Smart DNS IP binding and three client-side causes:",
    lk_dns_doh_memo: "1) Browser Secure DNS / DoH (chrome://settings/security) · 2) Router IPv6 DNS · 3) iCloud Private Relay",
    smartdns_ip_t: "Home IP changed:",
    smartdns_ip_d: "if you use IP-bound Smart DNS, update your IP in the service dashboard.",
    pac_warn_t: "PAC auto-proxy is active:",
    pac_warn_d: "browsers follow the script rules while terminal apps and SATOR Gate probes go direct. Enable TUN mode for reliable protection.",
    lk_direct: "Programs without the proxy", lk_direct_none: "No system proxy, all programs take the same way.",
    lk_direct_pac: "PAC auto-proxy is active ({pac}): browsers follow the script while terminal apps go direct. Enable TUN mode in your VPN.",
    lk_direct_ok: "With and without the proxy, the same address: the VPN carries all traffic.",
    lk_direct_unknown: "Could not verify the direct route: services did not respond.",
    lk_direct_off: "Direct egress checking is turned off in settings.",
    direct_warning: "The address that bypasses the VPN proxy is outside the allowlist.",
    lk_direct_bad: "Programs that ignore the system proxy (terminal, Claude Code, git, most CLIs) go out from another address. Turn on TUN (\"all traffic\") mode in the VPN client.",
    lk_direct_tun: "TUN memo: Happ → enable TUN · Clash Verge → Tun Mode",
    lk_direct_warn: "Without the proxy traffic leaves from another address, but it is allowed too.",
    lk_v6: "IPv6", lk_v6_off: "IPv6 checking is off in the settings.", lk_v6_none: "IPv6 did not answer (either off or IPv6 probes failed).",
    lk_v6_ok: "IPv6 goes through an allowed address.", lk_v6_bad: "Over IPv6 programs bypass the VPN. Turn IPv6 off in the system or enable it in the VPN.",
    lk_dns: "DNS", lk_dns_none: "Couldn't tell the DNS server.", lk_dns_nocc: "DNS server detected, but its country could not be determined.", lk_dns_ok: "The DNS server is in the same country as the IP.",
    lk_dns_warn: "Site lookups go through DNS in another country, probably your ISP's. Turn on \"DNS through the tunnel\" in the VPN.",
    lk_web: "Browser", lk_web_d: "The SATOR Gate browser extension checks for WebRTC leaks.",
    lk_web_on: "SATOR Gate Chrome extension is active: AI tabs and WebRTC are protected.",
    lk_web_off: "Browser extension is not connected. Install the SATOR Gate Chrome extension to protect AI tabs and WebRTC.",
    lk_act_allow_ip: "Allow this IP", lk_act_dns_block: "Pause on DNS leak",
    lk_services: "Service answers", lk_noans: "no answer",
    tr_title: "AI IP Trust Score", tr_high: "Clean address, good for AI", tr_medium: "Some risk signals, extra checks possible", tr_low: "High risk of captchas or restrictions", tr_unknown: "No provider data yet",
    tr_net: "Network type", tr_net_isp: "Residential ISP", tr_net_mobile: "Mobile", tr_net_biz: "Business", tr_net_host: "Datacenter / VPS",
    tr_anon: "Anonymizers", tr_clean: "None detected",
    tr_abuse: "Abuse reputation", tr_abuse_ok: "Clean", tr_abuse_warn: "Flagged",
    tr_region: "AI jurisdiction", tr_region_ok: "Supported", tr_region_bad: "Restricted",
    tr_tz: "Timezone", tr_tz_ok: "Matches IP", tr_tz_diff: "Off by {d}h",
    tr_routes: "AI routes & WebRTC",
    tr_note: "Estimated from open reputation databases (ipapi.is / ipwho.is), not an official Anthropic or OpenAI score.",
    lead_overview: "Your network, IP reputation and protected apps right now",
    lead_apps: "SATOR Gate pauses chosen apps when the network or AI route isn't right. Each one can have its own rules.",
    lead_allow: "Where apps may run. Matching any one entry is enough.",
    lead_networks: "Trust applies to the physical router. While active, apps can run without a VPN. SATOR Gate skips IP and country allow lists, AI route, DNS and IP risk checks.",
    trust_vpn_active: "Trust is unavailable with a VPN, system proxy or split routing.",
    trust_geo_blocked: "Router trust is disabled for this country.",
    trust_unverified_ip: "Wait for the public IP and country to be confirmed.",
    trust_ignored: "Saved trust is temporarily inactive. Normal rules apply.",
    lead_stats: "What happened at the gate: pauses, closures, VPN returns over 14 days.",
    lead_history: "What happened at the gate: pauses, closures, VPN returns over 14 days.",
    lead_settings: "Changes are saved right away",
    ip: "Public IP", ip_split: "AI Egress IP (Split)", direct_ip: "Direct egress",
    ipv6: "IPv6", dns: "DNS", network: "Network", none: "none", offline: "no internet", checking: "checking…",
    ip_quality: "IP Quality & Timezone", ip_clean: "ISP", ip_unknown: "No data", ip_dc: "Datacenter · risk", ip_sanctioned: "Restricted region",
    lost_conn: "Connection to SATOR Gate lost. Status is stale; check that the app is running.",
    cfg_ro: "config.yaml is damaged: backup saved, auto-save disabled, protection stays paused.",
    cfg_restore: "Restore last working copy", cfg_restored: "Working copy restored",
    enforce_err: "Process control error",
    tz_ok: "Timezone aligned", tz_mismatch: "TZ ≠ IP",
    tz_badge_mac: "TZ {d}h vs IP", tz_badge_sys: "TZ {d}h vs IP",
    tz_title: "System timezone differs from the IP country; AI sites can see this",
    ipv6_off_v: "off", ipv6_none: "none on network", ipv6_unverified: "unverified", dns_ok: "same country as the IP", dns_leak: "bypasses the VPN", dns_nocc: "no country",
    h_ok: "Protection is on", h_frozen: "Apps are paused", h_blocked: "Apps are closed", h_starting: "Checking IP…", close_in: "closing in",
    no_apps: "No protected apps are running", dns_unknown: "unknown",
    trusted_net: "Trusted network", usual_net: "Regular network", unknown_net: "Router not visible",
    trust: "Trust this network", trusted_toast: "Network added to trusted", allow_ip: "Allow this IP", allow_country: "Allow country", check: "Check",
    pause: "Pause", pause15: "15 minutes", pause60: "1 hour", pauseF: "Until restart", unpause: "Resume",
    others: "Other services see", running: "running", not_running: "not running", frozen: "paused", blocked: "closed", app_err: "pause error", ok: "running",
    own_rules: "Own rules", shared_rules: "Shared rules", make_own_rules: "Own rules…",
    rule_hint: "Where this specific app may run. Other apps continue using the shared rules.",
    rule_hint_antigravity: "Google only reports the exit country (X-Country) for Antigravity: in split-tunnel mode an exact-IP rule cannot be confirmed; specify a country.",
    rule_quick_country: "+ Current country:", rule_quick_ip: "+ Current IP ({ip})",
    remove_rule: "Use shared rules", browsers: "Browsers", browsers_hint: "For AI on the web. Install the SATOR Gate Chrome extension so only AI tabs pause instead of the whole browser.", browsers_safari: " Safari can't be protected: its tabs run in shared macOS system processes.",
    custom: "Your apps", add_custom: "Add", custom_name: "Name", custom_match: "File name or part of the path, comma-separated",
    custom_match_hint: "You can enter a binary name (myapp), an app folder (/MyApp.app/), or part of a script command (args:my-cli.js).",
    pick_procs: "Pick from running…", hide_procs: "Hide running", reload_procs: "Refresh",
    procs_loading: "Scanning running apps…", procs_empty: "No unprotected running user apps found right now.",
    proc_added: "Added to protection: {name}",
    remove: "Remove", ips: "IPs and subnets", countries: "Countries", add: "Add", ip_ph: "64.137.54.87 or 64.137.54.0/24",
    country_ph: "Start typing a country", no_ips: "No allowed IPs", no_countries: "No allowed countries",
    al_now_t: "Current exit", al_verdict_net: "trusted network \"{net}\"", al_verdict_off: "no internet",
    al_verdict_ok: "allowed now", al_verdict_no: "not allowed",
    al_match_country: "country", al_match_sub: "subnet", al_match_ip: "IP",
    al_quick_ip: "+ Allow this IP ({ip})", al_quick_sub24: "+ Subnet {sub}", al_quick_country: "+ Whole country:",
    al_countries_t: "Countries (for regular VPNs)",
    al_countries_d: "Commercial VPNs often rotate IP addresses within the chosen country. Allow the whole country so apps don't pause when the server changes.",
    al_ips_t: "Exact IPs and subnets (for your own VPS)",
    al_ips_d: "For a personal server with a static address. A /24 range (e.g. 64.49.12.0/24) covers neighboring addresses at the same provider.",
    chip_active: "Currently in use",
    al_risk_warn: "AI services often restrict access or suspend accounts when connecting from this jurisdiction ({codes}). Double-check whether direct access is really needed here.",
    current_net: "Current network", router: "Router", net_name: "Name, e.g. \"Home\"", no_trusted: "No trusted networks yet",
    here: "you're here", rename: "Rename",
    s_saves: "times the VPN came back in time", s_freezes: "times paused", s_blocks: "times apps were closed", s_time: "spent paused",
    legend_saves: "back in time", legend_blocks: "closed", legend_other: "paused", trusted_list: "Trusted networks", session: "Since SATOR Gate started",
    g_protect: "Protection", g_iface: "Interface", g_system: "System", g_files: "Files and help",
    mode_vpn_t: "Regular VPN (all traffic)", mode_vpn_d: "Checks public IP, IPv6, DNS and AI routes",
    mode_split_t: "Split tunnel / Smart DNS", mode_split_d: "Happ, Clash Verge, Pereval, etc.: regular sites go direct; protection follows AI routes",
    mode_split_note: "In split-tunnel and Smart DNS mode, general IPv6 and system DNS intentionally go direct; protection follows AI routes.",
    g_smartdns: "Network & Smart DNS / DoH",
    dns_prof_t: "Encrypted DNS profile (.mobileconfig)",
    dns_prof_sum: "macOS / iOS · DoH / DoT",
    dns_prof_d: "Generates a local sator-smart-dns.mobileconfig file (com.apple.dnsSettings.managed) and reveals it in Finder. Nothing is installed automatically and no root access is needed.",
    dns_pre_cf: "Cloudflare DoH", dns_pre_q9: "Quad9 DoH", dns_pre_custom: "Custom DoH / Smart DNS",
    dns_pub_warn: "This profile encrypts system-wide DNS for all domains and disables plain port-53 Smart DNS.",
    dns_url_ph: "https://doh.example.com/dns-query or tls://dns.example.com",
    dns_url_hint: "Works with Pereval Pro DoH, ControlD, NextDNS, or your own DoH/DoT endpoint.",
    dns_prof_btn: "Save .mobileconfig profile",
    dns_prof_saved: "Profile saved and revealed in Finder:",
    dns_prof_saving: "Saving…",
    vps_kit_t: "Personal Smart DNS builder for VPS",
    vps_kit_sum: "Docker · sniproxy · dnsmasq",
    vps_kit_d: "Locally builds sator-smart-dns-vps.zip (docker-compose.yml, sniproxy.conf, dnsmasq.conf, UFW firewall script and guide). SATOR Gate never connects to your VPS over SSH.",
    vps_ip_l: "Your VPS IP",
    vps_ip_ph: "203.0.113.10",
    vps_client_l: "Your home IP (for firewall)",
    vps_client_ph: "95.165.12.44 or /24",
    vps_fill_direct: "Use direct IP: {ip}",
    vps_client_hint: "Enter your home ISP IPv4 (without a full-tunnel VPN), otherwise the firewall will block your connection.",
    vps_groups_l: "Domain groups",
    vps_dom_cnt: "{n} domains selected",
    vps_kit_btn: "Save VPS kit (.zip)",
    vps_kit_saving: "Building archive…",
    vps_kit_saved: "Kit ({n} domains) saved and revealed in Finder:",
    vps_sec_note: "setup-firewall.sh locks ports 53, 80 and 443 strictly to your home IP. Open DNS resolvers and open proxies are not allowed.",
    lost_ip_t: "If the allowed address is lost",
    lost_hold_t: "Keep paused until VPN returns", lost_hold_d: "Apps wait paused and resume automatically",
    lost_close_t: "Wait and close apps", lost_close_d: "If the address does not return in time, apps will close",
    adv_poll: "Fine-tune polling", adv_summary: "every {sec}\u00A0s · quorum {n}", adv_net_on: "pause on network change",
    o_freeze: "Pause on network change", o_freeze_d: "While SATOR Gate checks the IP, usually a split second",
    o_offline: "Pause when offline", o_offline_d: "When the internet is gone entirely",
    o_ipv6: "Check IPv6", o_ipv6_d: "Catches VPNs that tunnel IPv4 only",
    o_route_check: "Check routes to AI services", o_route_check_d: "Verifies exit for Claude, ChatGPT, Cursor, Antigravity, Perplexity, Kimi and Grok",
    o_split_mode: "Split tunnel / Smart DNS", o_split_mode_d: "Verify egress IP via AI routes directly while letting regular sites go direct",
    o_ip_intel: "IP provider & timezone check", o_ip_intel_d: "Shows whether the address looks like a datacenter and whether system time matches the exit country",
    o_ip_intel_mode: "Reaction to datacenter or timezone mismatch", o_ip_intel_mode_d: "How to react when hosting IP or timezone mismatch is detected",
    intel_info: "Show only", intel_warn: "Warn", intel_block: "Pause apps",
    o_never_close: "Never close apps", o_never_close_d: "Keep apps paused until an allowed VPN returns",
    o_dns: "DNS leaks", o_dns_d: "Lookups bypass the VPN", dns_warn: "Warn", dns_block: "Pause", dns_off: "Don't check",
    o_direct: "Direct egress", o_direct_d: "Check the address that bypasses the system proxy in regular VPN mode.",
    o_grace: "Wait for an allowed IP", o_grace_d: "Then apps are closed", o_close: "Wait for apps to quit", o_close_d: "Then force them",
    o_interval: "Check the IP every", o_interval_d: "While all is well", o_agree: "Services must agree", o_agree_d: "To trust an IP",
    o_menubar: "Next to the icon", mb_ip: "Country and IP", mb_country: "Country only", mb_icon: "Nothing",
    o_lang: "Language", lang_auto: "System", o_notify: "Notifications",
    o_sound: "Gate sound feedback", o_sound_d: "Short synthesized chime on pause, close and VPN return",
    o_autostart: "Start at login", o_update: "Check for updates", o_update_d: "Disabled in standalone build",
    tg_t: "Alerts via your own Telegram bot", tg_d: "No third-party cloud: alerts go directly from your machine via your own bot (@BotFather).", tg_on: "Connected. Messages go directly via your Telegram bot.", tg_wait: "Waiting…", tg_token_ph: "Bot Token (123456:ABC...)", tg_chat_ph: "Chat ID (e.g. 123456789)", tg_save: "Save", tg_test: "Test", tg_off: "Disconnect",
    tg_detect: "Find my Chat ID", tg_detect_wait: "Searching…", tg_detect_hint: "Send /start to your bot in Telegram first, then click \"Find my Chat ID\".", tg_need_token: "Enter Bot Token first", tg_found: "Chat ID found: {id}",
    o_tg_actions: "Control buttons in Telegram", o_tg_actions_d: "\"Check IP\" and \"Pause 15 min\" buttons in alerts strictly for your chat",
    o_ping: "Telemetry", o_ping_d: "Disabled", on: "Yes", off: "No",
    open_config: "Open config.yaml", open_log: "Open log", report: "Report a problem", sec: "s",
    update_avail: "Version available:", update_btn: "Update", saved: "Saved", whats_new: "What's new in", all_changes: "All versions",
    about_text: "Autonomous shield and AI route guard (Claude, ChatGPT, Codex, Cursor, Antigravity, Kimi). Works on top of any VPN, supports split tunnels (Happ / Clash Verge), resilient in Russia and China networks, checks IP quality and timezone. Zero third-party cloud.",
    made: "SATOR Gate", github: "GitHub Repository", site_sator: "SATOR Website", license: "GPL-3.0 license (open source, attribution in NOTICE)", telegram: "",
    history_empty: "Nothing has happened yet", paused_until: "Paused until", paused_forever: "Paused until restart",
    gate_ok: "Gate is open", gate_frozen: "Gate is shut", gate_blocked: "Gate is locked", gate_starting: "Checking the exit", gate_paused: "Guard is off duty",
    say_ok: "Apps go online through an allowed address. Checked every {n}\u00A0s.", say_close: "I'll close the apps in {n}\u00A0s unless the address comes back.", say_wait: "Apps wait, paused, until an allowed address is back.",
    say_blocked: "Apps are closed until an allowed address is back.", say_starting: "Comparing the address across several services, a split second.", say_paused: "Apps run unchecked", say_until: "until",
    exit_t: "Exit", verdict_ok: "address allowed", verdict_no: "address not allowed", verdict_intel: "IP or TZ risk", verdict_route: "route bypass", verdict_dns: "DNS leak", verdict_direct: "terminal bypasses proxy",
    intel_tune: "Check mode",
    cp_net: "Network", cp_rep: "Reputation", cp_v6_off: "not checked", cp_routes: "AI routes", cp_off: "off",
    cp_rt_via: "{ok}/{all} via VPN", cp_rt_silent: "no reply", cp_rt_bypass: "bypass", cp_rt_split: "split IPs", cp_rt_single: "single exit",
    ext_chip: "Chrome · AI tabs", ext_on: "active",
    mask_ip: "Hide IP on screen", unmask_ip: "Show IP",
    behind_t: "Behind the gate", week_t: "14 days", week_l: "times the VPN came back in time", journal: "Journal", nothing_yet: "All quiet so far",
    guarding: "Protecting", route_exit: "Internet exit", allowed_now: "allowed", not_allowed_now: "not allowed",
    m_saves: "Saves", m_pauses: "Pauses", m_closed: "Closed", m_time: "Paused", m_14: "14 days",
    routes_t: "AI routes", routes_off: "Route checking is off in the settings", routes_wait: "Routes are still being checked", protected_t: "Protected apps", all_apps: "All apps",
    st_ok: "protected", st_frozen: "paused", st_starting: "checking", st_blocked: "closed", st_paused: "protection paused", secs_left: "until closing",
  },
};

// Icons are the pixel set from pixels.js (12 × 12 grid, currentColor).
const svg = (name, size = 24) => pxIcon(name, size);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const PAGES = ["overview", "apps", "allow", "networks", "leaks", "stats", "history", "settings", "about"];
let S = null; // last state
let page = (location.hash || "#overview").slice(1);
let countries = [];
let openRule = null; // app id whose rule editor is open
let procsOpen = false, procsLoading = false, procsItems = [];
let advOpen = false;
let dnsProfOpen = false;
let dnsPreset = "custom";
let dnsCustomUrl = "";
let dnsSavedPath = "";
let vpsKitOpen = false;
let vpsIp = "";
let vpsClientIp = "";
let vpsClientIpTouched = false;
let vpsSelected = null;
let vpsSavedMsg = "";
let pauseMenuOpen = false;
let lastJSON = "";

// Short synthesized confirmation tone (same SATOR square + lowpass voice as pop.js).
let soundCtx = null;
function playTestTone() {
  try {
    const Ctor = window.AudioContext || window.webkitAudioContext;
    if (!Ctor) return;
    if (!soundCtx) soundCtx = new Ctor();
    const run = () => {
      if (soundCtx.state !== "running") return;
      const lp = soundCtx.createBiquadFilter();
      lp.type = "lowpass";
      lp.frequency.value = 3200;
      const master = soundCtx.createGain();
      master.gain.value = 0.045;
      master.connect(lp).connect(soundCtx.destination);
      const t0 = soundCtx.currentTime + 0.01;
      for (const [freq, at, dur] of [[587, 0, 55], [880, 60, 75]]) {
        const osc = soundCtx.createOscillator();
        osc.type = "square";
        osc.frequency.value = freq;
        const g = soundCtx.createGain();
        const start = t0 + at / 1000;
        const end = start + dur / 1000;
        g.gain.setValueAtTime(0, start);
        g.gain.linearRampToValueAtTime(1, start + 0.004);
        g.gain.setValueAtTime(1, Math.max(start + 0.004, end - 0.025));
        g.gain.exponentialRampToValueAtTime(0.001, end);
        osc.connect(g).connect(master);
        osc.start(start);
        osc.stop(end + 0.01);
        osc.onended = () => { osc.disconnect(); g.disconnect(); };
      }
    };
    if (soundCtx.state === "running") run();
    else soundCtx.resume().then(run).catch(() => {});
  } catch (_) {}
}
const RISK_CCS = new Set(["RU", "BY", "CN", "HK", "MO", "IR", "KP", "SY", "CU", "VE"]);
const GEO_BLOCKED_AI_CCS = new Set(["RU", "BY", "CN", "HK", "IR", "KP", "SY", "CU"]);
const t = (k) => (L[S?.lang] || L.ru)[k] || L.en[k] || k;

async function api(op, data = {}) {
  const r = await authFetch("/api/do", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ op, ...data }) }, 15000);
  const j = await r.json().catch(() => ({}));
  if (!r.ok) {
    toast(j.error || r.statusText);
    return false;
  }
  await refresh(true);
  return true;
}

let toastTimer;
function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.hidden = true), 3500);
}

function country(c) {
  if (!c) return "";
  return S.goos === "windows" ? `${esc(c.name)} (${esc(c.code)})` : `${esc(c.flag)} ${esc(c.name)}`;
}

function fmtDur(sec) {
  sec = Math.round(sec || 0);
  const en = S.lang === "en";
  if (sec < 60) return `${sec} ${t("sec")}`;
  const m = Math.floor(sec / 60), h = Math.floor(m / 60);
  if (!h) return `${m} ${en ? "min" : "мин"}`;
  return `${h} ${en ? "h" : "ч"} ${m % 60} ${en ? "min" : "мин"}`;
}

// Short duration for big numbers: 45с, 12м, 1ч 05м.
function fmtShort(sec) {
  sec = Math.round(sec || 0);
  const en = S.lang === "en", hU = en ? "h" : "ч", mU = en ? "m" : "м", sU = en ? "s" : "с";
  if (sec < 60) return `${sec}${sU}`;
  const m = Math.floor(sec / 60), h = Math.floor(m / 60);
  return h ? `${h}${hU} ${String(m % 60).padStart(2, "0")}${mU}` : `${m}${mU}`;
}

function isIPMasked() {
  try {
    const v = localStorage.getItem("sator_mask_ip");
    if (v !== null) return v === "1";
  } catch (_) {}
  return S?.settings?.menubar === "icon";
}

function toggleIPMask() {
  const next = !isIPMasked();
  try { localStorage.setItem("sator_mask_ip", next ? "1" : "0"); } catch (_) {}
}

function maskIP(ip) {
  const s = String(ip || "").trim();
  if (!s || !isIPMasked()) return s;
  const slash = s.indexOf("/");
  const addr = slash >= 0 ? s.slice(0, slash) : s;
  const tail = slash >= 0 ? s.slice(slash) : "";
  if (addr.includes(":")) {
    const head = addr.split(":").slice(0, 2).filter(Boolean).join(":");
    return `${head || "v6"}:••••${tail}`;
  }
  const parts = addr.split(".");
  return parts.length === 4 ? `${parts[0]}.${parts[1]}.•••.•••${tail}` : `•••.•••${tail}`;
}

function parseIPv4(s) {
  const parts = String(s || "").trim().split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const v = Number(p);
    if (v < 0 || v > 255) return null;
    n = ((n << 8) | v) >>> 0;
  }
  return n;
}

function ipv4Sub24(ip) {
  if (parseIPv4(ip) === null) return "";
  const p = String(ip).trim().split(".");
  return `${Number(p[0])}.${Number(p[1])}.${Number(p[2])}.0/24`;
}

function ipMatchesEntry(ip, entry) {
  const a = String(ip || "").trim().toLowerCase();
  const b = String(entry || "").trim().toLowerCase();
  if (!a || !b) return false;
  if (a === b) return true;
  const slash = b.indexOf("/");
  if (slash < 0) return false;
  const netStr = b.slice(0, slash);
  const pfxStr = b.slice(slash + 1);
  if (!/^\d+$/.test(pfxStr)) return false;
  const pfx = Number(pfxStr);
  const ipNum = parseIPv4(a);
  const netNum = parseIPv4(netStr);
  if (ipNum !== null && netNum !== null && pfx >= 0 && pfx <= 32) {
    const mask = pfx === 0 ? 0 : (~0 << (32 - pfx)) >>> 0;
    return ((ipNum & mask) >>> 0) === ((netNum & mask) >>> 0);
  }
  if (a.includes(":") && pfx === 128 && a === netStr) return true;
  return false;
}

function fmtProcCount(n) {
  if (S?.lang === "en") return `${n} proc`;
  const m10 = n % 10, m100 = n % 100;
  if (m10 === 1 && m100 !== 11) return `${n} процесс`;
  if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) return `${n} процесса`;
  return `${n} процессов`;
}

let checkAnimUntil = 0;
let checkAnimTimer = null;
function triggerCheckAnim() {
  checkAnimUntil = Date.now() + 700;
  const gate = document.querySelector(".scene-gate");
  if (gate) {
    gate.classList.remove("checking");
    void gate.offsetWidth;
    gate.classList.add("checking");
  }
  clearTimeout(checkAnimTimer);
  checkAnimTimer = setTimeout(() => {
    if (S?.status !== "starting") document.querySelector(".scene-gate")?.classList.remove("checking");
  }, 700);
}

// ---------- pages ----------

function heroActions() {
  const a = [];
  if (S.paused) return `<button class="btn primary" data-op="unpause">${t("unpause")}</button>`;
  if (S.ip && !S.allowedNow && (S.reason === "ip" || S.reason === "v6")) {
    a.push(`<button class="btn primary" data-op="allow_current_ip">${t("allow_ip")}</button>`);
    if (S.country) a.push(`<button class="btn" data-op="allow_current_country">${t("allow_country")}: ${country(S.country)}</button>`);
  } else if (S.reason === "intel") {
    a.push(`<button class="btn primary" data-go="settings">${t("intel_tune")}</button>`);
  }
  a.push(`<button class="btn" data-op="check_now">${t("check")}</button>`);
  a.push(`<div class="pause-wrap">
    <button type="button" class="btn pause-trig${pauseMenuOpen ? " open" : ""}" data-do="toggle_pause_menu" aria-expanded="${pauseMenuOpen}">${t("pause")} <span class="caret" aria-hidden="true">▾</span></button>
    ${pauseMenuOpen ? `<div class="pause-menu" role="menu">
      <button type="button" role="menuitem" data-pausemin="15">${t("pause15")}</button>
      <button type="button" role="menuitem" data-pausemin="60">${t("pause60")}</button>
      <button type="button" role="menuitem" data-pausemin="0">${t("pauseF")}</button>
    </div>` : ""}
  </div>`);
  return a.join("");
}

function heroTitle() {
  if (S.paused) return S.pausedUntil === "forever" ? t("paused_forever") : `${t("paused_until")} ${esc(S.pausedUntil)}`;
  return t("h_" + S.status);
}

// One line under the status: why it is so, or what is being protected.
// Each app's own state is on its tile below.
function heroSub() {
  if (!S.paused && (S.status === "frozen" || S.status === "blocked") && S.reasonText) return esc(S.reasonText);
  const on = S.apps.filter((a) => a.enabled), run = on.filter((a) => a.running);
  const names = run.map((a) => esc(a.name));
  if (S.extActive) names.push(esc(t("ext_chip")));
  if (!names.length) return t("no_apps");
  return `${t("guarding")}: ${names.join(", ")}`;
}

function globalBanners() {
  const upd = S.update ? `<div class="banner"><b>${t("update_avail")} ${esc(S.update)}</b><span class="grow"></span><button class="btn primary" data-op="install_update">${t("update_btn")}</button></div>` : "";
  const cfgRo = S.configReadOnly
    ? `<div class="banner warn">${svg("warn")}<b class="banner-txt">${t("cfg_ro")}</b><span class="grow"></span><div class="banner-acts"><button class="btn small" data-op="open_config">${t("open_config")}</button><button class="btn small primary" data-op="restore_last_good">${t("cfg_restore")}</button></div></div>`
    : "";
    const smartDnsIp = S.splitMode && S.directIpChanged
    ? `<div class="banner warn">${svg("warn")}<span class="banner-txt"><b>${t("smartdns_ip_t")}</b>${S.directIp ? ` <span class="mono">${esc(maskIP(S.directIp))}</span> ·` : ""} ${t("smartdns_ip_d")}</span></div>`
    : "";
  const pacWarn = !S.paused && S.pac
    ? `<div class="banner warn">${svg("warn")}<span class="banner-txt"><b>${t("pac_warn_t")}</b> <span class="mono">${esc(S.pac)}</span> · ${t("pac_warn_d")}</span></div>`
    : "";
  return [
    connLost ? `<div class="banner bad">${svg("warn")}<b>${t("lost_conn")}</b></div>` : "",
    cfgRo,
    smartDnsIp,
    pacWarn,
    !S.paused && S.directWarning ? `<div class="banner warn">${svg("warn")}<b>${t("direct_warning")}</b></div>` : "",
    S.enforceError ? `<div class="banner bad">${svg("warn")}<b>${t("enforce_err")}: ${esc(S.enforceError)}</b></div>` : "",
    upd,
  ].join("");
}

function statusClass() { return S.paused ? "paused" : S.status; }

function routeLabel(svc) {
  const clean = String(svc || "").replace(/^AI:\s*/i, "").trim();
  const u = clean.toLowerCase();
  if (u.includes("claude") || u.includes("anthropic")) return "Claude";
  if (u.includes("openai") || u.includes("chatgpt")) return "ChatGPT";
  if (u.includes("cursor")) return "Cursor";
  if (u.includes("antigravity") || u.includes("googleapis") || u.includes("gemini")) return "Antigravity";
  if (u.includes("perplexity")) return "Perplexity";
  if (u.includes("kimi") || u.includes("moonshot")) return "Kimi";
  if (u.includes("grok") || u.includes("x.ai")) return "Grok";
  return clean.replace(/^https?:\/\//, "").split("/")[0];
}
function routeName(svc) { return esc(routeLabel(svc)); }
function routeOK(r) { return !r.error && !!(r.ip || r.country); }

function sparkCubes() {
  // 14 days as columns of cubes: green came back in time, red closed, amber paused.
  const days = S.stats.days || [];
  const W = 14 * 12, H = 48, cube = 4, gap = 1, cap = Math.floor(H / (cube + gap));
  let out = "";
  days.forEach((d, i) => {
    const other = Math.max(0, d.freezes - d.saves - d.blocks);
    const seq = [...Array(d.saves).fill("var(--ok)"), ...Array(d.blocks).fill("var(--bad)"), ...Array(other).fill("var(--warn)")].slice(0, cap);
    const x = i * 12 + 2;
    out += `<rect x="${x}" y="${H - 2}" width="8" height="2" fill="var(--line)"/>`;
    seq.forEach((c, j) => { out += `<rect x="${x}" y="${H - 2 - (j + 1) * (cube + gap)}" width="8" height="${cube}" fill="${c}"/>`; });
  });
  return `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" aria-hidden="true">${out}</svg>`;
}

function statTotals() {
  return S.stats.days.reduce((a, d) => ({ saves: a.saves + d.saves, freezes: a.freezes + d.freezes, blocks: a.blocks + d.blocks, sec: a.sec + d.frozen_seconds }), { saves: 0, freezes: 0, blocks: 0, sec: 0 });
}

function appGlyph(a, size = 20) {
  if (!a.custom) {
    const ic = pxAppIcon(a.id, size);
    if (ic) return ic;
  }
  return esc((a.name || "?")[0]);
}

// The overview is a scene: a night sky, the gate in the middle (doors open
// when the way is clear, shut in the status colour when not), a sentence
// on the left saying what is going on, the exit address on the right. Under
// it the checkpoints the traffic passes, then what lives behind the gate.
function hasCountryOnlyExit() {
  return !S.offline && !S.ip && !!S.country?.code && (S.routes || []).some((r) => r.countryOnly && routeOK(r));
}

function overview() {
  const cls = statusClass();
  const masked = isIPMasked();
  const fmt = (k, n) => t(k).replace("{n}", n);
  const counting = S.status === "frozen" && !S.paused && S.reason !== "net" && !S.settings?.never_close;
  const grace = S.settings.grace || 1;
  let say;
  if (S.paused) say = `${t("say_paused")} ${S.pausedUntil === "forever" ? t("paused_forever").toLowerCase() : `${t("say_until")} ${esc(S.pausedUntil)}`}.`;
  else if (S.status === "ok") say = fmt("say_ok", S.settings.check_interval || 60);
  else if (S.status === "starting") say = t("say_starting");
  else if (S.status === "blocked") say = `${S.reasonText ? esc(S.reasonText) + ". " : ""}${t("say_blocked")}`;
  else say = `${S.reasonText ? esc(S.reasonText) + ". " : ""}${counting ? fmt("say_close", S.graceLeft) : t("say_wait")}`;
  const count = counting ? `<div class="count">${pxBar(S.graceLeft / grace, t("close_in"), Math.min(30, Math.max(6, grace)))}<span class="secs">${S.graceLeft} ${t("sec")}</span></div>` : "";
  const countryOnlyExit = hasCountryOnlyExit();
  const ipV = S.offline ? t("offline") : S.ip ? esc(maskIP(S.ip)) : countryOnlyExit ? esc(t("rm_country_hidden").replace("{cc}", S.country.code)) : t("checking");
  const intel = S.intel || {};
  const ispRaw = !S.offline && (intel.asn || intel.isp) ? [intel.asn, intel.isp].filter(Boolean).join(" · ") : "";
  const ispHtml = ispRaw ? `<div class="isp" title="${esc(ispRaw)}">${esc(ispRaw)}</div>` : "";
  let verdictTxt = "";
  if ((S.ip || countryOnlyExit) && !S.offline) {
    if (!S.allowedNow) verdictTxt = t("verdict_no");
    else if (!S.paused && S.reason === "intel") verdictTxt = t("verdict_intel");
    else if (!S.paused && S.reason === "route") verdictTxt = t("verdict_route");
    else if (!S.paused && S.reason === "direct") verdictTxt = t("verdict_direct");
    else if (!S.paused && S.reason === "dns") verdictTxt = t("verdict_dns");
    else verdictTxt = t("verdict_ok");
  }
  const verdict = verdictTxt ? `<div class="verdict">${verdictTxt}</div>` : "";
  const tzDiff = intel.tzDiffHours || 0;
  const tzSign = tzDiff > 0 ? "+" : "";
  const tzKey = S.goos === "darwin" ? "tz_badge_mac" : "tz_badge_sys";
  const tzBadge = !S.offline && intel.tzMismatch
    ? `<div class="tz-pill" title="${esc(t("tz_title"))}">${esc(t(tzKey).replace("{d}", `${tzSign}${tzDiff}`))}</div>`
    : "";
  const pills = verdict || tzBadge ? `<div class="pills">${verdict}${tzBadge}</div>` : "";
  const maskTitle = masked ? t("unmask_ip") : t("mask_ip");
  const scene = `<section class="scene ${cls}">
    <div class="say"><div class="tag">${t("st_" + cls)}</div>
      <div class="headline">${t("gate_" + cls)}</div>
      <div class="sentence">${say}</div>
      <div class="acts">${heroActions()}</div></div>
    <div class="gatebox">${pxGateScene({ open: cls === "ok" || cls === "paused", paused: S.paused, checking: S.status === "starting" || Date.now() < checkAnimUntil })}</div>
    <div class="readout"><div class="k-row"><span class="k">${S.splitMode ? t("ip_split") : t("exit_t")}</span><button class="mask-btn" data-do="toggle_mask" title="${esc(maskTitle)}" aria-label="${esc(maskTitle)}" aria-pressed="${masked}">${pxIcon(masked ? "eyeOff" : "eye", 14)}</button></div>
      <div class="ip selectable">${ipV}</div><div class="where">${S.country ? country(S.country) : "&nbsp;"}</div>${ispHtml}${pills}</div>
    ${count}
  </section>`;

  // Checkpoints, in the order the traffic passes them.
  const cp = (c, k, v, sub = "", rawSub = false) => `<div class="cp ${c}"><span class="k">${k}</span><div class="v selectable">${v}</div>${sub ? (rawSub ? sub : `<div class="s">${sub}</div>`) : ""}</div>`;
  const cps = [];
  cps.push(S.network ? cp("ok", t("cp_net"), esc(S.network), t("trusted_net"))
    : cp("", t("cp_net"), S.netId ? t("usual_net") : t("unknown_net"), S.netId ? `<button class="cp-act" data-go="networks">${t("networks")}</button>` : "", true));
  const exitCls = S.offline ? "blocked" : (S.ip || countryOnlyExit) ? (S.allowedNow ? "ok" : (S.reason === "unconfirmed" ? "frozen" : "blocked")) : "frozen";
  cps.push(cp(exitCls, t("exit_t"), ipV, S.country ? `${esc(S.country.code)} · ${S.allowedNow ? t("allowed_now") : t("not_allowed_now")}` : ""));
  cps.push(S.dns ? cp(S.dnsLeak ? "frozen" : "ok", "DNS", esc(maskIP(S.dns)), S.dnsLeak ? t("dns_leak") : S.dnsCountry ? esc(S.dnsCountry.code) : t("dns_nocc")) : cp("off", "DNS", t("dns_unknown")));
  cps.push(!S.settings.check_ipv6 ? cp("off", "IPv6", t("cp_v6_off"))
    : S.ip6 ? cp(S.reason === "v6" ? "blocked" : "ok", "IPv6", esc(maskIP(S.ip6)), S.country6 ? esc(S.country6.code) : "")
    : cp(S.ip6Failed ? "frozen" : "ok", "IPv6", S.ip6Failed ? t("ipv6_unverified") : t("ipv6_off_v"), S.ip6Failed ? "" : t("ipv6_none")));
  const rts = S.routes || [];
  if (!(S.settings.route_check || S.splitMode)) cps.push(cp("off", t("cp_routes"), t("cp_off")));
  else if (!rts.length) cps.push(cp("frozen", t("cp_routes"), t("checking")));
  else {
    const okRts = rts.filter(routeOK);
    const failedNames = rts.filter((r) => !routeOK(r)).map((r) => routeLabel(r.service));
    const ips = [...new Set(okRts.filter((r) => r.ip).map((r) => r.ip))];
    const evalRt = (r) => evalRouteInState(r.service, r.ip, r.country, S.splitMode ? (S.directCountry?.code || "") : "", !!r.countryOnly);
    const unallowedRts = S.network ? [] : okRts.filter((r) => !evalRt(r).allowed);
    const unverifiedRts = S.network ? [] : okRts.filter((r) => evalRt(r).unverifiedIp);
    if (S.reason === "route" || unallowedRts.length || (!S.splitMode && ips.length > 1)) {
      const diffRts = okRts.filter((r) => (r.ip && S.ip && r.ip !== S.ip) || (!r.ip && r.country && S.country?.code && r.country !== S.country.code));
      const badRts = unallowedRts.length ? unallowedRts : diffRts;
      const pick = badRts[0] || okRts[0];
      const badRouteVal = pick ? (pick.ip ? maskIP(pick.ip) : pick.country || t("lk_noans")) : t("lk_noans");
      const badNames = (badRts.length ? badRts : okRts).map((r) => routeLabel(r.service));
      const badSummary = !unallowedRts.length && ips.length > 1
        ? `${t("cp_rt_split")}: ${badNames.join(", ")}`
        : `${t("cp_rt_bypass")}: ${badNames.join(", ")}`;
      cps.push(cp("blocked", t("cp_routes"), esc(badRouteVal), esc(badSummary)));
    } else if (okRts.length < rts.length) {
      if (okRts.length === 0) {
        cps.push(cp("frozen", t("cp_routes"), t("lk_noans")));
      } else {
        let silentSub = `${t("cp_rt_silent")}: ${failedNames.join(", ")}`;
        if (okRts.every((r) => r.countryOnly)) {
          const livePart = unverifiedRts.length
            ? t("rm_country_hidden").replace("{cc}", okRts[0].country || "?")
            : `${routeLabel(okRts[0].service)} (${okRts[0].country || "?"})`;
          silentSub = `${livePart} · ${silentSub}`;
        }
        cps.push(cp("frozen", t("cp_routes"), esc(t("cp_rt_via").replace("{ok}", okRts.length).replace("{all}", rts.length)), esc(silentSub)));
      }
    } else if ((!S.paused && S.status !== "ok" && S.reason === "unconfirmed") || unverifiedRts.length) {
      const ccs = [...new Set(okRts.map((r) => r.country).filter(Boolean))];
      const sub = unverifiedRts.length
        ? esc(t("rm_country_hidden").replace("{cc}", unverifiedRts[0].country || "?"))
        : (ccs.length ? esc(ccs.join(", ")) : "");
      cps.push(cp("frozen", t("cp_routes"), esc(t("cp_rt_via").replace("{ok}", okRts.length).replace("{all}", rts.length)), sub));
    } else {
      const ccs = [...new Set(okRts.map((r) => r.country).filter(Boolean))];
      const exitKind = ips.length > 1 ? t("cp_rt_split") : t("cp_rt_single");
      const cc = ccs.length > 1 ? `${esc(ccs.join(", "))} · ${exitKind}` : ccs.length === 1 ? `${esc(ccs[0])} · ${exitKind}` : "";
      cps.push(cp("ok", t("cp_routes"), esc(t("cp_rt_via").replace("{ok}", okRts.length).replace("{all}", rts.length)), cc));
    }
  }
  if (S.settings.ip_intel_check) {
    const warn = intel.risk === "high" || intel.risk === "unknown" || intel.tzMismatch;
    const cpCls = !S.paused && S.reason === "intel" ? "blocked" : warn ? "frozen" : "ok";
    const baseTitle = intel.riskReason === "sanctioned" ? t("ip_sanctioned") : intel.hosting ? t("ip_dc") : intel.risk === "unknown" ? t("ip_unknown") : intel.isp ? t("ip_clean") : t("ip_unknown");
    const title = intel.trustLevel && intel.trustLevel !== "unknown" ? `${baseTitle} · ${intel.trustScore}/100` : baseTitle;
    const sub = intel.tzMismatch ? t("tz_mismatch") : intel.isp ? esc(intel.isp) : "";
    cps.push(cp(cpCls, t("cp_rep"), esc(title), sub));
  }
  const kpp = `<div class="kpp">${cps.join("")}</div>`;

  // Behind the gate: the apps it guards, and how the last 14 days went.
  const on = S.apps.filter((a) => a.enabled), run = on.filter((a) => a.running);
  const chips = run.map((a) => {
    const c = a.status === "error" || a.status === "blocked" ? "blocked" : a.status === "frozen" ? "frozen" : "ok";
    const lbl = a.status === "frozen" ? t("frozen") : a.status === "blocked" ? t("blocked") : a.status === "error" ? t("app_err") : t("ok");
    return `<span class="appchip ${c}"><span class="avatar" style="${avatarStyle(a.name)}">${appGlyph(a, 18)}</span><span><span class="nm">${esc(a.name)}</span><br><span class="st">${lbl}</span></span></span>`;
  });
  if (S.extActive) {
    const extPaused = !S.paused && (S.status === "frozen" || S.status === "blocked");
    chips.push(`<span class="appchip ${extPaused ? "frozen" : "ok"}"><span class="avatar" style="${avatarStyle("ChromeExt")}">${pxAppIcon("ext", 18)}</span><span><span class="nm">${esc(t("ext_chip"))}</span><br><span class="st">${extPaused ? t("frozen") : t("ext_on")}</span></span></span>`);
  }
  const tot = statTotals();
  const behind = `<div class="behind">
    <div class="panelbox"><div class="hd"><span class="k">${t("behind_t")} · ${run.length}/${on.length}</span><button class="btn small" data-go="apps">${t("all_apps")}</button></div>
      ${chips.length ? `<div class="applist">${chips.join("")}</div>` : `<div class="none">${t("no_apps")}</div>`}</div>
    <div class="panelbox week"><div class="hd"><span class="k">${t("week_t")}</span><button class="btn small" data-go="history">${t("journal")}</button></div>
      <div class="big"><span class="n">${tot.saves}</span><span class="l">${t("week_l")}</span></div>
      ${sparkCubes()}
      <div class="foot"><span>${t("m_pauses")}: ${tot.freezes}</span><span>${t("m_closed")}: ${tot.blocks}</span><span>${t("m_time")}: ${fmtShort(tot.sec)}</span></div></div>
  </div>`;
  return scene + kpp + behind;
}

function ruleEditor(app) {
  const r = app.rule || { ips: [], countries: [] };
  const ruleIPs = (r.ips || []).map((x) => String(x).trim().toLowerCase());
  const ruleCCs = new Set((r.countries || []).map((c) => c.code));
  const quick = [];
  if (!S.offline && S.country?.code && !ruleCCs.has(S.country.code)) {
    quick.push(`<button class="btn small" data-op="add_country" data-app="${esc(app.id)}" data-value="${esc(S.country.code)}">${t("rule_quick_country")} ${country(S.country)}</button>`);
  }
  if (!S.offline && S.ip && !ruleIPs.includes(S.ip.trim().toLowerCase())) {
    quick.push(`<button class="btn small" data-op="add_ip" data-app="${esc(app.id)}" data-value="${esc(S.ip)}">${esc(t("rule_quick_ip").replace("{ip}", maskIP(S.ip)))}</button>`);
  }
  const isAG = app.id === "antigravity" || app.id === "gemini";
  return `<div class="rule">
    <div class="rule-top">
      <div class="hint" style="margin:0">${t("rule_hint")}${isAG ? ` ${t("rule_hint_antigravity")}` : ""}</div>
      ${app.rule ? `<button class="btn small" data-op="remove_rule" data-app="${esc(app.id)}">${t("remove_rule")}</button>` : ""}
    </div>
    ${quick.length ? `<div class="rule-quick">${quick.join("")}</div>` : ""}
    ${allowEditor(r, app.id)}
  </div>`;
}

// A steady hue per app name, paired with contrast-checked HSL tokens in app.css.
function avatarStyle(name) {
  let h = 0;
  for (const ch of String(name || "")) h = (h * 31 + ch.charCodeAt(0)) % 360;
  return `--av-h:${h}`;
}

function appRow(a) {
  const cls = a.status === "error" ? "blocked" : a.status;
  const st = !a.running ? `<span class="badge">${t("not_running")}</span>`
    : `<span class="badge ${esc(cls)}">${a.status === "frozen" ? t("frozen") : a.status === "blocked" ? t("blocked") : a.status === "error" ? t("app_err") : t("running")}</span>`;
  const procNames = (a.procs || []).filter(Boolean).join(", ");
  const procMeta = a.running && a.procCount > 0
    ? `<span class="proc-meta"${procNames ? ` title="${esc(procNames)}"` : ""}>${esc(fmtProcCount(a.procCount))}${procNames ? ` · <span class="mono">${esc(procNames)}</span>` : ""}</span>`
    : "";
  let rules = "";
  if (a.enabled) {
    if (a.rule == null) {
      rules = `<span class="badge">${t("shared_rules")}</span><button class="btn small" data-initrule="${esc(a.id)}">${t("make_own_rules")}</button>`;
    } else {
      const cnt = (a.rule.countries?.length || 0) + (a.rule.ips?.length || 0);
      rules = `<button class="btn small rule-btn${openRule === a.id ? " on" : ""}" data-rule="${esc(a.id)}">${t("own_rules")} (${cnt}) ▾</button>`;
    }
  }
  const toggle = a.custom
    ? `<button class="btn small danger" data-op="remove_custom" data-app="${esc(a.id)}">${t("remove")}</button>`
    : `<label class="switch"><input type="checkbox" data-toggle="${esc(a.id)}" ${a.enabled ? "checked" : ""}><span></span></label>`;
  let meta = "";
  if (a.custom) {
    const matchTxt = `<span class="mono">${esc((a.match || []).join(", "))}</span>`;
    meta = procMeta ? `${matchTxt} · ${procMeta}` : matchTxt;
  } else if (a.enabled) {
    meta = procMeta ? `${st} ${procMeta}` : st;
  } else if (procMeta) {
    meta = `${st} ${procMeta}`;
  }
  return `<div class="item"><div class="avatar" style="${avatarStyle(a.name)}">${appGlyph(a, 20)}</div>
    <div class="item-body"><div class="name">${esc(a.name)}</div>${meta ? `<div class="meta">${meta}</div>` : ""}</div>
    <div class="end">${a.custom ? st : ""}${rules}${toggle}</div></div>
    ${openRule === a.id && a.enabled && a.rule != null ? ruleEditor(a) : ""}`;
}

function procsDrawer() {
  if (!procsOpen) return "";
  if (procsLoading) return `<div class="procs-drawer"><div class="empty">${t("procs_loading")}</div></div>`;
  if (!procsItems.length) return `<div class="procs-drawer"><div class="empty">${t("procs_empty")}</div></div>`;
  const list = procsItems.map((p) =>
    `<button class="proc-pick" data-procname="${esc(p.name)}" data-procmatch="${esc(p.match)}">
      <span class="avatar" style="${avatarStyle(p.name)}">${esc((p.name || "?")[0])}</span>
      <span class="proc-txt"><span class="nm">${esc(p.name)}</span><span class="mt mono">${esc(p.match)}</span></span>
      <span class="proc-plus">+</span>
    </button>`
  ).join("");
  return `<div class="procs-drawer"><div class="procs-grid">${list}</div></div>`;
}

function apps() {
  const byState = (a, b) => (b.enabled - a.enabled) || a.name.localeCompare(b.name);
  const pre = S.apps.filter((a) => !a.custom && !a.browser).sort(byState);
  const web = S.apps.filter((a) => a.browser).sort(byState);
  const cus = S.apps.filter((a) => a.custom);
  return `<div class="card list">${pre.map(appRow).join("")}</div>
  <h2>${t("browsers")}</h2>
  <p class="hint">${t("browsers_hint")}${S.goos === "darwin" ? t("browsers_safari") : ""}</p>
  <div class="card list">${web.map(appRow).join("")}</div>
  <h2>${t("custom")}</h2>
  <div class="card list">${cus.map(appRow).join("")}
    <div class="custom-add${cus.length ? " sep" : ""}">
      <div class="custom-bar">
        <button class="btn small${procsOpen ? " rule-btn" : ""}" data-do="toggle_procs">${procsOpen ? t("hide_procs") : t("pick_procs")}</button>
        ${procsOpen ? `<button class="btn small" data-do="reload_procs">${t("reload_procs")}</button>` : ""}
      </div>
      ${procsDrawer()}
      <div class="add">
        <input id="cName" placeholder="${esc(t("custom_name"))}" style="max-width:180px">
        <input id="cMatch" placeholder="${esc(t("custom_match"))}">
        <button class="btn" id="cAdd">${t("add_custom")}</button>
      </div>
      <div class="custom-hint">${t("custom_match_hint")}</div>
    </div>
  </div>`;
}

function countriesEditor(r, app = "") {
  const list = r.countries || [];
  const cs = list.length
    ? list.map((c) => {
        const active = !S.offline && S.country?.code === c.code;
        return `<span class="chip${active ? " active" : ""}"${active ? ` title="${esc(t("chip_active"))}"` : ""}>${country(c)}<button title="${esc(t("remove"))}" data-op="remove_country" data-app="${esc(app)}" data-value="${esc(c.code)}">×</button></span>`;
      }).join("")
    : `<div class="empty">${t("no_countries")}</div>`;
  const risk = list.filter((c) => RISK_CCS.has(c.code));
  const listedCodes = risk.map((c) => c.code).join(", ");
  const warn = risk.length
    ? `<div class="banner warn compact">${svg("warn", 16)}<span>${esc(t("al_risk_warn").replace("{codes}", listedCodes))}</span></div>`
    : "";
  const opts = countries.map((c) => `<option value="${esc(c.name)} (${esc(c.code)})">`).join("");
  return `<div class="chips">${cs}</div>${warn}
    <div class="add"><input list="cl-${esc(app)}" data-addc="${esc(app)}" placeholder="${esc(t("country_ph"))}"><datalist id="cl-${esc(app)}">${opts}</datalist><button class="btn" data-addcbtn="${esc(app)}">${t("add")}</button></div>`;
}

function ipsEditor(r, app = "") {
  const list = r.ips || [];
  const ips = list.length
    ? list.map((ip) => {
        const active = !S.offline && ((S.ip && ipMatchesEntry(S.ip, ip)) || (S.ip6 && ipMatchesEntry(S.ip6, ip)));
        return `<span class="chip selectable${active ? " active" : ""}"${active ? ` title="${esc(t("chip_active"))}"` : ""}>${esc(maskIP(ip))}<button title="${esc(t("remove"))}" data-op="remove_ip" data-app="${esc(app)}" data-value="${esc(ip)}">×</button></span>`;
      }).join("")
    : `<div class="empty">${t("no_ips")}</div>`;
  return `<div class="chips">${ips}</div>
    <div class="add"><input data-addip="${esc(app)}" placeholder="${esc(t("ip_ph"))}"><button class="btn" data-addipbtn="${esc(app)}">${t("add")}</button></div>`;
}

function allowEditor(r, app = "") {
  return `<div class="k" style="margin-top:6px">${t("countries")}</div>${countriesEditor(r, app)}
    <div class="k" style="margin-top:14px">${t("ips")}</div>${ipsEditor(r, app)}`;
}

function allowNowCard() {
  const masked = isIPMasked();
  const maskTitle = masked ? t("unmask_ip") : t("mask_ip");
  const countryOnlyExit = hasCountryOnlyExit();
  const ipV = S.offline ? t("offline") : S.ip ? esc(maskIP(S.ip)) : countryOnlyExit ? esc(t("rm_country_hidden").replace("{cc}", S.country.code)) : t("checking");
  const where = !S.offline && S.country ? country(S.country) : "";
  const intel = S.intel || {};
  const ispRaw = !S.offline && (intel.asn || intel.isp) ? [intel.asn, intel.isp].filter(Boolean).join(" · ") : "";

  let verdict = "";
  if (S.network) {
    verdict = `<span class="badge ok">${esc(t("al_verdict_net").replace("{net}", S.network))}</span>`;
  } else if (S.offline) {
    verdict = `<span class="badge blocked">${t("al_verdict_off")}</span>`;
  } else if (S.allowedNow) {
    const mCountry = S.country && (S.allow?.countries || []).find((c) => c.code === S.country.code);
    const mIP = (S.allow?.ips || []).find((e) => (S.ip && ipMatchesEntry(S.ip, e)) || (S.ip6 && ipMatchesEntry(S.ip6, e)));
    const why = [];
    if (mCountry) why.push(`${t("al_match_country")} ${country(mCountry)}`);
    if (mIP) {
      const kind = mIP.includes("/") ? t("al_match_sub") : t("al_match_ip");
      why.push(`${kind} <span class="mono">${esc(maskIP(mIP))}</span>`);
    }
    verdict = `<span class="badge ok">${t("al_verdict_ok")}</span>${why.length ? `<span class="allow-why">${why.join(" · ")}</span>` : ""}`;
  } else {
    verdict = `<span class="badge blocked">${t("al_verdict_no")}</span>`;
  }

  const allowIPs = (S.allow?.ips || []).map((x) => String(x).trim().toLowerCase());
  const allowCCs = new Set((S.allow?.countries || []).map((c) => c.code));
  const quick = [];
  if (!S.offline && S.ip) {
    if (!allowIPs.includes(S.ip.trim().toLowerCase())) {
      const shownIP = maskIP(S.ip);
      quick.push(`<button class="btn small primary" data-op="allow_current_ip">${esc(t("al_quick_ip").replace("{ip}", shownIP))}</button>`);
    }
    const sub24 = ipv4Sub24(S.ip);
    if (sub24 && !allowIPs.includes(sub24.toLowerCase())) {
      const shownSub24 = maskIP(sub24);
      quick.push(`<button class="btn small" data-op="add_ip" data-value="${esc(sub24)}">${esc(t("al_quick_sub24").replace("{sub}", shownSub24))}</button>`);
    }
  }
  if (!S.offline && S.country?.code && !allowCCs.has(S.country.code)) {
    quick.push(`<button class="btn small" data-op="allow_current_country">${t("al_quick_country")} ${country(S.country)}</button>`);
  }

  const metaParts = [where, ispRaw ? `<span class="mono">${esc(ispRaw)}</span>` : ""].filter(Boolean);
  return `<div class="card pad allow-now">
    <div class="allow-now-top">
      <div class="allow-now-main">
        <div class="allow-k-row"><span class="k">${t("al_now_t")}</span><button class="icon-btn" data-do="toggle_mask" title="${esc(maskTitle)}" aria-label="${esc(maskTitle)}" aria-pressed="${masked}">${pxIcon(masked ? "eyeOff" : "eye", 14)}</button></div>
        <div class="allow-ip-row">
          <span class="allow-ip mono selectable">${ipV}</span>
          ${metaParts.length ? `<span class="allow-meta">${metaParts.join(" · ")}</span>` : ""}
        </div>
      </div>
      <div class="allow-verdict">${verdict}</div>
    </div>
    ${quick.length ? `<div class="allow-quick">${quick.join("")}</div>` : ""}
  </div>`;
}

function allow() {
  return `${allowNowCard()}
    <div class="allow-grid">
      <div class="card pad allow-card">
        <div class="allow-ctitle">${t("al_countries_t")}</div>
        <p class="hint allow-chint">${t("al_countries_d")}</p>
        ${countriesEditor(S.allow, "")}
      </div>
      <div class="card pad allow-card">
        <div class="allow-ctitle">${t("al_ips_t")}</div>
        <p class="hint allow-chint">${t("al_ips_d")}</p>
        ${ipsEditor(S.allow, "")}
      </div>
    </div>`;
}

function networks() {
  const list = (S.trusted || []).map((n) => `<div class="item"><div class="avatar">${svg("networks")}</div>
    <div><div class="name">${esc(n.name)} ${n.current ? `<span class="badge ok">${t("here")}</span>` : n.suppressed ? `<span class="badge frozen">${t("here")}</span>` : ""}</div><div class="meta selectable">${t("router")} ${esc(n.id)}</div></div>
    <div class="end"><button class="btn small" data-rename="${esc(n.id)}" data-name="${esc(n.name)}">${t("rename")}</button><button class="btn small danger" data-op="untrust_network" data-value="${esc(n.id)}">${t("remove")}</button></div></div>`).join("");
  const form = S.canTrust
    ? `<div class="add"><input id="netName" placeholder="${t("net_name")}"><button class="btn primary" id="trustBtn" data-router="${esc(S.netId)}">${t("trust")}</button></div>`
    : `<div class="note">${S.trustedSuppressed ? t("trust_ignored") + " " : ""}${t("trust_" + S.trustBlock)}</div>`;
  const cur = S.network ? "" : `<h2>${t("current_net")}</h2><div class="card pad">${S.netId
    ? `<div class="meta selectable">${t("router")} ${esc(S.netId)}</div>${form}`
    : `<div class="empty">${t("unknown_net")}</div>`}</div>`;
  return `${cur}<h2>${t("trusted_list")}</h2><div class="card list">${list || `<div class="item"><div class="empty">${t("no_trusted")}</div></div>`}</div>`;
}

function statsNumbers() {
  const tot = statTotals();
  return `<div class="stats">
    <div class="stat"><div class="k">${t("m_saves")}</div><div class="n" style="margin-top:14px">${tot.saves}</div><div class="l">${t("s_saves")}</div></div>
    <div class="stat"><div class="k">${t("m_pauses")}</div><div class="n" style="margin-top:14px">${tot.freezes}</div><div class="l">${t("s_freezes")}</div></div>
    <div class="stat"><div class="k">${t("m_closed")}</div><div class="n" style="margin-top:14px">${tot.blocks}</div><div class="l">${t("s_blocks")}</div></div>
    <div class="stat"><div class="k">${t("m_time")}</div><div class="n" style="margin-top:14px">${fmtShort(tot.sec)}</div><div class="l">${t("s_time")}</div></div>
  </div>`;
}

// 14 days as stacked cubes (pixel layer): one cube per event, capped per column.
function chart() {
  const days = S.stats.days;
  const W = 700, H = 150, bw = W / days.length, cube = 10, gap = 2, base = H - 20, cap = Math.floor((base - 4) / (cube + gap));
  const bars = days.map((d, i) => {
    const other = Math.max(0, d.freezes - d.saves - d.blocks);
    const seq = [...Array(d.saves).fill("var(--ok)"), ...Array(d.blocks).fill("var(--bad)"), ...Array(other).fill("var(--warn)")].slice(0, cap);
    const w = Math.min(28, bw * 0.6), x = i * bw + (bw - w) / 2;
    const label = d.date.slice(8) + "." + d.date.slice(5, 7);
    return seq.map((c, j) => `<rect x="${x}" y="${base - (j + 1) * (cube + gap)}" width="${w}" height="${cube}" fill="${c}"/>`).join("") +
      `<text x="${x + w / 2}" y="${H - 4}" text-anchor="middle" font-size="10" font-family="ui-monospace, SF Mono, monospace" fill="var(--faint)">${label}</text>`;
  }).join("");
  return `<div class="card chart"><svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">${bars}<line x1="0" x2="${W}" y1="${base}" y2="${base}" stroke="var(--line)" stroke-dasharray="4 4"/></svg>
    <div class="legend"><span><i style="background:var(--ok)"></i>${t("legend_saves")}</span><span><i style="background:var(--bad)"></i>${t("legend_blocks")}</span><span><i style="background:var(--warn)"></i>${t("legend_other")}</span></div></div>`;
}

// Journal: the 14 days as numbers and cubes, then the events as a timeline.
// "stats" and "history" both lead here, so old links keep working.
function stats() { return history(); }

function history() {
  const tot = statTotals();
  const tally = `<div class="panelbox"><div class="tally">
    <div><span class="k">${t("m_saves")}</span><div class="n">${tot.saves}</div><div class="l">${t("s_saves")}</div></div>
    <div><span class="k">${t("m_pauses")}</span><div class="n">${tot.freezes}</div><div class="l">${t("s_freezes")}</div></div>
    <div><span class="k">${t("m_closed")}</span><div class="n">${tot.blocks}</div><div class="l">${t("s_blocks")}</div></div>
    <div><span class="k">${t("m_time")}</span><div class="n">${fmtShort(tot.sec)}</div><div class="l">${t("s_time")}</div></div>
  </div></div>`;
  const ev = S.history && S.history.length
    ? `<div class="timeline">${S.history.map((h) => `<div class="ev"><span class="dot ${esc(h.kind)}"></span><div class="when">${esc(h.date)} · ${esc(h.time)}</div><div class="what selectable">${esc(h.text)}</div></div>`).join("")}</div>`
    : `<div class="empty">${t("nothing_yet")}</div>`;
  const s = S.stats.session;
  return `<div class="journal-top">${tally}${chart()}</div>
    <h2>${t("session")}: ${t("m_pauses").toLowerCase()} ${s.Freezes} · ${t("m_saves").toLowerCase()} ${s.Saves} · ${t("m_closed").toLowerCase()} ${s.Blocks} · ${fmtShort(s.FrozenSeconds)}</h2>
    ${ev}`;
}

function toggleSet(key, title, desc, value, disabled = false) {
  return `<div class="set${disabled ? " dim" : ""}"><div class="txt"><b>${title}</b>${desc ? `<span>${desc}</span>` : ""}</div><label class="switch"><input type="checkbox" data-set="${key}" ${value ? "checked" : ""} ${disabled ? "disabled" : ""}><span></span></label></div>`;
}
function numSet(key, title, desc, value, unit = t("sec")) {
  return `<div class="set"><div class="txt"><b>${title}</b><span>${desc}</span></div><div class="field"><input type="number" min="0" data-num="${key}" value="${value}"> ${unit}</div></div>`;
}
function selSet(key, title, desc, value, opts, disabled = false) {
  return `<div class="set${disabled ? " dim" : ""}"><div class="txt"><b>${title}</b>${desc ? `<span>${desc}</span>` : ""}</div><div class="field"><select data-sel="${key}" ${disabled ? "disabled" : ""}>${opts.map(([v, l]) => `<option value="${v}" ${v === value ? "selected" : ""}>${l}</option>`).join("")}</select></div></div>`;
}

function settings() {
  const s = S.settings;
  const split = !!s.split_mode;
  const neverClose = !!s.never_close;
  const intelMode = s.ip_intel_mode || "info";
  const advSumParts = [t("adv_summary").replace("{sec}", s.check_interval).replace("{n}", s.min_agree)];
  if (s.freeze_on_network_change) advSumParts.push(t("adv_net_on"));
  return `<h2>${t("g_protect")}</h2><div class="card">
    <div class="mode-block">
      <div class="mode-grid">
        <button type="button" class="mode-card${!split ? " on" : ""}" data-mode="vpn" aria-pressed="${!split}">
          <span class="mode-head"><span class="mode-dot"></span><b>${t("mode_vpn_t")}</b></span>
          <span class="mode-desc">${t("mode_vpn_d")}</span>
        </button>
        <button type="button" class="mode-card${split ? " on" : ""}" data-mode="split" aria-pressed="${split}">
          <span class="mode-head"><span class="mode-dot"></span><b>${t("mode_split_t")}</b></span>
          <span class="mode-desc">${t("mode_split_d")}</span>
        </button>
      </div>
      ${split ? `<div class="mode-note">${t("mode_split_note")}</div>` : ""}
    </div>
    ${toggleSet("route_check", t("o_route_check"), t("o_route_check_d"), split ? true : s.route_check, split)}
    ${toggleSet("check_ipv6", t("o_ipv6"), t("o_ipv6_d"), s.check_ipv6, split)}
    ${selSet("dns_check", t("o_dns"), t("o_dns_d"), s.dns_check, [["warn", t("dns_warn")], ["block", t("dns_block")], ["off", t("dns_off")]], split)}
    ${selSet("direct_check", t("o_direct"), t("o_direct_d"), s.direct_check, [["block", t("dns_block")], ["warn", t("dns_warn")], ["off", t("dns_off")]], split)}
    ${toggleSet("block_when_offline", t("o_offline"), t("o_offline_d"), s.block_when_offline)}
    ${toggleSet("ip_intel_check", t("o_ip_intel"), t("o_ip_intel_d"), s.ip_intel_check)}
    ${s.ip_intel_check ? selSet("ip_intel_mode", t("o_ip_intel_mode"), t("o_ip_intel_mode_d"), intelMode, [["info", t("intel_info")], ["warn", t("intel_warn")], ["block", t("intel_block")]]) : ""}
    <div class="set-group">
      <div class="k">${t("lost_ip_t")}</div>
      <div class="mode-grid">
        <button type="button" class="mode-card${neverClose ? " on" : ""}" data-neverclose="1" aria-pressed="${neverClose}">
          <span class="mode-head"><span class="mode-dot"></span><b>${t("lost_hold_t")}</b></span>
          <span class="mode-desc">${t("lost_hold_d")}</span>
        </button>
        <button type="button" class="mode-card${!neverClose ? " on" : ""}" data-neverclose="0" aria-pressed="${!neverClose}">
          <span class="mode-head"><span class="mode-dot"></span><b>${t("lost_close_t")}</b></span>
          <span class="mode-desc">${t("lost_close_d")}</span>
        </button>
      </div>
    </div>
    ${!neverClose ? `${numSet("grace", t("o_grace"), t("o_grace_d"), s.grace)}${numSet("close_timeout", t("o_close"), t("o_close_d"), s.close_timeout)}` : ""}
    <details class="set-details" id="advPoll"${advOpen ? " open" : ""}>
      <summary><b>${t("adv_poll")}</b><span class="adv-sum mono">${esc(advSumParts.join(" · "))}</span></summary>
      <div class="set-details-body">
        ${toggleSet("freeze_on_network_change", t("o_freeze"), t("o_freeze_d"), s.freeze_on_network_change)}
        ${numSet("check_interval", t("o_interval"), t("o_interval_d"), s.check_interval)}
        ${numSet("min_agree", t("o_agree"), t("o_agree_d"), s.min_agree, "")}
      </div>
    </details>
  </div>
  <h2>${t("g_smartdns")}</h2><div class="card">
    <details class="set-details dns-details" id="smartDnsProf"${dnsProfOpen ? " open" : ""}>
      <summary><b>${t("dns_prof_t")}</b><span class="adv-sum mono">${esc(t("dns_prof_sum"))}</span></summary>
      <div class="dns-prof-body">
        <p class="hint" style="margin:0 0 12px">${t("dns_prof_d")}</p>
        <div class="dns-presets">
          <button type="button" class="mode-card${dnsPreset === "cloudflare" ? " on" : ""}" data-dnspreset="cloudflare" aria-pressed="${dnsPreset === "cloudflare"}">
            <span class="mode-head"><span class="mode-dot"></span><b>${t("dns_pre_cf")}</b></span>
            <span class="mode-desc mono">cloudflare-dns.com</span>
          </button>
          <button type="button" class="mode-card${dnsPreset === "quad9" ? " on" : ""}" data-dnspreset="quad9" aria-pressed="${dnsPreset === "quad9"}">
            <span class="mode-head"><span class="mode-dot"></span><b>${t("dns_pre_q9")}</b></span>
            <span class="mode-desc mono">dns.quad9.net</span>
          </button>
          <button type="button" class="mode-card${dnsPreset === "custom" ? " on" : ""}" data-dnspreset="custom" aria-pressed="${dnsPreset === "custom"}">
            <span class="mode-head"><span class="mode-dot"></span><b>${t("dns_pre_custom")}</b></span>
            <span class="mode-desc mono">https:// · tls://</span>
          </button>
        </div>
        ${dnsPreset === "custom" ? `<div class="dns-custom-wrap">
          <div class="add" style="margin:0">
            <input id="dnsProfUrl" value="${esc(dnsCustomUrl)}" placeholder="${esc(t("dns_url_ph"))}" autocomplete="off">
          </div>
          <div class="custom-hint">${t("dns_url_hint")}</div>
        </div>` : `<div class="dns-pub-warn">${esc(t("dns_pub_warn"))}</div>`}
        <div class="dns-prof-acts">
          <button type="button" class="btn primary" id="dnsProfSave">${t("dns_prof_btn")}</button>
          ${dnsSavedPath ? `<span class="dns-saved mono">${esc(t("dns_prof_saved"))} ${esc(dnsSavedPath)}</span>` : ""}
        </div>
      </div>
    </details>
    ${vpsKitBlock()}
  </div>
  <h2>${t("g_iface")}</h2><div class="card">
    ${selSet("menubar", t("o_menubar"), "", s.menubar, [["ip", t("mb_ip")], ["country", t("mb_country")], ["icon", t("mb_icon")]])}
    ${selSet("language", t("o_lang"), "", s.language, [["auto", t("lang_auto")], ["ru", "Русский"], ["en", "English"]])}
    ${toggleSet("notifications", t("o_notify"), "", s.notifications)}
    ${toggleSet("sound", t("o_sound"), t("o_sound_d"), !!s.sound)}
  </div>
  <h2>${t("g_system")}</h2><div class="card">
    <div class="set"><div class="txt"><b>${t("o_autostart")}</b></div><label class="switch"><input type="checkbox" id="autostart" ${S.autostart ? "checked" : ""}><span></span></label></div>
  </div>
  <h2>Telegram</h2><div class="card">
    <div class="set"><div class="txt"><b>${t("tg_t")}</b><span>${S.telegram?.linked ? t("tg_on") : t("tg_d")}${S.telegram?.lastErr ? ` · <b style="color:var(--bad)">${esc(S.telegram.lastErr)}</b>` : S.telegram?.lastSent ? ` · ${esc(S.telegram.lastSent)}` : ""}</span></div>
      ${S.telegram?.linked
        ? `<div class="field" style="gap:8px;display:flex"><button class="btn small" data-op="tg_test">${t("tg_test")}</button><button class="btn small danger" data-op="tg_unlink">${t("tg_off")}</button></div>`
        : ""}</div>
    ${!S.telegram?.linked ? `<div class="tg-form">
      <div class="add" style="margin:0">
        <input id="tgToken" type="password" autocomplete="off" placeholder="${esc(t("tg_token_ph"))}">
        <input id="tgChat" placeholder="${esc(t("tg_chat_ph"))}" style="max-width:190px">
        <button class="btn primary" id="tgSave">${t("tg_save")}</button>
      </div>
      <div class="tg-help">
        <button type="button" class="btn small" id="tgDetect">${t("tg_detect")}</button>
        <span>${t("tg_detect_hint")}</span>
      </div>
    </div>` : ""}
    ${toggleSet("telegram_actions", t("o_tg_actions"), t("o_tg_actions_d"), !!s.telegram_actions)}
  </div>
  <h2>${t("g_files")}</h2><div class="card pad" style="display:flex;gap:8px;flex-wrap:wrap">
    <button class="btn" data-op="open_config">${t("open_config")}</button>
    <button class="btn" data-op="open_log">${t("open_log")}</button>
    <button class="btn" data-op="report">${t("report")}</button>
  </div>`;
}

function vpsKitBlock() {
  const groups = S.vpsGroups || [];
  if (!groups.length) return "";
  if (vpsSelected === null) {
    vpsSelected = new Set(groups.filter((g) => g.default).map((g) => g.id));
  }
  const leakDirect = (S.leaks?.report?.direct || []).find((a) => !a.error && a.ip && !a.ip.includes(":"))?.ip || "";
  const directCandidate = (S.directIp && !S.directIp.includes(":") && (S.directIp !== S.ip || (S.splitMode && !S.allowedNow)))
    ? S.directIp
    : (leakDirect && leakDirect !== S.ip ? leakDirect : "");
  const showDirectChip = !!directCandidate && vpsClientIp.trim() !== directCandidate;
  const domSet = new Set();
  for (const g of groups) {
    if (vpsSelected.has(g.id)) {
      for (const d of g.domains || []) domSet.add(d);
    }
  }
  const chips = groups.map((g) => {
    const on = vpsSelected.has(g.id);
    return `<button type="button" class="vps-grp${on ? " on" : ""}" data-vpsgroup="${esc(g.id)}" aria-pressed="${on}">
      <span class="mode-dot"></span>
      <span class="vps-grp-nm">${esc(g.name)}</span>
      <span class="vps-grp-cnt mono">${(g.domains || []).length}</span>
    </button>`;
  }).join("");
  return `<details class="set-details dns-details vps-details" id="vpsKit"${vpsKitOpen ? " open" : ""}>
    <summary><b>${t("vps_kit_t")}</b><span class="adv-sum mono">${esc(t("vps_kit_sum"))}</span></summary>
    <div class="dns-prof-body">
      <p class="hint" style="margin:0 0 12px">${t("vps_kit_d")}</p>
      <div class="vps-inputs">
        <label class="vps-field">
          <span class="k">${t("vps_ip_l")}</span>
          <input id="vpsIpInput" value="${esc(vpsIp)}" placeholder="${esc(t("vps_ip_ph"))}" autocomplete="off">
        </label>
        <div class="vps-field">
          <label class="k" for="vpsClientIpInput">${t("vps_client_l")}</label>
          <input id="vpsClientIpInput" value="${esc(vpsClientIp)}" placeholder="${esc(t("vps_client_ph"))}" autocomplete="off">
          ${showDirectChip ? `<div><button type="button" class="vps-ip-chip mono" data-fillclientip="${esc(directCandidate)}">${esc(t("vps_fill_direct").replace("{ip}", maskIP(directCandidate)))}</button></div>` : ""}
          <div class="vps-client-hint">${t("vps_client_hint")}</div>
        </div>
      </div>
      <div class="vps-grp-head">
        <span class="k">${t("vps_groups_l")}</span>
        <span class="adv-sum mono">${esc(t("vps_dom_cnt").replace("{n}", domSet.size))}</span>
      </div>
      <div class="vps-groups">${chips}</div>
      <div class="dns-prof-acts">
        <button type="button" class="btn primary" id="vpsKitSave">${t("vps_kit_btn")}</button>
        ${vpsSavedMsg ? `<span class="dns-saved mono">${esc(vpsSavedMsg)}</span>` : ""}
      </div>
      <div class="vps-sec-note">${t("vps_sec_note")}</div>
    </div>
  </details>`;
}

function about() {
  const repoUrl = S.repoUrl || S.studioUrl || "";
  const studioUrl = S.studioUrl && S.studioUrl !== repoUrl ? S.studioUrl : "";
  const btns = [];
  if (repoUrl) btns.push(`<button class="btn small primary" data-url="${esc(repoUrl)}">${t("github")}</button>`);
  if (studioUrl) btns.push(`<button class="btn small" data-url="${esc(studioUrl)}">${t("site_sator")}</button>`);
  return `<div class="card about"><div class="mark">${pxGate(96)}</div>
    <div><div class="big">SATOR Gate<span>v${esc(S.version)}</span></div>
    <p>${t("about_text")}</p>
    <p style="font-size:12.5px">© 2026 SATOR · ${t("license")}</p>
    ${btns.length ? `<div class="about-acts">${btns.join("")}</div>` : ""}</div></div>
  ${S.notes && S.notes.length ? `<h2>${t("whats_new")} ${esc(S.version)}</h2>
  <div class="card notes"><ul>${S.notes.map((n) => `<li><b>${esc(n.title)}</b>${n.text ? `: ${esc(n.text)}` : ""}</li>`).join("")}</ul></div>` : ""}`;
}

// ---------- leak check ----------

function ccName(code) {
  const c = countries.find((x) => x.code === code);
  return code ? (c ? country(c) : esc(code)) : "?";
}

// Each finding: a level (ok, warn, bad, info), a title, a line of explanation, and optional right-side action HTML.
function leakFindings(r) {
  const out = [];
  const v4 = (r.v4 || []).filter((a) => !a.error), ips = [...new Set(v4.map((a) => a.ip))];
  const addr = (a) => a.ip ? `<b class="selectable">${esc(maskIP(a.ip))}</b> · ${ccName(a.country)}` : `<b>${esc(routeLabel(a.service))}</b> · ${ccName(a.country)}`;
  if (r.routes && r.routes.length) {
    const rts = r.routes.filter(routeOK), rips = [...new Set(rts.filter((a) => a.ip).map((a) => a.ip))];
    const firstWithIP = rts.find((a) => a.ip) || rts[0];
    if (!rts.length) out.push(["warn", t("lk_routes"), t("lk_routes_none")]);
    else if (rts.some((a) => !a.allowed)) out.push(["bad", t("lk_routes"), `${addr(rts.find((a) => !a.allowed))}. ${t("lk_routes_bad")}`]);
    else if (rts.some((a) => a.unverifiedIp)) out.push(["warn", t("lk_routes"), `${addr(rts.find((a) => a.unverifiedIp))}. ${t("lk_routes_unverified")}`]);
    else if (rips.length > 1) out.push([r.splitMode ? "info" : "warn", t("lk_routes"), `${t("lk_routes_split")} ${rips.map((ip) => addr(rts.find((a) => a.ip === ip))).join(", ")}`]);
    else if (rts.length < r.routes.length) out.push(["warn", t("lk_routes"), `${addr(firstWithIP)}. ${t("lk_routes_partial")} (${rts.length}/${r.routes.length})`]);
    else out.push(["ok", t("lk_routes"), `${addr(firstWithIP)}. ${t("lk_routes_ok")}`]);
  }
  if (!v4.length) out.push(["warn", t("lk_v4"), t("lk_v4_none")]);
  else if (ips.length > 1) out.push([r.splitMode ? "info" : "bad", t("lk_v4"), `${t("lk_v4_split")} ${ips.map((ip) => addr(v4.find((a) => a.ip === ip))).join(", ")}`]);
  else if (!v4[0].allowed) {
    const allowBtn = !r.splitMode ? `<button class="btn small primary" data-op="add_ip" data-value="${esc(v4[0].ip)}">${t("lk_act_allow_ip")}</button>` : "";
    out.push([r.splitMode ? "info" : "warn", t("lk_v4"), `${addr(v4[0])}. ${r.splitMode ? t("lk_v4_split_mode") : t("lk_v4_notallowed")}`, allowBtn]);
  } else out.push(["ok", t("lk_v4"), `${addr(v4[0])}. ${t("lk_v4_ok")}`]);

  if (r.directCheck === "off" && !r.splitMode && r.proxy) out.push(["info", t("lk_direct"), t("lk_direct_off")]);
  else if (r.pac && !r.proxy) out.push(["warn", t("lk_direct"), t("lk_direct_pac").replace("{pac}", esc(r.pac))]);
  else if (!r.proxy) out.push(["info", t("lk_direct"), t("lk_direct_none")]);
  else {
    const pacNote = r.pac ? ` · PAC: ${esc(r.pac)}` : "";
    const d = (r.direct || []).find((a) => !a.error);
    if (!d) out.push(["warn", t("lk_direct"), `${t("lk_direct_unknown")} <span class="muted">(${esc(r.proxy)}${pacNote})</span>`]);
    else if (!r.pac && ips.includes(d.ip)) out.push(["ok", t("lk_direct"), `${t("lk_direct_ok")} <span class="muted">(${esc(r.proxy)})</span>`]);
    else if (!d.allowed) out.push([r.directCheck === "warn" && !r.splitMode ? "warn" : "bad", t("lk_direct"), `${addr(d)}. ${t("lk_direct_bad")} <span class="muted">(${esc(r.proxy)}${pacNote})</span><div class="leak-memo mono">${esc(t("lk_direct_tun"))}</div>`]);
    else out.push(["warn", t("lk_direct"), `${addr(d)}. ${r.pac ? t("lk_direct_pac").replace("{pac}", esc(r.pac)) : t("lk_direct_warn")}`]);
  }

  if (r.v6off) out.push(["info", t("lk_v6"), t("lk_v6_off")]);
  else {
    const v6 = (r.v6 || []).filter((a) => !a.error);
    if (!v6.length) out.push(["info", t("lk_v6"), t("lk_v6_none")]);
    else if (v6.some((a) => !a.allowed)) out.push(["bad", t("lk_v6"), `${addr(v6.find((a) => !a.allowed))}. ${t("lk_v6_bad")}`]);
    else out.push(["ok", t("lk_v6"), `${addr(v6[0])}. ${t("lk_v6_ok")}`]);
  }

  const directList = r.proxy && (r.direct || []).some((a) => !a.error) ? r.direct : r.v4;
  const directAns = (directList || []).find((a) => !a.error);
  const okRts = (r.routes || []).filter(routeOK);
  const badRts = okRts.filter((rt) => !rt.allowed);
  const directBadRoute = r.splitMode && badRts.length > 0;

  if (!r.dns) out.push(["info", t("lk_dns"), t("lk_dns_none")]);
  else if (!r.dns.country) out.push(["info", t("lk_dns"), `<b class="selectable">${esc(maskIP(r.dns.ip))}</b>. ${t("lk_dns_nocc")}`]);
  else if (r.splitMode) {
    const homeCC = directAns?.country || "";
    if (homeCC && r.dns.country === homeCC && directBadRoute) {
      const bypassedSvcs = [...new Set(badRts.map((rt) => routeLabel(rt.service)))].join(", ");
      out.push(["warn", t("lk_dns_doh_bypass"), `${addr(r.dns)}. ${t("lk_dns_doh_text").replace("{svcs}", `<b>${esc(bypassedSvcs)}</b>`)}<div class="leak-memo mono">${esc(t("lk_dns_doh_memo"))}</div>`]);
    } else if (homeCC && r.dns.country === homeCC) {
      out.push(["info", t("lk_dns"), `${addr(r.dns)}. ${t("lk_dns_split_ok")}`]);
    } else {
      out.push(["ok", t("lk_dns"), `${addr(r.dns)}. ${t("lk_dns_ok")}`]);
    }
  } else if (v4.length && v4[0].country && r.dns.country !== v4[0].country) {
    const dnsBtn = S.settings?.dns_check !== "block"
      ? `<button class="btn small" data-do="dns_block">${t("lk_act_dns_block")}</button>`
      : "";
    out.push(["warn", t("lk_dns"), `${addr(r.dns)}. ${t("lk_dns_warn")}`, dnsBtn]);
  } else if (v4.length && v4[0].country) out.push(["ok", t("lk_dns"), `${addr(r.dns)}. ${t("lk_dns_ok")}`]);
  else out.push(["info", t("lk_dns"), `${addr(r.dns)}. ${t("lk_dns_nocc")}`]);

  out.push(S.extActive ? ["ok", t("lk_web"), t("lk_web_on")] : ["info", t("lk_web"), t("lk_web_off")]);
  return out;
}

function normalizeRouteSvcInState(s) {
  const clean = String(s || "").trim().replace(/^AI:\s*/i, "").toLowerCase();
  if (clean === "claude") return "claude";
  if (clean === "chatgpt" || clean === "codex") return "chatgpt";
  if (clean === "cursor") return "cursor";
  if (clean === "antigravity" || clean === "gemini") return "antigravity";
  if (clean === "perplexity") return "perplexity";
  if (clean === "kimi" || clean === "kimi code") return "kimi";
  if (clean === "grok") return "grok";
  return "";
}

function ruleIsEmpty(r) {
  return !(r && ((r.ips && r.ips.length > 0) || (r.countries && r.countries.length > 0)));
}

function ruleMatchesIP(rule, ip, cc) {
  if (S.network) return true;
  if (!rule) return false;
  if (cc && (rule.countries || []).some((c) => c.code === cc)) return true;
  if (ip && (rule.ips || []).some((e) => ipMatchesEntry(ip, e))) return true;
  return false;
}

function evalCountryOnlyForRule(rule, cc, directCC) {
  const code = String(cc || "").toUpperCase();
  if (!code) return { allowed: false, unverifiedIp: false };
  if (S.network) return { allowed: true, unverifiedIp: false };
  if (ruleIsEmpty(rule)) return { allowed: false, unverifiedIp: false };
  if ((rule.countries || []).some((c) => c.code === code)) return { allowed: true, unverifiedIp: false };
  if ((directCC && code === String(directCC).toUpperCase()) || GEO_BLOCKED_AI_CCS.has(code)) {
    return { allowed: false, unverifiedIp: false };
  }
  return { allowed: true, unverifiedIp: true };
}

function effectiveRulesForRouteInState(service) {
  const svc = normalizeRouteSvcInState(service);
  const appsList = S.apps || [];
  if (svc) {
    const matchedRules = [];
    for (const a of appsList) {
      if (!a.enabled) continue;
      const appSvc = normalizeRouteSvcInState(a.id) || normalizeRouteSvcInState(a.name);
      if (appSvc !== svc) continue;
      matchedRules.push(a.rule != null ? a.rule : (S.allow || { ips: [], countries: [] }));
    }
    if (matchedRules.length > 0) return matchedRules;
    const directApp = appsList.find((a) => a.rule != null && ((normalizeRouteSvcInState(a.id) || normalizeRouteSvcInState(a.name)) === svc));
    if (directApp) return [directApp.rule];
  }
  if (!ruleIsEmpty(S.allow)) return [S.allow];
  const unionIPs = [];
  const unionCCs = [];
  const seenCC = new Set();
  for (const a of appsList) {
    if (!a.enabled || a.rule == null) continue;
    for (const ip of (a.rule.ips || [])) if (!unionIPs.includes(ip)) unionIPs.push(ip);
    for (const c of (a.rule.countries || [])) {
      if (c && c.code && !seenCC.has(c.code)) {
        seenCC.add(c.code);
        unionCCs.push(c);
      }
    }
  }
  if (unionIPs.length || unionCCs.length) return [{ ips: unionIPs, countries: unionCCs }];
  return [S.allow || { ips: [], countries: [] }];
}

function evalRouteInState(service, ip, cc, directCC, countryOnly) {
  if (S.network) return { allowed: true, unverifiedIp: false };
  const rules = effectiveRulesForRouteInState(service);
  if (!rules.length) return { allowed: false, unverifiedIp: false };
  if (!countryOnly && ip) {
    return { allowed: rules.every((r) => ruleMatchesIP(r, ip, cc)), unverifiedIp: false };
  }
  let anyUnverified = false;
  for (const r of rules) {
    const ev = evalCountryOnlyForRule(r, cc, directCC);
    if (!ev.allowed) return { allowed: false, unverifiedIp: false };
    if (ev.unverifiedIp) anyUnverified = true;
  }
  return { allowed: true, unverifiedIp: anyUnverified };
}

function ipAllowedInState(ip, cc) {
  return ruleMatchesIP(S.allow, ip, cc);
}

function evalCountryOnlyInState(cc, directCC) {
  return evalCountryOnlyForRule(S.allow, cc, directCC);
}

function routeMapCard(report) {
  const fromReport = !!report;
  const splitMode = fromReport ? !!report.splitMode : !!S.splitMode;

  let directIP = "";
  let directCC = "";
  let routes = [];
  if (fromReport) {
    const hasDirect = (report.direct || []).some((a) => !a.error && a.ip);
    const directPool = report.proxy && (!splitMode || hasDirect) ? report.direct : report.v4;
    const directAns = (directPool || []).find((a) => !a.error && a.ip);
    if (directAns) {
      directIP = directAns.ip;
      directCC = directAns.country || "";
    }
    routes = report.routes || [];
  } else {
    if (S.splitMode) {
      directIP = S.directIp || "";
      directCC = S.directCountry?.code || "";
    } else if (!S.offline && S.directIp) {
      directIP = S.directIp;
      directCC = S.directCountry?.code || "";
    } else if (!S.offline && !S.proxy) {
      directIP = S.ip || "";
      directCC = S.country?.code || "";
    }
    routes = (S.routes || []).map((rt) => {
      const ok = routeOK(rt);
      let allowed = false;
      let unverifiedIp = false;
      if (ok) {
        const ev = evalRouteInState(rt.service, rt.ip, rt.country, S.splitMode ? directCC : "", !!rt.countryOnly);
        allowed = ev.allowed;
        unverifiedIp = ev.unverifiedIp;
      }
      return {
        service: rt.service,
        ip: rt.ip,
        country: rt.country,
        countryOnly: !!rt.countryOnly,
        unverifiedIp,
        error: !ok,
        allowed,
      };
    });
  }

  if (!directIP && !routes.length) return "";

  const okRoutes = routes.filter(routeOK);
  const unverifiedCnt = okRoutes.filter((rt) => rt.unverifiedIp).length;
  const allOkAllowedDiff = okRoutes.length > 0 && okRoutes.every((rt) =>
    rt.allowed && (rt.ip ? rt.ip !== directIP : (!directCC || rt.country !== directCC))
  );
  const splitAllAnswered = splitMode && !!directIP && routes.length > 0 && okRoutes.length === routes.length && allOkAllowedDiff;
  const splitWorking = splitAllAnswered && unverifiedCnt === 0;
  const splitWorkingUnverified = splitAllAnswered && unverifiedCnt > 0;
  const splitHasBypass = splitMode && okRoutes.some((rt) => !rt.allowed);
  const splitPartial = !splitHasBypass && routes.length > 0 && okRoutes.length > 0 && okRoutes.length < routes.length;

  let headBadge = "";
  if (splitHasBypass) {
    headBadge = `<span class="badge blocked">${esc(t("rm_split_bad"))}</span>`;
  } else if (splitWorking) {
    headBadge = `<span class="badge ok">${esc(t("rm_split_ok"))}</span>`;
  } else if (splitWorkingUnverified) {
    headBadge = `<span class="badge frozen">${esc(t("rm_split_unverified").replace("{n}", unverifiedCnt))}</span>`;
  } else if (splitPartial) {
    headBadge = `<span class="badge frozen">${esc(t("rm_partial").replace("{ok}", okRoutes.length).replace("{all}", routes.length))}</span>`;
  }

  const directRow = `<div class="rm-row rm-direct${splitWorking ? " rm-split-ok" : ""}">
    <div class="rm-svc"><b>${esc(t("rm_direct"))}</b></div>
    <div class="rm-ip mono selectable">${directIP ? esc(maskIP(directIP)) : `<span class="muted">${t("rm_noans")}</span>`}</div>
    <div class="rm-cc">${directIP ? ccName(directCC) : ""}</div>
    <div class="rm-st"><span class="badge">${esc(t("rm_direct_badge"))}</span></div>
  </div>`;

  const routeRows = routes.map((rt) => {
    const label = routeLabel(rt.service);
    const hasVal = routeOK(rt);
    let stCls = "";
    let stTxt = t("rm_noans");
    if (hasVal) {
      const sameAsDirect = rt.ip
        ? (!!directIP && rt.ip === directIP)
        : (!!directCC && rt.country === directCC);
      if (rt.unverifiedIp) {
        stCls = "frozen";
        stTxt = t("rm_country_hidden").replace("{cc}", rt.country || "?");
      } else if (splitMode) {
        if (rt.allowed && !sameAsDirect) {
          stCls = "ok";
          stTxt = t("rm_via");
        } else if (rt.allowed) {
          stCls = "ok";
          stTxt = t("rm_allowed");
        } else if (sameAsDirect || rt.countryOnly) {
          stCls = "blocked";
          stTxt = t("rm_bypass");
        } else {
          stCls = "blocked";
          stTxt = t("rm_not_allowed");
        }
      } else {
        if (rt.allowed) {
          stCls = "ok";
          stTxt = t("rm_via");
        } else {
          stCls = "blocked";
          stTxt = t("rm_bypass");
        }
      }
    }
    const ipHtml = !hasVal
      ? `<span class="muted">${t("rm_noans")}</span>`
      : rt.ip
        ? esc(maskIP(rt.ip))
        : `<span class="muted">${esc(t("rm_by_country"))}</span>`;
    return `<div class="rm-row${stCls === "ok" && splitWorking ? " rm-row-ok" : ""}">
      <div class="rm-svc"><b>${esc(label)}</b></div>
      <div class="rm-ip mono selectable">${ipHtml}</div>
      <div class="rm-cc">${!hasVal ? "" : ccName(rt.country)}</div>
      <div class="rm-st"><span class="badge ${stCls}">${esc(stTxt)}</span></div>
    </div>`;
  }).join("");

  return `<div class="card pad rmap-card${splitWorking ? " split-ok" : ""}">
    <div class="rmap-head">
      <span class="k">${esc(t("rm_title"))}</span>
      ${headBadge}
    </div>
    <div class="rmap-list">${directRow}${routeRows}</div>
    ${!fromReport ? `<div class="rmap-foot">${esc(t("rm_preview_note"))}</div>` : ""}
  </div>`;
}

function trustCard(intel) {
  if (!S.settings?.ip_intel_check || S.offline || !S.ip) return "";
  const inl = intel || {};
  const known = inl.trustLevel && inl.trustLevel !== "unknown";
  const score = known ? inl.trustScore : null;
  const lv = !known ? "info" : inl.trustLevel === "high" ? "ok" : inl.trustLevel === "medium" ? "warn" : "bad";
  const verdict = !known ? t("tr_unknown") : t("tr_" + inl.trustLevel);
  const ispLine = [inl.asn, inl.isp].filter(Boolean).join(" · ");

  const netMap = { isp: t("tr_net_isp"), mobile: t("tr_net_mobile"), business: t("tr_net_biz"), hosting: t("tr_net_host") };
  const netVal = inl.hosting ? t("tr_net_host") : (netMap[inl.networkType] || (inl.isp ? t("tr_net_isp") : t("ip_unknown")));
  const netLv = inl.hosting ? "bad" : known ? "ok" : "info";

  const anonTags = [];
  if (inl.isTor) anonTags.push("Tor");
  if (inl.isProxy) anonTags.push("Proxy");
  if (inl.isVpn) anonTags.push("VPN");
  const anonVal = anonTags.length ? anonTags.join(", ") : t("tr_clean");
  const anonLv = (inl.isTor || inl.isProxy) ? "bad" : inl.isVpn ? "warn" : known ? "ok" : "info";

  const abuseHigh = inl.isAbuser || (inl.abuseScore || 0) >= 0.05;
  const abuseMed = !abuseHigh && (inl.abuseScore || 0) >= 0.01;
  const abuseVal = abuseHigh || abuseMed
    ? `${t("tr_abuse_warn")}${inl.abuseScore ? ` (${(inl.abuseScore * 100).toFixed(1)}%)` : ""}`
    : known ? t("tr_abuse_ok") : t("ip_unknown");
  const abuseLv = abuseHigh ? "bad" : abuseMed ? "warn" : known ? "ok" : "info";

  const cc = (inl.country || S.country?.code || "").toUpperCase();
  const sanctioned = cc && RISK_CCS.has(cc);
  const regVal = cc ? `${sanctioned ? t("tr_region_bad") : t("tr_region_ok")} (${cc})` : t("ip_unknown");
  const regLv = !cc ? "info" : sanctioned ? "bad" : "ok";

  const tzDiff = inl.tzDiffHours || 0;
  const tzSign = tzDiff > 0 ? "+" : "";
  const tzVal = inl.tzMismatch ? t("tr_tz_diff").replace("{d}", `${tzSign}${tzDiff}`) : known ? t("tr_tz_ok") : t("ip_unknown");
  const tzLv = inl.tzMismatch ? "warn" : known ? "ok" : "info";

  const rts = S.routes || [];
  const okRts = rts.filter(routeOK);
  const rtPart = rts.length ? t("cp_rt_via").replace("{ok}", okRts.length).replace("{all}", rts.length) : t("cp_off");
  const webPart = S.extActive ? "WebRTC OK" : "WebRTC ?";
  const rtLv = (S.reason === "route" || S.dnsLeak) ? "bad" : (rts.length && okRts.length === rts.length && S.extActive) ? "ok" : "warn";

  const cells = [
    [netLv, t("tr_net"), netVal],
    [anonLv, t("tr_anon"), anonVal],
    [abuseLv, t("tr_abuse"), abuseVal],
    [regLv, t("tr_region"), regVal],
    [tzLv, t("tr_tz"), tzVal],
    [rtLv, t("tr_routes"), `${rtPart} · ${webPart}`],
  ];
  return `<div class="card pad trust-card">
    <div class="trust-head">
      <div class="trust-badge ${lv}"><span class="mono">${score === null ? "?" : score}</span><small>/100</small></div>
      <div class="trust-main">
        <div class="k">${t("tr_title")}</div>
        <div class="trust-verdict">${esc(verdict)}</div>
        ${ispLine ? `<div class="trust-isp mono">${esc(maskIP(S.ip))} · ${esc(ispLine)}</div>` : `<div class="trust-isp mono">${esc(maskIP(S.ip))}</div>`}
      </div>
    </div>
    <div class="trust-grid">${cells.map(([c, k, v]) => `<div class="trust-cell ${c}"><span class="k">${esc(k)}</span><div class="v">${esc(v)}</div></div>`).join("")}</div>
    <div class="trust-foot">${t("tr_note")}</div>
  </div>`;
}

function leaks() {
  const L = S.leaks || {};
  const btn = `<button class="btn primary" data-op="check_leaks" ${L.running ? "disabled" : ""}>${L.running ? t("lk_running") : L.report ? t("lk_again") : t("lk_run")}</button>`;
  const trust = trustCard(L.report?.intel || S.intel);
  const rmap = routeMapCard(L.report);
  if (!L.report) return `${trust}${rmap}<div class="card pad leak-start">${btn}</div>`;
  const f = leakFindings(L.report);
  const worst = f.some((x) => x[0] === "bad") ? "bad" : f.some((x) => x[0] === "warn") ? "warn" : "ok";
  const at = new Date(L.report.at).toLocaleTimeString(S.lang === "en" ? "en-GB" : "ru-RU", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const icon = { ok: "check", warn: "warn", bad: "stop", info: "about" };
  const rows = (list) => list.map((a) => `<tr><td class="muted">${esc(a.service.replace(/^https?:\/\//, ""))}</td><td class="selectable">${a.error ? `<span class="muted">${t("lk_noans")}</span>` : a.ip ? esc(maskIP(a.ip)) : `<span class="muted">${esc(t("rm_by_country"))}</span>`}</td><td>${a.error ? "" : ccName(a.country)}</td></tr>`).join("");
  return `${trust}<div class="card leak-sum ${worst}"><div class="st-tile">${svg(icon[worst], 24)}</div>
      <div><div class="title">${t("lk_" + worst)}</div><div class="sub">${t("lk_at")} ${esc(at)}</div></div><span class="grow"></span>${btn}</div>
    ${rmap}
    <div class="card list">${f.map(([lv, title, text, act]) => `<div class="item leak ${lv}"><span class="lv">${svg(icon[lv], 12)}</span><div class="item-body"><div class="name">${title}</div><div class="meta">${text}</div></div>${act ? `<div class="end">${act}</div>` : ""}</div>`).join("")}</div>
    <h2>${t("lk_services")}</h2>
    <div class="card pad"><table class="lk-table">${rows(L.report.routes || [])}${rows(L.report.v4 || [])}${rows(L.report.direct || [])}${rows(L.report.v6 || [])}</table></div>`;
}

const RENDER = { overview, apps, allow, networks, leaks, stats, history, settings, about };

// The dock at the bottom. "Statistics" and "History" are one Journal now.
const DOCK = ["overview", "apps", "allow", "networks", "leaks", "history", "settings", "about"];

function nav() {
  const cls = statusClass();
  const bad = S.status === "frozen" || S.status === "blocked";
  const cur = page === "stats" ? "history" : page;
  document.getElementById("nav").innerHTML = DOCK.map((p) =>
    `<a href="#${p}" class="${p === cur ? "on" : ""} ${p === "overview" && bad ? cls : ""}" title="${t(p)}">${svg(p)}<span>${t(p)}</span>${p === "overview" && bad ? `<span class="alert"></span>` : ""}</a>`).join("");
  const brand = document.getElementById("brand");
  brand.className = `brand ${cls}`;
  if (!brand.querySelector("svg")) brand.insertAdjacentHTML("afterbegin", pxGate(26));
  document.getElementById("crumb").textContent = page === "overview" ? "" : t(page);
  const live = document.getElementById("live");
  live.className = `live ${cls}`;
  const where = S.offline ? t("offline") : S.ip ? `<span class="ipv selectable">${esc(maskIP(S.ip))}</span>${S.country ? ` · ${esc(S.country.code)}` : ""}` : t("checking");
  const unpauseBtn = page !== "overview" && S.paused ? `<button class="btn small" data-op="unpause">${t("unpause")}</button>` : "";
  live.innerHTML = page === "overview" ? `<span>v${esc(S.version)}</span>` : `<span class="sq"></span>${where}<span>· ${t("st_" + cls)}</span>${unpauseBtn}`;
}

let shownPage = "";
function render() {
  if (!PAGES.includes(page)) page = "overview";
  document.documentElement.lang = S.lang;
  nav();
  const main = document.getElementById("main");
  const keep = main.scrollTop;
  // The page steps in only when it changes, not on every state refresh.
  const enter = page !== shownPage ? " enter" : "";
  shownPage = page;
  main.innerHTML = `<div class="page${enter}${page === "overview" ? " ov" : ""}">${globalBanners()}<h1>${t(page)}</h1><p class="lead">${t("lead_" + page) === "lead_" + page ? "" : t("lead_" + page)}</p>${RENDER[page]()}</div>`;
  main.scrollTop = keep;
}

let connFails = 0;
let connLost = false;

// Re-render on changes, but never under the user's fingers.
async function refresh(force = false) {
  try {
    const r = await authFetch("/api/state", {}, 4000);
    if (!r.ok) throw new Error(r.statusText);
    const txt = await r.text();
    const recovered = connLost;
    connFails = 0;
    connLost = false;
    if (!force && !recovered && txt === lastJSON) return;
    lastJSON = txt;
    S = JSON.parse(txt);
    const a = document.activeElement;
    if (!force && a && a.closest("main") && (a.tagName === "INPUT" || a.tagName === "SELECT")) return;
    render();
  } catch (_) {
    connFails++;
    if (connFails >= 3 && !connLost && S) {
      connLost = true;
      render();
    }
  }
}

// ---------- events ----------

function countryCode(v) {
  const m = /\(([A-Za-z]{2})\)\s*$/.exec(v.trim());
  if (m) return m[1].toUpperCase();
  const byName = countries.find((c) => c.name.toLowerCase() === v.trim().toLowerCase());
  return byName ? byName.code : v.trim().toUpperCase();
}

async function loadProcs() {
  procsLoading = true;
  render();
  try {
    const r = await authFetch("/api/procs", {}, 5000);
    procsItems = r.ok ? await r.json() : [];
  } catch (_) {
    procsItems = [];
  }
  procsLoading = false;
  render();
}

document.addEventListener("click", async (e) => {
  const el = e.target.closest("[data-do],[data-op],[data-url],[data-go],[data-mode],[data-dnspreset],[data-vpsgroup],[data-fillclientip],[data-neverclose],[data-pausemin],[data-rule],[data-initrule],[data-procname],[data-addcbtn],[data-addipbtn],[data-rename],#cAdd,#trustBtn,#tgSave,#tgDetect,#dnsProfSave,#vpsKitSave");
  if (!el) {
    if (pauseMenuOpen && !e.target.closest(".pause-wrap")) { pauseMenuOpen = false; render(); }
    return;
  }
  e.preventDefault();
  if (el.dataset.do === "toggle_pause_menu") { pauseMenuOpen = !pauseMenuOpen; render(); return; }
  if (el.dataset.pausemin !== undefined) {
    pauseMenuOpen = false;
    await api("pause", { minutes: +el.dataset.pausemin });
    return;
  }
  if (pauseMenuOpen) pauseMenuOpen = false;
  if (el.dataset.do === "toggle_mask") { toggleIPMask(); render(); return; }
  if (el.dataset.do === "dns_block") {
    if (await api("settings", { settings: { dns_check: "block" } })) toast(t("saved"));
    return;
  }
  if (el.dataset.fillclientip) {
    vpsClientIp = el.dataset.fillclientip;
    vpsClientIpTouched = true;
    vpsSavedMsg = "";
    render();
    return;
  }
  if (el.dataset.vpsgroup) {
    if (vpsSelected === null) vpsSelected = new Set();
    const id = el.dataset.vpsgroup;
    if (vpsSelected.has(id)) vpsSelected.delete(id);
    else vpsSelected.add(id);
    vpsSavedMsg = "";
    render();
    return;
  }
  if (el.id === "vpsKitSave") {
    const ipEl = document.getElementById("vpsIpInput");
    const clEl = document.getElementById("vpsClientIpInput");
    if (ipEl) vpsIp = ipEl.value.trim();
    if (clEl) { vpsClientIp = clEl.value.trim(); vpsClientIpTouched = true; }
    const groups = vpsSelected ? [...vpsSelected] : [];
    el.disabled = true;
    const prevTxt = el.textContent;
    el.textContent = t("vps_kit_saving");
    try {
      const r = await authFetch("/api/do", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ op: "export_vps_kit", vpsIp, clientIp: vpsClientIp, groups }),
      }, 15000);
      const j = await r.json().catch(() => ({}));
      if (!r.ok || !j.path) {
        toast(j.error || r.statusText);
      } else {
        vpsSavedMsg = `${t("vps_kit_saved").replace("{n}", j.domains || 0)} ${j.path}`;
        toast(vpsSavedMsg);
        render();
      }
    } catch (_) {
      toast(t("lost_conn"));
    } finally {
      el.disabled = false;
      el.textContent = prevTxt;
    }
    return;
  }
  if (el.dataset.dnspreset) {
    dnsPreset = el.dataset.dnspreset;
    dnsSavedPath = "";
    render();
    return;
  }
  if (el.id === "dnsProfSave") {
    const urlInp = document.getElementById("dnsProfUrl");
    if (urlInp) dnsCustomUrl = urlInp.value.trim();
    el.disabled = true;
    const prevTxt = el.textContent;
    el.textContent = t("dns_prof_saving");
    try {
      const r = await authFetch("/api/do", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ op: "export_mobileconfig", preset: dnsPreset, serverUrl: dnsPreset === "custom" ? dnsCustomUrl : "" }),
      }, 15000);
      const j = await r.json().catch(() => ({}));
      if (!r.ok || !j.path) {
        toast(j.error || r.statusText);
      } else {
        dnsSavedPath = j.path;
        toast(`${t("dns_prof_saved")} ${j.path}`);
        render();
      }
    } catch (_) {
      toast(t("lost_conn"));
    } finally {
      el.disabled = false;
      el.textContent = prevTxt;
    }
    return;
  }
  if (el.dataset.mode) {
    const nextSplit = el.dataset.mode === "split";
    if (!!S.settings.split_mode === nextSplit) return;
    if (await api("settings", { settings: { split_mode: nextSplit } })) toast(t("saved"));
    return;
  }
  if (el.dataset.neverclose !== undefined) {
    const nextNever = el.dataset.neverclose === "1";
    if (!!S.settings.never_close === nextNever) return;
    if (await api("settings", { settings: { never_close: nextNever } })) toast(t("saved"));
    return;
  }
  if (el.dataset.do === "toggle_procs") {
    procsOpen = !procsOpen;
    if (procsOpen) await loadProcs();
    else render();
    return;
  }
  if (el.dataset.do === "reload_procs") { await loadProcs(); return; }
  if (el.dataset.url) return api("open_url", { value: el.dataset.url });
  if (el.dataset.go) { location.hash = el.dataset.go; return; }
  if (el.dataset.initrule !== undefined) {
    const id = el.dataset.initrule;
    openRule = id;
    const ok = await api("set_rule", {
      app: id,
      ips: S.allow?.ips || [],
      countries: (S.allow?.countries || []).map((c) => c.code),
    });
    if (!ok) { openRule = null; render(); }
    return;
  }
  if (el.dataset.procname !== undefined) {
    const name = el.dataset.procname, match = el.dataset.procmatch;
    if (await api("add_custom", { value: name, ips: [match] })) {
      toast(t("proc_added").replace("{name}", name));
      if (procsOpen) await loadProcs();
    }
    return;
  }
  if (el.dataset.rule !== undefined) { openRule = openRule === el.dataset.rule ? null : el.dataset.rule; return render(); }
  if (el.dataset.addcbtn !== undefined) {
    const app = el.dataset.addcbtn, inp = document.querySelector(`[data-addc="${CSS.escape(app)}"]`);
    if (!inp.value.trim()) return;
    if (app && !S.apps.find((a) => a.id === app).rule) await api("set_rule", { app, countries: [countryCode(inp.value)] });
    else await api("add_country", { app, value: countryCode(inp.value) });
    return;
  }
  if (el.dataset.addipbtn !== undefined) {
    const app = el.dataset.addipbtn, inp = document.querySelector(`[data-addip="${CSS.escape(app)}"]`);
    if (!inp.value.trim()) return;
    if (app && !S.apps.find((a) => a.id === app).rule) await api("set_rule", { app, ips: [inp.value.trim()] });
    else await api("add_ip", { app, value: inp.value.trim() });
    return;
  }
  if (el.dataset.rename) {
    // Inline rename (WebKit windows have no prompt()).
    const row = el.closest(".item"), nameEl = row.querySelector(".name");
    nameEl.innerHTML = `<input class="rn" value="${esc(el.dataset.name)}" style="border:1px solid var(--line);border-radius:8px;padding:4px 8px">`;
    const inp = nameEl.querySelector("input");
    inp.focus();
    inp.select();
    const done = async () => { inp.onblur = null; if (inp.value.trim()) await api("rename_network", { app: el.dataset.rename, value: inp.value }); else render(); };
    inp.onblur = done;
    inp.onkeydown = (k) => { if (k.key === "Enter") inp.blur(); if (k.key === "Escape") { inp.onblur = null; render(); } };
    return;
  }
  if (el.id === "cAdd") {
    const name = document.getElementById("cName").value, match = document.getElementById("cMatch").value.split(",");
    if (await api("add_custom", { value: name, ips: match })) {
      toast(t("saved"));
      if (procsOpen) await loadProcs();
    }
    return;
  }
  if (el.id === "trustBtn") {
    if (await api("trust_network", { app: el.dataset.router, value: document.getElementById("netName").value })) toast(t("trusted_toast"));
    return;
  }
  if (el.id === "tgSave") {
    const token = document.getElementById("tgToken").value, chat = document.getElementById("tgChat").value;
    if (await api("tg_config", { value: token, app: chat })) toast(t("saved"));
    return;
  }
  if (el.id === "tgDetect") {
    const token = (document.getElementById("tgToken")?.value || "").trim();
    if (!token) { toast(t("tg_need_token")); return; }
    el.disabled = true;
    const prevTxt = el.textContent;
    el.textContent = t("tg_detect_wait");
    try {
      const r = await authFetch("/api/do", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ op: "tg_detect_chat", value: token }) }, 16000);
      const j = await r.json().catch(() => ({}));
      if (!r.ok || !j.chatId) {
        toast(j.error || r.statusText);
      } else {
        const chatInp = document.getElementById("tgChat");
        if (chatInp) chatInp.value = j.chatId;
        const suffix = j.label ? ` (${j.label})` : "";
        toast(t("tg_found").replace("{id}", `${j.chatId}${suffix}`));
      }
    } catch (_) {
      toast(t("lost_conn"));
    } finally {
      el.disabled = false;
      el.textContent = prevTxt;
    }
    return;
  }
  const d = el.dataset;
  if (d.op === "remove_rule" && openRule === d.app) openRule = null;
  if (d.op === "check_now") triggerCheckAnim();
  const ok = await api(d.op, { app: d.app || "", value: d.value || "" });
  if (ok && d.op === "restore_last_good") toast(t("cfg_restored"));
  if (ok && d.op === "remove_custom" && procsOpen) await loadProcs();
});

document.addEventListener("toggle", (e) => {
  if (e.target.id === "advPoll") advOpen = e.target.open;
  if (e.target.id === "smartDnsProf") dnsProfOpen = e.target.open;
  if (e.target.id === "vpsKit") vpsKitOpen = e.target.open;
}, true);

document.addEventListener("input", (e) => {
  if (e.target.id === "dnsProfUrl") dnsCustomUrl = e.target.value;
  if (e.target.id === "vpsIpInput") vpsIp = e.target.value;
  if (e.target.id === "vpsClientIpInput") { vpsClientIp = e.target.value; vpsClientIpTouched = true; }
});

document.addEventListener("change", async (e) => {
  const el = e.target;
  if (el.id === "pauseSel" && el.value !== "") return api("pause", { minutes: +el.value });
  if (el.dataset.toggle) return api("toggle_app", { app: el.dataset.toggle });
  if (el.id === "autostart") return api("autostart", { value: el.checked ? "on" : "off" });
  const set = (k, v) => api("settings", { settings: { [k]: v } }).then((ok) => ok && toast(t("saved")));
  if (el.dataset.set) {
    if (el.dataset.set === "sound" && el.checked) playTestTone();
    return set(el.dataset.set, el.checked);
  }
  if (el.dataset.num) return set(el.dataset.num, +el.value);
  if (el.dataset.sel) return set(el.dataset.sel, el.value);
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && pauseMenuOpen) { pauseMenuOpen = false; render(); return; }
  if (e.key !== "Enter") return;
  const el = e.target;
  const btn = el.dataset.addc !== undefined ? document.querySelector(`[data-addcbtn="${CSS.escape(el.dataset.addc)}"]`)
    : el.dataset.addip !== undefined ? document.querySelector(`[data-addipbtn="${CSS.escape(el.dataset.addip)}"]`)
    : el.id === "netName" ? document.getElementById("trustBtn") : el.id === "cMatch" ? document.getElementById("cAdd") : null;
  if (btn) btn.click();
});

window.addEventListener("hashchange", () => { page = location.hash.slice(1); openRule = null; procsOpen = false; pauseMenuOpen = false; render(); });
window.addEventListener("storage", (e) => { if (e.key === "sator_mask_ip" && S) render(); });

(async () => {
  await refresh(true);
  countries = await authFetch("/api/countries", {}, 4000).then((r) => r.json()).catch(() => []);
  if (page === "allow" || page === "apps") render();
  setInterval(refresh, 1000);
})();
