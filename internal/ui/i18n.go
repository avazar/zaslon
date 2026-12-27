// Package ui is the menu-bar / tray app and everything the user reads.
package ui

import (
	"fmt"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/text/language"
	"golang.org/x/text/language/display"

	"github.com/avazar/zaslon/internal/config"
	"github.com/avazar/zaslon/internal/guard"
)

var msgs = map[string]map[string]string{
	"ru": {
		"edit.shared":                   "Общие разрешения",
		"edit.trust_network":            "Добавление доверенной сети",
		"edit.untrust_network":          "Удаление доверенной сети",
		"edit.empty":                    "Ни одно приложение не выбрано для защиты",
		"edit.preview_again":            "Отчёт изменился. Откройте предпросмотр заново.",
		"edit.add_ip":                   "Добавление IP",
		"edit.add_country":              "Добавление страны",
		"edit.remove_ip":                "Удаление IP",
		"edit.remove_country":           "Удаление страны",
		"edit.set_rule":                 "Собственные разрешения",
		"edit.remove_rule":              "Переход на общие разрешения",
		"edit.saved":                    "Сохранено",
		"edit.unchanged":                "Уже учтено, без изменений",
		"edit.failed":                   "Не удалось сохранить",
		"edit.invalid":                  "Некорректное значение",
		"edit.verify":                   "Идёт повторная проверка",
		"edit.held":                     "%s остаётся на паузе",
		"edit.running":                  "%s работает",
		"edit.idle":                     "Приложение не запущено или не выбрано для защиты",
		"edit.own":                      "Действуют собственные разрешения приложения",
		"edit.changed":                  "При проверке получен другой IP",
		"edit.other_country":            "При проверке определена другая страна",
		"edit.exit":                     "%s вне списка разрешённых",
		"edit.allowed":                  "Разрешённые страны",
		"poll.family":                   "другая версия IP",
		"poll.invalid":                  "некорректный ответ",
		"poll.split":                    "сервисы сообщили разные IP",
		"poll.votes":                    "совпало %d из %d",
		"hist.pause":                    "Пауза · %s",
		"hist.held":                     "Всё ещё на паузе · %s",
		"hist.retry":                    "Повтор проверки · %s",
		"hist.expired_result":           "Результат проверки устарел. Проверяем соединение заново.",
		"hist.interrupted":              "Наблюдение прерывалось. Проверяем соединение заново.",
		"hist.timeout":                  "нет ответа до истечения тайм-аута",
		"hist.http":                     "сервис вернул %s",
		"hist.error":                    "не удалось завершить проверку",
		"hist.dns":                      "не удалось разрешить имя сервиса",
		"hist.no_address":               "сервис не вернул IP",
		"hist.country":                  "не удалось определить страну для %s",
		"hist.denied":                   "адрес %s не разрешён",
		"hist.no_domains":               "для проверки не задано ни одного домена",
		"hist.unexpected":               "ответ с неожиданного адреса проверки",
		"hist.duplicate":                "получен дубликат результата",
		"hist.missing":                  "результат ещё не получен",
		"hist.old":                      "результат получен до начала текущей проверки",
		"hist.future":                   "время результата опережает часы",
		"hist.expired":                  "истёк срок действия результата",
		"hist.by":                       "действуют правила приложения %s",
		"hist.duration":                 "пауза %s",
		"hist.again":                    "повторов: %d",
		"hist.repeated":                 "Сбой повторился · %s",
		"hist.range":                    "пауза процессов от %s до %s",
		"hist.verified":                 "проверка пройдена",
		"hist.protection paused":        "защита приостановлена пользователем",
		"hist.Zaslon exiting":           "выход из Zaslon",
		"hist.protection removed":       "защита приложения отключена",
		"hist.control process excluded": "собственный управляющий процесс Zaslon",
		"hist.process_error":            "Ошибка управления процессом",
		"hist.freeze_error":             "Не удалось приостановить %s",
		"hist.resume_error":             "Не удалось возобновить %s",
		"hist.list_error":               "Не удалось получить список процессов",
		"hist.monitor_error":            "Ошибка наблюдения за сетью",
		"hist.journal_error":            "Не удалось сохранить правила восстановления процессов",
		"hist.retry_timeout":            "тайм-аут, повторяем запрос",
		"checks.ignored":                "Приложения работают: недоступные проверки игнорируются",
		"reason.v6conflict":             "Сервисы IPv6 сообщили разные адреса",
		"ev.resumed.ignored":            "Возобновлено по настройке игнорирования недоступной проверки: %s",
		"ev.resumed.ignored.b":          "Недоступная проверка проигнорирована по настройке. Разрешённый выход не подтверждён для всех проверок.",
		"frozen.v6unknown":              "IPv6 не удалось проверить: приложения приостановлены",
		"reason.v6unknown":              "IPv6 не подтверждён",
		"domain.timeout":                "Тайм-аут проверки %s (%s)",
		"domain.unconfirmed":            "Не удалось проверить %s (%s)",
		"reason.domain_unknown":         "Не удалось проверить внешний IP приложения",
		"country.domain_source":         "По доменным проверкам",
		"reason.settings":               "Изменены правила защиты",
		"reason.country_unknown":        "Страна выхода IPv4 не определена",
		"reason.country6_unknown":       "Страна выхода IPv6 не определена",

		"ev.resumed.domain.b":   "Выход к %s проверен: %s. Приостановка снята.",
		"reason.domain_ip":      "IP на домене сервиса не разрешён",
		"reason.parent_policy":  "Процесс удерживается правилами другого приложения или родителя",
		"ev.frozen.v6unknown.b": "IPv6 может быть доступен, но проверить его внешний адрес не удалось. Приложения останутся на паузе до успешной проверки.",
		"process.error":         "Ошибка защиты: %s",
		"process.error.title":   "Zaslon: ошибка защиты",
		"starting":              "Проверяю IP…",
		"ok":                    "Защита включена",
		"netchanged":            "Сеть изменилась, проверяю IP…",
		"frozen.ip":             "IP не разрешён: приложения приостановлены",
		"frozen.offline":        "IP не удалось определить: приложения приостановлены",
		"blocked.ip":            "Заблокировано: IP не разрешён",
		"blocked.offline":       "Заблокировано: нет интернета",
		"frozen.v6":             "IPv6 не разрешён. Приложения на паузе",
		"frozen.unconf":         "IP не подтверждён: приложения приостановлены",
		"blocked.v6":            "Заблокировано из-за неразрешённого IPv6",
		"blocked.unconf":        "Заблокировано: IP не подтверждён",
		"now6":                  "IPv6: %s",
		"others":                "Другие сервисы видят: %s",
		"reason.v6":             "IPv6 не разрешён",
		"reason.unconf":         "IP не подтверждён",
		"ev.frozen.v6.b":        "IPv6 %s не разрешён. Приложения останутся на паузе до успешной проверки.",
		"ev.frozen.unconf.b":    "Сервисы называют разные адреса (%s). Приложения останутся на паузе до успешной проверки.",
		"ev.blocked.v6.b":       "IPv6 %s не разрешён. Проверьте маршрут и разрешения.",
		"ev.blocked.unconf.b":   "Не удалось подтвердить IP: сервисы называют разные адреса (%s).",
		"paused.until":          "Пауза до %s",
		"paused.forever":        "Пауза до перезапуска Zaslon",
		"now":                   "Сейчас: %s",
		"now.offline":           "Общий IP: не определён",
		"now.unknown":           "Сейчас: проверяю…",
		"allowed.summary":       "Разрешено: %s",
		"allowed.none":          "ничего",
		"n.ips":                 "%d IP",
		"n.countries":           "страны %s",
		"allow.ip":              "Разрешить этот IP (%s)",
		"allow.country":         "Разрешить всю страну: %s",
		"check":                 "Проверить IP сейчас",
		"pause":                 "Пауза",
		"pause.15m":             "На 15 минут",
		"pause.1h":              "На 1 час",
		"pause.forever":         "До перезапуска",
		"unpause":               "Снять паузу",
		"apps":                  "Защищаемые приложения",
		"apps.running":          "Защищаемые приложения (запущено: %s)",
		"apps.custom":           "%s (свои, в настройках)",
		"apps.edit":             "Добавить своё приложение…",
		"history":               "История",
		"history.empty":         "Пока ничего не случилось",
		"settings":              "Настройки…",
		"log":                   "Открыть журнал",
		"autostart":             "Запускать при входе в систему",
		"menubar":               "Показывать рядом со значком",
		"menubar.ip":            "Страну и IP",
		"menubar.country":       "Только страну",
		"menubar.icon":          "Ничего (для созвонов)",
		"about":                 "Zaslon %s на GitHub",
		"quit":                  "Выйти (защита выключится)",
		"tip.ok":                "Zaslon: защита включена",
		"tip.frozen":            "Zaslon: приложения заморожены",
		"tip.blocked":           "Zaslon: заблокировано",
		"tip.paused":            "Zaslon: пауза",
		"sec":                   "%d с",
		"min":                   "%d мин",

		"ev.autoallowed":     "Разрешён текущий IP %s",
		"ev.autoallowed.t":   "Zaslon запущен",
		"ev.autoallowed.b":   "Разрешён текущий IP: %s. Если VPN меняет адреса, разрешите всю страну в меню.",
		"ev.netchanged":      "Сеть изменилась",
		"ev.domaincheck":     "Проверка доменов: %s",
		"ev.ipchanged":       "Новый IP: %s",
		"ev.offline":         "Пропал интернет",
		"ev.online":          "Интернет вернулся: %s",
		"ev.frozen":          "Заморожено (%s): %s",
		"ev.held":            "Остаются на паузе (%s): %s",
		"ev.frozen.t":        "%s: заморожено",
		"ev.frozen.ip.b":     "IP %s не разрешён. Приложения останутся на паузе до успешной проверки.",
		"ev.frozen.off.b":    "Пропал интернет. Приложения останутся на паузе до успешной проверки.",
		"ev.resumed":         "Возобновлено · %s",
		"ev.resumed.t":       "%s: снова работает",
		"ev.resumed.b":       "IP %s разрешён.",
		"ev.blocked":         "Закрыто: %s",
		"ev.blocked.t":       "%s: закрыто",
		"ev.blocked.ip.b":    "IP %s не разрешён. Открыть можно, когда вернётся разрешённый IP.",
		"ev.blocked.off.b":   "Нет интернета. Открыть можно, когда он вернётся с разрешённым IP.",
		"ev.killednew":       "Не дал запуститься: %s",
		"ev.killednew.t":     "%s не запустится",
		"ev.killednew.b":     "Сейчас IP %s не разрешён.",
		"ev.unblocked":       "IP снова разрешён: %s",
		"ev.unblocked.t":     "Можно работать",
		"ev.unblocked.b":     "IP %s разрешён, приложения можно открывать.",
		"ev.paused":          "Пауза: %s",
		"ev.unpaused":        "Пауза закончилась",
		"ev.allowedip":       "Разрешён IP %s",
		"ev.allowedcountry":  "Разрешена страна: %s",
		"reason.ip":          "IP не разрешён",
		"reason.offline":     "IP не удалось определить",
		"reason.net":         "сеть изменилась",
		"reason.pending":     "ожидание первой проверки",
		"reason.app_pending": "ожидание проверки после включения защиты",
		"cfg.error.t":        "Ошибка в настройках",
		"cfg.error.b":        "%v. Работаю со старыми настройками.",
		"cfg.startup_error":  "Защита не запущена. Исправьте файл %s и снова запустите Zaslon. Ошибка чтения настроек — %v.",
		"panel":              "Открыть панель Zaslon…",
		"panel.close":        "Закрыть окно",
		"panel.quit":         "Закрыть панель",
		"trust":              "Доверять этой сети (без проверки IP)",
		"trusted.on":         "Доверенная сеть: %s",
		"dns.leak":           "⚠ DNS идёт мимо VPN: %s",
		"report":             "Сообщить о проблеме…",
		"frozen.dns":         "DNS мимо VPN: приложения приостановлены",
		"blocked.dns":        "Заблокировано: DNS идёт мимо VPN",
		"reason.dns":         "DNS мимо VPN",
		"ev.dnsleak":         "DNS идёт мимо VPN: %s",
		"ev.dnsleak.t":       "DNS идёт мимо VPN",
		"ev.dnsleak.b":       "Запросы к сайтам уходят через %s, а не через VPN. Сайты, которые вы открываете, видны провайдеру. Включите DNS в настройках VPN.",
		"ev.trusted":         "Доверенная сеть: %s",
		"ev.frozen.dns.b":    "IP через VPN, но DNS идёт через %s. Приложения останутся на паузе до успешной проверки.",
		"ev.blocked.dns.b":   "DNS идёт через %s мимо VPN. Включите DNS в настройках VPN.",
		"panel.err.custom":   "Нужны название и хотя бы одно правило поиска",
		"panel.err.trust":    "Не удалось узнать эту сеть: Zaslon не видит роутер (например, при подключении только через VPN)",
		"panel.err.country":  "Нужен двухбуквенный код страны",
		"update.available":   "Обновить до %s",
		"update.installing":  "Устанавливаю %s…",
		"update.t":           "Вышел Zaslon %s",
		"update.b":           "Обновить можно в меню Zaslon, пункт «Обновить до %s». Настройки сохранятся.",
		"update.failed.t":    "Обновление не установилось",
		"update.failed.b":    "%v. Открываю страницу релиза.",
		"crash.t":            "Zaslon остановился",
		"crash.b":            "Он упал несколько раз подряд. Подробности в журнале: %s. Запустите Zaslon заново и напишите нам в GitHub Issues.",
		"already.t":          "Zaslon уже запущен",
		"already.b":          "Значок в строке меню (на Windows - у часов, может прятаться под стрелкой ^).",
	},
	"en": {
		"edit.shared":                   "Shared permissions",
		"edit.trust_network":            "Trust network",
		"edit.untrust_network":          "Remove trusted network",
		"edit.empty":                    "No apps selected for protection",
		"edit.preview_again":            "The report has changed. Open the preview again.",
		"edit.add_ip":                   "Add IP",
		"edit.add_country":              "Add country",
		"edit.remove_ip":                "Remove IP",
		"edit.remove_country":           "Remove country",
		"edit.set_rule":                 "Individual permissions",
		"edit.remove_rule":              "Switch to shared permissions",
		"edit.saved":                    "Saved",
		"edit.unchanged":                "Already covered, no changes",
		"edit.failed":                   "Could not save",
		"edit.invalid":                  "Invalid value",
		"edit.verify":                   "Checking again",
		"edit.held":                     "%s is still suspended",
		"edit.running":                  "%s is running",
		"edit.idle":                     "The app is closed or protection is off for it",
		"edit.own":                      "This app uses its own permissions",
		"edit.changed":                  "The check returned a different IP",
		"edit.other_country":            "The check returned a different country",
		"edit.exit":                     "%s is outside the allowlist",
		"edit.allowed":                  "Allowed countries",
		"poll.family":                   "different IP family",
		"poll.invalid":                  "invalid response",
		"poll.split":                    "services returned different IPs",
		"poll.votes":                    "%d of %d matched",
		"hist.pause":                    "Paused · %s",
		"hist.held":                     "Still paused · %s",
		"hist.retry":                    "Retrying check · %s",
		"hist.expired_result":           "The check result expired. Checking the connection again.",
		"hist.interrupted":              "Monitoring was interrupted. Checking the connection again.",
		"hist.timeout":                  "no response before the timeout",
		"hist.http":                     "service returned %s",
		"hist.error":                    "check failed",
		"hist.dns":                      "DNS lookup failed",
		"hist.no_address":               "service returned no IP",
		"hist.country":                  "country unknown for %s",
		"hist.denied":                   "exit %s is not allowed",
		"hist.no_domains":               "no domains configured for this check",
		"hist.unexpected":               "unexpected measurement endpoint",
		"hist.duplicate":                "duplicate measurement",
		"hist.missing":                  "no measurement returned",
		"hist.old":                      "measurement predates the current check",
		"hist.future":                   "measurement timestamp is in the future",
		"hist.expired":                  "measurement expired",
		"hist.by":                       "held by the rules for %s",
		"hist.duration":                 "paused for %s",
		"hist.again":                    "repeats: %d",
		"hist.repeated":                 "Check failed again · %s",
		"hist.range":                    "processes paused for %s to %s",
		"hist.verified":                 "check passed",
		"hist.protection paused":        "protection paused by user",
		"hist.Zaslon exiting":           "Zaslon is exiting",
		"hist.protection removed":       "app protection removed",
		"hist.control process excluded": "Zaslon control process",
		"hist.process_error":            "Process control failed",
		"hist.freeze_error":             "Could not pause %s",
		"hist.resume_error":             "Could not resume %s",
		"hist.list_error":               "Could not list processes",
		"hist.monitor_error":            "Network monitoring failed",
		"hist.journal_error":            "Could not save process recovery policies",
		"hist.retry_timeout":            "timed out, retrying now",
		"checks.ignored":                "Apps running: unavailable checks are ignored",
		"reason.v6conflict":             "IPv6 services returned conflicting addresses",
		"ev.resumed.ignored":            "Resumed by the unavailable-check policy: %s",
		"ev.resumed.ignored.b":          "An unavailable check was ignored by your setting. The allowed exit is not confirmed for all checks.",
		"frozen.v6unknown":              "IPv6 check inconclusive: apps suspended",
		"reason.v6unknown":              "IPv6 not confirmed",
		"domain.timeout":                "%s timed out (%s)",
		"domain.unconfirmed":            "Could not verify %s (%s)",
		"reason.domain_unknown":         "App’s public IP could not be verified",
		"country.domain_source":         "From service checks",
		"reason.settings":               "Protection settings changed",
		"reason.country_unknown":        "IPv4 exit country unknown",
		"reason.country6_unknown":       "IPv6 exit country unknown",

		"ev.resumed.domain.b":   "Exit to %s verified: %s. Suspension released.",
		"reason.domain_ip":      "IP seen by a service is not allowed",
		"reason.parent_policy":  "Another matching app or parent policy holds this process",
		"ev.frozen.v6unknown.b": "IPv6 may be available, but its public address could not be verified. Apps stay suspended until a successful check.",
		"process.error":         "Protection error: %s",
		"process.error.title":   "Zaslon: protection error",
		"starting":              "Checking IP…",
		"ok":                    "Protection is on",
		"netchanged":            "Network changed, checking IP…",
		"frozen.ip":             "IP not allowed: apps suspended",
		"frozen.offline":        "IP check unavailable: apps suspended",
		"blocked.ip":            "Blocked: IP not allowed",
		"blocked.offline":       "Blocked: no internet",
		"frozen.v6":             "IPv6 is not allowed. Apps suspended",
		"frozen.unconf":         "IP not confirmed: apps suspended",
		"blocked.v6":            "Blocked because IPv6 is not allowed",
		"blocked.unconf":        "Blocked: IP not confirmed",
		"now6":                  "IPv6: %s",
		"others":                "Other services see: %s",
		"reason.v6":             "IPv6 is not allowed",
		"reason.unconf":         "IP not confirmed",
		"ev.frozen.v6.b":        "IPv6 %s is not allowed. Apps stay suspended until a successful check.",
		"ev.frozen.unconf.b":    "Services report different addresses (%s). Apps stay suspended until a successful check.",
		"ev.blocked.v6.b":       "IPv6 %s is not allowed. Check your route and permissions.",
		"ev.blocked.unconf.b":   "Couldn't confirm the IP: services report different addresses (%s).",
		"paused.until":          "Paused until %s",
		"paused.forever":        "Paused until Zaslon restarts",
		"now":                   "Now: %s",
		"now.offline":           "General IP: unknown",
		"now.unknown":           "Now: checking…",
		"allowed.summary":       "Allowed: %s",
		"allowed.none":          "nothing",
		"n.ips":                 "%d IP",
		"n.countries":           "countries %s",
		"allow.ip":              "Allow this IP (%s)",
		"allow.country":         "Allow the whole country: %s",
		"check":                 "Check IP now",
		"pause":                 "Pause",
		"pause.15m":             "For 15 minutes",
		"pause.1h":              "For 1 hour",
		"pause.forever":         "Until restart",
		"unpause":               "Resume protection",
		"apps":                  "Protected apps",
		"apps.running":          "Protected apps (running: %s)",
		"apps.custom":           "%s (custom, in settings)",
		"apps.edit":             "Add your own app…",
		"history":               "History",
		"history.empty":         "Nothing has happened yet",
		"settings":              "Settings…",
		"log":                   "Open log",
		"autostart":             "Start at login",
		"menubar":               "Show next to the icon",
		"menubar.ip":            "Country and IP",
		"menubar.country":       "Country only",
		"menubar.icon":          "Nothing (for screen sharing)",
		"about":                 "Zaslon %s on GitHub",
		"quit":                  "Quit (turns protection off)",
		"tip.ok":                "Zaslon: protection is on",
		"tip.frozen":            "Zaslon: apps frozen",
		"tip.blocked":           "Zaslon: blocked",
		"tip.paused":            "Zaslon: paused",
		"sec":                   "%ds",
		"min":                   "%d min",

		"ev.autoallowed":     "Allowed the current IP %s",
		"ev.autoallowed.t":   "Zaslon is running",
		"ev.autoallowed.b":   "Allowed the current IP: %s. If your VPN rotates addresses, allow the whole country in the menu.",
		"ev.netchanged":      "Network changed",
		"ev.domaincheck":     "Service check: %s",
		"ev.ipchanged":       "New IP: %s",
		"ev.offline":         "Internet is gone",
		"ev.online":          "Internet is back: %s",
		"ev.frozen":          "Frozen (%s): %s",
		"ev.held":            "Still suspended (%s): %s",
		"ev.frozen.t":        "%s: frozen",
		"ev.frozen.ip.b":     "IP %s is not allowed. Apps stay suspended until a successful check.",
		"ev.frozen.off.b":    "No internet. Apps stay suspended until a successful check.",
		"ev.resumed":         "Resumed: %s",
		"ev.resumed.t":       "%s: running again",
		"ev.resumed.b":       "IP %s is allowed.",
		"ev.blocked":         "Closed: %s",
		"ev.blocked.t":       "%s: closed",
		"ev.blocked.ip.b":    "IP %s is not allowed. You can reopen it once an allowed IP is back.",
		"ev.blocked.off.b":   "No internet. You can reopen it once it's back with an allowed IP.",
		"ev.killednew":       "Didn't let start: %s",
		"ev.killednew.t":     "%s won't start",
		"ev.killednew.b":     "IP %s is not allowed right now.",
		"ev.unblocked":       "IP allowed again: %s",
		"ev.unblocked.t":     "Good to go",
		"ev.unblocked.b":     "IP %s is allowed, you can open your apps.",
		"ev.paused":          "Paused: %s",
		"ev.unpaused":        "Pause is over",
		"ev.allowedip":       "Allowed IP %s",
		"ev.allowedcountry":  "Allowed country: %s",
		"reason.ip":          "IP not allowed",
		"reason.offline":     "IP check unavailable",
		"reason.net":         "network changed",
		"reason.pending":     "waiting for the first check",
		"reason.app_pending": "waiting for a check after enabling protection",
		"cfg.error.t":        "Settings error",
		"cfg.error.b":        "%v. Keeping the previous settings.",
		"cfg.startup_error":  "Protection did not start. Fix %s and restart Zaslon. Settings error — %v.",
		"panel":              "Open Zaslon panel…",
		"panel.close":        "Close Window",
		"panel.quit":         "Quit Panel",
		"trust":              "Trust this network (no IP check)",
		"trusted.on":         "Trusted network: %s",
		"dns.leak":           "⚠ DNS bypasses the VPN: %s",
		"report":             "Report a problem…",
		"frozen.dns":         "DNS bypasses the VPN: apps suspended",
		"blocked.dns":        "Blocked: DNS bypasses the VPN",
		"reason.dns":         "DNS bypasses the VPN",
		"ev.dnsleak":         "DNS bypasses the VPN: %s",
		"ev.dnsleak.t":       "DNS bypasses the VPN",
		"ev.dnsleak.b":       "Lookups go through %s instead of the VPN, so your ISP sees which sites you open. Turn on DNS in your VPN settings.",
		"ev.trusted":         "Trusted network: %s",
		"ev.frozen.dns.b":    "The IP goes through the VPN, but DNS goes through %s. Apps stay suspended until a successful check.",
		"ev.blocked.dns.b":   "DNS goes through %s, around the VPN. Turn on DNS in your VPN settings.",
		"panel.err.custom":   "A name and at least one match rule are needed",
		"panel.err.trust":    "Can't identify this network: Zaslon doesn't see the router (e.g. when connected through a VPN only)",
		"panel.err.country":  "A two-letter country code is needed",
		"update.available":   "Update to %s",
		"update.installing":  "Installing %s…",
		"update.t":           "Zaslon %s is out",
		"update.b":           "Update from the Zaslon menu: \"Update to %s\". Your settings stay.",
		"update.failed.t":    "Update failed",
		"update.failed.b":    "%v. Opening the release page.",
		"crash.t":            "Zaslon stopped",
		"crash.b":            "It crashed several times in a row. Details in the log: %s. Start Zaslon again and please report it on GitHub Issues.",
		"already.t":          "Zaslon is already running",
		"already.b":          "Look for the icon in the menu bar (on Windows - by the clock, maybe under the ^ arrow).",
	},
}

// T formats a message in the current language.
func T(key string, args ...any) string {
	m := msgs[config.DisplayLanguage()][key]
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
	n := display.Regions(language.Make(config.DisplayLanguage())).Name(r)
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

func domainIssueText(issue guard.DomainIssue) string {
	host := issue.Endpoint
	if u, err := url.Parse(host); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	family := "IPv4"
	if issue.Reason == guard.IPv6Unconfirmed {
		family = "IPv6"
	}
	if issue.Timeout {
		return T("domain.timeout", host, family)
	}
	if issue.Reason == guard.DomainUnconfirmed || issue.Reason == guard.IPv6Unconfirmed {
		return T("domain.unconfirmed", host, family)
	}
	return host + " — " + reasonText(issue.Reason)
}

func domainIssueList(issues []guard.DomainIssue) string {
	var lines []string
	for _, issue := range issues {
		line := domainIssueText(issue)
		if !slices.Contains(lines, line) {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, " · ")
}

// StatusLine is the first line of the menu.
func StatusLine(s guard.Snapshot) string {
	if len(s.Errors) != 0 {
		return T("process.error", s.Errors[0])
	}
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
		if len(s.Warnings) > 0 {
			return T("checks.ignored")
		}
		return T("ok")
	case guard.Suspect:
		var issues []guard.DomainIssue
		for _, gr := range s.Groups {
			if gr.Status == s.Status && gr.Reason == s.Reason {
				issues = append(issues, gr.Issues...)
			}
		}
		if len(issues) > 0 {
			return domainIssueList(issues)
		}
		switch s.Reason {
		case guard.IPv6Conflict:
			return reasonText(s.Reason)
		case guard.ProcessPolicyDenied, guard.AppCheckPending, guard.SettingsChanged, guard.CountryUnknown, guard.IPv6CountryUnknown:
			return reasonText(s.Reason)
		case guard.DomainUnconfirmed, guard.DomainIPNotAllowed:
			return reasonText(s.Reason)
		case guard.IPv6Unconfirmed:
			return T("frozen.v6unknown")
		case guard.NetChanged:
			return T("netchanged")
		case guard.Offline:
			return T("frozen.offline")
		case guard.IPv6Leak:
			return T("frozen.v6")
		case guard.Unconfirmed:
			return T("frozen.unconf")
		case guard.DNSLeak:
			return T("frozen.dns")
		}
		return T("frozen.ip")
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
		}
		return T("blocked.ip")
	}
	return ""
}

func reasonText(r guard.Reason) string {
	switch r {
	case guard.NoReason:
		return T("reason.pending")
	case guard.SettingsChanged:
		return T("reason.settings")
	case guard.CountryUnknown:
		return T("reason.country_unknown")
	case guard.IPv6CountryUnknown:
		return T("reason.country6_unknown")
	case guard.AppCheckPending:
		return T("reason.app_pending")
	case guard.IPv6Conflict:
		return T("reason.v6conflict")
	case guard.ProcessPolicyDenied:
		return T("reason.parent_policy")
	case guard.DomainUnconfirmed:
		return T("reason.domain_unknown")
	case guard.DomainIPNotAllowed:
		return T("reason.domain_ip")
	case guard.IPv6Unconfirmed:
		return T("reason.v6unknown")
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
	}
	return T("reason.ip")
}

func eventTitle(e guard.Event) string {
	ipc := IPWithCountry(e.IP, e.Country)
	var s string
	switch e.Kind {
	case guard.EvPermission:
		return permissionTitle(e.Edit)
	case guard.EvDomainCheck:
		if e.RetryFamily != "" {
			return T("hist.retry", appsText(e.Apps))
		}
		s = T("ev.domaincheck", appsText(e.Apps))
	case guard.EvProcessError:
		switch e.Operation {
		case "freeze", "resume":
			return T("hist."+e.Operation+"_error", appsText(e.Apps))
		case "list":
			return T("hist.list_error")
		case "network-monitor":
			return T("hist.monitor_error")
		case "journal-policies":
			return T("hist.journal_error")
		}
		s = T("hist.process_error")
	case guard.EvAutoAllowed:
		s = T("ev.autoallowed", ipc)
	case guard.EvNetChanged:
		if slices.Contains(e.Details, "source=probe kind=expired-result; fresh verification required") {
			return T("hist.expired_result")
		}
		if slices.Contains(e.Details, "source=event-loop kind=interruption; fresh verification required") {
			return T("hist.interrupted")
		}
		s = T("ev.netchanged")
	case guard.EvIPChanged:
		s = T("ev.ipchanged", ipc)
	case guard.EvOffline:
		s = T("ev.offline")
	case guard.EvOnline:
		s = T("ev.online", ipc)
	case guard.EvFrozen:
		s = T("hist.pause", appsText(e.Apps))
	case guard.EvHoldReason:
		s = T("hist.held", appsText(e.Apps))
	case guard.EvResumed:
		if e.IgnoredChecks {
			s = T("ev.resumed.ignored", appsText(e.Apps))
		} else {
			s = T("ev.resumed", appsText(e.Apps))
		}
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
	}
	return s
}

// Notification returns the title and body for events worth a notification.
func Notification(e guard.Event) (title, body string, ok bool) {
	if !e.Notify {
		return "", "", false
	}
	if e.Kind == guard.EvProcessError {
		return T("process.error.title"), e.Error, true
	}
	ipc := IPWithCountry(e.IP, e.Country)
	apps := appsText(e.Apps)
	switch e.Kind {
	case guard.EvAutoAllowed:
		return T("ev.autoallowed.t"), T("ev.autoallowed.b", ipc), true
	case guard.EvFrozen, guard.EvHoldReason:
		if len(e.Issues) > 0 {
			return T("ev.frozen.t", apps), domainIssueList(e.Issues), true
		}
		switch e.Reason {
		case guard.IPv6Conflict:
			return T("ev.frozen.t", apps), reasonText(e.Reason), true
		case guard.ProcessPolicyDenied, guard.AppCheckPending, guard.SettingsChanged, guard.CountryUnknown, guard.IPv6CountryUnknown:
			return T("ev.frozen.t", apps), reasonText(e.Reason), true
		case guard.DomainUnconfirmed, guard.DomainIPNotAllowed:
			return T("ev.frozen.t", apps), reasonText(e.Reason), true
		case guard.IPv6Unconfirmed:
			return T("ev.frozen.t", apps), T("ev.frozen.v6unknown.b"), true
		case guard.Offline:
			return T("ev.frozen.t", apps), T("ev.frozen.off.b"), true
		case guard.IPv6Leak:
			return T("ev.frozen.t", apps), T("ev.frozen.v6.b", IPWithCountry(e.IP6, e.Country6)), true
		case guard.Unconfirmed:
			return T("ev.frozen.t", apps), T("ev.frozen.unconf.b", seen(e)), true
		case guard.DNSLeak:
			return T("ev.frozen.t", apps), T("ev.frozen.dns.b", IPWithCountry(e.DNS, e.DNSCountry)), true
		}
		return T("ev.frozen.t", apps), T("ev.frozen.ip.b", ipc), true
	case guard.EvResumed:
		if e.IgnoredChecks {
			return T("ev.resumed.t", apps), T("ev.resumed.ignored.b"), true
		}
		if e.Domain != "" {
			return T("ev.resumed.t", apps), T("ev.resumed.domain.b", e.Domain, ipc), true
		}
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
		}
		return T("ev.blocked.t", apps), T("ev.blocked.ip.b", ipc), true
	case guard.EvKilledNew:
		return T("ev.killednew.t", apps), T("ev.killednew.b", ipc), true
	case guard.EvUnblocked:
		return T("ev.unblocked.t"), T("ev.unblocked.b", ipc), true
	case guard.EvDNSLeak:
		return T("ev.dnsleak.t"), T("ev.dnsleak.b", ipc), true
	}
	return "", "", false
}

// seen lists every address the IP services reported.
func seen(e guard.Event) string {
	return strings.Join(append([]string{e.IP}, e.Others...), ", ")
}
