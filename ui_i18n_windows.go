// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"strings"

	"github.com/kirpicheff/anyui"
)

const (
	langRU = "ru"
	langEN = "en"
)

type uiStrings struct {
	// Window & navigation
	NavHome           string
	NavRouting        string
	NavRoutingCompact string
	NavTests          string
	NavLogs           string
	NavSettings       string
	Back              string
	Cancel            string
	Confirm           string
	Close             string
	TestClientBanner  string
	TestClientExit    string

	// Connection phases & actions
	Connect             string
	Disconnect          string
	DisconnectingBtn    string
	DownloadingBtn      string
	PhaseIdle           string
	PhaseStarting       string
	PhaseReady          string
	PhaseStopping       string
	PhaseError          string
	PhaseIdleHint       string
	PhaseReadyHint      string
	PhaseErrorHint      string
	StatusModeSelfHost  string
	StatusModeVPS       string
	QuickCheck          string
	Checking            string
	Server              string
	CurrentServer       string
	ConfigureServer     string
	LocalProxiesTitle   string
	LocalProxiesIdle    string
	HTTPProxy           string
	SOCKS5Proxy         string
	Copy                string
	CopiedAddress       string
	CopiedServer        string
	CopiedKey           string
	CopiedFingerprint   string
	CopiedLogs          string
	ClipboardError      string
	RoutingSummaryTitle string
	DNSCountLabel       string
	ProxyCountLabel     string
	UDPActive           string
	UDPOff              string
	EditRoutes          string

	// Routing & domains
	RoutingTitle          string
	RoutingSubtitle       string
	TabDNS                string
	TabProxy              string
	DNSNoteVPS            string
	DNSNoteSelfHost       string
	ProxyNote             string
	SearchPlaceholder     string
	NewServicePlaceholder string
	AddService            string
	DomainsPlaceholder    string
	DomainsHint           string
	EmptyServicesTitle    string
	EmptyServicesSubtitle string
	EmptySearchTitle      string
	EmptySearchSubtitle   string
	ResetFilter           string
	UnsavedChanges        string
	SaveOrRevertFirst     string
	RevertChanges         string
	Save                  string
	SaveReconnect         string
	Publishing            string
	Applying              string
	RemoveGroupTitle      string
	RemoveGroupPrompt     string
	RemoveGroupAction     string
	RemoveGroupTooltip    string
	OtherDomains          string
	GeneralDomains        string

	// Settings
	SettingsTitle        string
	SettingsSubtitle     string
	SectionConnection    string
	SectionApplication   string
	SectionDiagnostics   string
	AboutTitle           string
	AboutLicense         string
	FirewallHintTitle    string
	ServerSettingsTitle  string
	ServerSettingsDesc   string
	ShareConnection      string
	ShareConnectionDesc  string
	CheckConnection      string
	CheckConnectionDesc  string
	StartupTitle         string
	StartupDesc          string
	KeepInTrayTitle      string
	KeepInTrayDesc       string
	LanguageTitle        string
	LanguageDesc         string
	ComponentsTitle      string
	ComponentsReady      string
	ComponentsMissing    string
	ProfileFileTitle     string
	OpenFolder           string
	ShareConnectionBtn   string
	QuitApp              string
	QuitAppBtn           string
	QuitConfirmTitle     string
	QuitConfirmBody      string
	QuitConfirmAction    string
	HTTP3DisabledTooltip string

	// Server screen & multi-key profiles
	ServerTitle               string
	SectionProfiles           string
	AddKeyBtn                 string
	AddVPSBtn                 string
	ProfileNameLabel          string
	ProfileNamePlaceholder    string
	ProfileNameRequired       string
	ProfileNameOptionalPh     string
	ProfileActive             string
	ProfileSelect             string
	ProfileDeleteTitle        string
	ProfileDeletePrompt       string
	ProfileDeleteActivePrompt string
	ProfileDeleteAction       string
	ProfileNeverConnected     string
	ProfileConnectedAtFmt     string
	ProfileLastConnectedFmt   string
	ProfileTrafficFmt         string
	ProfileTrafficLiveFmt     string
	ProfileTrafficShortFmt    string
	RoutingSelectService      string
	SectionTransport          string
	SectionManagement         string
	DoHLabel                  string
	DoHPlaceholder            string
	DoHIPLabel                string
	DoHIPPlaceholder          string
	UDPLabel                  string
	UDPDesc                   string
	HTTP3Label                string
	HTTP3Desc                 string
	CleanServerVPS            string
	DeleteServerFromApp       string
	DangerZoneDesc            string
	CertValidUntilFmt         string
	CertExpiringFmt           string
	RotateCertBtn             string
	RotateShortBtn            string

	// Logs
	LogsTitle         string
	LogsSubtitle      string
	LogsCopyAll       string
	LogsClear         string
	LogsClearTitle    string
	LogsClearBody     string
	LogsEmptyTitle    string
	LogsEmptySubtitle string
	LogsEntriesFmt    string
	LogsErrorsFmt     string
	LogEventStarted   string
	LogEventConnected string
	LogEventStopped   string
	LogEventSaved     string

	// Service connectivity tests
	TestsTitle            string
	TestsSubtitle         string
	TestsRun              string
	TestsRetest           string
	TestsStop             string
	TestsDisconnectedHint string
	TestsRunningFmt       string
	TestsSummaryFmt       string
	TestsPending          string
	TestsChecking         string
	TestsIdle             string
	TestsErrTimeout       string
	TestsErrDNS           string
	TestsErrTLS           string
	TestsErrNetwork       string
	TestsToastDoneFmt     string
	TestsToastStopped     string
	TestsLatencyFmt       string

	// Setup & wizard
	WelcomeTagline         string
	WelcomeStart           string
	WelcomeNodePC          string
	WelcomeNodeTunnel      string
	WelcomeNodeServer      string
	ChooseTitle            string
	ChooseSubtitle         string
	ChooseKeyTitle         string
	ChooseKeyDesc          string
	ChooseHostTitle        string
	ChooseHostDesc         string
	KeyTitle               string
	KeySubtitle            string
	KeyFieldLabel          string
	KeyPaste               string
	KeyOpenFile            string
	KeySubmit              string
	KeyChecking            string
	KeyInvalid             string
	KeyTooLarge            string
	KeyReady               string
	HostStepServer         string
	HostStepVerify         string
	HostStepInstall        string
	HostTitle              string
	HostSubtitle           string
	HostShareTitle         string
	HostRemoveTitle        string
	HostRemoveSubtitle     string
	HostRevokeTitle        string
	HostRevokeSubtitle     string
	HostRotateCertTitle    string
	HostRotateCertSubtitle string
	HostIP                 string
	HostIPPlaceholder      string
	HostUser               string
	HostSSHPort            string
	HostRelayPort          string
	ManualFirewallHint     string
	HostVerifyBtn          string
	HostDiscoverBtn        string
	HostRemoveBtn          string
	HostRevokeBtn          string
	HostRotateCertBtn      string
	HostRunningBtn         string
	HostKeyTitle           string
	HostKeyHint            string
	HostAuthKeyToggle      string
	HostPasswordLabel      string
	HostPrivateKeyPh       string
	HostPrivateKeyLoaded   string
	HostShow               string
	HostHide               string
	HostPassphraseLabel    string
	HostConfirmRemove      string
	ConfirmRemoveWord      string
	ConfirmReinstallWord   string
	HostBlockedStopHint    string
	HostBlockedStopBtn     string
	HostBlockedWait        string
	ChoiceShareTitle       string
	ChoiceShareAttach      string
	ChoiceShareDesc        string
	ChoiceFreeUDP          string
	ChoiceShareInstall     string
	ChoiceManagedTitle     string
	ChoiceAttachCurrent    string
	ChoiceReinstallNote    string
	ChoiceReinstallField   string
	ChoiceReinstallBtn     string
	ChoiceLegacyTitle      string
	ChoiceLegacyDesc       string
	ChoiceInstallBeside    string
	ChoiceFreshTitle       string
	ChoiceFreshBtn         string
	ShareTitle             string
	SharePrepareHint       string
	ShareGenerateBtn       string
	ShareRevokeBtn         string
	ShareImportHint        string
	ShareCopyBtn           string
	ShareSaveFileBtn       string
	ShareSavedMsg          string
	ShareReadyMsg          string
	DeleteTitle            string
	DeleteDesc             string
	DeleteConfirmBtn       string

	// Setup validation & file I/O errors
	ErrSSHUserPort         string
	ErrSSHKeyRequired      string
	ErrSSHPasswordRequired string
	ErrSSHKeySize          string
	ErrOpenKeyFileFmt      string
	ErrReadKeyFileFmt      string
	ErrKeyFileTooLarge     string

	// Tray & context menu
	TrayOpen              string
	TrayConnect           string
	TrayDisconnect        string
	TrayQuit              string
	NotifyDisconnectTitle string
	NotifyDisconnectBody  string
	CtxCopyServer         string
	CtxServerOpts         string
	CtxToggleConn         string
	CtxCopyProxy          string
}

var stringsRU = uiStrings{
	NavHome:           "Главная",
	NavRouting:        "Маршрутизация",
	NavRoutingCompact: "Маршруты",
	NavTests:          "Тесты",
	NavLogs:           "Журнал",
	NavSettings:       "Настройки",
	Back:              "Назад",
	Cancel:            "Отмена",
	Confirm:           "Подтвердить",
	Close:             "Закрыть",
	TestClientBanner:  "Режим проверки первого запуска",
	TestClientExit:    "Выйти из проверки",

	Connect:             "Подключиться",
	Disconnect:          "Отключиться",
	DisconnectingBtn:    "Отключение…",
	DownloadingBtn:      "Загрузка…",
	PhaseIdle:           "Отключено",
	PhaseStarting:       "Подключение…",
	PhaseReady:          "Подключено",
	PhaseStopping:       "Отключение…",
	PhaseError:          "Ошибка подключения",
	PhaseIdleHint:       "Трафик идёт напрямую. Нажмите «Подключиться» для запуска туннеля.",
	PhaseReadyHint:      "Выборочная маршрутизация активна через адаптер NetBridge.",
	PhaseErrorHint:      "Проверьте параметры сервера или откройте журнал событий.",
	StatusModeSelfHost:  "Self-Hosted",
	StatusModeVPS:       "VPS · Smart DNS",
	QuickCheck:          "Проверить",
	Checking:            "Проверка…",
	Server:              "Сервер",
	CurrentServer:       "Текущий сервер",
	ConfigureServer:     "Настроить",
	LocalProxiesTitle:   "Локальные прокси-интерфейсы",
	LocalProxiesIdle:    "Доступны после подключения на 127.0.0.1.",
	HTTPProxy:           "HTTP-прокси",
	SOCKS5Proxy:         "SOCKS5-прокси",
	Copy:                "Копировать",
	CopiedAddress:       "Адрес скопирован",
	CopiedServer:        "Адрес сервера скопирован",
	CopiedKey:           "Ключ скопирован",
	CopiedFingerprint:   "Отпечаток SSH скопирован",
	CopiedLogs:          "Журнал скопирован",
	ClipboardError:      "Ошибка буфера обмена",
	RoutingSummaryTitle: "Маршрутизация",
	DNSCountLabel:       "DNS и SNI",
	ProxyCountLabel:     "Proxy",
	UDPActive:           "UDP вкл.",
	UDPOff:              "UDP выкл.",
	EditRoutes:          "Открыть",

	RoutingTitle:          "Маршрутизация",
	RoutingSubtitle:       "Домены вне списков подключаются напрямую.",
	TabDNS:                "DNS и SNI",
	TabProxy:              "Proxy",
	DNSNoteVPS:            "Список DNS и SNI публикуется на VPS через SSH.",
	DNSNoteSelfHost:       "Домены этого списка направляются через Self-Hosted.",
	ProxyNote:             "Если домен указан в обоих списках, приоритет у Proxy.",
	SearchPlaceholder:     "Поиск сервиса или домена…",
	NewServicePlaceholder: "Новый сервис…",
	AddService:            "Добавить",
	DomainsPlaceholder:    "По одному домену в строке, например example.com",
	DomainsHint:           "По одному домену в строке. Поддерживается *.example.com",
	EmptyServicesTitle:    "Список сервисов пуст",
	EmptyServicesSubtitle: "Добавьте первый сервис, чтобы настроить маршрутизацию доменов.",
	EmptySearchTitle:      "Ничего не найдено",
	EmptySearchSubtitle:   "По текущему запросу нет подходящих сервисов или доменов.",
	ResetFilter:           "Сбросить поиск",
	UnsavedChanges:        "Есть несохранённые изменения",
	SaveOrRevertFirst:     "Сначала сохраните или отмените изменения в маршрутах и настройках сервера.",
	RevertChanges:         "Сбросить",
	Save:                  "Сохранить",
	SaveReconnect:         "Сохранить и переподключить",
	Publishing:            "Публикация…",
	Applying:              "Применение…",
	RemoveGroupTitle:      "Удалить сервис?",
	RemoveGroupPrompt:     "Сервис «%s» (%s) будет удалён из текущего черновика маршрутизации.",
	RemoveGroupAction:     "Удалить сервис",
	RemoveGroupTooltip:    "Удалить сервис",
	OtherDomains:          "Другие домены",
	GeneralDomains:        "Общие домены",

	SettingsTitle:        "Настройки",
	SettingsSubtitle:     "Параметры приложения, сервер и диагностика.",
	SectionConnection:    "Подключение",
	SectionApplication:   "Приложение",
	SectionDiagnostics:   "Диагностика и файлы",
	AboutTitle:           "Версия и лицензия",
	AboutLicense:         "GPL-3.0-or-later · сторонние компоненты см. THIRD_PARTY_NOTICES.md",
	FirewallHintTitle:    "Настройка файрвола VPS",
	ServerSettingsTitle:  "Параметры сервера",
	ServerSettingsDesc:   "Настройки DNS, Hysteria 2 и управление сервером.",
	ShareConnection:      "Поделиться подключением",
	ShareConnectionBtn:   "Поделиться",
	ShareConnectionDesc:  "Создать гостевой ключ доступа для другого устройства.",
	CheckConnection:      "Проверить подключение",
	CheckConnectionDesc:  "Проверить системный DNS и доступность HTTPS через TUN.",
	StartupTitle:         "Автозагрузка Windows",
	StartupDesc:          "Запускать NetBridge и подключаться после входа в систему.",
	KeepInTrayTitle:      "Сворачивать в трей при закрытии",
	KeepInTrayDesc:       "Сохранять активное подключение в фоне при закрытии окна.",
	LanguageTitle:        "Язык интерфейса",
	LanguageDesc:         "Переключение языка подписей и системных меню.",
	ComponentsTitle:      "Сетевые компоненты",
	ComponentsReady:      "sing-box и Wintun готовы",
	ComponentsMissing:    "Будут загружены при первом подключении",
	ProfileFileTitle:     "Файл профиля",
	OpenFolder:           "Открыть папку",
	QuitApp:              "Завершить NetBridge",
	QuitAppBtn:           "Завершить",
	QuitConfirmTitle:     "Завершить NetBridge?",
	QuitConfirmBody:      "Сейчас активно сетевое подключение. Выход остановит туннель и закроет приложение.",
	QuitConfirmAction:    "Отключить и выйти",
	HTTP3DisabledTooltip: "Сначала включите UDP через Hysteria 2",

	ServerTitle:               "Сервер и ключи",
	SectionProfiles:           "Ключи и профили",
	AddKeyBtn:                 "Добавить ключ",
	AddVPSBtn:                 "Свой VPS",
	ProfileNameLabel:          "Название профиля",
	ProfileNamePlaceholder:    "Например: Германия, Работа, Домашний VPS…",
	ProfileNameRequired:       "Укажите название профиля перед добавлением ключа.",
	ProfileNameOptionalPh:     "Например: Мой сервер (необязательно)",
	ProfileActive:             "Активен",
	ProfileSelect:             "Выбрать",
	ProfileDeleteTitle:        "Удалить ключ?",
	ProfileDeletePrompt:       "Ключ «%s» и его сохранённые учётные данные будут удалены с этого ПК.",
	ProfileDeleteActivePrompt: "Ключ «%s» сейчас активен. Подключение остановится, а ключ будет удалён с этого ПК.",
	ProfileDeleteAction:       "Удалить ключ",
	ProfileNeverConnected:     "Не подключался",
	ProfileConnectedAtFmt:     "Подключён: %s",
	ProfileLastConnectedFmt:   "Подключался: %s",
	ProfileTrafficFmt:         "Трафик: %s (↓ %s · ↑ %s)",
	ProfileTrafficLiveFmt:     "↓ %s · ↑ %s",
	ProfileTrafficShortFmt:    "Трафик: %s",
	RoutingSelectService:      "Выберите сервис слева, чтобы просмотреть или изменить домены.",
	SectionTransport:          "Транспорт и DNS",
	SectionManagement:         "Управление сервером",
	DoHLabel:                  "Сервер DoH",
	DoHPlaceholder:            "HTTPS-адрес DNS-сервера",
	DoHIPLabel:                "IP сервера DoH",
	DoHIPPlaceholder:          "IP-адрес DNS-сервера",
	UDPLabel:                  "UDP через Hysteria 2",
	UDPDesc:                   "Передаёт UDP-трафик выбранных доменов через VPS.",
	HTTP3Label:                "HTTP/3 через Hysteria 2",
	HTTP3Desc:                 "Только UDP/443 распознанных доменов. Прочий QUIC и WebRTC могут идти напрямую.",
	CleanServerVPS:            "Очистить сервер от служб NetBridge",
	DeleteServerFromApp:       "Удалить сервер из приложения",
	DangerZoneDesc:            "Необратимые действия требуют отдельного подтверждения.",
	CertValidUntilFmt:         "TLS-сертификат действителен до %s",
	CertExpiringFmt:           "Срок TLS-сертификата истекает %s — рекомендуется обновить",
	RotateCertBtn:             "Обновить TLS-сертификат на VPS",
	RotateShortBtn:            "Обновить",

	LogsTitle:         "Журнал событий",
	LogsSubtitle:      "События подключений, проверок и операций.",
	LogsCopyAll:       "Копировать всё",
	LogsClear:         "Очистить",
	LogsClearTitle:    "Очистить журнал?",
	LogsClearBody:     "Все записи текущего сеанса будут удалены из окна журнала.",
	LogsEmptyTitle:    "Журнал пуст",
	LogsEmptySubtitle: "События подключений, проверок и настроек появятся здесь автоматически.",
	LogsEntriesFmt:    "Записей: %d",
	LogsErrorsFmt:     "Ошибок: %d",
	LogEventStarted:   "Приложение NetBridge запущено",
	LogEventConnected: "Соединение установлено",
	LogEventStopped:   "Соединение остановлено",
	LogEventSaved:     "Конфигурация сохранена",

	TestsTitle:            "Тесты сервисов",
	TestsSubtitle:         "Последовательная проверка доступности и задержки по HTTPS.",
	TestsRun:              "Запустить тест",
	TestsRetest:           "Повторить",
	TestsStop:             "Остановить",
	TestsDisconnectedHint: "Туннель отключён — проверка выполняется напрямую",
	TestsRunningFmt:       "Проверка %d из %d",
	TestsSummaryFmt:       "Доступно %d из %d",
	TestsPending:          "Ожидание",
	TestsChecking:         "Проверка…",
	TestsIdle:             "—",
	TestsErrTimeout:       "Таймаут",
	TestsErrDNS:           "Ошибка DNS",
	TestsErrTLS:           "Ошибка TLS",
	TestsErrNetwork:       "Нет ответа",
	TestsToastDoneFmt:     "Тесты завершены: доступно %d из %d",
	TestsToastStopped:     "Проверка сервисов остановлена",
	TestsLatencyFmt:       "%d мс",

	WelcomeTagline:         "Выборочная маршрутизация, защищённый DNS и Self-Hosted для Windows.",
	WelcomeStart:           "Начать настройку",
	WelcomeNodePC:          "Windows",
	WelcomeNodeTunnel:      "TUN",
	WelcomeNodeServer:      "VPS",
	ChooseTitle:            "Новое подключение",
	ChooseSubtitle:         "Выберите способ настройки NetBridge.",
	ChooseKeyTitle:         "Ввести ключ",
	ChooseKeyDesc:          "Подключиться к готовому серверу по ключу или файлу .netbridge.",
	ChooseHostTitle:        "Свой сервер",
	ChooseHostDesc:         "Развернуть Self-Hosted на Linux VPS с доступом по SSH.",
	KeyTitle:               "Подключение по ключу",
	KeySubtitle:            "Вставьте ключ NetBridge, полученный от владельца сервера.",
	KeyFieldLabel:          "Ключ NetBridge",
	KeyPaste:               "Вставить ключ",
	KeyOpenFile:            "Открыть файл",
	KeySubmit:              "Добавить подключение",
	KeyChecking:            "Проверка ключа…",
	KeyInvalid:             "Вставьте действительный ключ NetBridge.",
	KeyTooLarge:            "Ключ NetBridge слишком большой.",
	KeyReady:               "Ключ готов к проверке.",
	HostStepServer:         "Сервер",
	HostStepVerify:         "SSH-доступ",
	HostStepInstall:        "Установка",
	HostTitle:              "Настроить свой сервер",
	HostSubtitle:           "Установка на Linux x86-64 с systemd. Понадобится доступ по SSH.",
	HostShareTitle:         "Доступ по SSH для выдачи ключа",
	HostRemoveTitle:        "Удалить сервер NetBridge",
	HostRemoveSubtitle:     "Службы остановятся. Настройки и ключи будут удалены с VPS.",
	HostRevokeTitle:        "Отозвать гостевой ключ",
	HostRevokeSubtitle:     "Прежний гостевой ключ перестанет работать. Ключ владельца сохранится. Перезапуск прервёт соединения.",
	HostRotateCertTitle:    "Обновить TLS-сертификат VPS",
	HostRotateCertSubtitle: "Сертификат перевыпустится на VPS и обновится локально. Гостям потребуется новый ключ доступа.",
	HostIP:                 "Публичный IPv4 сервера",
	HostIPPlaceholder:      "203.0.113.10",
	HostUser:               "Пользователь SSH",
	HostSSHPort:            "Порт SSH",
	HostRelayPort:          "Порт NetBridge (UDP)",
	ManualFirewallHint:     "Убедитесь, что входящий UDP/%d разрешён в файрволе VPS.",
	HostVerifyBtn:          "Проверить сервер",
	HostDiscoverBtn:        "Найти установку NetBridge",
	HostRemoveBtn:          "Удалить установку",
	HostRevokeBtn:          "Отозвать и перевыпустить ключ",
	HostRotateCertBtn:      "Обновить TLS-сертификат",
	HostRunningBtn:         "Выполнение операции…",
	HostKeyTitle:           "Ключ хоста SSH",
	HostKeyHint:            "Сверьте отпечаток SHA-256 со значением в консоли VPS.",
	HostAuthKeyToggle:      "Войти по закрытому SSH-ключу",
	HostPasswordLabel:      "Пароль SSH",
	HostPrivateKeyPh:       "Вставьте закрытый ключ OpenSSH целиком",
	HostPrivateKeyLoaded:   "Закрытый SSH-ключ загружен.",
	HostShow:               "Показать",
	HostHide:               "Скрыть",
	HostPassphraseLabel:    "Парольная фраза (если есть)",
	HostConfirmRemove:      "Введите УДАЛИТЬ для подтверждения",
	ConfirmRemoveWord:      "УДАЛИТЬ",
	ConfirmReinstallWord:   "ПЕРЕУСТАНОВИТЬ",
	HostBlockedStopHint:    "Отключите текущий сеанс, чтобы применить новое подключение.",
	HostBlockedStopBtn:     "Отключить текущий сеанс",
	HostBlockedWait:        "Ожидание завершения текущей операции…",
	ChoiceShareTitle:       "Настроить общий доступ",
	ChoiceShareAttach:      "Использовать существующий Self-Hosted",
	ChoiceShareDesc:        "NetBridge запустит гостевой доступ на отдельном UDP-порту VPS. Текущий сеанс продолжит работать.",
	ChoiceFreeUDP:          "Свободный UDP-порт",
	ChoiceShareInstall:     "Установить и сгенерировать ключ",
	ChoiceManagedTitle:     "NetBridge уже установлен",
	ChoiceAttachCurrent:    "Подключиться к текущей конфигурации",
	ChoiceReinstallNote:    "Переустановка обновит службы и настройки. Подключения прервутся на время работ, существующие ключи сохранятся.",
	ChoiceReinstallField:   "Введите ПЕРЕУСТАНОВИТЬ",
	ChoiceReinstallBtn:     "Переустановить и подключиться",
	ChoiceLegacyTitle:      "Найдена прежняя установка",
	ChoiceLegacyDesc:       "Можно использовать сохранённые настройки этого ПК или установить Self-Hosted рядом на свободном UDP-порту.",
	ChoiceInstallBeside:    "Установить Self-Hosted рядом",
	ChoiceFreshTitle:       "Установить NetBridge",
	ChoiceFreshBtn:         "Установить и подключиться",
	ShareTitle:             "Поделиться подключением",
	SharePrepareHint:       "Для первого ключа понадобится настроить гостевой доступ на текущем VPS через SSH.",
	ShareGenerateBtn:       "Сгенерировать ключ",
	ShareRevokeBtn:         "Отозвать гостевой ключ",
	ShareImportHint:        "Ключ или файл .netbridge можно импортировать в NetBridge на другом устройстве.",
	ShareCopyBtn:           "Скопировать ключ",
	ShareSaveFileBtn:       "Сохранить в файл",
	ShareSavedMsg:          "Файл подключения сохранён.",
	ShareReadyMsg:          "Ключ готов к отправке.",
	DeleteTitle:            "Удалить сервер из приложения?",
	DeleteDesc:             "Текущий сеанс завершится и локальные ключи будут удалены. Чтобы вернуться к этому серверу, потребуется повторная настройка.",
	DeleteConfirmBtn:       "Удалить сервер",

	ErrSSHUserPort:         "Укажите пользователя SSH и порт UDP от 1 до 65535.",
	ErrSSHKeyRequired:      "Вставьте закрытый ключ OpenSSH или откройте его файл.",
	ErrSSHPasswordRequired: "Введите пароль SSH.",
	ErrSSHKeySize:          "Вставьте закрытый ключ OpenSSH размером до 64 КБ.",
	ErrOpenKeyFileFmt:      "Не удалось открыть файл ключа: %v",
	ErrReadKeyFileFmt:      "Не удалось прочитать файл ключа: %v",
	ErrKeyFileTooLarge:     "Файл с ключом слишком большой.",

	TrayOpen:              "Открыть NetBridge",
	TrayConnect:           "Подключиться",
	TrayDisconnect:        "Отключиться",
	TrayQuit:              "Выйти",
	NotifyDisconnectTitle: "NetBridge аварийно отключился",
	NotifyDisconnectBody:  "Туннель был неожиданно прерван. Нажмите, чтобы открыть NetBridge.",
	CtxCopyServer:         "Копировать адрес сервера",
	CtxServerOpts:         "Настройки сервера",
	CtxToggleConn:         "Переключить подключение",
	CtxCopyProxy:          "Копировать адрес прокси",
}

var stringsEN = uiStrings{
	NavHome:           "Overview",
	NavRouting:        "Routing",
	NavRoutingCompact: "Routing",
	NavTests:          "Tests",
	NavLogs:           "Activity",
	NavSettings:       "Settings",
	Back:              "Back",
	Cancel:            "Cancel",
	Confirm:           "Confirm",
	Close:             "Close",
	TestClientBanner:  "First-run verification profile",
	TestClientExit:    "Exit verification",

	Connect:             "Connect",
	Disconnect:          "Disconnect",
	DisconnectingBtn:    "Disconnecting…",
	DownloadingBtn:      "Downloading…",
	PhaseIdle:           "Disconnected",
	PhaseStarting:       "Connecting…",
	PhaseReady:          "Connected",
	PhaseStopping:       "Disconnecting…",
	PhaseError:          "Connection error",
	PhaseIdleHint:       "Traffic routes directly. Press Connect to start the tunnel.",
	PhaseReadyHint:      "Selective routing is active via the NetBridge adapter.",
	PhaseErrorHint:      "Check server settings or inspect the activity log.",
	StatusModeSelfHost:  "Self-Hosted",
	StatusModeVPS:       "VPS · Smart DNS",
	QuickCheck:          "Run check",
	Checking:            "Checking…",
	Server:              "Server",
	CurrentServer:       "Current server",
	ConfigureServer:     "Configure",
	LocalProxiesTitle:   "Local proxy endpoints",
	LocalProxiesIdle:    "Available on 127.0.0.1 once connected.",
	HTTPProxy:           "HTTP proxy",
	SOCKS5Proxy:         "SOCKS5 proxy",
	Copy:                "Copy",
	CopiedAddress:       "Address copied",
	CopiedServer:        "Server address copied",
	CopiedKey:           "Access key copied",
	CopiedFingerprint:   "SSH fingerprint copied",
	CopiedLogs:          "Event log copied",
	ClipboardError:      "Clipboard error",
	RoutingSummaryTitle: "Routing rules",
	DNSCountLabel:       "DNS & SNI",
	ProxyCountLabel:     "Proxy",
	UDPActive:           "UDP on",
	UDPOff:              "UDP off",
	EditRoutes:          "Manage",

	RoutingTitle:          "Routing",
	RoutingSubtitle:       "Domains outside these lists connect directly.",
	TabDNS:                "DNS & SNI",
	TabProxy:              "Proxy",
	DNSNoteVPS:            "DNS & SNI list is published to your VPS over SSH.",
	DNSNoteSelfHost:       "These domains are routed through Self-Hosted.",
	ProxyNote:             "If a domain appears in both lists, Proxy takes precedence.",
	SearchPlaceholder:     "Filter services or domains…",
	NewServicePlaceholder: "New service…",
	AddService:            "Add",
	DomainsPlaceholder:    "One domain per line, e.g. example.com",
	DomainsHint:           "One domain per line. Wildcards like *.example.com are supported.",
	EmptyServicesTitle:    "No services yet",
	EmptyServicesSubtitle: "Add your first service group to start routing domains.",
	EmptySearchTitle:      "No matching routes",
	EmptySearchSubtitle:   "No services or domains match the current filter.",
	ResetFilter:           "Clear filter",
	UnsavedChanges:        "Unsaved changes",
	SaveOrRevertFirst:     "Save or revert your routing and server changes first.",
	RevertChanges:         "Revert",
	Save:                  "Save",
	SaveReconnect:         "Save & reconnect",
	Publishing:            "Publishing…",
	Applying:              "Applying…",
	RemoveGroupTitle:      "Remove service?",
	RemoveGroupPrompt:     "Service \"%s\" (%s) will be removed from your draft routing rules.",
	RemoveGroupAction:     "Remove service",
	RemoveGroupTooltip:    "Remove service",
	OtherDomains:          "Other domains",
	GeneralDomains:        "General domains",

	SettingsTitle:        "Settings",
	SettingsSubtitle:     "Application behavior, server controls, and diagnostics.",
	SectionConnection:    "Connection",
	SectionApplication:   "Application",
	SectionDiagnostics:   "Diagnostics & files",
	AboutTitle:           "Version & license",
	AboutLicense:         "GPL-3.0-or-later · see THIRD_PARTY_NOTICES.md for third-party notices",
	FirewallHintTitle:    "VPS firewall note",
	ServerSettingsTitle:  "Server configuration",
	ServerSettingsDesc:   "DoH, Hysteria 2 transport, and server management.",
	ShareConnection:      "Share connection",
	ShareConnectionBtn:   "Share",
	ShareConnectionDesc:  "Generate a guest access key for another device.",
	CheckConnection:      "Test connection",
	CheckConnectionDesc:  "Verify system DNS resolution and HTTPS over TUN.",
	StartupTitle:         "Launch at Windows sign-in",
	StartupDesc:          "Start NetBridge and connect automatically after sign-in.",
	KeepInTrayTitle:      "Minimize to tray on close",
	KeepInTrayDesc:       "Keep the tunnel running in the background when closing.",
	LanguageTitle:        "Interface language",
	LanguageDesc:         "Switch labels and built-in menu localization.",
	ComponentsTitle:      "Network components",
	ComponentsReady:      "sing-box and Wintun ready",
	ComponentsMissing:    "Will download automatically on first connect",
	ProfileFileTitle:     "Profile file",
	OpenFolder:           "Show file",
	QuitApp:              "Quit NetBridge",
	QuitAppBtn:           "Quit",
	QuitConfirmTitle:     "Quit NetBridge?",
	QuitConfirmBody:      "A tunnel session is currently active. Quitting will disconnect and close the app.",
	QuitConfirmAction:    "Disconnect & quit",
	HTTP3DisabledTooltip: "Enable UDP over Hysteria 2 first",

	ServerTitle:               "Server & keys",
	SectionProfiles:           "Keys & profiles",
	AddKeyBtn:                 "Add key",
	AddVPSBtn:                 "Own VPS",
	ProfileNameLabel:          "Profile name",
	ProfileNamePlaceholder:    "e.g. Germany, Work, Home VPS…",
	ProfileNameRequired:       "Enter a profile name before adding the key.",
	ProfileNameOptionalPh:     "e.g. My server (optional)",
	ProfileActive:             "Active",
	ProfileSelect:             "Select",
	ProfileDeleteTitle:        "Delete key?",
	ProfileDeletePrompt:       "Key \"%s\" and its saved credentials will be removed from this PC.",
	ProfileDeleteActivePrompt: "Key \"%s\" is currently active. The tunnel will stop and the key will be removed from this PC.",
	ProfileDeleteAction:       "Delete key",
	ProfileNeverConnected:     "Never connected",
	ProfileConnectedAtFmt:     "Connected: %s",
	ProfileLastConnectedFmt:   "Last connected: %s",
	ProfileTrafficFmt:         "Traffic: %s (↓ %s · ↑ %s)",
	ProfileTrafficLiveFmt:     "↓ %s · ↑ %s",
	ProfileTrafficShortFmt:    "Traffic: %s",
	RoutingSelectService:      "Select a service on the left to inspect or edit its domains.",
	SectionTransport:          "Transport & DNS",
	SectionManagement:         "Server management",
	DoHLabel:                  "DoH server",
	DoHPlaceholder:            "HTTPS DNS server URL",
	DoHIPLabel:                "DoH server IP",
	DoHIPPlaceholder:          "DNS server IP address",
	UDPLabel:                  "UDP over Hysteria 2",
	UDPDesc:                   "Forward UDP traffic for listed domains through your VPS.",
	HTTP3Label:                "HTTP/3 over Hysteria 2",
	HTTP3Desc:                 "Recognized domains on UDP/443 only. Other QUIC and WebRTC may go direct.",
	CleanServerVPS:            "Remove NetBridge services from VPS",
	DeleteServerFromApp:       "Remove server from app",
	DangerZoneDesc:            "Destructive actions require explicit confirmation.",
	CertValidUntilFmt:         "TLS certificate valid until %s",
	CertExpiringFmt:           "TLS certificate expires on %s — rotation recommended",
	RotateCertBtn:             "Rotate TLS certificate on VPS",
	RotateShortBtn:            "Rotate",

	LogsTitle:         "Activity log",
	LogsSubtitle:      "Connections, checks, and setup operations.",
	LogsCopyAll:       "Copy all",
	LogsClear:         "Clear",
	LogsClearTitle:    "Clear event log?",
	LogsClearBody:     "All recorded entries for the current session will be cleared.",
	LogsEmptyTitle:    "No events yet",
	LogsEmptySubtitle: "Connection changes, checks, and setup events will appear here.",
	LogsEntriesFmt:    "Entries: %d",
	LogsErrorsFmt:     "Errors: %d",
	LogEventStarted:   "NetBridge desktop started",
	LogEventConnected: "Tunnel connected",
	LogEventStopped:   "Tunnel stopped",
	LogEventSaved:     "Configuration saved",

	TestsTitle:            "Service tests",
	TestsSubtitle:         "Sequential HTTPS reachability and latency check.",
	TestsRun:              "Run tests",
	TestsRetest:           "Run again",
	TestsStop:             "Stop",
	TestsDisconnectedHint: "Tunnel is disconnected — testing directly",
	TestsRunningFmt:       "Testing %d of %d",
	TestsSummaryFmt:       "%d of %d reachable",
	TestsPending:          "Queued",
	TestsChecking:         "Testing…",
	TestsIdle:             "—",
	TestsErrTimeout:       "Timeout",
	TestsErrDNS:           "DNS error",
	TestsErrTLS:           "TLS error",
	TestsErrNetwork:       "Unreachable",
	TestsToastDoneFmt:     "Tests complete: %d of %d reachable",
	TestsToastStopped:     "Service tests stopped",
	TestsLatencyFmt:       "%d ms",

	WelcomeTagline:         "Selective routing, encrypted DNS, and Self-Hosted relay for Windows.",
	WelcomeStart:           "Get started",
	WelcomeNodePC:          "Windows",
	WelcomeNodeTunnel:      "TUN",
	WelcomeNodeServer:      "VPS",
	ChooseTitle:            "New connection",
	ChooseSubtitle:         "Choose how you want to configure NetBridge.",
	ChooseKeyTitle:         "Enter access key",
	ChooseKeyDesc:          "Connect to an existing server using a key or .netbridge file.",
	ChooseHostTitle:        "Configure your VPS",
	ChooseHostDesc:         "Deploy Self-Hosted on a Linux VPS via SSH.",
	KeyTitle:               "Connect with access key",
	KeySubtitle:            "Paste the NetBridge key provided by your server owner.",
	KeyFieldLabel:          "NetBridge access key",
	KeyPaste:               "Paste key",
	KeyOpenFile:            "Open file",
	KeySubmit:              "Add connection",
	KeyChecking:            "Verifying key…",
	KeyInvalid:             "Paste a valid NetBridge access key.",
	KeyTooLarge:            "NetBridge access key is too large.",
	KeyReady:               "Key is ready to verify.",
	HostStepServer:         "Server",
	HostStepVerify:         "SSH auth",
	HostStepInstall:        "Deploy",
	HostTitle:              "Configure your server",
	HostSubtitle:           "Installs on Linux x86-64 with systemd. SSH access is required.",
	HostShareTitle:         "SSH access for guest key setup",
	HostRemoveTitle:        "Remove NetBridge from VPS",
	HostRemoveSubtitle:     "Services will stop and all settings and keys will be removed from VPS.",
	HostRevokeTitle:        "Revoke guest access key",
	HostRevokeSubtitle:     "The previous guest key will stop working immediately. Your owner key is preserved. The restart interrupts connections.",
	HostRotateCertTitle:    "Rotate VPS TLS certificate",
	HostRotateCertSubtitle: "Generates a new certificate on your VPS and updates local config. Guests will need the new key.",
	HostIP:                 "Server public IPv4",
	HostIPPlaceholder:      "203.0.113.10",
	HostUser:               "SSH user",
	HostSSHPort:            "SSH port",
	HostRelayPort:          "NetBridge port (UDP)",
	ManualFirewallHint:     "Make sure the VPS firewall allows inbound UDP/%d.",
	HostVerifyBtn:          "Verify server",
	HostDiscoverBtn:        "Check NetBridge installation",
	HostRemoveBtn:          "Remove installation",
	HostRevokeBtn:          "Revoke & issue new key",
	HostRotateCertBtn:      "Rotate TLS certificate",
	HostRunningBtn:         "Running operation…",
	HostKeyTitle:           "SSH host key",
	HostKeyHint:            "Verify the SHA-256 fingerprint against your VPS console.",
	HostAuthKeyToggle:      "Sign in with private SSH key",
	HostPasswordLabel:      "SSH password",
	HostPrivateKeyPh:       "Paste your full OpenSSH private key",
	HostPrivateKeyLoaded:   "Private SSH key loaded.",
	HostShow:               "Show",
	HostHide:               "Hide",
	HostPassphraseLabel:    "Passphrase (if any)",
	HostConfirmRemove:      "Type DELETE to confirm",
	ConfirmRemoveWord:      "DELETE",
	ConfirmReinstallWord:   "REINSTALL",
	HostBlockedStopHint:    "Disconnect the current session to configure a new connection.",
	HostBlockedStopBtn:     "Disconnect current session",
	HostBlockedWait:        "Waiting for the current operation to finish…",
	ChoiceShareTitle:       "Set up guest sharing",
	ChoiceShareAttach:      "Use existing Self-Hosted",
	ChoiceShareDesc:        "NetBridge will start guest access on a separate UDP port. Your current session keeps working.",
	ChoiceFreeUDP:          "Free UDP port",
	ChoiceShareInstall:     "Install & generate key",
	ChoiceManagedTitle:     "NetBridge is already installed",
	ChoiceAttachCurrent:    "Connect to existing setup",
	ChoiceReinstallNote:    "Reinstalling updates services and config. Active sessions pause briefly; existing keys are preserved.",
	ChoiceReinstallField:   "Type REINSTALL",
	ChoiceReinstallBtn:     "Reinstall & connect",
	ChoiceLegacyTitle:      "Legacy installation found",
	ChoiceLegacyDesc:       "Reuse the saved configuration on this PC or install Self-Hosted alongside on a free UDP port.",
	ChoiceInstallBeside:    "Install Self-Hosted alongside",
	ChoiceFreshTitle:       "Install NetBridge",
	ChoiceFreshBtn:         "Install & connect",
	ShareTitle:             "Share connection",
	SharePrepareHint:       "First-time sharing requires setting up guest access on your VPS over SSH.",
	ShareGenerateBtn:       "Generate key",
	ShareRevokeBtn:         "Revoke guest key",
	ShareImportHint:        "Import this key or .netbridge file into NetBridge on another device.",
	ShareCopyBtn:           "Copy key",
	ShareSaveFileBtn:       "Save to file",
	ShareSavedMsg:          "Connection file saved.",
	ShareReadyMsg:          "Access key is ready to share.",
	DeleteTitle:            "Remove server from app?",
	DeleteDesc:             "Your active session will stop and local keys will be erased. Reconnecting requires configuring this server again.",
	DeleteConfirmBtn:       "Remove server",

	ErrSSHUserPort:         "Enter an SSH user and a UDP port between 1 and 65535.",
	ErrSSHKeyRequired:      "Paste an OpenSSH private key or open its file.",
	ErrSSHPasswordRequired: "Enter the SSH password.",
	ErrSSHKeySize:          "Paste an OpenSSH private key up to 64 KB.",
	ErrOpenKeyFileFmt:      "Failed to open key file: %v",
	ErrReadKeyFileFmt:      "Failed to read key file: %v",
	ErrKeyFileTooLarge:     "The selected key file is too large.",

	TrayOpen:              "Open NetBridge",
	TrayConnect:           "Connect",
	TrayDisconnect:        "Disconnect",
	TrayQuit:              "Quit",
	NotifyDisconnectTitle: "NetBridge disconnected unexpectedly",
	NotifyDisconnectBody:  "The tunnel stopped unexpectedly. Click to open NetBridge.",
	CtxCopyServer:         "Copy server address",
	CtxServerOpts:         "Server settings",
	CtxToggleConn:         "Toggle connection",
	CtxCopyProxy:          "Copy proxy address",
}

func normalizeLanguage(lang string) string {
	if lang == langEN {
		return langEN
	}
	return langRU
}

func (d *desktop) lang() string {
	return normalizeLanguage(d.preferences.Language)
}

func (d *desktop) tr() *uiStrings {
	if d.lang() == langEN {
		return &stringsEN
	}
	return &stringsRU
}

func anyuiStringsFor(lang string) anyui.Strings {
	if normalizeLanguage(lang) == langEN {
		return anyui.EnglishStrings()
	}
	strs := anyui.RussianStrings()
	strs.LogTail = "Вниз"
	return strs
}

func formatDomainCount(lang string, n int) string {
	if normalizeLanguage(lang) == langEN {
		if n == 1 {
			return "1 domain"
		}
		return fmt.Sprintf("%d domains", n)
	}
	abs := n
	if abs < 0 {
		abs = -abs
	}
	mod100 := abs % 100
	mod10 := abs % 10
	switch {
	case mod100 >= 11 && mod100 <= 14:
		return fmt.Sprintf("%d доменов", n)
	case mod10 == 1:
		return fmt.Sprintf("%d домен", n)
	case mod10 >= 2 && mod10 <= 4:
		return fmt.Sprintf("%d домена", n)
	default:
		return fmt.Sprintf("%d доменов", n)
	}
}

var backendExactTranslationsEN = map[string]string{
	"Управление гостевым доступом…":                               "Managing guest access…",
	"сервер вернул неверный список гостей":                        "Invalid guest list from the server.",
	"Просроченных ключей нет.":                                    "No expired keys.",
	"Просроченные ключи отозваны.":                                "Expired keys revoked.",
	"VPS не подтвердил очистку":                                   "The VPS did not confirm guest cleanup.",
	"Второй VPS недоступен. Используется только основной сервер.": "Second VPS unavailable. Only the primary server is in use.",
	"Адаптер NetBridge недоступен":                                "NetBridge adapter unavailable",
	"не удалось зарегистрировать восстановление прокси Windows":   "Failed to schedule Windows proxy recovery",
	relayUnavailable:      "Access through the VPS is unconfirmed. Check your connection.",
	networkChangedWarning: "IPv6 availability changed. Reconnect to refresh DNS policy.",
	"Доступ через VPS подтверждён":                                                                 "VPS access confirmed",
	"Не удалось сохранить статистику. Повторим позже.":                                             "Could not save traffic statistics. Will retry.",
	"Персональный доступ отозван.":                                                                 "Individual access revoked.",
	"Персональный ключ создан. Сохраните его сейчас.":                                              "Individual key created. Save it now.",
	"для импорта нужен гостевой ключ":                                                              "Import requires a guest key.",
	"ключ содержит публичный суффикс. Выберите «Только подключение»":                               "Guest routes include a public suffix. Import the connection only.",
	"некорректное имя гостя":                                                                       "Invalid guest ID.",
	"неподдерживаемая версия профиля NetBridge":                                                    "Unsupported NetBridge profile version.",
	"Соединение прервано. Восстанавливаем подключение…":                                            "Connection interrupted. Reconnecting…",
	"Подтвердите запуск сетевого адаптера в Windows":                                               "Confirm starting the Windows network adapter (UAC).",
	"Ищем установленный NetBridge на VPS…":                                                         "Inspecting existing NetBridge installation on VPS…",
	"профиль должен быть объектом JSON в UTF-8":                                                    "Use a UTF-8 JSON object as the profile.",
	"профиль превышает допустимый размер":                                                          "Profile exceeds the size limit.",
	"список доменов слишком длинный":                                                               "Domain list exceeds 32 KiB.",
	"некорректный ключ NetBridge":                                                                  "Invalid NetBridge access key.",
	"слишком большой ключ NetBridge":                                                               "NetBridge access key is too large.",
	"неверный идентификатор ключа NetBridge":                                                       "Invalid NetBridge key ID.",
	"переимпортируйте защищённый ключ NetBridge":                                                   "Import the protected NetBridge key again.",
	"укажите публичный IPv4 сервера":                                                               "Enter a public IPv4 address for the server.",
	"укажите порт SSH от 1 до 65535":                                                               "Enter an SSH port between 1 and 65535.",
	"укажите пользователя SSH и порт UDP от 1 до 65535":                                            "Enter an SSH username and a UDP port between 1 and 65535.",
	"подтвердите отпечаток ключа хоста SSH":                                                        "Confirm the SSH host key fingerprint.",
	"отпечаток ключа хоста SSH отличается от подтверждённого":                                      "The SSH host key fingerprint has changed.",
	"не удалось открыть закрытый SSH-ключ OpenSSH. Проверьте формат и парольную фразу":             "Cannot open the OpenSSH private key. Check its format and passphrase.",
	"сервер SSH запросил нестандартную интерактивную проверку":                                     "The SSH server requested an unsupported interactive challenge.",
	"укажите пароль SSH или закрытый ключ OpenSSH":                                                 "Enter an SSH password or OpenSSH private key.",
	"ключ не привязан к IPv4 сервера":                                                              "The key does not match the server IPv4 address.",
	"некорректные данные доступа в ключе":                                                          "Invalid credentials in the access key.",
	"укажите HTTPS-адрес своего DNS-over-HTTPS сервера":                                            "Enter the HTTPS URL of your DNS-over-HTTPS server.",
	"укажите фиксированный публичный IP вашего DoH-сервера":                                        "Enter a fixed public IP address for the DoH server.",
	"срок действия сертификата Hysteria 2 истёк":                                                   "The Hysteria 2 certificate is outside its validity period.",
	"сертификат Hysteria 2 не соответствует имени сервера":                                         "The Hysteria 2 certificate does not match the server name.",
	"неверный адрес сервера Hysteria 2":                                                            "Invalid Hysteria 2 server address.",
	"защищённый профиль Hysteria 2 отсутствует":                                                    "The protected Hysteria 2 profile is missing.",
	"в профиле Hysteria 2 отсутствует сертификат":                                                  "The Hysteria 2 profile is missing a certificate.",
	"в профиле Hysteria 2 допускается только один сертификат":                                      "Only one certificate is allowed in the Hysteria 2 profile.",
	"импортируйте ключ NetBridge заново":                                                           "Import the NetBridge access key again.",
	"укажите порты HTTP и SOCKS5 от 1 до 65535":                                                    "Enter HTTP and SOCKS5 ports between 1 and 65535.",
	"HTTP и SOCKS5 используют один порт":                                                           "HTTP and SOCKS5 cannot use the same port.",
	"для глобального режима нужен защищённый HTTPS-профиль NaïveProxy":                             "Global mode requires a protected NaïveProxy HTTPS profile.",
	"в HTTPS-профиле отсутствуют данные доступа":                                                   "Missing credentials in the HTTPS profile.",
	"укажите публичный IP для HTTPS-прокси":                                                        "Enter a public IP address for the HTTPS proxy.",
	"недопустимый порт HTTPS":                                                                      "Invalid HTTPS port.",
	"Получаем отпечаток ключа хоста SSH…":                                                          "Retrieving the SSH host key fingerprint…",
	"Проверяем сохранённый профиль VPS…":                                                           "Checking the saved VPS profile…",
	"Сохранённый профиль VPS подключён.":                                                           "Saved VPS profile connected.",
	"Загружаем настройки установленного сервера…":                                                  "Loading server settings…",
	"Переустанавливаем службы NetBridge и проверяем доступ…":                                       "Reinstalling NetBridge services and checking access…",
	"Развёртываем сервер и проверяем доступ…":                                                      "Deploying the server and checking access…",
	"Общий доступ настроен.":                                                                       "Sharing is ready.",
	"Подключение настроено.":                                                                       "Connection configured.",
	"Удаляем службы NetBridge с VPS…":                                                              "Removing NetBridge services from the VPS…",
	"Службы NetBridge удалены с VPS.":                                                              "NetBridge services removed from the VPS.",
	"Отзываем прежний гостевой ключ на VPS…":                                                       "Revoking the previous guest key on the VPS…",
	"Удаляем ключ…":                                                                                "Deleting key…",
	"Отключаем и сбрасываем локальное подключение…":                                                "Disconnecting and resetting the local connection…",
	"Публикуем домены через SSH…":                                                                  "Publishing domains over SSH…",
	"Применяем профиль…":                                                                           "Applying profile…",
	"Профиль сохранён. Переподключаем NetBridge…":                                                  "Profile saved. Reconnecting NetBridge…",
	"Профиль сохранён, домены опубликованы. Переподключаем NetBridge…":                             "Profile saved and domains published. Reconnecting NetBridge…",
	"Загружаем компоненты и проверяем SHA-256…":                                                    "Downloading components and verifying SHA-256…",
	"Компоненты готовы к запуску":                                                                  "Components are ready.",
	"Запускаем локальные службы…":                                                                  "Starting local services…",
	"Останавливаем службы…":                                                                        "Stopping services…",
	"Подключение остановлено":                                                                      "Disconnected",
	"NetBridge отключён. В Windows активен другой системный прокси.":                               "NetBridge disconnected. Another system proxy is active in Windows.",
	"Глобальный режим Windows включён":                                                             "Windows TUN mode active",
	"Локальный порт Antigravity (53129) занят другой программой — прокси совместимости отключён.":  "Local Antigravity port (53129) is in use — compatibility proxy disabled.",
	"Системный DNS и HTTPS через TUN работают":                                                     "System DNS and HTTPS over TUN are working",
	"Системный DNS и прямой HTTPS доступны. Среди проверочных адресов нет домена для проверки TUN": "System DNS and direct HTTPS work. None of the probe domains are routed through TUN.",
	"HTTPS через TUN доступен. Все проверочные адреса направлены через TUN, прямое соединение не проверено": "HTTPS over TUN works. All probe domains are routed through TUN; direct traffic was not tested.",
	"Ошибка: адаптер NetBridge недоступен":                                    "Error: NetBridge adapter is unavailable.",
	"Ошибка DNS обычных сайтов: не получены прямые адреса":                    "Direct-site DNS error: did not receive direct IP addresses.",
	"Ошибка: Windows использует другой DNS или старый DNS-кэш":                "Error: Windows is using another DNS server or stale DNS cache.",
	"Проверяем подключение…":                                                  "Checking connection…",
	"Профиль сохранён.":                                                       "Profile saved.",
	"Профиль сохранён, домены опубликованы.":                                  "Profile saved and domains published.",
	"Ключ добавлен.":                                                          "Access key added.",
	"Ключ удалён.":                                                            "Access key deleted.",
	"Обновляем TLS-сертификат на VPS…":                                        "Rotating TLS certificate on VPS…",
	"Проверяем ключ и доступ к серверу…":                                      "Verifying access key and server reachability…",
	"Ключ подключён.":                                                         "Access key imported.",
	"Сервер удалён из приложения.":                                            "Server removed from app.",
	"Прежний гостевой ключ отозван, создан новый.":                            "Previous guest key revoked; a new key has been issued.",
	"TLS-сертификат обновлён. Раздайте гостям новый ключ доступа.":            "TLS certificate rotated. Share the updated access key with guests.",
	"дождитесь завершения текущей операции":                                   "Wait for the current operation to finish.",
	"сначала настройте подключение NetBridge":                                 "Configure a NetBridge connection first.",
	"отключите NetBridge и дождитесь завершения текущей операции":             "Disconnect NetBridge and wait for the current operation to finish.",
	"сначала отключите NetBridge и дождитесь завершения операции":             "Disconnect NetBridge and wait for the operation to finish.",
	"подключение должно быть запущено":                                        "NetBridge must be connected first.",
	"в буфере обмена нет ключа NetBridge":                                     "No NetBridge access key found in clipboard.",
	"буфер обмена занят. Вставьте ключ через Ctrl+V":                          "Clipboard is busy. Paste the key using Ctrl+V.",
	"буфер обмена занят":                                                      "Clipboard is busy.",
	"в буфере обмена нет текста":                                              "Clipboard does not contain text.",
	"текст в буфере обмена слишком большой":                                   "Clipboard text is too large.",
	"не удалось открыть текст из буфера обмена":                               "Could not read text from clipboard.",
	"не удалось очистить буфер обмена":                                        "Could not clear clipboard.",
	"не удалось выделить память для буфера обмена":                            "Could not allocate memory for clipboard.",
	"не удалось записать текст в буфер обмена":                                "Could not write text to clipboard.",
	"не удалось поместить текст в буфер обмена":                               "Could not set clipboard text.",
	"введите УДАЛИТЬ или DELETE для подтверждения":                            "Type DELETE to confirm.",
	"введите ПЕРЕУСТАНОВИТЬ или REINSTALL для подтверждения":                  "Type REINSTALL to confirm.",
	"управление сервером доступно владельцу Self-Hosted":                      "Server management is available to the Self-Hosted owner only.",
	"отзыв гостевого ключа доступен владельцу Self-Hosted":                    "Guest key revocation is available to the Self-Hosted owner only.",
	"обновление сертификата доступно владельцу Self-Hosted":                   "Certificate rotation is available to the Self-Hosted owner only.",
	"адрес операции отличается от сохранённого сервера":                       "Target server address differs from the saved server.",
	"выберите установку для общего доступа":                                   "Select an installation for sharing.",
	"неизвестное действие Self-Hosted":                                        "Unknown Self-Hosted action.",
	"повторите проверку установки NetBridge":                                  "Repeat the NetBridge installation check.",
	"для общего доступа укажите адрес текущего сервера NetBridge":             "Enter the address of the current NetBridge server to enable sharing.",
	"гостевой доступ относится к другому серверу":                             "Guest access belongs to another server.",
	"сначала настройте общий доступ на своём сервере NetBridge":               "Configure sharing on your NetBridge server first.",
	"VPS не подтвердил состояние установки NetBridge":                         "VPS did not confirm the NetBridge installation state.",
	"VPS вернул неполные данные установленного NetBridge":                     "VPS returned incomplete NetBridge installation data.",
	"VPS не подтвердил удаление установки":                                    "VPS did not confirm removing the installation.",
	"VPS не вернул профили NetBridge":                                         "VPS did not return NetBridge profiles.",
	"VPS вернул профили для другого подключения":                              "VPS returned profiles for another connection.",
	"не удалось найти активный профиль для сохранения статистики":             "Could not find the active profile to save traffic statistics.",
	"процесс проверки завершился до открытия порта":                           "Probe process exited before opening the local port.",
	"не найден системный клиент Windows OpenSSH (System32\\OpenSSH\\ssh.exe)": "Windows OpenSSH client (System32\\OpenSSH\\ssh.exe) was not found.",
	"слишком много перенаправлений при загрузке компонентов":                  "Too many redirects while downloading components.",
	"небезопасное перенаправление при загрузке компонентов":                   "Unsafe redirect while downloading components.",
	"конфигурация TUN превышает допустимый размер":                            "TUN configuration exceeds the maximum size.",
	"процесс TUN завершился":                                                  "TUN worker process exited.",
	"процесс TUN завершился до подключения":                                   "TUN worker process exited before connecting.",
	"процесс TUN не подтвердил запуск":                                        "TUN worker process did not confirm startup.",
	"процесс TUN не подтвердил подключение":                                   "TUN worker process did not confirm connection.",
	"процесс TUN не подтвердил отключение":                                    "TUN worker process did not confirm disconnection.",
	"процесс TUN недоступен для автоматического восстановления":               "TUN worker process is unavailable for automatic recovery.",
	"сетевой адаптер NetBridge отключился":                                    "The NetBridge network adapter disconnected.",
	"адаптер NetBridge не появился в Windows":                                 "The NetBridge adapter did not appear in Windows.",
	"адаптер NetBridge остался активным после остановки sing-box":             "The NetBridge adapter remained active after stopping sing-box.",
	"другой процесс NetBridge TUN уже активен в системе":                      "Another NetBridge TUN process is already running on this system.",
	"sing-box не завершился после остановки":                                  "sing-box did not exit after stop.",
	"sing-box завершился до завершения проверки":                              "sing-box exited before the probe completed.",
	"sing-box неожиданно завершился без записи ошибки в журнал — процесс мог быть остановлен сторонней программой": "sing-box exited unexpectedly without error logs — it may have been stopped by another VPN or antivirus.",
	"не удалось прочитать флаги системного прокси":                                                                 "Could not read Windows system proxy flags.",
	"неизвестные флаги системного прокси":                                                                          "Unrecognized Windows system proxy flags.",
	"слишком большой профиль ключа NetBridge":                                                                      "NetBridge key profile exceeds size limit.",
	"слишком большой зашифрованный профиль ключа NetBridge":                                                        "Encrypted NetBridge key profile exceeds size limit.",
	"повреждён формат DPAPI":                                                                                       "Corrupted DPAPI data format.",
	"для этой прежней установки нужен настроенный профиль NetBridge на этом ПК. Для гостевого ключа установите Self-Hosted на свободном порту": "This legacy installation requires an existing NetBridge profile on this PC. To issue guest keys, install Self-Hosted on a free port.",
}

var backendPrefixTranslationsEN = []struct {
	ru string
	en string
}{
	{"Глобальный режим Windows включён. ", "Windows TUN mode active. "},
	{"Не удалось перенаправить прежние правила DNS Antigravity. Они могут влиять на эти домены. ", "Could not redirect legacy Antigravity DNS rules; they may affect those domains. "},
	{"не удалось сохранить статистику: ", "Could not save traffic statistics: "},
	{"управление процессом SSH: ", "SSH process management: "},
	{"ошибка публикации через SSH: ", "SSH publish error: "},
	{"публикация через SSH прервана: ", "SSH publish interrupted: "},
	{"не удалось запустить SSH: ", "Could not start SSH: "},
	{"не удалось открыть SSH: ", "Could not connect to SSH: "},
	{"не удалось получить ключ хоста SSH: ", "Could not retrieve SSH host key: "},
	{"не удалось войти по SSH: ", "SSH login failed: "},
	{"операция на VPS: ", "VPS operation failed: "},
	{"проверка гостевого ключа: ", "Guest key check failed: "},
	{"не удалось запустить локальную проверку: ", "Could not start local probe: "},
	{"не удалось запустить TUN: ", "Could not start TUN: "},
	{"не удалось остановить TUN: ", "Could not stop TUN: "},
	{"не удалось запустить процесс TUN в Windows: ", "Could not launch Windows TUN process: "},
	{"не удалось подключиться к процессу TUN: ", "Could not connect to TUN process: "},
	{"не удалось временно отключить системный прокси: ", "Could not suspend Windows system proxy: "},
	{"не удалось расшифровать ключ NetBridge ", "Could not decrypt NetBridge key "},
	{"ключ отозван на VPS, но не сохранён локально: ", "Key was revoked on VPS, but could not be saved locally: "},
	{"сертификат обновлён на VPS, но не сохранён локально: ", "Certificate was rotated on VPS, but could not be saved locally: "},
	{"ошибка чтения профиля: ", "Failed to read profile: "},
	{"прежний список доменов: ", "Legacy domain list: "},
	{"Ошибка DNS обычных сайтов: ", "Direct-site DNS error: "},
	{"DNS обычных сайтов работает. Ошибка прямого HTTPS: ", "Direct-site DNS works. Direct HTTPS error: "},
	{"Ошибка прямого HTTPS: ", "Direct HTTPS error: "},
	{"Ошибка системного DNS: ", "System DNS error: "},
	{"Ошибка HTTPS через TUN: ", "HTTPS over TUN error: "},
	{"Системный DNS работает. ", "System DNS works. "},
	{"Ошибка запуска: ", "Startup error: "},
	{"Ошибка проверки: ", "Check failed: "},
	{"Ошибка: ", "Error: "},
	{"sing-box завершился: ", "sing-box exited: "},
	{"sing-box завершился (код ", "sing-box exited (code "},
	{"sing-box аварийно завершился (код ", "sing-box crashed (code "},
	{"sing-box неожиданно завершился (код ", "sing-box exited unexpectedly (code "},
	{"Прежний гостевой ключ отозван и новый сохранён, но проверка не удалась: ", "Guest key rotated and saved, but verification failed: "},
	{"TLS-сертификат обновлён и сохранён, но проверка не удалась: ", "TLS certificate rotated and saved, but verification failed: "},
	{"Срок TLS-сертификата истёк", "TLS certificate has expired"},
	{"некорректный домен: ", "Invalid domain: "},
	{"некорректный домен в строке ", "Invalid domain on line "},
	{"не удалось сохранить профиль: ", "Could not save profile: "},
	{"не удалось защитить ключ NetBridge: ", "Could not protect the NetBridge key: "},
	{"Профиль сохранён локально. ", "Profile saved locally. "},
	{"профиль UDP Discord: ", "Discord UDP profile: "},
	{"не удалось обновить локальные DNS-правила Antigravity: ", "Could not update local Antigravity DNS rules: "},
	{"превышено время ожидания обновления локальных DNS-правил Antigravity: ", "Timed out updating local Antigravity DNS rules: "},
	{"не удалось запустить обновление DNS-правил Antigravity: ", "Could not start Antigravity DNS rules update: "},
	{"DNS, TCP и UDP через VPS работают", "DNS, TCP, and UDP via VPS are working"},
	{"TCP через VPS и прямой HTTPS работают, но UDP-реле не ответило", "TCP via VPS and direct HTTPS work, but the UDP relay did not respond"},
	{"DNS и TCP через VPS работают, но UDP-реле не подтверждено", "DNS and TCP via VPS work, but UDP relay is unconfirmed"},
	{"UDP через VPS не подтверждён. Голосовые и игровые соединения могут не работать.", "UDP via VPS is unconfirmed. Voice and gaming traffic may not work."},
	{"Системный DNS не подтвердил маршрутизацию выбранных доменов.", "System DNS did not confirm routing for selected domains."},
	{"подтверждение прав администратора (UAC) отменено; сетевые настройки и файлы NetBridge сохранены для повторной очистки", "Administrator confirmation (UAC) was cancelled; network settings and NetBridge files were preserved for retry."},
	{"Ошибка доступа к VPS (TCP): ", "VPS TCP access error: "},
	{"Не удалось восстановить системный прокси Windows (", "Could not restore Windows system proxy ("},
	{"сервер загрузки вернул HTTP ", "Download server returned HTTP "},
}

func localizeBackendMessage(lang, text string) string {
	text = strings.TrimSpace(text)
	if text == "" || normalizeLanguage(lang) != langEN {
		return text
	}
	if translated, ok := backendExactTranslationsEN[text]; ok {
		return translated
	}
	for _, action := range []struct{ start, end, format string }{
		{"Выбран ключ «", "».", "Selected key “%s”."},
		{"Переключаемся на «", "»…", "Switching to “%s”…"},
		{"Ключ «", "» добавлен.", "Added key “%s”."},
		{"Ключ «", "» удалён.", "Deleted key “%s”."},
	} {
		if name, ok := strings.CutPrefix(text, action.start); ok {
			if name, ok := strings.CutSuffix(name, action.end); ok {
				return fmt.Sprintf(action.format, name)
			}
		}
	}
	for _, prefix := range []struct{ ru, en string }{
		{"список DNS: ", "DNS list: "},
		{"список Proxy: ", "Proxy list: "},
		{"DNS и SNI: ", "DNS and SNI: "},
	} {
		if rest, ok := strings.CutPrefix(text, prefix.ru); ok {
			return prefix.en + translateBackendDetail(rest, 0)
		}
	}
	return translateBackendDetail(text, 0)
}

func translateBackendDetail(text string, depth int) string {
	if depth > 6 {
		return text
	}
	if translated, ok := backendExactTranslationsEN[text]; ok {
		return translated
	}
	for _, p := range backendPrefixTranslationsEN {
		if strings.HasPrefix(text, p.ru) {
			rest := strings.TrimPrefix(text, p.ru)
			return p.en + translateBackendDetail(rest, depth+1)
		}
	}
	if strings.HasPrefix(text, "проверьте доступность UDP/") {
		if idx := strings.Index(text, " до VPS и ключ: "); idx > 0 {
			port := text[len("проверьте доступность UDP/"):idx]
			rest := text[idx+len(" до VPS и ключ: "):]
			return "Check UDP/" + port + " reachability to VPS and key: " + translateBackendDetail(rest, depth+1)
		}
	}
	if strings.Contains(text, " вернул HTTP ") {
		return strings.Replace(text, " вернул HTTP ", " returned HTTP ", 1)
	}
	if strings.Contains(text, "). В журнале нет ошибок — возможен системный сбой процесса") {
		return strings.Replace(text, "). В журнале нет ошибок — возможен системный сбой процесса", "). No error logs — possible process crash.", 1)
	}
	if strings.Contains(text, "). В журнале нет ошибок — процесс мог быть остановлен сторонней программой (например, другим VPN-клиентом или антивирусом)") {
		return strings.Replace(text, "). В журнале нет ошибок — процесс мог быть остановлен сторонней программой (например, другим VPN-клиентом или антивирусом)", "). No error logs — process may have been stopped by another VPN or antivirus.", 1)
	}
	return text
}
