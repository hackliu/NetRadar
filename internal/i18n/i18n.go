// Package i18n provides internationalization support with Chinese and English translations.
package i18n

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
)

// Lang represents a supported language.
type Lang string

const (
	LangZhCN Lang = "zh-CN"
	LangEnUS Lang = "en-US"
)

// Manager handles translation lookups for the current language.
type Manager struct {
	mu          sync.RWMutex
	currentLang Lang
	translations map[Lang]map[string]string
}

// defaultMgr is the package-level i18n manager used by T() and SetLang().
var defaultMgr *Manager

// Init initializes the package-level i18n manager with the given language.
// Must be called once at application startup before any T() calls.
func Init(lang Lang) {
	defaultMgr = NewManager(lang)
}

// T returns the translated string for the given key using the default manager.
// If no manager is initialized, returns the key itself (fallback to English keys).
func T(key string) string {
	if defaultMgr == nil {
		return key
	}
	return defaultMgr.T(key)
}

// SetLang changes the language of the default i18n manager at runtime.
func SetLang(lang Lang) {
	if defaultMgr != nil {
		defaultMgr.SetLanguage(lang)
	}
}

// CurrentLang returns the current language of the default manager.
func CurrentLang() Lang {
	if defaultMgr == nil {
		return LangEnUS
	}
	return defaultMgr.CurrentLanguage()
}

// NewManager creates an i18n manager with built-in translations.
func NewManager(lang Lang) *Manager {
	m := &Manager{
		currentLang:  lang,
		translations: make(map[Lang]map[string]string),
	}
	m.loadBuiltin()
	return m
}

// T returns the translated string for the given key.
func (m *Manager) T(key string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if trans, ok := m.translations[m.currentLang]; ok {
		if val, ok := trans[key]; ok {
			return val
		}
	}
	// Fallback to English
	if trans, ok := m.translations[LangEnUS]; ok {
		if val, ok := trans[key]; ok {
			return val
		}
	}
	return key
}

// SetLanguage changes the current language.
func (m *Manager) SetLanguage(lang Lang) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.currentLang = lang
}

// CurrentLanguage returns the active language.
func (m *Manager) CurrentLanguage() Lang {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.currentLang
}

// LoadFromFile loads translations from a JSON file.
func (m *Manager) LoadFromFile(lang Lang, path string) error {
	data, err := readFile(path)
	if err != nil {
		return fmt.Errorf("read translation file: %w", err)
	}
	var trans map[string]string
	if err := json.Unmarshal(data, &trans); err != nil {
		return fmt.Errorf("parse translation file: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.translations[lang] = trans
	return nil
}

func readFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read translation file %s: %w", path, err)
	}
	return data, nil
}

func (m *Manager) loadBuiltin() {
	m.translations[LangZhCN] = zhCNTranslations
	m.translations[LangEnUS] = enUSTranslations
}

var zhCNTranslations = map[string]string{
	// Menu
	"menu.file":           "文件",
	"menu.settings":       "设置",
	"menu.tools":          "工具",
	"menu.help":           "帮助",
	"menu.new_scan":       "新建扫描任务",
	"menu.save_session":   "保存当前会话",
	"menu.load_session":   "加载历史会话...",
	"menu.export":         "导出结果",
	"menu.exit":           "退出",
	"menu.theme":          "主题",
	"menu.language":       "语言",
	"menu.concurrency":    "并发限制...",
	"menu.timeout":        "默认超时与重试...",
	"menu.proxy":          "代理设置...",
	"menu.log_config":     "日志配置...",
	"menu.manage_profiles": "管理扫描配置文件...",
	"menu.manage_schedules": "管理定时扫描任务...",
	"menu.update_fingerprints": "更新指纹库",
	"menu.update_cve":     "更新 CVE 库",
	"menu.view_versions":  "查看已安装库版本",
	"menu.ip_calc":        "IP 计算器",
	"menu.encoding":       "编码/解码工具",
	"menu.dns_query":      "DNS 查询工具",
	"menu.session_diff":   "会话对比工具",
	"menu.user_guide":     "使用指南",
	"menu.shortcuts":      "快捷键参考",
	"menu.check_update":   "检查更新",
	"menu.about":          "关于",

	// Toolbar
	"toolbar.start":       "开始扫描",
	"toolbar.pause":       "暂停",
	"toolbar.stop":        "停止",
	"toolbar.export":      "导出",
	"toolbar.update":      "更新指纹",

	// Config panel
	"config.target_input":     "目标输入:",
	"config.import_btn":       "导入",
	"config.exclude_btn":      "排除列表",
	"config.auto_detect":      "自动检测本机网段",
	"config.probe_methods":    "探测方式:",
	"config.icmp_ping":        "ICMP Ping",
	"config.tcp_ping":         "TCP Ping",
	"config.udp_ping":         "UDP Ping",
	"config.arp_ping":         "ARP Ping",
	"config.hybrid_mode":      "混合模式 (推荐)",
	"config.port_group":       "端口组:",
	"config.scan_type":        "扫描方式:",
	"config.concurrency":      "并发数:",
	"config.rate":             "发包速率 (pps):",
	"config.advanced":         "高级设置",
	"config.start_scan":       "开始扫描",

	// Results tabs
	"tab.alive_hosts":     "存活主机",
	"tab.port_scan":       "端口扫描",
	"tab.statistics":      "扫描统计",
	"tab.sessions":        "会话管理",

	// Table headers
	"col.ip":              "IP",
	"col.mac":             "MAC",
	"col.vendor":          "厂商",
	"col.hostname":        "主机名",
	"col.os":              "操作系统",
	"col.device_type":     "设备类型",
	"col.latency":         "延迟",
	"col.confidence":      "置信度",
	"col.methods":         "发现方式",
	"col.port":            "端口",
	"col.protocol":        "协议",
	"col.state":           "状态",
	"col.service":         "服务",
	"col.version":         "版本",
	"col.details":         "详细信息",
	"col.tls":             "TLS",
	"col.scan_type":       "扫描方式",

	// Status bar
	"status.ready":        "就绪",
	"status.found":        "发现",
	"status.hosts":        "主机",
	"status.ports":        "端口",

	// Port states
	"port.open":           "开放",
	"port.closed":         "关闭",
	"port.filtered":       "过滤",
	"port.open_filtered":  "开放|过滤",
	"port.unfiltered":     "未过滤",

	// Notifications
	"notify.scan_complete": "扫描完成",
	"notify.scan_summary":  "发现 %d 台存活主机，%d 个开放端口，耗时 %v",

	// Dialogs
	"dialog.disclaimer_title": "免责声明",
	"dialog.disclaimer_accept": "确认",
	"dialog.disclaimer_decline": "退出",
	"dialog.host_details":   "主机详情",
	"dialog.http_preview":   "HTTP 响应预览",
	"dialog.ssl_cert":       "SSL 证书详情",
	"dialog.session_diff":   "会话对比",
	"dialog.settings":       "设置",
	"dialog.export":         "导出",
	"dialog.about":          "关于 NetRadar",
	"dialog.about_content":  "网络资产发现与端口扫描工具\n\n基于 Go + Fyne 构建\n纯原生桌面应用",

	// Export formats
	"export.csv":           "导出为 CSV...",
	"export.json":          "导出为 JSON...",
	"export.excel":         "导出为 Excel...",
	"export.html":          "导出为 HTML 报告...",
	"export.pdf":           "导出为 PDF...",

	// Theme
	"theme.light":          "亮色",
	"theme.dark":           "暗色",
	"theme.system":         "跟随系统",

	// Context menu
	"ctx.copy_ip":          "复制 IP 地址",
	"ctx.copy_mac":         "复制 MAC 地址",
	"ctx.copy_hostname":    "复制主机名",
	"ctx.copy_row":         "复制整行信息",
	"ctx.send_to_portscan": "发送到端口扫描",
	"ctx.add_tag":          "添加标签...",
	"ctx.view_details":     "查看主机详情",
	"ctx.traceroute":       "网络路径追踪",
	"ctx.open_browser":     "在浏览器打开",
	"ctx.copy_url":         "复制 URL",
	"ctx.copy_ipport":      "复制 IP:Port",
	"ctx.copy_banner":      "复制服务 Banner",
	"ctx.http_preview":     "查看 HTTP 响应预览",
	"ctx.ssl_cert":         "查看 SSL 证书详情",
	"ctx.screenshot":       "页面截图",
	"ctx.fingerprint_debug": "指纹调试信息",

	// Log levels
	"log.all":              "全部",
	"log.debug":            "调试",
	"log.info":             "信息",
	"log.warn":             "警告",
	"log.error":            "错误",
	"log.search":           "搜索日志...",

	// Additional menu/toolbar
	"menu.utilities":         "辅助工具",
	"menu.scheduled_tasks":   "定时扫描任务",
	"toolbar.scheduler":      "定时任务",
	"toolbar.resume":         "恢复",
	"toolbar.search_placeholder": "搜索...",

	// Config panel extended
	"config.exclude":             "排除",
	"config.auto_detect_subnet":  "自动检测本机网段",
	"config.concurrency_label":   "并发数",
	"config.rate_label":          "发包速率(pps)",
	"config.timeout_label":       "超时(ms)",
	"config.retries_label":       "重试次数",
	"config.source_interface":    "源网卡/IP",
	"config.stop_scan":           "停止扫描",
	"config.max_retries_label":   "最大重试次数:",
	"config.import_targets":      "导入目标",
	"config.exclude_targets":     "排除目标",

	// Tab labels

	// Column headers
	"col.checkbox":   "",
	"col.tag":        "标签",

	// Status bar
	"status.discovering":  "正在发现主机...",
	"status.scanning":     "正在扫描端口...",
	"status.found_format": "发现: %d 主机 %d 端口 | %d pps | %s",
	"status.completed":    "已完成",
	"status.running":      "运行中",

	// Export dialog
	"dialog.export_title":       "导出扫描结果",
	"dialog.export_format":      "导出格式",
	"dialog.export_scope":       "导出范围",
	"dialog.export_all":         "全部结果",
	"dialog.export_hosts_only":  "仅存活主机",
	"dialog.export_ports_only":  "仅端口扫描",
	"dialog.export_open_only":   "仅开放端口",
	"dialog.export_complete":    "导出完成",
	"dialog.export_success":     "结果已成功导出至:\n%s",

	// Scheduler dialog
	"dialog.scheduler_title":          "定时扫描任务管理",
	"dialog.scheduler_add":            "添加任务",
	"dialog.scheduler_edit":           "编辑任务",
	"dialog.scheduler_delete_confirm": "确认删除此定时任务?",
	"dialog.scheduler_name":           "任务名称",
	"dialog.scheduler_cron":           "Cron表达式",
	"dialog.scheduler_targets":        "扫描目标",
	"dialog.scheduler_enabled":        "启用",
	"dialog.scheduler_notify":         "完成后通知",
	"dialog.scheduler_autosave":       "自动保存结果",
	"dialog.scheduler_run_now":        "立即执行",
	"dialog.scheduler_save":           "保存",
	"dialog.scheduler_refresh":        "刷新",
	"dialog.scheduler_saved":          "已保存",
	"dialog.scheduler_refreshed":      "已刷新",
	"dialog.scheduler_no_selection":   "未选择",
	"dialog.scheduler_select_task":    "请选择一个任务",
	"dialog.scheduler_validation_error": "验证错误",
	"dialog.scheduler_name_required":  "任务名称不能为空",
	"dialog.scheduler_cron_required":  "Cron表达式不能为空",
	"dialog.scheduler_target_required": "至少需要一个扫描目标",
	"dialog.scheduler_task_saved":     "任务已保存",
	"dialog.scheduler_task_created":   "任务 \"%s\" 创建成功",
	"dialog.scheduler_task_updated":   "任务 \"%s\" 更新成功",
	"dialog.scheduler_task_started":   "任务 \"%s\" 已加入执行队列",
	"dialog.scheduler_run_confirm":    "确认立即执行?",
	"dialog.scheduler_status_summary": "共 %d 个任务 | 已启用 %d | 已禁用 %d",
	"dialog.scheduler_header_enabled": "启用",
	"dialog.scheduler_header_name":    "名称",
	"dialog.scheduler_header_cron":    "Cron",
	"dialog.scheduler_header_targets": "目标",
	"dialog.scheduler_header_last":    "上次运行",
	"dialog.scheduler_header_next":    "下次运行",

	// Utility dialog
	"dialog.utilities_title": "辅助工具",
	"dialog.ip_calculator":   "IP计算器",
	"dialog.dns_query":       "DNS查询",
	"dialog.encoding":        "编码/解码",
	"dialog.whois":           "WHOIS查询",

	// Lock dialog
	"dialog.lock_title":  "界面已锁定",
	"dialog.lock_prompt": "请输入密码解锁",
	"dialog.lock_unlock": "解锁",
	"dialog.lock_wrong":  "密码错误",

	// Common dialog
	"dialog.scan_running": "扫描正在运行中",
	"dialog.no_results":   "暂无扫描结果",
	"dialog.save_session": "保存会话",
	"dialog.save_success": "会话保存成功",
	"dialog.restart_required": "需要重启应用以完全应用语言更改",
	"dialog.no_targets":   "未输入目标",
	"dialog.no_targets_msg": "请至少输入一个目标IP、CIDR网段或范围。",

	// Notify

	// About / Author
	"author.name":  "刘大硕 (BI1IHA)",
	"app.title":    "NetRadar - 网络资产发现与端口扫描工具",
}

var enUSTranslations = map[string]string{
	"menu.file":           "File",
	"menu.settings":       "Settings",
	"menu.tools":          "Tools",
	"menu.help":           "Help",
	"menu.new_scan":       "New Scan Task",
	"menu.save_session":   "Save Current Session",
	"menu.load_session":   "Load Session...",
	"menu.export":         "Export Results",
	"menu.exit":           "Exit",
	"menu.theme":          "Theme",
	"menu.language":       "Language",
	"menu.concurrency":    "Concurrency Limit...",
	"menu.timeout":        "Default Timeout & Retry...",
	"menu.proxy":          "Proxy Settings...",
	"menu.log_config":     "Log Configuration...",
	"menu.manage_profiles": "Manage Scan Profiles...",
	"menu.manage_schedules": "Manage Scheduled Tasks...",
	"menu.update_fingerprints": "Update Fingerprints",
	"menu.update_cve":     "Update CVE Database",
	"menu.view_versions":  "View Installed Library Versions",
	"menu.ip_calc":        "IP Calculator",
	"menu.encoding":       "Encoding/Decoding Tool",
	"menu.dns_query":      "DNS Query Tool",
	"menu.session_diff":   "Session Comparison",
	"menu.user_guide":     "User Guide",
	"menu.shortcuts":      "Keyboard Shortcuts",
	"menu.check_update":   "Check for Updates",
	"menu.about":          "About",

	"toolbar.start":       "Start Scan",
	"toolbar.pause":       "Pause",
	"toolbar.stop":        "Stop",
	"toolbar.export":      "Export",
	"toolbar.update":      "Update FPs",

	"config.target_input":     "Target Input:",
	"config.import_btn":       "Import",
	"config.exclude_btn":      "Exclude",
	"config.auto_detect":      "Auto-detect local subnets",
	"config.probe_methods":    "Detection Methods:",
	"config.icmp_ping":        "ICMP Ping",
	"config.tcp_ping":         "TCP Ping",
	"config.udp_ping":         "UDP Ping",
	"config.arp_ping":         "ARP Ping",
	"config.hybrid_mode":      "Hybrid Mode (Recommended)",
	"config.port_group":       "Port Group:",
	"config.scan_type":        "Scan Type:",
	"config.concurrency":      "Concurrency:",
	"config.rate":             "Packet Rate (pps):",
	"config.advanced":         "Advanced Settings",
	"config.start_scan":       "Start Scan",

	"tab.alive_hosts":     "Alive Hosts",
	"tab.port_scan":       "Port Scan",
	"tab.statistics":      "Statistics",
	"tab.sessions":        "Sessions",

	"col.ip":              "IP",
	"col.mac":             "MAC",
	"col.vendor":          "Vendor",
	"col.hostname":        "Hostname",
	"col.os":              "OS",
	"col.device_type":     "Device Type",
	"col.latency":         "Latency",
	"col.confidence":      "Confidence",
	"col.methods":         "Methods",
	"col.port":            "Port",
	"col.protocol":        "Protocol",
	"col.state":           "State",
	"col.service":         "Service",
	"col.version":         "Version",
	"col.details":         "Details",
	"col.tls":             "TLS",
	"col.scan_type":       "Scan Type",

	"status.ready":        "Ready",
	"status.found":        "Found",
	"status.hosts":        "hosts",
	"status.ports":        "ports",

	"port.open":           "Open",
	"port.closed":         "Closed",
	"port.filtered":       "Filtered",
	"port.open_filtered":  "Open|Filtered",
	"port.unfiltered":     "Unfiltered",

	"notify.scan_complete": "Scan Complete",
	"notify.scan_summary":  "Found %d alive hosts, %d open ports, elapsed %v",

	"dialog.disclaimer_title": "Disclaimer",
	"dialog.disclaimer_accept": "Accept",
	"dialog.disclaimer_decline": "Decline",
	"dialog.host_details":   "Host Details",
	"dialog.http_preview":   "HTTP Response Preview",
	"dialog.ssl_cert":       "SSL Certificate Details",
	"dialog.session_diff":   "Session Comparison",
	"dialog.settings":       "Settings",
	"dialog.export":         "Export",
	"dialog.about":          "About NetRadar",
	"dialog.about_content":  "Network Asset Discovery & Port Scanner\n\nBuilt with Go + Fyne\nPure Native Desktop Application",

	"export.csv":           "Export as CSV...",
	"export.json":          "Export as JSON...",
	"export.excel":         "Export as Excel...",
	"export.html":          "Export as HTML Report...",
	"export.pdf":           "Export as PDF...",

	"theme.light":          "Light",
	"theme.dark":           "Dark",
	"theme.system":         "Follow System",

	"ctx.copy_ip":          "Copy IP Address",
	"ctx.copy_mac":         "Copy MAC Address",
	"ctx.copy_hostname":    "Copy Hostname",
	"ctx.copy_row":         "Copy Row",
	"ctx.send_to_portscan": "Send to Port Scanner",
	"ctx.add_tag":          "Add Tag...",
	"ctx.view_details":     "View Host Details",
	"ctx.traceroute":       "Traceroute to Host",
	"ctx.open_browser":     "Open in Browser",
	"ctx.copy_url":         "Copy URL",
	"ctx.copy_ipport":      "Copy IP:Port",
	"ctx.copy_banner":      "Copy Service Banner",
	"ctx.http_preview":     "View HTTP Response Preview",
	"ctx.ssl_cert":         "View SSL Certificate Details",
	"ctx.screenshot":       "Page Screenshot",
	"ctx.fingerprint_debug": "Fingerprint Debug Info",

	"log.all":              "ALL",
	"log.debug":            "DEBUG",
	"log.info":             "INFO",
	"log.warn":             "WARN",
	"log.error":            "ERROR",
	"log.search":           "Search logs...",

	// Additional menu/toolbar
	"menu.utilities":         "Utility Tools",
	"menu.scheduled_tasks":   "Scheduled Tasks",
	"toolbar.scheduler":      "Scheduler",
	"toolbar.resume":         "Resume",
	"toolbar.search_placeholder": "Search...",

	// Config panel extended
	"config.exclude":             "Exclude",
	"config.auto_detect_subnet":  "Auto-detect subnets",
	"config.concurrency_label":   "Concurrency",
	"config.rate_label":          "Packet Rate(pps)",
	"config.timeout_label":       "Timeout(ms)",
	"config.retries_label":       "Retries",
	"config.source_interface":    "Source Interface/IP",
	"config.stop_scan":           "Stop Scan",
	"config.max_retries_label":   "Max Retries:",
	"config.import_targets":      "Import Targets",
	"config.exclude_targets":     "Exclude Targets",

	// Tab labels

	// Column headers
	"col.checkbox":   "",
	"col.tag":        "Tag",

	// Status bar
	"status.discovering":  "Discovering hosts...",
	"status.scanning":     "Scanning ports...",
	"status.found_format": "Found: %d hosts %d ports | %d pps | %s",
	"status.completed":    "Completed",
	"status.running":      "Running",

	// Export dialog
	"dialog.export_title":       "Export Scan Results",
	"dialog.export_format":      "Export Format",
	"dialog.export_scope":       "Export Scope",
	"dialog.export_all":         "All Results",
	"dialog.export_hosts_only":  "Alive Hosts Only",
	"dialog.export_ports_only":  "Port Scan Only",
	"dialog.export_open_only":   "Open Ports Only",
	"dialog.export_complete":    "Export Complete",
	"dialog.export_success":     "Results exported successfully to:\n%s",

	// Scheduler dialog
	"dialog.scheduler_title":          "Scheduled Task Manager",
	"dialog.scheduler_add":            "Add Task",
	"dialog.scheduler_edit":           "Edit Task",
	"dialog.scheduler_delete_confirm": "Delete this scheduled task?",
	"dialog.scheduler_name":           "Task Name",
	"dialog.scheduler_cron":           "Cron Expression",
	"dialog.scheduler_targets":        "Scan Targets",
	"dialog.scheduler_enabled":        "Enabled",
	"dialog.scheduler_notify":         "Notify on Complete",
	"dialog.scheduler_autosave":       "Auto-save Results",
	"dialog.scheduler_run_now":        "Run Now",
	"dialog.scheduler_save":           "Save",
	"dialog.scheduler_refresh":        "Refresh",
	"dialog.scheduler_saved":          "Saved",
	"dialog.scheduler_refreshed":      "Refreshed",
	"dialog.scheduler_no_selection":   "No Selection",
	"dialog.scheduler_select_task":    "Please select a task",
	"dialog.scheduler_validation_error": "Validation Error",
	"dialog.scheduler_name_required":  "Task name is required",
	"dialog.scheduler_cron_required":  "Cron expression is required",
	"dialog.scheduler_target_required": "At least one target is required",
	"dialog.scheduler_task_saved":     "Task Saved",
	"dialog.scheduler_task_created":   `Task "%s" created successfully`,
	"dialog.scheduler_task_updated":   `Task "%s" updated successfully`,
	"dialog.scheduler_task_started":   `Task "%s" has been queued for execution`,
	"dialog.scheduler_run_confirm":    "Trigger immediately?",
	"dialog.scheduler_status_summary": "Total: %d tasks | Enabled: %d | Disabled: %d",
	"dialog.scheduler_header_enabled": "Enabled",
	"dialog.scheduler_header_name":    "Name",
	"dialog.scheduler_header_cron":    "Cron",
	"dialog.scheduler_header_targets": "Targets",
	"dialog.scheduler_header_last":    "Last Run",
	"dialog.scheduler_header_next":    "Next Run",

	// Utility dialog
	"dialog.utilities_title": "Utility Tools",
	"dialog.ip_calculator":   "IP Calculator",
	"dialog.dns_query":       "DNS Query",
	"dialog.encoding":        "Encoding/Decoding",
	"dialog.whois":           "WHOIS Lookup",

	// Lock dialog
	"dialog.lock_title":  "Application Locked",
	"dialog.lock_prompt": "Enter password to unlock",
	"dialog.lock_unlock": "Unlock",
	"dialog.lock_wrong":  "Incorrect password",

	// Common dialog
	"dialog.scan_running": "Scan is running",
	"dialog.no_results":   "No scan results available",
	"dialog.save_session": "Save Session",
	"dialog.save_success": "Session saved successfully",
	"dialog.restart_required": "Application restart required for language change to take full effect",
	"dialog.no_targets":   "No Targets",
	"dialog.no_targets_msg": "Please enter at least one target IP, CIDR range, or subnet to scan.",

	// Notify

	// About / Author
	"author.name":  "Liu Dashuo (BI1IHA)",
	"app.title":    "NetRadar - Network Asset Discovery & Port Scanner",
}
