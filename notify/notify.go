//

//

package notify

const (
	KindDingTalk = "dingtalk" // 钉钉自定义机器人
	KindFeishu   = "feishu"   // 飞书(含 Lark)自定义机器人
	KindWeCom    = "wecom"    // 企业微信群机器人
	KindWebhook  = "webhook"  // 通用 Webhook:自定义方法/头/JSON 模板
	KindTelegram = "telegram" // Telegram Bot API
	KindEmail    = "email"    // SMTP 邮件
)

const (
	EventFindingCreated       = "finding_created"
	EventFindingStatusChanged = "finding_status_changed"
	EventOperationalAlert     = "operational_alert"
)

const InitKind = KindDingTalk

var severityRank = map[string]int{
	"low":      1,
	"medium":   2,
	"high":     3,
	"critical": 4,
}

func SeverityRank(severity string) int { return severityRank[severity] }

// severityLabels / statusLabels hold the English display strings used in push
// and email messages. The console is English-only, so these are not localized.
var severityLabels = map[string]string{
	"critical": "🔴 Critical", "high": "🟠 High", "medium": "🟡 Medium", "low": "🔵 Low",
}

var statusLabels = map[string]string{
	"pending": "Pending", "in_progress": "In progress", "confirmed": "Confirmed",
	"resolved": "Resolved", "fixed": "Fixed", "false_positive": "False positive",
	"ignored": "Ignored", "duplicate": "Duplicate", "risk_accepted": "Risk accepted",
}

// SeverityLabel returns the emoji-prefixed severity name used in titles and card
// colors. Unknown severities are echoed unchanged.
func SeverityLabel(severity string) string {
	if v, ok := severityLabels[severity]; ok {
		return v
	}
	return severity
}

// StatusLabel translates a disposition status for status-change messages.
// Unknown statuses are echoed unchanged.
func StatusLabel(status string) string {
	if v, ok := statusLabels[status]; ok {
		return v
	}
	return status
}

func AtLeast(severity, min string) bool {
	if min == "" {
		return true
	}
	return SeverityRank(severity) >= SeverityRank(min)
}
