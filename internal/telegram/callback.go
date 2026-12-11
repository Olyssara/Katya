package telegram

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// callback_data is "action:plan_id:hash8" and must stay under 64 bytes.
var hash8RE = regexp.MustCompile(`^[0-9a-f]{8}$`)

// ParseCallback validates callback data from an inline button.
func ParseCallback(data string) (action, planID, hash8 string, err error) {
	parts := strings.Split(data, ":")
	if len(parts) != 3 {
		return "", "", "", fmt.Errorf("telegram: malformed callback data")
	}
	action, planID, hash8 = parts[0], parts[1], parts[2]
	switch action {
	case "approve", "reject", "ask":
	default:
		return "", "", "", fmt.Errorf("telegram: unknown callback action %q", action)
	}
	if planID == "" {
		return "", "", "", fmt.Errorf("telegram: missing plan id")
	}
	if !hash8RE.MatchString(hash8) {
		return "", "", "", fmt.Errorf("telegram: invalid hash prefix")
	}
	return action, planID, hash8, nil
}

// PlanKeyboard builds the approval buttons for a plan.
func PlanKeyboard(planID, hash8 string) InlineKeyboard {
	return InlineKeyboard{
		{
			{Text: "✅ Approve", CallbackData: "approve:" + planID + ":" + hash8},
			{Text: "❌ Reject", CallbackData: "reject:" + planID + ":" + hash8},
		},
		{
			{Text: "❓ Ask", CallbackData: "ask:" + planID + ":" + hash8},
		},
	}
}

// PlanMessage formats a plan summary. Content is redacted by the caller; only
// summaries belong here (Telegram carries no secrets).
func PlanMessage(planID, hash8, server, unit, rootCause string, expires time.Time) string {
	return fmt.Sprintf(
		"🛠 Katya – plan #%s\nServer: %s   Service: %s\n\nRoot cause: %s\nExpires: %s   Hash: %s",
		planID, server, unit, rootCause, expires.UTC().Format(time.RFC3339), hash8,
	)
}
