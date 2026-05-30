package tui

import (
	"fmt"
	"time"

	"github.com/charmbracelet/lipgloss"
)

// Color scheme for the TUI. Uses a dark theme with purple accents.
var (
	colorPrimary = lipgloss.Color("#7C3AED") // purple
	colorSuccess = lipgloss.Color("#10B981") // green
	colorDanger  = lipgloss.Color("#EF4444") // red
	colorMuted   = lipgloss.Color("#6B7280") // gray
	colorText    = lipgloss.Color("#F9FAFB") // near white
	colorBg      = lipgloss.Color("#111827") // dark bg
	colorYou     = lipgloss.Color("#60A5FA") // blue for "You"
	colorPeer    = lipgloss.Color("#34D399") // green for "Peer"
)

// statusBarStyle returns the styled container for the status bar.
// It renders a bottom-bordered bar spanning the full terminal width.
func statusBarStyle(width int) lipgloss.Style {
	return lipgloss.NewStyle().
		Width(width).
		Background(colorBg).
		Foreground(colorText).
		BorderStyle(lipgloss.RoundedBorder()).
		BorderForeground(colorPrimary).
		BorderBottom(true).
		Padding(0, 1)
}

// messageStyle returns a formatted, styled chat message string.
// The "from" field is color-coded: blue for "You", green for "Peer".
func messageStyle(from, body string, ts time.Time) string {
	timestamp := ts.Format("15:04:05")

	var fromColor lipgloss.Color
	switch from {
	case "You":
		fromColor = colorYou
	case "Peer":
		fromColor = colorPeer
	default:
		fromColor = colorMuted
	}

	return fmt.Sprintf("[%s] %s: %s",
		lipgloss.NewStyle().Foreground(colorMuted).Render(timestamp),
		lipgloss.NewStyle().Foreground(fromColor).Bold(true).Render(from),
		lipgloss.NewStyle().Foreground(colorText).Render(body),
	)
}

// fileMessageStyle returns a formatted, styled file transfer message string
// with a paperclip icon, filename, and human-readable file size.
func fileMessageStyle(from, fileName string, fileSize int64, ts time.Time) string {
	timestamp := ts.Format("15:04:05")
	sizeStr := formatFileSize(fileSize)

	var fromColor lipgloss.Color
	switch from {
	case "You":
		fromColor = colorYou
	case "Peer":
		fromColor = colorPeer
	default:
		fromColor = colorMuted
	}

	return fmt.Sprintf("[%s] 📎 %s: %s (%s)",
		lipgloss.NewStyle().Foreground(colorMuted).Render(timestamp),
		lipgloss.NewStyle().Foreground(fromColor).Bold(true).Render(from),
		lipgloss.NewStyle().Foreground(colorText).Render(fileName),
		lipgloss.NewStyle().Foreground(colorMuted).Render(sizeStr),
	)
}

// inputStyle wraps the text input area with a dark background and top padding.
func inputStyle(input string, width int) string {
	style := lipgloss.NewStyle().
		Width(width).
		Foreground(colorText).
		Background(colorBg).
		PaddingTop(1)

	return style.Render(input)
}

// formatElapsed returns a human-readable elapsed time string (e.g. "2m 15s").
func formatElapsed(start time.Time) string {
	elapsed := time.Since(start)
	hours := int(elapsed.Hours())
	minutes := int(elapsed.Minutes()) % 60
	seconds := int(elapsed.Seconds()) % 60

	if hours > 0 {
		return fmt.Sprintf("%dh %dm %ds", hours, minutes, seconds)
	}
	if minutes > 0 {
		return fmt.Sprintf("%dm %ds", minutes, seconds)
	}
	return fmt.Sprintf("%ds", seconds)
}

// formatFileSize returns a human-readable file size string (e.g. "1.5 MB").
func formatFileSize(size int64) string {
	const unit = 1024
	if size < unit {
		return fmt.Sprintf("%d B", size)
	}
	div, exp := int64(unit), 0
	for n := size / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(size)/float64(div), "KMGTPE"[exp])
}