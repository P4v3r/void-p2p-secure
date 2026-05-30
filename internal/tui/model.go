// Package tui provides the terminal user interface for veil chat sessions.
//
// Built on Bubbletea (bubbletea) and Lip Gloss (lipgloss), the TUI renders
// a split-pane interface with a message viewport, text input area, and status bar.
//
// # Architecture
//
// The TUI is purely presentational — all crypto, transport, and I/O runs in
// goroutines outside the Bubbletea update loop. The [Model] receives messages
// via buffered channels and fires callbacks for user actions:
//
//   - [Model.OnSendMessage]: called when the user sends a text message.
//   - [Model.OnCommand]: called for slash commands (/send, /help, /quit, /clear).
//   - [Model.OnQuit]: called on Ctrl+C or /quit.
//
// # Usage
//
//	m := tui.NewModel(sessionCode, isSender)
//	m.OnSendMessage = func(text string) { /* send via transport */ }
//	m.OnCommand = func(cmd, arg string) { /* handle command */ }
//	m.OnQuit = func() { /* cleanup */ }
//
//	p := m.NewProgram()
//	p.Run()
//
// # Message Delivery
//
// External goroutines deliver messages to the TUI via:
//
//   - [Model.AddMessage]: adds a [DisplayMessage] to the viewport.
//   - [Model.SetStatus]: updates the status bar text.
//   - [Model.SetConnected]: updates the connection indicator.
//   - [Model.SetPeerPubKey]: updates the peer identifier display.
//
// All delivery methods are non-blocking; messages are dropped if channels are full.
package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textarea"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// incomingMsg wraps DisplayMessage for internal channel communication.
// DisplayMessage represents a message shown in the TUI.
type DisplayMessage struct {
	From      string
	Body      string
	Timestamp time.Time
	IsFile    bool
	FileName  string
	FileSize  int64
	TTL       time.Duration
	ID        string
}
type incomingMsg DisplayMessage

// statusUpdateMsg carries status bar text updates.
type statusUpdateMsg string

func listenIncoming(ch <-chan DisplayMessage) tea.Cmd {
	return func() tea.Msg {
		msg, ok := <-ch
		if !ok {
			return nil
		}
		return incomingMsg(msg)
	}
}

func listenStatus(ch <-chan string) tea.Cmd {
	return func() tea.Msg {
		s, ok := <-ch
		if !ok {
			return nil
		}
		return statusUpdateMsg(s)
	}
}

// Model is the bubbletea Model for the veil chat TUI.
type Model struct {
	viewport        viewport.Model
	textarea        textarea.Model
	messages        []DisplayMessage

	sessionCode string
	isSender    bool
	connected   bool
	peerPubKey  string
	sessionStart time.Time

	statusMsg string
	width     int
	height    int

	// Callbacks set by the caller
	OnSendMessage func(text string)      // called when user sends a text message
	OnCommand     func(cmd, arg string)   // called for slash commands
	OnQuit        func()                  // called on quit (Ctrl+C or /quit)

	// Internal channels for async message delivery
	incomingMsgs   chan DisplayMessage
	statusUpdates  chan string
}

// NewModel creates a new TUI model.
func NewModel(sessionCode string, isSender bool) *Model {
	ta := textarea.New()
	ta.Prompt = "» "
	ta.Placeholder = "Write a message..."
	ta.ShowLineNumbers = false

	return &Model{
		textarea:        ta,
		messages:        []DisplayMessage{},
		sessionCode:     sessionCode,
		isSender:        isSender,
		connected:       false,
		peerPubKey:      "",
		sessionStart:    time.Now(),
		statusMsg:       "Initializing...",
		incomingMsgs:    make(chan DisplayMessage, 100),
		statusUpdates:   make(chan string, 100),
	}
}

// Init implements tea.Model.
func (m *Model) Init() tea.Cmd {
	return tea.Batch(
		m.textarea.Focus(),
		listenIncoming(m.incomingMsgs),
		listenStatus(m.statusUpdates),
	)
}

// Update implements tea.Model.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd

	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch {
		case msg.Type == tea.KeyCtrlC:
			if m.OnQuit != nil {
				m.OnQuit()
			}
			return m, tea.Quit

		case msg.Type == tea.KeyEnter && !msg.Alt:
			text := m.textarea.Value()
			if text == "" {
				return m, nil
			}
			if strings.HasPrefix(text, "/") {
				cmd, arg := ParseCommand(text)
				if m.OnCommand != nil {
					m.OnCommand(cmd, arg)
				}
			} else {
				if m.OnSendMessage != nil {
					m.OnSendMessage(text)
				}
			}
			m.textarea.Reset()
			return m, nil

		default:
			ta, cmd := m.textarea.Update(msg)
			m.textarea = ta
			if cmd != nil {
				cmds = append(cmds, cmd)
			}
		}

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height

		headerHeight := 1
		footerHeight := 4
		taWidth := msg.Width
		taHeight := 3

		viewportHeight := msg.Height - headerHeight - taHeight - footerHeight
		if viewportHeight < 1 {
			viewportHeight = 1
		}

		m.viewport = viewport.New(taWidth, viewportHeight)
		m.viewport.Style = lipgloss.NewStyle()

		m.textarea.SetWidth(taWidth)
		m.textarea.SetHeight(taHeight)

	case incomingMsg:
		m.messages = append(m.messages, DisplayMessage(msg))
		m.viewport.SetContent(renderMessages(m.messages, m.width))
		m.viewport.GotoBottom()
		cmds = append(cmds, listenIncoming(m.incomingMsgs))

	case statusUpdateMsg:
		m.statusMsg = string(msg)
		cmds = append(cmds, listenStatus(m.statusUpdates))

	default:
		// Forward unhandled messages (BlinkMsg, FocusMsg, MouseMsg, etc.)
		// to the textarea so cursor blink and internal state stay alive.
		ta, cmd := m.textarea.Update(msg)
		m.textarea = ta
		if cmd != nil {
			cmds = append(cmds, cmd)
		}

	}

	return m, tea.Batch(cmds...)
}

// View implements tea.Model.
func (m *Model) View() string {
	statusBar := m.renderStatusBar()
	messages := m.viewport.View()
	input := m.textarea.View()

	return fmt.Sprintf("%s\n%s\n%s",
		statusBar,
		messages,
		inputStyle(input, m.width),
	)
}

// renderStatusBar generates the status bar string.
func (m *Model) renderStatusBar() string {
	peerDisplay := "none"
	if m.peerPubKey != "" {
		if len(m.peerPubKey) >= 8 {
			peerDisplay = m.peerPubKey[:8] + "..."
		} else {
			peerDisplay = m.peerPubKey
		}
	}

	connStatus := "⏸ Disconnected"
	if m.connected {
		connStatus = "🔗 Connected"
	}

	elapsed := formatElapsed(m.sessionStart)

	return fmt.Sprintf("%s · %s · Peer: %s · Session: %s · %s",
		connStatus,
		statusBarStyle(m.width).Render("🔒 Encrypted"),
		peerDisplay,
		m.sessionCode,
		elapsed,
	)
}

// AddMessage adds a message to the display (called from outside the bubbletea loop).
func (m *Model) AddMessage(msg DisplayMessage) {
	select {
	case m.incomingMsgs <- msg:
	default:
		// Channel full, drop message
	}
}

// SetConnected updates the connection status.
func (m *Model) SetConnected(connected bool) {
	m.connected = connected
}

// SetStatus updates the status bar message.
func (m *Model) SetStatus(status string) {
	select {
	case m.statusUpdates <- status:
	default:
		// Channel full, drop update
	}
}

// SetPeerPubKey sets the peer's age public key for display.
func (m *Model) SetPeerPubKey(key string) {
	m.peerPubKey = key
}

// SetDimensions updates the terminal dimensions.
func (m *Model) SetDimensions(width, height int) {
	m.width = width
	m.height = height

	headerHeight := 1
	footerHeight := 4
	taHeight := 3

	viewportHeight := height - headerHeight - taHeight - footerHeight
	if viewportHeight < 1 {
		viewportHeight = 1
	}

	m.viewport = viewport.New(width, viewportHeight)
	m.textarea.SetWidth(width)
	m.textarea.SetHeight(taHeight)
}

// NewProgram returns a tea.Program for this model. Must be called after NewModel.
// The caller starts it with p.Run().
func (m *Model) NewProgram() *tea.Program {
	return tea.NewProgram(m, tea.WithAltScreen())
}

// renderMessages builds the viewport content from the messages slice.
func renderMessages(messages []DisplayMessage, width int) string {
	if len(messages) == 0 {
		return lipgloss.NewStyle().
			Width(width).
			Foreground(colorMuted).
			Render("No messages yet. Start a conversation!")
	}

	var lines []string
	for _, msg := range messages {
		if msg.IsFile {
			lines = append(lines, fileMessageStyle(msg.From, msg.FileName, msg.FileSize, msg.Timestamp))
		} else {
			lines = append(lines, messageStyle(msg.From, msg.Body, msg.Timestamp))
		}
	}

	return lipgloss.NewStyle().
		Width(width).
		Render(strings.Join(lines, "\n"))
}
