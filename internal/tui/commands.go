package tui

import "strings"

// ParseCommand parses a slash command from input text.
// Returns the command name and argument. Returns empty strings if not a command.
//
// Examples:
//
//	cmd, arg := ParseCommand("/send photo.jpg")  // cmd="send", arg="photo.jpg"
//	cmd, arg = ParseCommand("/help")              // cmd="help", arg=""
//	cmd, arg = ParseCommand("hello")              // cmd="", arg=""
func ParseCommand(input string) (cmd, arg string) {
	if !strings.HasPrefix(input, "/") {
		return "", ""
	}

	rest := input[1:]
	parts := strings.SplitN(rest, " ", 2)

	cmd = parts[0]
	if len(parts) > 1 {
		arg = parts[1]
	}

	return cmd, arg
}

// HelpText returns the help text for all available slash commands.
func HelpText() string {
	return `Commands:
  /send <file>  Send a file
  /help         Show this help
  /quit         End the session
  /clear        Clear the screen
`
}