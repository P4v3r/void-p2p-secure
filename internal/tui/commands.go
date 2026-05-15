package tui

import "strings"

// ParseCommand parses a slash command from input text.
// Returns the command name and argument. Returns empty strings if not a command.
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

// HelpText returns the help text for all commands.
func HelpText() string {
	return `Comandi:
  /send <file>  Invia un file
  /help         Mostra questo aiuto
  /quit         Termina la sessione
  /clear        Pulisce lo schermo
`
}