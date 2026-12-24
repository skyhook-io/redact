// Package claudeprompts shares the standalone Claude Code mod with the installer.
package claudeprompts

import _ "embed"

//go:embed .claude-plugin/plugin.json
var Manifest string

//go:embed hooks/hooks.json
var Hooks string

//go:embed hooks/register.js
var Register string
