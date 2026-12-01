package packs

import "embed"

// FS embeds the built-in starter control and obligation YAML packs.
//
//go:embed controls/*.yaml obligations/*.yaml
var FS embed.FS
