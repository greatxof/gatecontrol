package webassets

import "embed"

//go:embed all:dist
var DistFS embed.FS
