package larkgateway

import "embed"

//go:embed openapi.yaml docs/openapi.user.yaml docs/openapi.admin.yaml
var Specifications embed.FS
