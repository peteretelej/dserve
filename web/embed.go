package web

import _ "embed"

//go:embed ui.html
var UIHTML string

//go:embed markdown.css
var MarkdownCSS string
