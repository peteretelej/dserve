package render

import (
	"bytes"
	"fmt"
	"html"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/peteretelej/dserve/v4/internal/watch"
	"github.com/peteretelej/dserve/v4/web"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
)

const maxMarkdownBytes int64 = watch.MaxBufferBytes

// markdownConverter uses goldmark's safe default renderer (raw HTML omitted).
var markdownConverter = goldmark.New(
	goldmark.WithExtensions(extension.GFM),
	goldmark.WithParserOptions(parser.WithAutoHeadingID()),
)

type mdHeading struct {
	Level int
	ID    string
	Text  string
}

// IsMarkdownFile reports whether name has a Markdown extension (.md or .markdown).
func IsMarkdownFile(name string) bool {
	ext := strings.ToLower(path.Ext(name))
	return ext == ".md" || ext == ".markdown"
}

func wantsRawMarkdown(r *http.Request) bool {
	if r.URL.Query().Get("raw") == "1" {
		return true
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "text/markdown") && !strings.Contains(accept, "text/html")
}

// ServeMarkdown converts a Markdown file to a self-contained HTML page with GFM,
// auto heading IDs, optional server-side TOC (>= 3 headings), and copy-code script.
// Files larger than 10MB fall back to raw text/markdown streaming.
func ServeMarkdown(w http.ResponseWriter, r *http.Request, f *os.File, info fs.FileInfo) {
	if info.Size() > maxMarkdownBytes {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		http.ServeContent(w, r, info.Name(), info.ModTime(), f)
		return
	}

	src, err := io.ReadAll(io.LimitReader(f, maxMarkdownBytes+1))
	if err != nil {
		http.Error(w, "failed to read markdown", http.StatusInternalServerError)
		return
	}
	if int64(len(src)) > maxMarkdownBytes {
		if _, seekErr := f.Seek(0, io.SeekStart); seekErr != nil {
			http.Error(w, "failed to read markdown", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		http.ServeContent(w, r, info.Name(), info.ModTime(), f)
		return
	}

	doc := markdownConverter.Parser().Parse(text.NewReader(src))
	headings, firstH1 := collectHeadings(doc, src)

	var bodyBuf bytes.Buffer
	if err := markdownConverter.Renderer().Render(&bodyBuf, src, doc); err != nil {
		http.Error(w, "failed to render markdown", http.StatusInternalServerError)
		return
	}

	title := info.Name()
	if firstH1 != "" {
		title = firstH1
	}

	var pageBuf bytes.Buffer
	pageBuf.WriteString("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"UTF-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n<title>")
	pageBuf.WriteString(html.EscapeString(title))
	pageBuf.WriteString("</title>\n<style>\n")
	pageBuf.WriteString(web.MarkdownCSS)
	pageBuf.WriteString("\n</style>\n</head>\n<body>\n<header class=\"dserve-md-header\">\n<span class=\"dserve-md-name\">")
	pageBuf.WriteString(html.EscapeString(info.Name()))
	pageBuf.WriteString("</span>\n<div class=\"dserve-md-actions\"><a class=\"dserve-md-btn\" href=\"?raw=1\">Raw</a><button type=\"button\" class=\"dserve-md-btn\" id=\"dserve-md-theme\">Theme</button></div>\n</header>\n<main class=\"dserve-md-body\">\n")

	if len(headings) >= 3 {
		pageBuf.WriteString("<details class=\"dserve-toc\"><summary>Contents</summary><ul>\n")
		for _, h := range headings {
			fmt.Fprintf(&pageBuf, "<li class=\"toc-l%d\"><a href=\"#%s\">%s</a></li>\n", h.Level, html.EscapeString(h.ID), html.EscapeString(h.Text))
		}
		pageBuf.WriteString("</ul></details>\n")
	}

	pageBuf.Write(bodyBuf.Bytes())
	pageBuf.WriteString("\n</main>\n<script>\n")
	pageBuf.WriteString(markdownInlineScript)
	pageBuf.WriteString("\n</script>\n</body>\n</html>\n")

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	http.ServeContent(w, r, info.Name(), time.Time{}, bytes.NewReader(pageBuf.Bytes()))
}

func collectHeadings(doc ast.Node, src []byte) ([]mdHeading, string) {
	var headings []mdHeading
	var firstH1 string

	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		h, ok := n.(*ast.Heading)
		if !ok {
			return ast.WalkContinue, nil
		}

		var id string
		if rawID, hasID := h.AttributeString("id"); hasID {
			switch v := rawID.(type) {
			case []byte:
				id = string(v)
			case string:
				id = v
			}
		}

		label := strings.TrimSpace(extractPlainText(h, src))
		if h.Level == 1 && firstH1 == "" && label != "" {
			firstH1 = label
		}
		headings = append(headings, mdHeading{
			Level: h.Level,
			ID:    id,
			Text:  label,
		})
		return ast.WalkSkipChildren, nil
	})

	return headings, firstH1
}

func extractPlainText(node ast.Node, src []byte) string {
	var b strings.Builder
	_ = ast.Walk(node, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering || n == node {
			return ast.WalkContinue, nil
		}
		switch v := n.(type) {
		case *ast.Text:
			b.Write(v.Segment.Value(src))
			if v.SoftLineBreak() || v.HardLineBreak() {
				b.WriteByte(' ')
			}
		case *ast.String:
			b.Write(v.Value)
		case *ast.RawHTML:
			return ast.WalkSkipChildren, nil
		}
		return ast.WalkContinue, nil
	})
	return b.String()
}

const markdownInlineScript = `(function(){
  var key = 'dserve-md-theme';
  function getTheme(){ try { return localStorage.getItem(key); } catch (_) { return null; } }
  function setTheme(v){ try { localStorage.setItem(key, v); } catch (_) {} }
  var saved = getTheme();
  if (saved) document.documentElement.dataset.theme = saved;
  var tbtn = document.getElementById('dserve-md-theme');
  if (tbtn) tbtn.onclick = function(){
    var dark = document.documentElement.dataset.theme === 'dark' ||
      (!document.documentElement.dataset.theme && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
    var next = dark ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    setTheme(next);
  };
  document.querySelectorAll('pre > code').forEach(function(code){
    var pre = code.parentElement;
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'dserve-copy-btn';
    btn.textContent = 'Copy';
    function selectFallback(){
      var range = document.createRange();
      range.selectNodeContents(code);
      var sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
    }
    btn.onclick = function(){
      var done = function(){ btn.textContent = 'Copied'; setTimeout(function(){ btn.textContent = 'Copy'; }, 1200); };
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(code.textContent).then(done, selectFallback);
          return;
        }
      } catch (_) {}
      selectFallback();
    };
    pre.appendChild(btn);
  });
})();`
