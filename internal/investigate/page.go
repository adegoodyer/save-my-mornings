package investigate

import (
	"bytes"
	"strings"

	"golang.org/x/net/html"
)

var (
	unread = map[string]bool{
		"script": true, "style": true, "noscript": true, "template": true, "svg": true, "head": true,
		"nav": true, "header": true, "footer": true, "button": true}
	blocks = map[string]bool{
		"p": true, "div": true, "br": true, "li": true, "tr": true, "h1": true, "h2": true, "h3": true, "h4": true, "h5": true, "h6": true,
		"pre": true, "table": true, "ul": true, "ol": true, "section": true, "article": true, "dt": true, "dd": true, "blockquote": true,
	}
)

// pageText gives the words on a page. It's empty for something that isn't text, such as a PDF.
func pageText(page []byte) string {
	if bytes.IndexByte(page[:min(len(page), 1024)], 0) >= 0 || bytes.HasPrefix(page, []byte("%PDF")) {
		return ""
	}
	if !bytes.Contains(bytes.ToLower(page[:min(len(page), 4096)]), []byte("<")) {
		return strings.TrimSpace(string(page))
	}
	doc, err := html.Parse(bytes.NewReader(page))
	if err != nil {
		return ""
	}
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		switch {
		case n.Type == html.ElementNode && unread[n.Data]:
			return
		case n.Type == html.TextNode:
			b.WriteString(n.Data)
		case n.Type == html.ElementNode && (n.Data == "td" || n.Data == "th"):
			b.WriteString(" ")
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
		if n.Type == html.ElementNode && blocks[n.Data] {
			b.WriteString("\n")
		}
	}
	start := doc
	for n := range doc.Descendants() {
		if n.Type == html.ElementNode && n.Data == "main" {
			start = n
			break
		}
	}
	walk(start)
	var lines []string
	for l := range strings.Lines(b.String()) {
		if l = strings.Join(strings.Fields(l), " "); l != "" {
			lines = append(lines, l)
		}
	}
	return strings.Join(lines, "\n")
}

// tableRows gives the cells of every row of every table. A cell left empty because it
// repeats the one above is filled in.
func tableRows(page []byte) [][]string {
	doc, err := html.Parse(bytes.NewReader(page))
	if err != nil {
		return nil
	}
	var rows [][]string
	var text func(*html.Node) string
	text = func(n *html.Node) string {
		if n.Type == html.TextNode {
			return n.Data
		}
		var s string
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			s += text(c)
		}
		return s
	}
	for n := range doc.Descendants() {
		if n.Type != html.ElementNode || n.Data != "tr" {
			continue
		}
		var row []string
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			if c.Type == html.ElementNode && (c.Data == "td" || c.Data == "th") {
				row = append(row, strings.Join(strings.Fields(text(c)), " "))
			}
		}
		if len(row) > 0 && row[0] == "" && len(rows) > 0 && len(rows[len(rows)-1]) == len(row) {
			row[0] = rows[len(rows)-1][0]
		}
		rows = append(rows, row)
	}
	return rows
}
