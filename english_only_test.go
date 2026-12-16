package main

// English-only guard (rule set 2026-12-16): code, comments, commit
// messages, pull requests and the CHANGELOG are written in English
// only. This test covers everything in the tree; commit and pull
// request text is covered by the pull request template.
//
// What is checked:
//   - Go comments (parsed with go/parser, so string literals are exempt)
//   - JavaScript and CSS comments, including the inline script in HTML
//     files (string, template-literal and regex-literal contents are
//     exempt)
//   - HTML comments
//   - Shell and YAML comments
//   - Markdown files in full: README, docs, CHANGELOG and the pull
//     request template
//
// What is deliberately exempt, because it is product data rather than
// code or documentation prose:
//   - Localized UI strings and sample or fixture data, which live in
//     string literals and are never scanned
//   - static/echarts.min.js, a vendored third-party bundle

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// englishOnlyAllowedFiles are whole files exempt from the check, with
// the reason recorded next to each entry.
var englishOnlyAllowedFiles = map[string]string{
	"static/echarts.min.js": "vendored third-party bundle",
}

func hasCJK(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) || unicode.Is(unicode.Hiragana, r) ||
			unicode.Is(unicode.Katakana, r) || unicode.Is(unicode.Hangul, r) {
			return true
		}
	}
	return false
}

type commentSpan struct {
	line int
	text string
}

// slashComments extracts // and /* */ comments from JavaScript-like
// source, skipping string, template and regex literals so that data
// strings and URLs are never mistaken for comments. With lineComments
// false (CSS) only block comments are extracted.
func slashComments(src string, lineComments bool) []commentSpan {
	var out []commentSpan
	line := 1
	prev := byte(0) // last significant byte outside literals and comments
	for i := 0; i < len(src); i++ {
		c := src[i]
		if c == '\n' {
			line++
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			quote := c
			for i++; i < len(src); i++ {
				if src[i] == '\n' {
					line++
				}
				if src[i] == '\\' {
					i++
					continue
				}
				if src[i] == quote {
					break
				}
			}
			prev = quote
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '*' {
			start := line
			end := strings.Index(src[i+2:], "*/")
			var text string
			if end < 0 {
				text = src[i:]
				i = len(src)
			} else {
				text = src[i : i+2+end+2]
				i += 2 + end + 1
			}
			line += strings.Count(text, "\n")
			out = append(out, commentSpan{start, text})
			continue
		}
		if lineComments && c == '/' && i+1 < len(src) && src[i+1] == '/' {
			end := strings.IndexByte(src[i:], '\n')
			if end < 0 {
				out = append(out, commentSpan{line, src[i:]})
				break
			}
			out = append(out, commentSpan{line, src[i : i+end]})
			i += end - 1
			continue
		}
		if lineComments && c == '/' && (prev == 0 || strings.ContainsRune("(,=:[!&|?{};+-*%<>^~", rune(prev))) {
			// Regex literal: skip to the closing slash, honouring
			// escapes and character classes, so a pattern containing
			// // or /* is not read as a comment.
			inClass := false
			for i++; i < len(src); i++ {
				if src[i] == '\\' {
					i++
					continue
				}
				if src[i] == '[' {
					inClass = true
				}
				if src[i] == ']' {
					inClass = false
				}
				if src[i] == '/' && !inClass {
					break
				}
				if src[i] == '\n' {
					line++
					break
				}
			}
			prev = '/'
			continue
		}
		if c != ' ' && c != '\t' && c != '\r' {
			prev = c
		}
	}
	return out
}

// hashComments extracts # comments from shell and YAML, skipping
// quoted text. A # only starts a comment at the start of a line or
// after whitespace, so URL fragments and values like "#fff" are left
// alone.
func hashComments(src string) []commentSpan {
	var out []commentSpan
	for n, text := range strings.Split(src, "\n") {
		var quote byte
		for i := 0; i < len(text); i++ {
			c := text[i]
			if quote != 0 {
				if c == '\\' && quote == '"' {
					i++
					continue
				}
				if c == quote {
					quote = 0
				}
				continue
			}
			if c == '"' || c == '\'' {
				quote = c
				continue
			}
			if c == '#' && (i == 0 || text[i-1] == ' ' || text[i-1] == '\t') {
				out = append(out, commentSpan{n + 1, text[i:]})
				break
			}
		}
	}
	return out
}

// htmlComments extracts <!-- --> comments with their line numbers.
func htmlComments(src string) []commentSpan {
	var out []commentSpan
	rest := src
	line := 1
	for {
		start := strings.Index(rest, "<!--")
		if start < 0 {
			return out
		}
		line += strings.Count(rest[:start], "\n")
		rest = rest[start+4:]
		end := strings.Index(rest, "-->")
		if end < 0 {
			return append(out, commentSpan{line, rest})
		}
		out = append(out, commentSpan{line, rest[:end]})
		line += strings.Count(rest[:end+3], "\n")
		rest = rest[end+3:]
	}
}

// inlineScriptComments extracts JavaScript comments from the inline
// <script> blocks of an HTML file. Blocks with a src attribute carry
// no inline code and are skipped by their empty body.
func inlineScriptComments(src string) []commentSpan {
	var out []commentSpan
	rest := src
	line := 1
	for {
		start := strings.Index(rest, "<script")
		if start < 0 {
			return out
		}
		line += strings.Count(rest[:start], "\n")
		rest = rest[start:]
		open := strings.Index(rest, ">")
		if open < 0 {
			return out
		}
		line += strings.Count(rest[:open+1], "\n")
		rest = rest[open+1:]
		end := strings.Index(rest, "</script>")
		if end < 0 {
			end = len(rest)
		}
		for _, c := range slashComments(rest[:end], true) {
			out = append(out, commentSpan{line + c.line - 1, c.text})
		}
		line += strings.Count(rest[:end], "\n")
		if end == len(rest) {
			return out
		}
		rest = rest[end:]
	}
}

func TestEnglishOnlyCommentsAndDocs(t *testing.T) {
	root := "."
	var problems []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(path)
		if d.IsDir() {
			if rel == ".git" || rel == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		if _, ok := englishOnlyAllowedFiles[rel]; ok {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(rel))
		var comments []commentSpan
		switch ext {
		case ".go", ".js", ".cjs", ".css", ".html", ".sh", ".yml", ".yaml", ".md":
		default:
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		src := string(data)
		switch ext {
		case ".go":
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, data, parser.ParseComments)
			if err != nil {
				return err
			}
			for _, group := range file.Comments {
				for _, comment := range group.List {
					if hasCJK(comment.Text) {
						pos := fset.Position(comment.Pos())
						problems = append(problems, rel+":"+strconv.Itoa(pos.Line)+": Go comment: "+strings.TrimSpace(comment.Text))
					}
				}
			}
			return nil
		case ".js", ".cjs":
			comments = slashComments(src, true)
		case ".css":
			comments = slashComments(src, false)
		case ".html":
			comments = append(htmlComments(src), inlineScriptComments(src)...)
		case ".sh", ".yml", ".yaml":
			comments = hashComments(src)
		default: // .md: whole file
			for i, line := range strings.Split(src, "\n") {
				comments = append(comments, commentSpan{i + 1, line})
			}
		}
		for _, c := range comments {
			if hasCJK(c.text) {
				problems = append(problems, rel+":"+strconv.Itoa(c.line)+": "+strings.TrimSpace(c.text))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) > 0 {
		t.Errorf("non-English text in code comments, scripts or docs (localized UI strings and sample data are exempt; see the allowlist in this file):\n%s",
			strings.Join(problems, "\n"))
	}
}

// The extractors must flag CJK in comments and ignore CJK in data
// strings, so localized strings never trip the guard. Samples are
// built from rune escapes to keep this file plain ASCII.
func TestEnglishOnlyExtractors(t *testing.T) {
	zh := string([]rune{0x4e2d, 0x6587}) // two Han characters
	ja := string([]rune{0x65e5, 0x672c}) // two more Han characters

	if !hasCJK(zh) || hasCJK("plain English - ok") {
		t.Fatal("hasCJK misclassifies")
	}
	cases := []struct {
		name string
		got  []commentSpan
		want int // comments containing CJK
	}{
		{"js comment", slashComments("// note "+zh+"\nvar a = 1;", true), 1},
		{"js data string", slashComments("var a = \""+zh+"\"; // English", true), 0},
		{"js url string", slashComments("var u = \"https://example.com/"+zh+"\";", true), 0},
		{"js regex", slashComments("var r = /a\\/\\/"+zh+"/; // English", true), 0},
		{"js block comment", slashComments("/* "+ja+" */ var a = 1;", true), 1},
		{"css block comment", slashComments("/* "+zh+" */ a { color: red; }", false), 1},
		{"css url", slashComments("a { background: url(http://example.com/"+zh+".png); }", false), 0},
		{"yaml comment", hashComments("key: value # note " + zh), 1},
		{"yaml quoted value", hashComments("key: \"" + zh + " # not a comment\""), 0},
		{"shell fragment", hashComments("echo http://example.com/#" + zh), 0},
		{"html comment", htmlComments("<p>" + zh + "</p><!-- " + zh + " --><p>x</p>"), 1},
		{"html inline script comment", inlineScriptComments("<script>var a = \"" + zh + "\"; // " + zh + "</script>"), 1},
		{"html inline script string", inlineScriptComments("<script>var a = \"" + zh + "\"; // English</script>"), 0},
	}
	for _, tc := range cases {
		n := 0
		for _, c := range tc.got {
			if hasCJK(c.text) {
				n++
			}
		}
		if n != tc.want {
			t.Errorf("%s: %d CJK comments, want %d (extracted %v)", tc.name, n, tc.want, tc.got)
		}
	}
}
