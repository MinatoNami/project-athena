package collect

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	tomlParentKey = "mcp_servers"
	maxTomlDepth  = 128
)

var errToml = errors.New("not valid TOML")

// tomlServerNames lists the tables under mcp_servers, however they are written: as [mcp_servers.x]
// headers, as dotted keys or as inline tables. It reads the structure of the whole document and
// keeps no value. A document it cannot read to the end is an error, because a server it missed
// would otherwise be absent from a report that claims to be complete.
func tomlServerNames(data []byte) ([]string, error) {
	if !utf8.Valid(data) {
		return nil, errToml
	}
	r := &tomlReader{rest: strings.TrimPrefix(string(data), "\ufeff"), seen: map[string]bool{}}
	if err := r.document(); err != nil {
		return nil, err
	}
	return r.names, nil
}

type tomlReader struct {
	rest  string
	names []string
	seen  map[string]bool
}

func (r *tomlReader) document() error {
	var table []string
	for {
		r.skipBlank()
		if r.rest == "" {
			return nil
		}
		if strings.HasPrefix(r.rest, "[") {
			keys, err := r.header()
			if err != nil {
				return err
			}
			table = keys
			r.record(table)
		} else if err := r.keyValue(table, 0); err != nil {
			return err
		}
		if !r.endLine() {
			return errToml
		}
	}
}

func (r *tomlReader) record(path []string) {
	if len(path) >= 2 && path[0] == tomlParentKey && !r.seen[path[1]] {
		r.seen[path[1]] = true
		r.names = append(r.names, path[1])
	}
}

// header reads a [table] or [[array of tables]] line.
func (r *tomlReader) header() ([]string, error) {
	closing := "]"
	r.rest = r.rest[1:]
	if r.take("[") {
		closing = "]]"
	}
	keys, err := r.dottedKey()
	if err != nil || !r.take(closing) {
		return nil, errToml
	}
	return keys, nil
}

func (r *tomlReader) dottedKey() ([]string, error) {
	var keys []string
	for {
		r.skipSpace()
		key, tail, ok := tomlKey(r.rest)
		if !ok {
			return nil, errToml
		}
		keys = append(keys, key)
		r.rest = tail
		r.skipSpace()
		if !r.take(".") {
			return keys, nil
		}
	}
}

func (r *tomlReader) keyValue(table []string, depth int) error {
	keys, err := r.dottedKey()
	if err != nil {
		return err
	}
	if !r.take("=") {
		return errToml
	}
	r.skipSpace()
	path := append(append([]string{}, table...), keys...)
	r.record(path)
	if len(path) == 1 && path[0] == tomlParentKey && !strings.HasPrefix(r.rest, "{") {
		return errors.New("mcp_servers is not a table")
	}
	return r.value(path, depth)
}

func (r *tomlReader) value(path []string, depth int) error {
	if depth > maxTomlDepth {
		return errToml
	}
	switch {
	case r.take("{"):
		return r.items("}", func() error { return r.keyValue(path, depth+1) })
	case r.take("["):
		// Tables inside an array are not reachable as mcp_servers.<name>.
		return r.items("]", func() error { return r.value([]string{""}, depth+1) })
	case r.take(`"""`):
		return r.multiline(`"""`, true)
	case r.take("'''"):
		return r.multiline("'''", false)
	case strings.HasPrefix(r.rest, `"`), strings.HasPrefix(r.rest, "'"):
		end := quotedEnd(r.rest)
		if end < 0 {
			return errToml
		}
		r.rest = r.rest[end:]
		return nil
	}
	return r.scalar()
}

// items reads the comma-separated body of an array or inline table up to closing.
func (r *tomlReader) items(closing string, item func() error) error {
	for {
		r.skipBlank()
		if r.take(closing) {
			return nil
		}
		if err := item(); err != nil {
			return err
		}
		r.skipBlank()
		if r.take(",") {
			continue
		}
		if !r.take(closing) {
			return errToml
		}
		return nil
	}
}

func (r *tomlReader) multiline(quote string, escapes bool) error {
	for i := 0; i < len(r.rest); i++ {
		if escapes && r.rest[i] == '\\' {
			i++
			continue
		}
		if strings.HasPrefix(r.rest[i:], quote) {
			i += len(quote)
			// The text may itself end in one or two quote characters.
			for extra := 0; extra < 2 && i < len(r.rest) && r.rest[i] == quote[0]; extra++ {
				i++
			}
			r.rest = r.rest[i:]
			return nil
		}
	}
	return errToml
}

// scalar reads a boolean, number or date, none of which holds a name.
func (r *tomlReader) scalar() error {
	end := strings.IndexAny(r.rest, ",]}#\n")
	if end < 0 {
		end = len(r.rest)
	}
	word := strings.TrimSpace(r.rest[:end])
	r.rest = r.rest[end:]
	switch strings.TrimLeft(word, "+-") {
	case "true", "false", "inf", "nan":
		return nil
	case "":
		return errToml
	}
	digits := strings.TrimLeft(word, "+-")
	if digits[0] < '0' || digits[0] > '9' {
		return errToml
	}
	for _, c := range digits {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || strings.ContainsRune("_.:+- ", c)) {
			return errToml
		}
	}
	return nil
}

func (r *tomlReader) take(token string) bool {
	if !strings.HasPrefix(r.rest, token) {
		return false
	}
	r.rest = r.rest[len(token):]
	return true
}

func (r *tomlReader) skipSpace() {
	r.rest = strings.TrimLeft(r.rest, " \t")
}

// skipBlank passes whitespace, line ends and comments.
func (r *tomlReader) skipBlank() {
	for {
		r.rest = strings.TrimLeft(r.rest, " \t\r\n")
		if !strings.HasPrefix(r.rest, "#") {
			return
		}
		r.skipComment()
	}
}

func (r *tomlReader) skipComment() {
	if end := strings.IndexByte(r.rest, '\n'); end >= 0 {
		r.rest = r.rest[end:]
	} else {
		r.rest = ""
	}
}

func (r *tomlReader) endLine() bool {
	r.rest = strings.TrimLeft(r.rest, " \t\r")
	if strings.HasPrefix(r.rest, "#") {
		r.skipComment()
	}
	return r.rest == "" || strings.HasPrefix(r.rest, "\n")
}

// quotedEnd returns the offset just past a single-line string, or -1 when it is not closed.
func quotedEnd(s string) int {
	for i := 1; i < len(s) && s[i] != '\n'; i++ {
		switch {
		case s[i] == '\\' && s[0] == '"':
			i++
		case s[i] == s[0]:
			return i + 1
		}
	}
	return -1
}

func tomlKey(s string) (key, tail string, ok bool) {
	if strings.HasPrefix(s, `"`) || strings.HasPrefix(s, "'") {
		end := quotedEnd(s)
		if end < 0 {
			return "", "", false
		}
		if s[0] == '\'' {
			return s[1 : end-1], s[end:], true
		}
		decoded, err := strconv.Unquote(s[:end])
		return decoded, s[end:], err == nil
	}
	end := 0
	for end < len(s) && (s[end] == '_' || s[end] == '-' || s[end] >= '0' && s[end] <= '9' ||
		s[end] >= 'a' && s[end] <= 'z' || s[end] >= 'A' && s[end] <= 'Z') {
		end++
	}
	return s[:end], s[end:], end > 0
}
