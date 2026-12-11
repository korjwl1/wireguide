// Package logfmt renders slog attributes for the flat log viewer lines that
// the helper and the GUI both send to the frontend.
package logfmt

import (
	"fmt"
	"log/slog"
	"strings"
)

// AppendAttr writes a as " prefix+key=value", flattening groups into dotted
// keys the way slog's text handler does. prefix is the WithGroup prefix
// ("g1.g2.") or "". Following the slog.Handler rules, values are resolved,
// an attr whose key and value are both zero is dropped, a group with no
// attrs is dropped, and a group with an empty key is inlined.
func AppendAttr(b *strings.Builder, prefix string, a slog.Attr) {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return
	}
	if a.Value.Kind() == slog.KindGroup {
		if a.Key != "" {
			prefix += a.Key + "."
		}
		for _, ga := range a.Value.Group() {
			AppendAttr(b, prefix, ga)
		}
		return
	}
	fmt.Fprintf(b, " %s%s=%v", prefix, a.Key, a.Value.Any())
}
