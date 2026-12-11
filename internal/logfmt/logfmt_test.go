package logfmt

import (
	"log/slog"
	"strings"
	"testing"
)

type token string

func (t token) LogValue() slog.Value { return slog.StringValue("redacted") }

func TestAppendAttr(t *testing.T) {
	cases := []struct {
		prefix string
		attr   slog.Attr
		want   string
	}{
		{"", slog.Int("rx", 2), " rx=2"},
		{"peer.", slog.String("id", "p1"), " peer.id=p1"},
		{"", slog.Group("err", "code", 3, slog.Group("os", "errno", 1)), " err.code=3 err.os.errno=1"},
		{"g.", slog.Group("", "a", 1), " g.a=1"},
		{"", slog.Group("empty"), ""},
		{"", slog.Attr{}, ""},
		{"", slog.Any("tok", token("secret")), " tok=redacted"},
	}
	for _, c := range cases {
		var b strings.Builder
		AppendAttr(&b, c.prefix, c.attr)
		if got := b.String(); got != c.want {
			t.Errorf("AppendAttr(%q, %v) = %q, want %q", c.prefix, c.attr, got, c.want)
		}
	}
}
