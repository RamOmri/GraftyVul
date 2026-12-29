// Package logger writes structured log lines with the logger of a context.
package logger

import (
	"context"
	"fmt"
	"io"
	"log/slog"
)

// Field is one named value of a log line.
type Field = slog.Attr

func String(key, value string) Field       { return slog.String(key, value) }
func Int(key string, value int) Field      { return slog.Int(key, value) }
func Bool(key string, value bool) Field    { return slog.Bool(key, value) }
func Any(key string, value any) Field      { return slog.Any(key, value) }
func Strings(key string, v []string) Field { return slog.Any(key, v) }

// Err is the field "error" with the text of err.
func Err(err error) Field { return slog.Any("error", err) }

type contextKey struct{}

// Configure returns a context whose logger writes JSON lines of level and above
// to output. The level is debug, info, warn or error.
func Configure(ctx context.Context, level string, output io.Writer) (context.Context, error) {
	var minimum slog.Level
	if err := minimum.UnmarshalText([]byte(level)); err != nil {
		return ctx, fmt.Errorf("log level %q: %w", level, err)
	}
	handler := slog.NewJSONHandler(output, &slog.HandlerOptions{Level: minimum})
	return context.WithValue(ctx, contextKey{}, slog.New(handler)), nil
}

// Logger writes log lines.
type Logger struct {
	ctx    context.Context
	target *slog.Logger
}

// L returns the logger of ctx, or the default logger of log/slog.
func L(ctx context.Context) Logger {
	target, ok := ctx.Value(contextKey{}).(*slog.Logger)
	if !ok {
		target = slog.Default()
	}
	return Logger{ctx: ctx, target: target}
}

func (l Logger) Debug(message string, fields ...Field) {
	l.target.LogAttrs(l.ctx, slog.LevelDebug, message, fields...)
}

func (l Logger) Info(message string, fields ...Field) {
	l.target.LogAttrs(l.ctx, slog.LevelInfo, message, fields...)
}

func (l Logger) Warn(message string, fields ...Field) {
	l.target.LogAttrs(l.ctx, slog.LevelWarn, message, fields...)
}

func (l Logger) Error(message string, fields ...Field) {
	l.target.LogAttrs(l.ctx, slog.LevelError, message, fields...)
}
