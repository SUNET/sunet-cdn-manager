package server

import (
	"runtime"
	"strings"

	"github.com/rs/zerolog"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// zerologCore is a zapcore.Core that forwards entries to a zerolog logger.
// CertMagic logs via zap, so without this its messages would use a different
// format than the rest of the application.
type zerologCore struct {
	logger zerolog.Logger
	fields []zapcore.Field
}

func newZapLogger(logger zerolog.Logger) *zap.Logger {
	return zap.New(&zerologCore{logger: logger})
}

func zapToZerologLevel(l zapcore.Level) zerolog.Level {
	switch l {
	case zapcore.DebugLevel:
		return zerolog.DebugLevel
	case zapcore.InfoLevel:
		return zerolog.InfoLevel
	case zapcore.WarnLevel:
		return zerolog.WarnLevel
	case zapcore.ErrorLevel:
		return zerolog.ErrorLevel
	case zapcore.DPanicLevel, zapcore.PanicLevel:
		return zerolog.PanicLevel
	case zapcore.FatalLevel:
		return zerolog.FatalLevel
	default:
		return zerolog.InfoLevel
	}
}

func (c *zerologCore) Enabled(l zapcore.Level) bool {
	return c.logger.GetLevel() <= zapToZerologLevel(l)
}

func (c *zerologCore) With(fields []zapcore.Field) zapcore.Core {
	merged := make([]zapcore.Field, 0, len(c.fields)+len(fields))
	merged = append(merged, c.fields...)
	merged = append(merged, fields...)
	return &zerologCore{logger: c.logger, fields: merged}
}

func (c *zerologCore) Check(e zapcore.Entry, ce *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if c.Enabled(e.Level) {
		return ce.AddCore(e, c)
	}
	return ce
}

func (c *zerologCore) Write(e zapcore.Entry, fields []zapcore.Field) error {
	enc := zapcore.NewMapObjectEncoder()
	for _, f := range c.fields {
		f.AddTo(enc)
	}
	for _, f := range fields {
		f.AddTo(enc)
	}

	// Make the zerolog caller hook (if enabled) report where the library
	// logged from rather than this adapter.
	ev := c.logger.WithLevel(zapToZerologLevel(e.Level)).CallerSkipFrame(loggingFramesToSkip())
	if e.LoggerName != "" {
		ev = ev.Str("logger", e.LoggerName)
	}
	ev.Fields(enc.Fields).Msg(e.Message)
	return nil
}

// loggingFramesToSkip returns how many stack frames, counted from the
// zerologCore.Write method calling it, belong to logging libraries. The
// depth varies: direct zap calls go through zap.Logger and
// zapcore.CheckedEntry, while CertMagic's ACME client logs via slog and
// zapslog, which adds more frames. Skipping up to the first frame outside
// these packages handles both.
func loggingFramesToSkip() int {
	var pcs [32]uintptr
	// Skip runtime.Callers and loggingFramesToSkip, the first frame is then
	// zerologCore.Write which is what the caller hook counts from.
	n := runtime.Callers(2, pcs[:])
	frames := runtime.CallersFrames(pcs[:n])

	skip := 0
	for {
		frame, more := frames.Next()
		if skip > 0 && !isLoggingLibraryFrame(frame.Function) {
			return skip
		}
		skip++
		if !more {
			return skip
		}
	}
}

func isLoggingLibraryFrame(function string) bool {
	return strings.HasPrefix(function, "go.uber.org/zap") ||
		strings.HasPrefix(function, "log/slog.")
}

func (c *zerologCore) Sync() error {
	return nil
}
