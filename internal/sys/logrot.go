package sys

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const DefaultMaxLogBytes int64 = 1024 * 1024 // 1 MiB

// RotatingWriter 线程安全的单代滚动日志文件写入器（超限实时 rename 为 .1 并重开新文件）。
type RotatingWriter struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	mode     os.FileMode
	f        *os.File
	size     int64
}

// NewRotatingWriter 打开或创建日志文件；path 为空时回退为标准错误（不轮转）。
func NewRotatingWriter(path string, maxBytes int64, mode os.FileMode) (*RotatingWriter, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxLogBytes
	}
	if mode == 0 {
		mode = 0644
	}
	w := &RotatingWriter{
		path:     path,
		maxBytes: maxBytes,
		mode:     mode,
	}
	if path == "" {
		return w, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	if err := w.openLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *RotatingWriter) openLocked() error {
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, w.mode)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	w.f = f
	w.size = st.Size()
	return nil
}

func (w *RotatingWriter) rotateLocked() error {
	if w.f != nil {
		_ = w.f.Close()
		w.f = nil
	}
	_ = os.Rename(w.path, w.path+".1")
	return w.openLocked()
}

func (w *RotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.path == "" {
		return os.Stderr.Write(p)
	}
	if w.f == nil {
		if err := w.openLocked(); err != nil {
			return 0, err
		}
	}
	if w.size+int64(len(p)) > w.maxBytes && w.size > 0 {
		if err := w.rotateLocked(); err != nil {
			return 0, err
		}
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *RotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f != nil {
		err := w.f.Close()
		w.f = nil
		return err
	}
	return nil
}

// Logger 带固定组件前缀与本地时间戳的日志记录器。
type Logger struct {
	tag string
	out io.Writer
}

func NewLogger(tag string, out io.Writer) *Logger {
	if out == nil {
		out = os.Stderr
	}
	return &Logger{tag: tag, out: out}
}

func (l *Logger) Printf(format string, args ...any) {
	ts := time.Now().Format("2006-01-02 15:04:05")
	msg := fmt.Sprintf(format, args...)
	_, _ = fmt.Fprintf(l.out, "%s [%s] %s\n", ts, l.tag, msg)
}

func (l *Logger) Writer() io.Writer {
	return l.out
}
