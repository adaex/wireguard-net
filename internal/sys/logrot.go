package sys

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	DefaultMaxLogBytes int64 = 1024 * 1024 // 1 MiB
	logTimeLayout            = "2006-01-02 15:04:05"
)

func formatLogLine(tag, msg string) string {
	return fmt.Sprintf("%s [%s] %s\n", time.Now().Format(logTimeLayout), tag, msg)
}

// RotatingWriter 线程安全的单代滚动日志文件写入器（由单常驻进程独占轮转，超限 rename 为 .1 并重开新文件）。
type RotatingWriter struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	mode     os.FileMode
	f        *os.File
	fdInfo   os.FileInfo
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
	w.fdInfo = st
	w.size = st.Size()
	return nil
}

func (w *RotatingWriter) closeFileLocked() {
	if w.f != nil {
		_ = w.f.Close()
		w.f = nil
		w.fdInfo = nil
	}
}

func (w *RotatingWriter) syncFileLocked() error {
	if w.f == nil {
		return w.openLocked()
	}
	pathSt, err := os.Stat(w.path)
	if err != nil || w.fdInfo == nil || !os.SameFile(pathSt, w.fdInfo) {
		w.closeFileLocked()
		return w.openLocked()
	}
	w.size = pathSt.Size()
	return nil
}

func (w *RotatingWriter) rotateLocked() error {
	w.closeFileLocked()
	_ = os.Rename(w.path, w.path+".1")
	return w.openLocked()
}

func (w *RotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.path == "" {
		return os.Stderr.Write(p)
	}
	if err := w.syncFileLocked(); err != nil {
		return 0, err
	}
	if w.size > 0 && w.size+int64(len(p)) > w.maxBytes {
		if err := w.rotateLocked(); err != nil {
			return 0, err
		}
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

// AppendLogLine 以纯 O_APPEND 模式追加单条日志（不执行 rename 轮转，供短生命周期子进程安全写入共享日志）。
func AppendLogLine(path, tag string, mode os.FileMode, format string, args ...any) error {
	if path == "" {
		return nil
	}
	if mode == 0 {
		mode = 0644
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.WriteString(f, formatLogLine(tag, fmt.Sprintf(format, args...)))
	return err
}

func (w *RotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f != nil {
		err := w.f.Close()
		w.f = nil
		w.fdInfo = nil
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
	_, _ = io.WriteString(l.out, formatLogLine(l.tag, fmt.Sprintf(format, args...)))
}

// LineWriter 将子进程或嵌套命令的裸输出按行切分，自动补齐时间戳与来源标签，避免日志时间线断裂。
type LineWriter struct {
	mu  sync.Mutex
	out io.Writer
	tag string
	buf bytes.Buffer
}

// LineWriter 返回一个与当前 Logger 共享底层输出但带指定组件标签的按行日志写入器。
func (l *Logger) LineWriter(subTag string) *LineWriter {
	tag := subTag
	if tag == "" {
		tag = l.tag
	}
	return &LineWriter{out: l.out, tag: tag}
}

func (lw *LineWriter) Write(p []byte) (int, error) {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	lw.buf.Write(p)

	var batch strings.Builder
	for {
		data := lw.buf.Bytes()
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			break
		}
		line := strings.TrimRight(string(data[:idx]), "\r")
		lw.buf.Next(idx + 1)
		if strings.TrimSpace(line) != "" {
			batch.WriteString(formatLogLine(lw.tag, line))
		}
	}
	if batch.Len() > 0 {
		_, _ = io.WriteString(lw.out, batch.String())
	}
	return len(p), nil
}

// Flush 将缓冲区中尚未以换行结尾的残留文本立即落盘。
func (lw *LineWriter) Flush() {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	if lw.buf.Len() == 0 {
		return
	}
	line := strings.TrimRight(lw.buf.String(), "\r")
	lw.buf.Reset()
	if strings.TrimSpace(line) != "" {
		_, _ = io.WriteString(lw.out, formatLogLine(lw.tag, line))
	}
}
