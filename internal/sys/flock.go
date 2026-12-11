package sys

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// FileLock 基于内核 flock(2) 的文件互斥锁（进程异常退出由内核即时释放）。
type FileLock struct {
	f *os.File
}

// AcquireLock 获取文件排他锁。timeout == 0 表示非阻塞立即返回；timeout > 0 在超时内轮询等待。
func AcquireLock(path string, timeout time.Duration) (*FileLock, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(timeout)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return &FileLock{f: f}, nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			_ = f.Close()
			return nil, err
		}
		if timeout <= 0 || time.Now().After(deadline) {
			_ = f.Close()
			return nil, syscall.EWOULDBLOCK
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Release 释放文件锁并关闭文件描述符。
func (l *FileLock) Release() {
	if l == nil || l.f == nil {
		return
	}
	_ = syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	_ = l.f.Close()
	l.f = nil
}
