package sys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// CmdResult 封装外部命令执行结果。
type CmdResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// RunCmd 在独立进程组中执行外部命令；ctx 取消时先向进程组发 SIGTERM，最多等 2 秒后补 SIGKILL。
func RunCmd(ctx context.Context, env []string, stdin io.Reader, name string, args ...string) (*CmdResult, error) {
	if err := ctx.Err(); err != nil {
		return &CmdResult{ExitCode: -1}, err
	}
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	if stdin != nil {
		cmd.Stdin = stdin
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	if err := cmd.Start(); err != nil {
		return &CmdResult{ExitCode: -1}, err
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-done:
	case <-ctx.Done():
		pid := cmd.Process.Pid
		killErr := syscall.Kill(-pid, syscall.SIGTERM)
		if !errors.Is(killErr, syscall.EPERM) {
			select {
			case waitErr = <-done:
			case <-time.After(2 * time.Second):
				killErr = syscall.Kill(-pid, syscall.SIGKILL)
				if !errors.Is(killErr, syscall.EPERM) {
					waitErr = <-done
				}
			}
		}
		if errors.Is(killErr, syscall.EPERM) {
			// 普通用户无法向 setuid-root 子进程（如 sudo）发信号：短暂等待后脱身，由后台 goroutine 回收 Wait，避免读正在写入的 buffer
			select {
			case waitErr = <-done:
			case <-time.After(200 * time.Millisecond):
				return &CmdResult{ExitCode: -1}, ctx.Err()
			}
		}
		if waitErr == nil {
			waitErr = ctx.Err()
		}
	}

	res := &CmdResult{
		Stdout: outBuf.String(),
		Stderr: errBuf.String(),
	}
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			res.ExitCode = ee.ExitCode()
		} else {
			res.ExitCode = -1
		}
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		return res, waitErr
	}
	return res, nil
}

// WriteFileAtomic 通过同目录临时文件 + rename 原子落盘，可选设置属主（uid/gid >= 0）。
func WriteFileAtomic(path string, data []byte, mode os.FileMode, uid, gid int) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp.*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if uid >= 0 || gid >= 0 {
		if err := os.Chown(tmpPath, uid, gid); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// LookupNobodyCred 返回 macOS 兼容的 nobody 降权凭证。
// macOS 上 user.Lookup("nobody") 返回 "-2"（对应无符号 uint32 4294967294），须 ParseInt 后转 uint32。
func LookupNobodyCred() (*syscall.Credential, error) {
	u, err := user.Lookup("nobody")
	if err != nil {
		return nil, fmt.Errorf("lookup nobody: %w", err)
	}
	uid64, err := strconv.ParseInt(u.Uid, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("parse nobody uid %q: %w", u.Uid, err)
	}
	gid64, err := strconv.ParseInt(u.Gid, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("parse nobody gid %q: %w", u.Gid, err)
	}
	uid := uint32(int32(uid64))
	gid := uint32(int32(gid64))
	return &syscall.Credential{
		Uid:    uid,
		Gid:    gid,
		Groups: []uint32{gid},
	}, nil
}

// LookupUserUIDHome 解析指定用户的 UID、GID 与真实家目录。
func LookupUserUIDHome(username string) (uid int, gid int, home string, err error) {
	u, err := user.Lookup(username)
	if err != nil {
		return 0, 0, "", err
	}
	uid, err = strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, "", err
	}
	gid, err = strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, "", err
	}
	return uid, gid, strings.TrimSpace(u.HomeDir), nil
}

// VerifyRootOwnedExecutables 当进程以 root（euid==0）运行时，统一校验受管可执行文件集合的安全属主与权限。
func VerifyRootOwnedExecutables(bins ...string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	for _, bin := range bins {
		if err := VerifyRootOwnedExecutable(bin); err != nil {
			return err
		}
	}
	return nil
}

func verifyRootNonWritable(label, p string, st os.FileInfo) error {
	if st.Mode()&0022 != 0 {
		return fmt.Errorf("%s权限过宽（禁止 group/other 写）：%s (%#o)", label, p, st.Mode().Perm())
	}
	statT, ok := st.Sys().(*syscall.Stat_t)
	if !ok || statT.Uid != 0 {
		return fmt.Errorf("%s属主必须为 root（uid=0）：%s", label, p)
	}
	return nil
}

// VerifyRootOwnedExecutable 严格校验目标路径及其全部祖先目录均归 root（uid=0）所有、
// 非符号链接且禁止 group/other 写入，防止特权进程执行用户可写目录下的二进制。
func VerifyRootOwnedExecutable(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("拒绝非绝对路径：%q", path)
	}
	clean := filepath.Clean(path)
	st, err := os.Lstat(clean)
	if err != nil {
		return fmt.Errorf("校验可执行文件失败（%s）：%w", clean, err)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("拒绝非普通文件（可能为符号链接或目录）：%s", clean)
	}
	if st.Mode()&0111 == 0 {
		return fmt.Errorf("文件缺少可执行权限：%s", clean)
	}
	if err := verifyRootNonWritable("文件", clean, st); err != nil {
		return err
	}

	dir := filepath.Dir(clean)
	for {
		dst, err := os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("校验祖先目录失败（%s）：%w", dir, err)
		}
		if !dst.IsDir() {
			return fmt.Errorf("祖先路径非真实目录（拒绝符号链接）：%s", dir)
		}
		if err := verifyRootNonWritable("祖先目录", dir, dst); err != nil {
			return err
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return nil
}
