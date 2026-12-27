package helper

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"time"
)

const (
	MaxRequestBytes = 1 << 20
	connDeadline    = 30 * time.Minute
)

func Listen(path string, gid int) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		listener.Close()
		return nil, err
	}
	if gid >= 0 {
		if err := os.Chown(path, 0, gid); err != nil {
			listener.Close()
			return nil, err
		}
	}
	return listener, nil
}

func (h *Helper) Serve(listener net.Listener) error {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go h.serveConn(conn)
	}
}

func (h *Helper) serveConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(connDeadline))
	var req Request
	dec := json.NewDecoder(io.LimitReader(conn, MaxRequestBytes))
	dec.DisallowUnknownFields()
	var resp Response
	if err := dec.Decode(&req); err != nil {
		resp = Response{Op: "unknown", Status: StatusRefused, Reason: "malformed request", Steps: []string{}}
	} else {
		resp = h.Handle(req)
	}
	slog.Info("helper request", "op", resp.Op, "grant", resp.GrantID, "action", resp.Action,
		"status", resp.Status, "reason", resp.Reason)
	_ = json.NewEncoder(conn).Encode(resp)
}
