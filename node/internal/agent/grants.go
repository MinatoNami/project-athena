package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"time"

	"github.com/MinatoNami/project-athena/node/internal/client"
)

const (
	HelperCapability     = "helper_grant"
	DefaultHelperSocket  = "/run/athena-helper/helper.sock"
	helperDialTimeout    = 5 * time.Second
	helperCallTimeout    = 30 * time.Minute
	maxHelperReplyBytes  = 1 << 20
	statusUnavailable    = "unavailable"
	statusRefusedByAgent = "refused"
)

func helperSocket() string {
	if path := os.Getenv("ATHENA_HELPER_SOCKET"); path != "" {
		return path
	}
	return DefaultHelperSocket
}

type grantArgs struct {
	Op             string `json:"op"`
	GrantID        string `json:"grant_id"`
	GrantPayload   string `json:"grant_payload"`
	GrantSignature string `json:"grant_signature"`
}

type helperRequest struct {
	Op             string   `json:"op"`
	GrantPayload   string   `json:"grant_payload"`
	GrantSignature string   `json:"grant_signature"`
	Revoked        []string `json:"revoked"`
}

func handleGrantTask(c *client.Client, task client.Task, socket string, results *outcomes) error {
	if saved, ok := results.get(task.TaskID); ok {
		slog.Info("grant task delivered again; resending its result", "task", task.TaskID)
		return submitGrantResult(c, saved, results)
	}
	var args grantArgs
	verifyErr := task.Verify(c.CorePublicKey)
	if verifyErr == nil {
		dec := json.NewDecoder(bytes.NewReader(task.Args))
		dec.DisallowUnknownFields()
		verifyErr = dec.Decode(&args)
	}

	var outcome map[string]any
	switch {
	case verifyErr != nil:
		outcome = map[string]any{"status": statusRefusedByAgent, "reason": "task refused: " + verifyErr.Error()}
	default:
		outcome = deliver(c, args, socket)
	}

	// Core treats any result as the end of the task. An unavailable helper gave no
	// outcome, so nothing is reported and core offers the task again until it expires.
	if outcome["status"] == statusUnavailable {
		slog.Warn("helper unavailable; leaving the grant task for the next delivery", "task", task.TaskID,
			"op", args.Op, "grant", args.GrantID, "reason", outcome["reason"])
		return nil
	}

	body := map[string]any{
		"task_id":  task.TaskID,
		"node_id":  c.NodeID,
		"op":       args.Op,
		"grant_id": args.GrantID,
		"helper":   outcome,
	}
	canonical, err := client.CanonicalJSON(body)
	if err != nil {
		return err
	}
	slog.Info("grant task done", "task", task.TaskID, "op", args.Op, "grant", args.GrantID,
		"status", outcome["status"])
	result := client.GrantResult{
		TaskID: task.TaskID, Payload: string(canonical), Signature: c.SignPayload(canonical),
	}
	if verifyErr == nil {
		if err := results.put(result, time.Now()); err != nil {
			slog.Warn("cannot save the grant result", "task", task.TaskID, "error", err)
		}
	}
	return submitGrantResult(c, result, results)
}

func submitGrantResult(c *client.Client, result client.GrantResult, results *outcomes) error {
	if err := c.SubmitGrantResult(result); err != nil {
		return err
	}
	if err := results.drop(result.TaskID); err != nil {
		slog.Warn("cannot drop the saved grant result", "task", result.TaskID, "error", err)
	}
	return nil
}

func deliver(c *client.Client, args grantArgs, socket string) map[string]any {
	revoked, err := c.GrantRevocations()
	if err != nil {
		return map[string]any{"status": statusUnavailable,
			"reason": "cannot fetch the grant revocation list: " + err.Error()}
	}
	if revoked == nil {
		revoked = []string{}
	}
	reply, err := callHelper(socket, helperRequest{
		Op: args.Op, GrantPayload: args.GrantPayload, GrantSignature: args.GrantSignature,
		Revoked: revoked,
	})
	if err != nil {
		return map[string]any{"status": statusUnavailable, "reason": "helper unreachable: " + err.Error()}
	}
	return reply
}

func callHelper(socket string, req helperRequest) (map[string]any, error) {
	conn, err := net.DialTimeout("unix", socket, helperDialTimeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(helperCallTimeout))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(io.LimitReader(conn, maxHelperReplyBytes))
	dec.UseNumber()
	var reply map[string]any
	if err := dec.Decode(&reply); err != nil {
		return nil, fmt.Errorf("unreadable helper reply: %w", err)
	}
	if _, ok := reply["status"].(string); !ok {
		return nil, fmt.Errorf("helper reply has no status")
	}
	return reply, nil
}
