package metis

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func randomSuffix() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano()%1_000_000)
	}
	return hex.EncodeToString(b[:])
}

func (c *Client) IsRunning(taskID string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.runs[strings.TrimSpace(taskID)]
	return ok
}

// CancelTask stops the active CLI process for a task while preserving its
// workspace and checkpoints.
func (c *Client) CancelTask(taskID string) error {
	if c == nil {
		return errors.New("metis is not configured")
	}
	c.mu.Lock()
	run := c.runs[strings.TrimSpace(taskID)]
	c.mu.Unlock()
	if run == nil {
		return errors.New("metis task is not running")
	}
	run.cancel()
	return nil
}

func writeWorkspaceFile(workspace, rel string, content []byte, mode os.FileMode) error {
	if strings.TrimSpace(rel) == "" {
		return errors.New("empty workspace path")
	}
	clean := filepath.Clean(filepath.FromSlash(rel))
	if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return errors.New("path escapes the task workspace")
	}
	wsRoot, err := os.OpenRoot(workspace)
	if err != nil {
		return err
	}
	defer wsRoot.Close()
	if dir := filepath.Dir(clean); dir != "." && dir != "" {
		if err := wsRoot.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	return wsRoot.WriteFile(clean, content, mode)
}

func isMetisFailureLine(trimmed string) bool {
	lower := strings.ToLower(strings.TrimSpace(trimmed))
	if lower == "" {
		return false
	}
	if strings.HasPrefix(lower, "error:") || strings.HasPrefix(lower, "error[") ||
		strings.HasPrefix(lower, "fatal:") || strings.HasPrefix(lower, "traceback (most recent call last)") {
		return true
	}
	return strings.Contains(lower, "execution graph failed") ||
		strings.Contains(lower, "review failed for one or more files") ||
		strings.Contains(lower, "triage failed for one or more findings")
}

func detectFailure(output, command string, outputFiles []string, workspace string, runErr error) (string, bool) {
	lines := strings.Split(strings.ReplaceAll(output, "\r", ""), "\n")
	lastError := ""
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if isMetisFailureLine(trimmed) {
			lastError = trimmed
		}
	}
	if runErr != nil {
		if lastError != "" {
			return lastError, true
		}
		return runErr.Error(), true
	}
	if lastError != "" {
		return lastError, true
	}
	switch command {
	case "init", "review_code", "review_dir", "review_file", "review_patch", "triage", "ask":
		if len(outputFiles) > 0 {
			found := false
			if wsRoot, err := os.OpenRoot(workspace); err == nil {
				for _, rel := range outputFiles {
					if info, statErr := wsRoot.Stat(filepath.FromSlash(rel)); statErr == nil && !info.IsDir() && info.Size() > 0 {
						found = true
						break
					}
				}
				_ = wsRoot.Close()
			}
			if !found {
				return "metis command produced no output artifacts", true
			}
		}
	}
	return "", false
}

// StartRun executes one Metis CLI command asynchronously inside the task
// workspace and emits status updates. Timeout 0 means unlimited.
func (c *Client) StartRun(req RunRequest, onUpdate func(RunUpdate)) error {
	if c == nil || !c.Configured() {
		return errors.New("metis is not configured")
	}
	workspace := strings.TrimSpace(req.Workspace)
	if workspace == "" {
		return errors.New("metis workspace is required")
	}
	if info, err := os.Stat(workspace); err != nil || !info.IsDir() {
		return errors.New("metis workspace is unavailable")
	}
	meta, err := LoadMeta(workspace)
	if err != nil || meta == nil {
		meta = &TaskMeta{
			TaskID:     firstNonEmpty(req.TaskID, filepath.Base(workspace)),
			OrgID:      strings.TrimSpace(req.OrgID),
			Repository: strings.TrimSpace(req.Options.Target),
			Command:    "review_code",
			CreatedAt:  time.Now().UTC().Format(time.RFC3339Nano),
		}
	}
	command, err := NormalizeCommand(firstNonEmpty(req.Command, meta.Command, "review_code"))
	if err != nil {
		return err
	}
	req.Command = command
	meta.Command = command
	if strings.TrimSpace(req.TaskID) != "" {
		meta.TaskID = req.TaskID
	}
	if strings.TrimSpace(req.OrgID) != "" {
		meta.OrgID = req.OrgID
	}
	runID := firstNonEmpty(req.RunID, "run-"+time.Now().UTC().Format("20060102T150405")+"-"+randomSuffix())
	req.RunID = runID
	repoRoot := filepath.Join(workspace, "repo")
	if info, statErr := os.Stat(repoRoot); statErr != nil || !info.IsDir() {
		return errors.New("workspace repository copy is unavailable")
	}
	for _, dir := range []string{
		filepath.Join(workspace, "artifacts"),
		filepath.Join(workspace, "exports"),
		filepath.Join(workspace, "logs"),
		filepath.Join(workspace, "traces"),
		filepath.Join(workspace, "patches"),
		filepath.Join(workspace, "prompts"),
		filepath.Join(workspace, "config"),
	} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	options := req.Options
	if len(options.Formats) == 0 {
		options.Formats = meta.Options.Formats
	}
	if req.Target == "" {
		req.Target = firstNonEmpty(meta.Target, options.Target)
	}
	if req.Question == "" {
		req.Question = firstNonEmpty(meta.Question, options.Question)
	}
	// Materialize uploaded patch and custom prompt inside the workspace.
	if strings.TrimSpace(options.Patch) != "" {
		defaultName := "upload.diff"
		if command == "triage" {
			defaultName = "findings.json"
		}
		patchName := sanitizeFileName(firstNonEmpty(options.PatchName, defaultName))
		rel := filepath.ToSlash(filepath.Join("patches", patchName))
		if err := writeWorkspaceFile(workspace, rel, []byte(options.Patch), 0o600); err != nil {
			return err
		}
		if strings.TrimSpace(options.Target) == "" && strings.TrimSpace(req.Target) == "" {
			options.Target = rel
			req.Target = rel
		}
	}
	if strings.TrimSpace(options.CustomPromptContent) != "" {
		if err := writeWorkspaceFile(workspace, "prompts/custom.md", []byte(options.CustomPromptContent), 0o600); err != nil {
			return err
		}
		options.CustomPrompt = "prompts/custom.md"
	}
	req.Options = options
	resolved, err := ResolveOptions(c.cfg, req, workspace, repoRoot)
	if err != nil {
		return err
	}
	if resolved.ChromaRel != "" {
		wsRoot, openErr := os.OpenRoot(workspace)
		if openErr != nil {
			return openErr
		}
		mkErr := wsRoot.MkdirAll(filepath.FromSlash(resolved.ChromaRel), 0o750)
		_ = wsRoot.Close()
		if mkErr != nil {
			return mkErr
		}
	} else if strings.TrimSpace(c.cfg.ChromaDir) != "" {
		if err := os.MkdirAll(filepath.Join(c.cfg.ChromaDir, req.OrgID, req.TaskID), 0o750); err != nil {
			return err
		}
	} else {
		if err := os.MkdirAll(filepath.Join(workspace, "chromadb"), 0o750); err != nil {
			return err
		}
	}
	includeIndex := command == "index" || command == "update" || command == "ask"
	generated, err := RenderConfig(c.cfg, resolved.Options, includeIndex)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(workspace, "config"), 0o750); err != nil {
		return err
	}
	if err := writeWorkspaceFile(workspace, "config/metis.generated.yaml", generated, 0o600); err != nil {
		return err
	}
	if err := writeWorkspaceFile(workspace, "metis.yaml", generated, 0o600); err != nil {
		return err
	}
	resolved.ConfigPath = filepath.Join(workspace, "config", "metis.generated.yaml")
	// Persist resolved options and targets in metadata.
	meta.Options = resolved.Options
	meta.Target = resolved.Options.Target
	meta.Question = resolved.Options.Question
	meta.TimeoutSeconds = req.TimeoutSeconds
	meta.RepoPath = repoRoot
	lifetime := req.TimeoutSeconds
	if lifetime <= 0 && c.cfg.Timeout > 0 {
		// Config timeout (if explicitly set) is honored; 0 means unlimited.
		lifetime = int(c.cfg.Timeout / time.Second)
	}
	traceRel := "traces/" + sanitizeFileName(runID) + ".ndjson"
	if isWithin(workspace, resolved.TracePath) {
		if rel, err := filepath.Rel(workspace, resolved.TracePath); err == nil {
			traceRel = filepath.ToSlash(rel)
		}
	}
	logRel := "logs/" + sanitizeFileName(runID) + ".log"
	record := CommandRecord{
		RunID:     runID,
		Command:   command,
		Target:    resolved.Options.Target,
		Question:  resolved.Options.Question,
		Args:      resolved.GlobalArgs,
		StartedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Status:    "running",
		Log:       logRel,
		Trace:     traceRel,
		Phase:     command,
	}
	meta.Runs = append(meta.Runs, record)
	meta.History = append(meta.History, record)
	meta.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if err := SaveMeta(workspace, meta); err != nil {
		return err
	}
	logPath := filepath.Join(workspace, filepath.FromSlash(logRel))
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	ctx := context.Background()
	var cancel context.CancelFunc
	if lifetime > 0 {
		ctx, cancel = context.WithTimeout(ctx, time.Duration(lifetime)*time.Second)
	} else {
		ctx, cancel = context.WithCancel(ctx)
	}
	c.mu.Lock()
	if _, exists := c.runs[meta.TaskID]; exists {
		c.mu.Unlock()
		cancel()
		logFile.Close()
		return errors.New("metis task is already running")
	}
	runState := &runningRun{cancel: cancel}
	c.runs[meta.TaskID] = runState
	c.mu.Unlock()
	if onUpdate != nil {
		onUpdate(RunUpdate{Status: "running", Phase: command, Summary: map[string]any{"run_id": runID, "command": command}})
	}
	clearRun := func() {
		c.mu.Lock()
		if c.runs[meta.TaskID] == runState {
			delete(c.runs, meta.TaskID)
		}
		c.mu.Unlock()
	}
	go func() {
		defer func() {
			clearRun()
			cancel()
			_ = logFile.Sync()
			_ = logFile.Close()
		}()
		started := time.Now().UTC()
		status := "completed"
		lastError := ""
		var runErr error
		var args []string
		var stdinText string
		switch command {
		case "version":
			args = append(append([]string{}, resolved.GlobalArgs...), "--version")
		case "help":
			args = append(append([]string{}, resolved.GlobalArgs...), "--help")
		case "graph":
			// graph runs the configured execution graph directly.
			args = append([]string{}, resolved.GlobalArgs...)
		default:
			line, lineErr := BuildInteractiveLine(command, resolved.Options.Target, resolved.Options.Question, resolved.OutputFiles, resolved.Options.Args)
			if lineErr != nil {
				runErr = lineErr
			} else {
				args = append(append([]string{}, resolved.GlobalArgs...), "--interactive")
				stdinText = line + "\nexit\n"
			}
		}
		var output string
		if runErr == nil {
			cmd, cmdErr := c.newCommand(ctx, workspace, args)
			if cmdErr != nil {
				runErr = cmdErr
			} else {
				cmd.Stdout = logFile
				cmd.Stderr = logFile
				if stdinText != "" {
					cmd.Stdin = strings.NewReader(stdinText)
				}
				if err := cmd.Run(); err != nil {
					runErr = err
				}
			}
		}
		_ = logFile.Sync()
		if raw, readErr := os.ReadFile(logPath); readErr == nil {
			output = stripANSI(string(raw))
		}
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			status = "timed_out"
			lastError = fmt.Sprintf("metis command timed out after %ds", lifetime)
		case errors.Is(ctx.Err(), context.Canceled):
			status = "stopped"
			lastError = "stopped by user"
		default:
			if failure, failed := detectFailure(output, command, resolved.OutputFiles, workspace, runErr); failed {
				status = "failed"
				lastError = c.redactWorkspace(workspace, failure)
			}
		}
		if status == "completed" && ctx.Err() != nil {
			status = "stopped"
		}
		completed := time.Now().UTC()
		// Update metadata records.
		if latest, loadErr := LoadMeta(workspace); loadErr == nil && latest != nil {
			record.Status = status
			record.CompletedAt = completed.Format(time.RFC3339Nano)
			record.Error = lastError
			record.Args = append([]string{}, args...)
			if stdinText != "" {
				record.Args = append(record.Args, strings.TrimSuffix(stdinText, "\nexit\n"))
			}
			updateRecords(latest, record)
			latest.UpdatedAt = completed.Format(time.RFC3339Nano)
			latest.Options = resolved.Options
			latest.Target = resolved.Options.Target
			latest.Question = resolved.Options.Question
			_ = SaveMeta(workspace, latest)
		}
		details, _ := c.Inspect(workspace, meta.TaskID)
		summary := map[string]any{
			"run_id": runID, "command": command, "status": status,
			"started_at":   started.Format(time.RFC3339Nano),
			"completed_at": completed.Format(time.RFC3339Nano),
			"model":        firstNonEmpty(resolved.Options.Model, c.cfg.Model),
			"backend":      resolved.Backend,
		}
		if details != nil {
			summary["findings"] = len(details.Findings)
			summary["assets"] = len(details.Assets)
			summary["reports"] = len(details.Reports)
			summary["exports"] = len(details.Exports)
			summary["artifacts"] = len(details.Artifacts)
			summary["events"] = len(details.Events)
			summary["usage"] = details.Usage
			summary["repository"] = firstNonEmpty(meta.Repository, meta.Options.ProjectSchema)
		}
		if lastError != "" {
			summary["error"] = lastError
		}
		record.Status = status
		record.Error = lastError
		clearRun()
		if onUpdate != nil {
			onUpdate(RunUpdate{
				Status: status, Phase: "completed", LastError: lastError,
				Summary: summary, Run: &record, Details: details,
			})
		}
	}()
	return nil
}

func updateRecords(meta *TaskMeta, record CommandRecord) {
	updated := false
	for i := range meta.Runs {
		if meta.Runs[i].RunID == record.RunID {
			meta.Runs[i] = record
			updated = true
		}
	}
	for i := range meta.History {
		if meta.History[i].RunID == record.RunID {
			meta.History[i] = record
			updated = true
		}
	}
	if !updated {
		meta.Runs = append(meta.Runs, record)
		meta.History = append(meta.History, record)
	}
}
