package metis

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var metisCommands = []string{
	"init", "index", "review_code", "review_dir", "review_file",
	"review_patch", "update", "ask", "triage", "help", "version", "graph",
}

// Commands returns the full supported Metis command surface.
func Commands() []string { return append([]string(nil), metisCommands...) }

// NormalizeCommand accepts command aliases and returns the canonical name.
func NormalizeCommand(command string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(command))
	switch value {
	case "", "review", "code", "scan", "all", "full":
		return "review_code", nil
	case "patch":
		return "review_patch", nil
	case "file":
		return "review_file", nil
	case "dir":
		return "review_dir", nil
	case "question":
		return "ask", nil
	}
	for _, candidate := range metisCommands {
		if value == candidate {
			return candidate, nil
		}
	}
	return "", errors.New("unsupported metis command " + value)
}

func validCommand(command string) bool {
	for _, candidate := range metisCommands {
		if command == candidate {
			return true
		}
	}
	return false
}

func validBackend(backend string) bool {
	switch strings.ToLower(strings.TrimSpace(backend)) {
	case "", "chroma", "postgres", "qdrant":
		return true
	default:
		return false
	}
}

func validFormat(format string) bool {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json", "sarif", "html", "csv":
		return true
	default:
		return false
	}
}

func normalizeFormats(formats []string) ([]string, error) {
	seen := map[string]bool{}
	out := make([]string, 0, len(formats))
	for _, raw := range formats {
		value := strings.ToLower(strings.TrimSpace(raw))
		if value == "" {
			continue
		}
		if !validFormat(value) {
			return nil, errors.New("unsupported metis output format " + value)
		}
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out, nil
}

func cleanSingleLine(value string, collapseQuestion bool) (string, error) {
	if strings.ContainsRune(value, '\x00') {
		return "", errors.New("NUL characters are not allowed")
	}
	if collapseQuestion {
		value = strings.ReplaceAll(value, "\r", " ")
		value = strings.ReplaceAll(value, "\n", " ")
		return strings.TrimSpace(value), nil
	}
	if strings.ContainsAny(value, "\r\n") {
		return "", errors.New("newlines are not allowed in command paths")
	}
	return strings.TrimSpace(value), nil
}

func quoteCommandArg(value string) string {
	if value == "" {
		return "''"
	}
	if safeCommandChars.MatchString(value) {
		return value
	}
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

// BuildInteractiveLine creates the single-line command fed to the Metis
// interactive prompt, including command-local --output-file overrides.
func BuildInteractiveLine(command, target, question string, outputFiles, extraArgs []string) (string, error) {
	command = strings.ToLower(strings.TrimSpace(command))
	if command == "" {
		command = "review_code"
	}
	if !validCommand(command) {
		return "", errors.New("unsupported metis command " + command)
	}
	if command == "review_code" && strings.TrimSpace(target) != "" {
		return "", errors.New("review_code does not accept a target")
	}
	if command == "ask" {
		question, _ = cleanSingleLine(question, true)
		if question == "" {
			question = strings.TrimSpace(target)
		}
		if question == "" {
			return "", errors.New("ask requires a question")
		}
	} else if command == "help" || command == "version" || command == "graph" {
		// meta/graph commands do not use interactive positional arguments
	} else if command != "review_code" && command != "init" && command != "index" {
		target, _ = cleanSingleLine(target, false)
		if target == "" {
			return "", errors.New(command + " requires a path target")
		}
	}
	tokens := []string{command}
	if command == "ask" {
		tokens = append(tokens, quoteCommandArg(question))
	} else if command != "review_code" && command != "init" && command != "index" &&
		command != "help" && command != "version" && command != "graph" {
		tokens = append(tokens, quoteCommandArg(target))
	}
	for _, path := range outputFiles {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		path, _ = cleanSingleLine(path, false)
		if path == "" {
			continue
		}
		tokens = append(tokens, "--output-file", quoteCommandArg(path))
	}
	skipNext := false
	for _, arg := range extraArgs {
		if skipNext {
			skipNext = false
			continue
		}
		cleaned, _ := cleanSingleLine(arg, false)
		if cleaned == "" {
			continue
		}
		if cleaned == "--output-file" {
			skipNext = true
			continue
		}
		if strings.HasPrefix(cleaned, "--output-file=") {
			continue
		}
		tokens = append(tokens, cleaned)
	}
	return strings.Join(tokens, " "), nil
}

// ResolvedOptions normalizes request options with server defaults and workspace
// confinement. It does not touch the filesystem.
type ResolvedOptions struct {
	Options     CommandOptions
	Backend     string
	ChromaDir   string
	ChromaRel   string
	Model       string
	Embedding   string
	Checkpoints bool
	Formats     []string
	ProjectID   string
	GlobalArgs  []string
	OutputFiles []string
	TracePath   string
	LogPath     string
	ConfigPath  string
	PromptPath  string
	PatchPath   string
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func isWithin(root, target string) bool {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	targetAbs, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(rootAbs, targetAbs)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func workspaceRelative(workspace, value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if filepath.IsAbs(value) {
		if !isWithin(workspace, value) {
			return "", errors.New("path must stay inside the task workspace")
		}
		rel, err := filepath.Rel(workspace, value)
		if err != nil {
			return "", err
		}
		return filepath.ToSlash(rel), nil
	}
	clean := filepath.Clean(value)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", errors.New("path must stay inside the task workspace")
	}
	return filepath.ToSlash(clean), nil
}

func repoRelative(repoRoot, value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if filepath.IsAbs(value) {
		if !isWithin(repoRoot, value) {
			return "", errors.New("target must stay inside the repository copy")
		}
		rel, err := filepath.Rel(repoRoot, value)
		if err != nil {
			return "", err
		}
		return filepath.ToSlash(rel), nil
	}
	clean := filepath.Clean(value)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", errors.New("target must stay inside the repository copy")
	}
	return filepath.ToSlash(clean), nil
}

var nonSafeNamespace = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

func sanitizeProjectID(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "metis"
	}
	value = nonSafeNamespace.ReplaceAllString(value, "_")
	if len(value) > 63 {
		value = value[:63]
	}
	return value
}

func boolValue(value *bool, fallback bool) bool {
	if value == nil {
		return fallback
	}
	return *value
}

// ResolveOptions applies server defaults and validates option values. It never
// imposes row, token, time, or concurrency caps.
func ResolveOptions(cfg Config, req RunRequest, workspace, repoRoot string) (ResolvedOptions, error) {
	opts := req.Options
	command := strings.ToLower(strings.TrimSpace(req.Command))
	if command == "" {
		command = "review_code"
	}
	if !validCommand(command) {
		return ResolvedOptions{}, errors.New("unsupported metis command " + command)
	}
	res := ResolvedOptions{Options: opts}
	res.Backend = strings.ToLower(firstNonEmpty(opts.Backend, cfg.Backend, "chroma"))
	if !validBackend(res.Backend) {
		return res, errors.New("unsupported metis vector backend " + res.Backend)
	}
	res.Model = firstNonEmpty(opts.Model, cfg.Model, DefaultModel)
	res.Embedding = firstNonEmpty(opts.EmbeddingModel, cfg.EmbeddingModel, DefaultEmbeddingModel)
	res.Checkpoints = boolValue(opts.Checkpoints, cfg.Checkpoints)
	res.Formats, _ = normalizeFormats(opts.Formats)
	if len(res.Formats) == 0 {
		res.Formats, _ = normalizeFormats(cfg.Formats)
	}
	if len(res.Formats) == 0 {
		res.Formats = []string{"json", "sarif", "html", "csv"}
	}
	if opts.Backend != "" {
		res.Options.Backend = res.Backend
	}
	if res.Options.Model == "" {
		res.Options.Model = res.Model
	}
	if res.Options.EmbeddingModel == "" {
		res.Options.EmbeddingModel = res.Embedding
	}
	if opts.MaxWorkers == 0 && opts.Concurrency == 0 {
		workers := cfg.Concurrency
		if workers == 0 {
			workers = cfg.MaxWorkers
		}
		if workers > 0 {
			res.Options.MaxWorkers = workers
		}
	}
	if opts.MaxTokenLength == 0 {
		res.Options.MaxTokenLength = cfg.MaxTokenLength
	}
	res.ProjectID = firstNonEmpty(opts.ProjectSchema, sanitizeProjectID(req.TaskID+"/"+command))
	if res.Options.ProjectSchema == "" {
		res.Options.ProjectSchema = res.ProjectID
	}
	// Chroma persists per-task inside the workspace unless an operator
	// explicitly configured a shared persistence root.
	if strings.TrimSpace(opts.ChromaDir) != "" {
		rel, err := workspaceRelative(workspace, opts.ChromaDir)
		if err != nil {
			return res, errors.New("invalid chroma_dir: " + err.Error())
		}
		res.ChromaRel = rel
		res.ChromaDir = filepath.Join(workspace, filepath.FromSlash(rel))
	} else if strings.TrimSpace(cfg.ChromaDir) != "" {
		res.ChromaDir = filepath.Join(cfg.ChromaDir, req.OrgID, req.TaskID)
	} else {
		res.ChromaDir = filepath.Join(workspace, "chromadb")
	}
	res.Options.ChromaDir = res.ChromaDir
	if strings.TrimSpace(opts.Config) != "" {
		rel, err := workspaceRelative(workspace, opts.Config)
		if err != nil {
			return res, errors.New("invalid config path: " + err.Error())
		}
		res.Options.Config = rel
	}
	if strings.TrimSpace(opts.LogFile) != "" {
		rel, err := workspaceRelative(workspace, opts.LogFile)
		if err != nil {
			return res, errors.New("invalid log_file: " + err.Error())
		}
		res.Options.LogFile = rel
	}
	if strings.TrimSpace(opts.LogWorkflowDebugDir) != "" {
		rel, err := workspaceRelative(workspace, opts.LogWorkflowDebugDir)
		if err != nil {
			return res, errors.New("invalid log_workflow_debug_path: " + err.Error())
		}
		res.Options.LogWorkflowDebugDir = rel
	}
	if opts.CustomPrompt != "" {
		rel, err := workspaceRelative(workspace, opts.CustomPrompt)
		if err != nil {
			return res, errors.New("invalid custom_prompt: " + err.Error())
		}
		res.Options.CustomPrompt = rel
	}
	// User-provided output paths are confined to the workspace. Both the
	// repeatable --output-file flag and the nargs+ --output-files flag are
	// forwarded separately while also driving command-local outputs.
	var normalizedOutputFiles []string
	normalizedOutputs := []string{}
	for _, path := range opts.OutputFile {
		if strings.TrimSpace(path) == "" {
			continue
		}
		rel, err := workspaceRelative(workspace, path)
		if err != nil {
			return res, errors.New("invalid output path: " + err.Error())
		}
		if rel == "" {
			continue
		}
		normalizedOutputFiles = append(normalizedOutputFiles, rel)
		normalizedOutputs = append(normalizedOutputs, rel)
	}
	var normalizedOutputFilesNArgs []string
	for _, path := range opts.OutputFiles {
		if strings.TrimSpace(path) == "" {
			continue
		}
		rel, err := workspaceRelative(workspace, path)
		if err != nil {
			return res, errors.New("invalid output path: " + err.Error())
		}
		if rel == "" {
			continue
		}
		normalizedOutputFilesNArgs = append(normalizedOutputFilesNArgs, rel)
		normalizedOutputs = append(normalizedOutputs, rel)
	}
	res.OutputFiles = normalizedOutputs
	// Resolve command target semantics per command.
	target := firstNonEmpty(req.Target, opts.Target, opts.Path)
	question := firstNonEmpty(req.Question, opts.Question)
	if command == "ask" {
		question, _ = cleanSingleLine(question, true)
		if question == "" {
			target, _ = cleanSingleLine(target, true)
			question = target
		}
		if question == "" {
			return res, errors.New("ask requires a question")
		}
		res.Options.Question = question
	} else if command == "review_file" || command == "review_dir" {
		rel, err := repoRelative(repoRoot, target)
		if err != nil {
			return res, err
		}
		if rel == "" {
			return res, errors.New(command + " requires a path target")
		}
		res.Options.Target = rel
	} else if command == "review_patch" || command == "update" || command == "triage" {
		target, _ = cleanSingleLine(target, false)
		if target != "" {
			// Accept workspace-relative or repo-relative paths. The CLI checks
			// path arguments relative to the process cwd (the workspace).
			if filepath.IsAbs(target) {
				if isWithin(workspace, target) {
					rel, _ := filepath.Rel(workspace, target)
					target = filepath.ToSlash(rel)
				} else if isWithin(repoRoot, target) {
					rel, _ := filepath.Rel(workspace, target)
					target = filepath.ToSlash(rel)
				} else {
					return res, errors.New("target must stay inside the task workspace or repository copy")
				}
			} else {
				clean := filepath.Clean(target)
				if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
					return res, errors.New("target must stay inside the task workspace or repository copy")
				}
				target = filepath.ToSlash(clean)
			}
		}
		if command == "triage" && target == "" && strings.TrimSpace(opts.Patch) == "" {
			// An uploaded findings JSON/SARIF payload is materialized under
			// patches/ below when no explicit target path is supplied.
			return res, errors.New("triage requires a findings .json or .sarif path")
		}
		// CLI patch/update/triage commands resolve path arguments from the
		// workspace cwd. If a relative target exists in the repository copy
		// (for example a diff or report under the repo), rewrite it to the
		// workspace-relative repo/... path.
		if target != "" && !filepath.IsAbs(target) {
			relTarget := filepath.FromSlash(target)
			wsExists := false
			if wsRoot, err := os.OpenRoot(workspace); err == nil {
				if _, statErr := wsRoot.Stat(relTarget); statErr == nil {
					wsExists = true
				}
				_ = wsRoot.Close()
			}
			if !wsExists {
				repoExists := false
				if repoFS, err := os.OpenRoot(repoRoot); err == nil {
					if _, repoErr := repoFS.Stat(relTarget); repoErr == nil {
						repoExists = true
					}
					_ = repoFS.Close()
				}
				if repoExists {
					repoTarget := filepath.Join(repoRoot, relTarget)
					if rel, relErr := filepath.Rel(workspace, repoTarget); relErr == nil && isWithin(workspace, repoTarget) {
						target = filepath.ToSlash(rel)
					}
				}
			}
		}
		res.Options.Target = target
	} else if target != "" && command == "review_code" {
		return res, errors.New("review_code does not accept a target")
	}
	if command == "review_patch" || command == "update" {
		if res.Options.Target == "" && strings.TrimSpace(opts.Patch) != "" {
			patchName := sanitizeFileName(firstNonEmpty(opts.PatchName, "upload.diff"))
			res.PatchPath = filepath.ToSlash(filepath.Join("patches", patchName))
			res.Options.Target = res.PatchPath
		}
		if res.Options.Target == "" {
			return res, errors.New(command + " requires a patch path or uploaded patch content")
		}
	}
	if command == "triage" && res.Options.Target == "" && strings.TrimSpace(opts.Patch) != "" {
		patchName := sanitizeFileName(firstNonEmpty(opts.PatchName, "findings.json"))
		res.PatchPath = filepath.ToSlash(filepath.Join("patches", patchName))
		res.Options.Target = res.PatchPath
	}
	if command == "review_file" || command == "review_dir" || command == "review_patch" ||
		command == "update" || command == "triage" {
		if res.Options.Target == "" {
			return res, errors.New(command + " requires a path target")
		}
	}
	// Output files for review/triage/init/ask/update are generated per command.
	// index has no export command output, so leave it empty.
	if command != "version" && command != "help" && command != "graph" && command != "index" && command != "update" {
		prefix := strings.TrimSpace(opts.OutputPrefix)
		if prefix == "" {
			prefix = command
			if strings.TrimSpace(req.RunID) != "" {
				prefix = strings.TrimSpace(req.RunID) + "-" + command
			}
		}
		prefix = sanitizeFileName(prefix)
		for _, format := range res.Formats {
			res.OutputFiles = appendUnique(res.OutputFiles, filepath.ToSlash(filepath.Join("artifacts", prefix+"."+format)))
		}
	}
	// Build global CLI args (everything before --interactive).
	global := []string{}
	configRel := firstNonEmpty(res.Options.Config, "metis.yaml")
	res.ConfigPath = filepath.Join(workspace, filepath.FromSlash(configRel))
	global = append(global, "--config", res.ConfigPath)
	global = append(global, "--codebase-path", repoRoot)
	global = append(global, "--backend", res.Backend)
	if res.ProjectID != "" {
		global = append(global, "--project-schema", res.ProjectID)
	}
	if res.ChromaDir != "" {
		global = append(global, "--chroma-dir", res.ChromaDir)
	}
	if strings.TrimSpace(opts.QdrantURL) != "" {
		global = append(global, "--qdrant-url", strings.TrimSpace(opts.QdrantURL))
	}
	if strings.TrimSpace(opts.LogFile) != "" {
		res.LogPath = filepath.Join(workspace, filepath.FromSlash(opts.LogFile))
		global = append(global, "--log-file", res.LogPath)
	}
	logLevel := firstNonEmpty(opts.LogLevel, cfg.LogLevel)
	if logLevel != "" {
		global = append(global, "--log-level", strings.ToUpper(logLevel))
	}
	traceBase := firstNonEmpty(req.RunID, req.TaskID, "task")
	res.TracePath = filepath.Join(workspace, "traces", sanitizeFileName(traceBase)+".ndjson")
	if strings.TrimSpace(opts.LogWorkflowDebugDir) != "" {
		trace := opts.LogWorkflowDebugDir
		if strings.HasSuffix(strings.ToLower(trace), ".ndjson") {
			res.TracePath = filepath.Join(workspace, filepath.FromSlash(trace))
			// Metis refuses to append to an existing exact .ndjson path. Keep
			// prior run traces and give retries a fresh file instead.
			traceExists := false
			if wsRoot, err := os.OpenRoot(workspace); err == nil {
				if _, statErr := wsRoot.Stat(filepath.FromSlash(trace)); statErr == nil {
					traceExists = true
				}
				_ = wsRoot.Close()
			}
			if traceExists {
				base := strings.TrimSuffix(res.TracePath, filepath.Ext(res.TracePath))
				res.TracePath = base + "-" + sanitizeFileName(traceBase) + ".ndjson"
			}
		} else {
			res.TracePath = filepath.Join(workspace, filepath.FromSlash(trace), sanitizeFileName(traceBase)+".ndjson")
		}
	}
	global = append(global, "--log-workflow-debug")
	global = append(global, "--log-workflow-debug-path", res.TracePath)
	if opts.CustomPrompt != "" {
		res.PromptPath = filepath.Join(workspace, filepath.FromSlash(opts.CustomPrompt))
		global = append(global, "--custom-prompt", res.PromptPath)
	} else if strings.TrimSpace(opts.CustomPromptContent) != "" {
		res.PromptPath = filepath.Join(workspace, "prompts", "custom.md")
		res.Options.CustomPrompt = "prompts/custom.md"
		global = append(global, "--custom-prompt", res.PromptPath)
	}
	if opts.Version {
		global = append(global, "--version")
	}
	if opts.Verbose {
		global = append(global, "--verbose")
	}
	if opts.Quiet {
		global = append(global, "--quiet")
	}
	for _, out := range normalizedOutputFiles {
		global = append(global, "--output-file", filepath.Join(workspace, filepath.FromSlash(out)))
	}
	if len(normalizedOutputFilesNArgs) > 0 {
		global = append(global, "--output-files")
		for _, out := range normalizedOutputFilesNArgs {
			global = append(global, filepath.Join(workspace, filepath.FromSlash(out)))
		}
	}
	if opts.Triage {
		global = append(global, "--triage")
	}
	if opts.IncludeTriaged {
		global = append(global, "--include-triaged")
	}
	res.GlobalArgs = global
	return res, nil
}

func sanitizeFileName(value string) string {
	value = strings.TrimSpace(value)
	var b bytes.Buffer
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-.")
	if out == "" || out == "." || out == ".." {
		return "task"
	}
	if len(out) > 120 {
		out = out[:120]
	}
	return out
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

// RenderConfig produces the per-task trusted metis.yaml. includeIndex selects
// the index capability (needed by index/update/ask). Review commands omit it
// so an unsupported embeddings endpoint never breaks review.
func RenderConfig(cfg Config, opts CommandOptions, includeIndex bool) ([]byte, error) {
	model := firstNonEmpty(opts.Model, cfg.Model, DefaultModel)
	baseURL := cfg.BaseURL
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultBaseURL
	}
	embedding := firstNonEmpty(opts.EmbeddingModel, cfg.EmbeddingModel, DefaultEmbeddingModel)
	embedBase := firstNonEmpty(cfg.EmbeddingBaseURL, baseURL)
	checkpoints := boolValue(opts.Checkpoints, cfg.Checkpoints)

	engine := map[string]any{
		"review_checkpoints": checkpoints,
		"doc_chunk_size":     1024,
		"doc_chunk_overlap":  200,
		"embed_dim":          3072,
	}
	if opts.MaxWorkers > 0 {
		engine["max_workers"] = opts.MaxWorkers
	}
	if opts.Concurrency > 0 && opts.MaxWorkers == 0 {
		engine["max_workers"] = opts.Concurrency
	}
	if opts.MaxTokenLength > 0 {
		engine["max_token_length"] = opts.MaxTokenLength
	}
	if cfg.MaxActiveNodes > 0 {
		engine["max_active_nodes"] = cfg.MaxActiveNodes
	}
	if cfg.MaxConcurrentExecutions > 0 {
		engine["max_concurrent_executions"] = cfg.MaxConcurrentExecutions
	}
	if len(cfg.ReviewCodeIncludePaths) > 0 {
		engine["review_code_include_paths"] = cfg.ReviewCodeIncludePaths
	}
	if len(cfg.ReviewCodeExcludePaths) > 0 {
		engine["review_code_exclude_paths"] = cfg.ReviewCodeExcludePaths
	}

	initializeOutputs := map[string]any{
		"threat_model": "threat_model.threat_model",
	}
	initializeNodes := map[string]any{
		"threat_model": map[string]any{"capabilities": []string{"memory"}},
	}
	if includeIndex {
		initializeOutputs["index"] = "index.index"
		initializeNodes["index"] = map[string]any{"capabilities": []string{"index"}}
	}
	initializeStage := map[string]any{
		"outputs": initializeOutputs,
		"nodes":   initializeNodes,
	}
	reviewStage := map[string]any{
		"depends_on": []string{"initialize"},
		"nodes": map[string]any{
			"simple_llm_review": map[string]any{"capabilities": []string{"memory", "navigation"}},
			"finding_dedup":     map[string]any{},
			"result":            map[string]any{"formats": []string{"sarif"}},
		},
	}
	triageStage := map[string]any{
		"inputs": map[string]any{"sarif": "review.sarif"},
		"nodes": map[string]any{
			"triage": map[string]any{"capabilities": []string{"memory", "navigation"}},
			"result": map[string]any{"formats": []string{"sarif"}},
		},
	}
	engine["execution"] = map[string]any{
		"inputs": map[string]any{
			"review_request": map[string]any{"mode": "code"},
		},
		"stages": map[string]any{
			"initialize": initializeStage,
			"review":     reviewStage,
			"triage":     triageStage,
		},
	}

	llmProvider := map[string]any{
		"name":     "openai",
		"model":    model,
		"base_url": baseURL,
	}
	if strings.TrimSpace(opts.ReasoningEffort) != "" {
		llmProvider["reasoning_effort"] = strings.TrimSpace(opts.ReasoningEffort)
	}
	// Top-level query settings are not merged with the packaged defaults, so
	// keep the packaged defaults here and apply explicit overrides.
	query := map[string]any{
		"similarity_top_k": 5,
		"temperature":      0.0,
		"max_tokens":       5000,
	}
	if opts.Temperature != nil {
		query["temperature"] = *opts.Temperature
	}
	if opts.MaxTokens != nil {
		query["max_tokens"] = *opts.MaxTokens
	}
	if opts.SimilarityTopK != nil && *opts.SimilarityTopK > 0 {
		query["similarity_top_k"] = *opts.SimilarityTopK
	}
	if strings.TrimSpace(opts.ReasoningEffort) != "" {
		query["reasoning_effort"] = strings.TrimSpace(opts.ReasoningEffort)
	}

	root := map[string]any{
		"metis_engine": engine,
		"memory": map[string]any{
			"backend":  "sqlite",
			"location": ".metis/memory/metis_memory.sqlite3",
		},
		"llm_provider": llmProvider,
		"embedding_provider": map[string]any{
			"name":                 "openai",
			"code_embedding_model": embedding,
			"docs_embedding_model": embedding,
			"base_url":             embedBase,
		},
		"query": query,
	}
	return yamlMarshal(root)
}
