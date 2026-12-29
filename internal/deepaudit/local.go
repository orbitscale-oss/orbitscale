package deepaudit

import (
	"archive/zip"
	"cmp"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// LocalRepository is one repository directory visible under Config.RepoRoot.
type LocalRepository struct {
	Name      string    `json:"name"`
	ID        string    `json:"id"`
	Path      string    `json:"-"`
	UpdatedAt time.Time `json:"updated_at"`
	HasGit    bool      `json:"has_git"`
}

// LocalRepositories lists immediate repository directories beneath RepoRoot.
// Prefer LocalRepositoriesForOrg for tenant-facing endpoints.
func (c *Client) LocalRepositories() []LocalRepository {
	return c.LocalRepositoriesForOrg("")
}

// LocalRepositoriesForOrg lists repository directories scoped to orgID when
// an org namespace subdirectory exists under RepoRoot, plus flat non-UUID
// shared operator directories so other tenants' UUID directories stay hidden.
func (c *Client) LocalRepositoriesForOrg(orgID string) []LocalRepository {
	if c == nil || strings.TrimSpace(c.cfg.RepoRoot) == "" {
		return []LocalRepository{}
	}
	seen := map[string]struct{}{}
	out := make([]LocalRepository, 0)
	addDir := func(base string, skipUUID bool) {
		entries, err := os.ReadDir(base)
		if err != nil {
			return
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			name := entry.Name()
			if strings.HasPrefix(name, ".") || (skipUUID && looksLikeUUID(name)) {
				continue
			}
			if _, exists := seen[name]; exists {
				continue
			}
			info, err := entry.Info()
			if err != nil {
				continue
			}
			path := filepath.Join(base, name)
			_, gitErr := os.Stat(filepath.Join(path, ".git"))
			seen[name] = struct{}{}
			out = append(out, LocalRepository{
				Name: name, ID: "local:" + name, Path: path,
				UpdatedAt: info.ModTime().UTC(), HasGit: gitErr == nil,
			})
		}
	}
	if ns := strings.TrimSpace(orgID); ns != "" {
		addDir(filepath.Join(c.cfg.RepoRoot, safePathSegment(ns)), false)
		addDir(c.cfg.RepoRoot, true)
	} else {
		addDir(c.cfg.RepoRoot, false)
	}
	slices.SortFunc(out, func(a, b LocalRepository) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// ResolveLocalRepository validates a repository name and returns its path
// under the configured RepoRoot without allowing traversal or symlink escapes.
func (c *Client) ResolveLocalRepository(name string) (string, error) {
	return c.ResolveLocalRepositoryForOrg("", name)
}

// ResolveLocalRepositoryForOrg validates a repository name under
// RepoRoot/<orgID> first, falling back to flat non-UUID directories under
// RepoRoot so shared operator repos stay accessible while tenant UUID
// directories remain isolated.
func (c *Client) ResolveLocalRepositoryForOrg(orgID, name string) (string, error) {
	if c == nil || strings.TrimSpace(c.cfg.RepoRoot) == "" {
		return "", errors.New("DeepAudit repository root is not configured")
	}
	name = strings.TrimSpace(name)
	name = strings.TrimPrefix(name, "local:")
	name = strings.Trim(name, "/")
	if name == "" || name == "." || name == ".." || strings.Contains(name, "/") || strings.Contains(name, "\\") {
		return "", errors.New("invalid local repository name")
	}
	absRoot, err := filepath.Abs(c.cfg.RepoRoot)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = resolved
	}
	tryUnder := func(base string) (string, error) {
		if resolved, err := filepath.EvalSymlinks(base); err == nil {
			base = resolved
		}
		root, err := os.OpenRoot(base)
		if err != nil {
			return "", os.ErrNotExist
		}
		defer root.Close()
		info, err := root.Stat(name)
		if err != nil {
			return "", os.ErrNotExist
		}
		if !info.IsDir() {
			return "", errors.New("local repository is not a directory")
		}
		target := filepath.Join(base, name)
		real, err := filepath.EvalSymlinks(target)
		if err != nil {
			return "", err
		}
		rel, err := filepath.Rel(base, real)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", errors.New("local repository escapes the configured repository root")
		}
		return real, nil
	}
	if ns := strings.TrimSpace(orgID); ns != "" {
		orgRoot := filepath.Join(absRoot, safePathSegment(ns))
		if real, err := tryUnder(orgRoot); err == nil {
			return real, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		if looksLikeUUID(name) {
			return "", errors.New("local repository does not exist")
		}
	}
	real, err := tryUnder(absRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", errors.New("local repository does not exist")
		}
		return "", err
	}
	if strings.TrimSpace(orgID) != "" && (filepath.Dir(real) != absRoot || looksLikeUUID(filepath.Base(real))) {
		return "", errors.New("local repository escapes the shared repository directory")
	}
	return real, nil
}

func looksLikeUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// ArchiveLocalRepository creates a full-content zip archive of a local
// repository under ZipStagingRoot. The caller owns the returned cleanup
// function and should defer it after upload.
func (c *Client) ArchiveLocalRepository(ctx context.Context, orgID, name string) (string, func(), error) {
	repoPath, err := c.ResolveLocalRepositoryForOrg(orgID, name)
	if err != nil {
		return "", nil, err
	}
	stageRoot := strings.TrimSpace(c.cfg.ZipStagingRoot)
	if stageRoot == "" && strings.TrimSpace(c.cfg.WorkspaceRoot) != "" {
		stageRoot = filepath.Join(c.cfg.WorkspaceRoot, "zips")
	}
	if stageRoot == "" {
		stageRoot = filepath.Join(os.TempDir(), "orbitscale-deepaudit")
	}
	namespace := safePathSegment(orgID)
	dir := filepath.Join(stageRoot, namespace)
	if err := ensureDir(dir); err != nil {
		return "", nil, err
	}
	tmp, err := os.CreateTemp(dir, "repo-*.zip")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() {
		_ = os.Remove(tmp.Name())
	}
	zw := zip.NewWriter(tmp)
	walkErr := filepath.WalkDir(repoPath, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if path == repoPath {
			return nil
		}
		rel, err := filepath.Rel(repoPath, path)
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		header, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		header.Name = filepath.ToSlash(rel)
		header.Method = zip.Deflate
		header.UncompressedSize64 = uint64(info.Size())
		writer, err := zw.CreateHeader(header)
		if err != nil {
			return err
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(writer, file)
		closeErr := file.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
	closeZipErr := zw.Close()
	closeFileErr := tmp.Close()
	if walkErr != nil || closeZipErr != nil || closeFileErr != nil {
		cleanup()
		if walkErr != nil {
			return "", nil, walkErr
		}
		if closeZipErr != nil {
			return "", nil, closeZipErr
		}
		return "", nil, closeFileErr
	}
	return tmp.Name(), cleanup, nil
}

func safePathSegment(value string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(value) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "default"
	}
	return b.String()
}

// WorkspaceDir returns a tenant-scoped workspace directory beneath
// WorkspaceRoot, creating it if needed.
func (c *Client) WorkspaceDir(orgID, taskID string) (string, error) {
	if c == nil || strings.TrimSpace(c.cfg.WorkspaceRoot) == "" {
		return "", errors.New("DeepAudit workspace root is not configured")
	}
	dir := filepath.Join(c.cfg.WorkspaceRoot, safePathSegment(orgID), safePathSegment(taskID))
	if err := ensureDir(dir); err != nil {
		return "", err
	}
	return dir, nil
}
