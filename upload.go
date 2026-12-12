package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const maxUploadMemory int64 = 16 << 20 // 16MB in-memory cap before spilling to temp files

type uploadResponse struct {
	Success  bool   `json:"success"`
	Filename string `json:"filename,omitempty"`
	Size     int64  `json:"size,omitempty"`
	Error    string `json:"error,omitempty"`
}

func uploadHandler(destDir string, maxSize int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(uploadResponse{Error: "method not allowed"})
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxSize)

		memLimit := maxUploadMemory
		if maxSize < memLimit {
			memLimit = maxSize
		}
		if memLimit < 0 {
			memLimit = 0
		}

		// Register cleanup before ParseMultipartForm because malformed query
		// strings can populate r.MultipartForm while still returning an error.
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()

		if err := r.ParseMultipartForm(memLimit); err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				_ = json.NewEncoder(w).Encode(uploadResponse{Error: "file too large"})
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(uploadResponse{Error: "invalid multipart form"})
			return
		}

		file, header, err := r.FormFile("file")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(uploadResponse{Error: "no file provided"})
			return
		}
		defer file.Close()

		filename := safeFilename(header.Filename)
		if filename == "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(uploadResponse{Error: "invalid filename"})
			return
		}

		subdir, ok := cleanUploadSubdir(r.FormValue("path"))
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(uploadResponse{Error: "invalid upload path"})
			return
		}

		targetDir := destDir
		if subdir != "" {
			targetDir = filepath.Join(destDir, filepath.FromSlash(subdir))
			if !isWithinDir(destDir, targetDir) {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(uploadResponse{Error: "invalid upload path"})
				return
			}
			if err := os.MkdirAll(targetDir, 0755); err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(uploadResponse{Error: "failed to create directory"})
				return
			}
		}

		dst, destPath, err := createUniqueFile(targetDir, filename)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(uploadResponse{Error: "failed to create file"})
			return
		}

		size, err := io.Copy(dst, file)
		if err != nil {
			_ = dst.Close()
			_ = os.Remove(destPath)
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(uploadResponse{Error: "failed to save file"})
			return
		}

		if err := dst.Close(); err != nil {
			_ = os.Remove(destPath)
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(uploadResponse{Error: "failed to save file"})
			return
		}

		_ = json.NewEncoder(w).Encode(uploadResponse{
			Success:  true,
			Filename: filepath.Base(destPath),
			Size:     size,
		})
	})
}

func isWithinDir(rootDir, target string) bool {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return false
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

var safeFilenameRe = regexp.MustCompile(`[^a-zA-Z0-9._-]`)

func safeFilename(name string) string {
	if name == "" || strings.ContainsRune(name, 0) {
		return ""
	}
	name = strings.ReplaceAll(name, "\\", "/")
	if strings.HasSuffix(name, "/") {
		return ""
	}
	name = path.Base(name)
	if name == "." || name == ".." || name == "/" {
		return ""
	}
	if strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return ""
	}
	name = safeFilenameRe.ReplaceAllString(name, "_")
	name = strings.TrimLeft(name, ".")
	if name == "" || strings.HasSuffix(name, ".") {
		return ""
	}
	if isWindowsReservedName(name) {
		return ""
	}
	return name
}

func isWindowsReservedName(name string) bool {
	stem := name
	if i := strings.IndexByte(stem, '.'); i >= 0 {
		stem = stem[:i]
	}
	switch strings.ToUpper(stem) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	}
	return false
}

func cleanUploadSubdir(raw string) (string, bool) {
	if raw == "" {
		return "", true
	}
	if strings.ContainsAny(raw, "\\\x00") {
		return "", false
	}
	trimmed := strings.Trim(raw, "/")
	if trimmed == "" {
		return "", true
	}
	parts := strings.Split(trimmed, "/")
	cleaned := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" {
			continue
		}
		if seg == "." || seg == ".." {
			return "", false
		}
		safe := safeFilename(seg)
		if safe == "" {
			return "", false
		}
		cleaned = append(cleaned, safe)
	}
	return strings.Join(cleaned, "/"), true
}

func createUniqueFile(dir, name string) (*os.File, string, error) {
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)

	for i := 0; i < 1000; i++ {
		candidate := name
		if i > 0 {
			candidate = fmt.Sprintf("%s_%d%s", base, i, ext)
		}
		destPath := filepath.Join(dir, candidate)
		f, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err == nil {
			return f, destPath, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, "", err
		}
	}
	return nil, "", errors.New("too many duplicate filenames")
}

func parseSize(s string) (int64, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if s == "" {
		return 0, errors.New("size cannot be empty")
	}

	suffixes := []struct {
		suffix string
		mult   int64
	}{
		{"GB", 1024 * 1024 * 1024},
		{"MB", 1024 * 1024},
		{"KB", 1024},
		{"B", 1},
	}

	for _, entry := range suffixes {
		if strings.HasSuffix(s, entry.suffix) {
			numStr := strings.TrimSuffix(s, entry.suffix)
			num, err := strconv.ParseInt(numStr, 10, 64)
			if err != nil {
				return 0, err
			}
			if num <= 0 {
				return 0, fmt.Errorf("size must be positive: %q", s)
			}
			if num > math.MaxInt64/entry.mult {
				return 0, fmt.Errorf("size overflows int64: %q", s)
			}
			return num * entry.mult, nil
		}
	}

	num, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, err
	}
	if num <= 0 {
		return 0, fmt.Errorf("size must be positive: %q", s)
	}
	return num, nil
}
