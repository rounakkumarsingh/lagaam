package proxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// FileRecorder writes each Capture as an indented JSON file named
// <service>-<operation>-<nnn>.json in Dir. Existing files are never overwritten, so
// recording can resume in a populated directory.
type FileRecorder struct {
	dir  string
	mu   sync.Mutex
	next map[string]int
}

// NewFileRecorder creates dir if needed.
func NewFileRecorder(dir string) (*FileRecorder, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("proxy: create fixture directory: %w", err)
	}
	return &FileRecorder{dir: dir, next: map[string]int{}}, nil
}

// Record implements Recorder.
func (f *FileRecorder) Record(c Capture) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("proxy: encode capture: %w", err)
	}
	data = append(data, '\n')

	prefix := fileSafe(c.Service) + "-" + fileSafe(c.Operation)
	f.mu.Lock()
	defer f.mu.Unlock()
	for {
		f.next[prefix]++
		path := filepath.Join(f.dir, fmt.Sprintf("%s-%03d.json", prefix, f.next[prefix]))
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // the name is built by fileSafe
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("proxy: write fixture: %w", err)
		}
		_, werr := file.Write(data)
		if cerr := file.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return fmt.Errorf("proxy: write fixture: %w", werr)
		}
		return nil
	}
}

// fileSafe keeps letters, digits, '.', '_' and '-', so a hostile operation name cannot
// escape the fixture directory.
func fileSafe(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
			return r
		}
		return '_'
	}, s)
	if s == "" {
		return "_"
	}
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}
