package storage

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNewSQLiteStorage_CreatesParentDir(t *testing.T) {
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "missing", "zcomm.db")

	if _, err := os.Stat(filepath.Dir(dbPath)); err == nil {
		t.Fatalf("parent directory should not exist before the test starts")
	}

	storage, err := NewSQLiteStorage(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStorage should create missing parent directories: %v", err)
	}
	defer storage.Close()

	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("database file should exist after initialization: %v", err)
	}
}
