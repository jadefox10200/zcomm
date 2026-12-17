package storage

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jadefox10200/missiv/backend/internal/models"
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

func TestConversationMivEncryptionFlags(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "zcomm.db")
	store, err := NewSQLiteStorage(dbPath)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	_, err = store.db.Exec(`INSERT INTO accounts (id, username, password_hash, display_name, birthday_hash, first_pet_name_hash, mother_maiden_hash, created_at, updated_at)
			VALUES ('account', 'user', '', '', '', '', '', ?, ?)`, now, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"sender", "recipient", "cc"} {
		_, err = store.db.Exec(`INSERT INTO desks (id, account_id, display_name, public_key, private_key, created_at)
				VALUES (?, 'account', '', '', '', ?)`, id, now)
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err = store.db.Exec(`INSERT INTO conversations (id, desk_id, other_desk_id, subject, created_at, updated_at)
			VALUES ('conversation', 'sender', 'recipient', '', ?, ?)`, now, now)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		id         string
		owner      string
		from       string
		mivType    models.MivType
		rejectedID string
		rejected   bool
		encrypted  bool
	}{
		{"original-sender", "sender", "sender", models.MivTypeMiv, "", false, true},
		{"original-recipient", "recipient", "sender", models.MivTypeMiv, "", false, true},
		{"original-cc", "cc", "sender", models.MivTypeCC, "", true, true},
		{"rejection-sender", "sender", "sender", models.MivTypeMiv, "original", false, false},
		{"rejection-recipient", "recipient", "sender", models.MivTypeMiv, "original", false, true},
		{"rejection-cc", "cc", "sender", models.MivTypeCC, "original", true, false},
	}
	for i, tc := range cases {
		miv := &models.ConversationMiv{
			ID: tc.id, ConversationID: "conversation", SeqNo: i + 1,
			Owner: tc.owner, From: tc.from, To: "recipient", ArrowTo: tc.owner,
			Type: tc.mivType, Body: "body", State: models.StateIN,
			IsEncrypted: tc.encrypted, RejectedMivID: tc.rejectedID, IsViaRejected: tc.rejected,
		}
		if err := store.CreateConversationMiv(miv); err != nil {
			t.Fatal(err)
		}
	}

	check := func() {
		t.Helper()
		for _, tc := range cases {
			miv, err := store.GetConversationMiv(tc.id)
			if err != nil {
				t.Fatal(err)
			}
			if miv.IsEncrypted != tc.encrypted {
				t.Errorf("%s: got encrypted=%v, want %v", tc.id, miv.IsEncrypted, tc.encrypted)
			}
		}
		for _, owner := range []string{"sender", "recipient", "cc"} {
			mivs, err := store.GetConversationMivs("conversation", owner)
			if err != nil {
				t.Fatal(err)
			}
			seen := make(map[string]bool)
			for _, miv := range mivs {
				seen[miv.ID] = true
				for _, tc := range cases {
					if miv.ID == tc.id && miv.IsEncrypted != tc.encrypted {
						t.Errorf("list %s: got encrypted=%v, want %v", tc.id, miv.IsEncrypted, tc.encrypted)
					}
				}
			}
			for _, tc := range cases {
				if tc.owner == owner && !seen[tc.id] {
					t.Errorf("list %s: missing %s", owner, tc.id)
				}
			}
		}
	}

	check()
	// Simulate rows written by the old SQLite implementation.
	if _, err := store.db.Exec(`UPDATE conversation_mivs SET is_encrypted = 0`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`DELETE FROM schema_migrations WHERE name = 'conversation_encryption_flags'`); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = NewSQLiteStorage(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	check()
	plain := &models.ConversationMiv{
		ID: "new-plaintext", ConversationID: "conversation", SeqNo: 7,
		Owner: "recipient", From: "sender", To: "recipient", ArrowTo: "recipient",
		Type: models.MivTypeMiv, Body: "plaintext", State: models.StateIN,
	}
	if err := store.CreateConversationMiv(plain); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = NewSQLiteStorage(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	check()
	got, err := store.GetConversationMiv(plain.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.IsEncrypted {
		t.Error("new plaintext message was reclassified on restart")
	}
}
