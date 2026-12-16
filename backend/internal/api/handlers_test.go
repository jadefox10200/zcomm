package api

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/jadefox10200/missiv/backend/internal/crypto"
	"github.com/jadefox10200/missiv/backend/internal/models"
	"github.com/jadefox10200/missiv/backend/internal/storage"
)

// testPNGData represents a valid 1x1 PNG image
var testPNGData = []byte{
	0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, // PNG signature
	0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, // IHDR chunk
	0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
	0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
	0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41,
	0x54, 0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00,
	0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D,
	0xB4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E,
	0x44, 0xAE, 0x42, 0x60, 0x82,
}

// createAttachmentRequest creates an authenticated multipart form request with the given image data.
func createAttachmentRequest(imageData []byte, filename string, token string, deskID string) (*http.Request, error) {
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	if deskID != "" {
		if err := writer.WriteField("desk_id", deskID); err != nil {
			return nil, err
		}
	}

	// Create form file with proper content type header
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", `form-data; name="upload"; filename="`+filename+`"`)
	h.Set("Content-Type", "image/png")
	part, err := writer.CreatePart(h)
	if err != nil {
		return nil, err
	}

	_, err = io.Copy(part, bytes.NewReader(imageData))
	if err != nil {
		return nil, err
	}

	err = writer.Close()
	if err != nil {
		return nil, err
	}

	req := httptest.NewRequest(http.MethodPost, "/api/attachments", body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+token)
	req.Host = "localhost:8080"

	return req, nil
}

func newAuthenticatedTestServer(t *testing.T) (*Server, string, string, string) {
	t.Helper()

	gin.SetMode(gin.TestMode)
	tokenStore = make(map[string]string)

	store := storage.NewMemoryStorage()
	account := &models.Account{
		Username:     "tester",
		PasswordHash: "hash",
		DisplayName:  "Tester",
		Role:         models.AccountRoleUser,
		Status:       models.AccountStatusActive,
		Desks:        []string{},
		ActiveDesk:   "",
	}
	if err := store.CreateAccount(account); err != nil {
		t.Fatalf("failed to create account: %v", err)
	}

	var privateKey [32]byte
	privateKey[0] = 1
	desk := &models.Desk{
		ID:        "5551234567",
		AccountID: account.ID,
		Name:      "Primary Desk",
		PublicKey: crypto.PublicKeyToBase64([32]byte{}),
	}
	if err := store.CreateDesk(desk, privateKey); err != nil {
		t.Fatalf("failed to create desk: %v", err)
	}
	account.ActiveDesk = desk.ID
	account.Desks = []string{desk.ID}
	if err := store.UpdateAccount(account); err != nil {
		t.Fatalf("failed to update account: %v", err)
	}

	token := "test-token"
	tokenStore[token] = account.ID

	server := NewServerWithStorage(store)
	return server, token, account.ID, desk.ID
}

func TestUploadAttachment_ReturnsAttachmentMetadata(t *testing.T) {
	// Set Gin to test mode
	server, token, _, deskID := newAuthenticatedTestServer(t)

	// Create a temporary directory for uploads
	tmpDir := t.TempDir()
	os.Setenv("ATTACHMENT_DIR", tmpDir)
	defer os.Unsetenv("ATTACHMENT_DIR")

	// Create request
	req, err := createAttachmentRequest(testPNGData, "test.png", token, deskID)
	if err != nil {
		t.Fatalf("Failed to create upload request: %v", err)
	}

	// Create response recorder
	w := httptest.NewRecorder()

	// Perform request
	server.router.ServeHTTP(w, req)

	// Check response code
	if w.Code != http.StatusOK {
		t.Errorf("Expected status code %d, got %d", http.StatusOK, w.Code)
		t.Logf("Response body: %s", w.Body.String())
		return
	}

	// Parse response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatalf("Failed to parse response: %v", err)
	}

	// Check that attachment metadata is present
	attachmentID, ok := response["id"].(string)
	if !ok || attachmentID == "" {
		t.Fatalf("Expected 'id' field in response, got: %v", response)
	}
	if response["uploaded_by"] != deskID {
		t.Fatalf("Expected uploaded_by to match active desk, got: %v", response["uploaded_by"])
	}
	if response["original_filename"] != "test.png" {
		t.Fatalf("Expected original filename to be preserved, got: %v", response["original_filename"])
	}

	// Verify the file was actually saved
	savedPath := filepath.Join(tmpDir, response["stored_filename"].(string))
	if _, err := os.Stat(savedPath); os.IsNotExist(err) {
		t.Errorf("Expected file to be saved at %s, but it doesn't exist", savedPath)
	}
}

func TestTaskLifecycle_CreateListAndUpdateStatus(t *testing.T) {
	server, token, _, deskID := newAuthenticatedTestServer(t)

	createReq := httptest.NewRequest(http.MethodPost, "/api/tasks?desk_id="+deskID, bytes.NewBufferString(`{"title":"Pick up milk","description":"Grab two liters","location":"Corner Market","contact_name":"Store Clerk","scheduled_for":"2025-12-02T09:00:00Z"}`))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("Authorization", "Bearer "+token)
	createReq.Host = "localhost:8080"

	createRec := httptest.NewRecorder()
	server.router.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("expected task creation to succeed, got %d: %s", createRec.Code, createRec.Body.String())
	}

	var created map[string]interface{}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("failed to parse created task: %v", err)
	}
	if created["title"] != "Pick up milk" {
		t.Fatalf("expected title to be preserved, got %v", created["title"])
	}
	id, ok := created["id"].(string)
	if !ok || id == "" {
		t.Fatalf("expected task id in response, got %v", created["id"])
	}

	listReq := httptest.NewRequest(http.MethodGet, "/api/tasks?desk_id="+deskID, nil)
	listReq.Header.Set("Authorization", "Bearer "+token)
	listReq.Host = "localhost:8080"

	listRec := httptest.NewRecorder()
	server.router.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("expected listing tasks to succeed, got %d: %s", listRec.Code, listRec.Body.String())
	}

	var listResp map[string]interface{}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("failed to parse task list: %v", err)
	}
	items, ok := listResp["tasks"].([]interface{})
	if !ok || len(items) == 0 {
		t.Fatalf("expected task list to contain an item, got %v", listResp)
	}

	updateReq := httptest.NewRequest(http.MethodPut, "/api/tasks/"+id+"/status?desk_id="+deskID, bytes.NewBufferString(`{"status":"accepted"}`))
	updateReq.Header.Set("Content-Type", "application/json")
	updateReq.Header.Set("Authorization", "Bearer "+token)
	updateReq.Host = "localhost:8080"

	updateRec := httptest.NewRecorder()
	server.router.ServeHTTP(updateRec, updateReq)
	if updateRec.Code != http.StatusOK {
		t.Fatalf("expected task status update to succeed, got %d: %s", updateRec.Code, updateRec.Body.String())
	}

	var updated map[string]interface{}
	if err := json.Unmarshal(updateRec.Body.Bytes(), &updated); err != nil {
		t.Fatalf("failed to parse updated task: %v", err)
	}
	if updated["status"] != "accepted" {
		t.Fatalf("expected task status to be accepted, got %v", updated["status"])
	}
}

func TestTaskEndpoints_RejectUnauthorizedAccountAndInvalidStatus(t *testing.T) {
	server, token, _, deskID := newAuthenticatedTestServer(t)

	createReq := httptest.NewRequest(http.MethodPost, "/api/tasks?desk_id="+deskID, bytes.NewBufferString(`{"title":"Protected task","scheduled_for":"2025-12-02T09:00:00Z"}`))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("Authorization", "Bearer "+token)
	createReq.Host = "localhost:8080"

	createRec := httptest.NewRecorder()
	server.router.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("expected task creation to succeed, got %d: %s", createRec.Code, createRec.Body.String())
	}

	var created models.Task
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("failed to parse created task: %v", err)
	}

	store := server.storage
	otherAccount := &models.Account{
		Username:     "other",
		PasswordHash: "hash",
		DisplayName:  "Other",
		Role:         models.AccountRoleUser,
		Status:       models.AccountStatusActive,
		Desks:        []string{},
		ActiveDesk:   "",
	}
	if err := store.CreateAccount(otherAccount); err != nil {
		t.Fatalf("failed to create second account: %v", err)
	}
	var privateKey [32]byte
	privateKey[0] = 2
	otherDesk := &models.Desk{
		ID:        "5557654321",
		AccountID: otherAccount.ID,
		Name:      "Other Desk",
		PublicKey: crypto.PublicKeyToBase64([32]byte{}),
	}
	if err := store.CreateDesk(otherDesk, privateKey); err != nil {
		t.Fatalf("failed to create second desk: %v", err)
	}
	otherAccount.ActiveDesk = otherDesk.ID
	otherAccount.Desks = []string{otherDesk.ID}
	if err := store.UpdateAccount(otherAccount); err != nil {
		t.Fatalf("failed to update second account: %v", err)
	}
	otherToken := "other-test-token"
	tokenStore[otherToken] = otherAccount.ID

	listReq := httptest.NewRequest(http.MethodGet, "/api/tasks?desk_id="+deskID, nil)
	listReq.Header.Set("Authorization", "Bearer "+otherToken)
	listReq.Host = "localhost:8080"
	listRec := httptest.NewRecorder()
	server.router.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusForbidden {
		t.Fatalf("expected cross-account task listing to be forbidden, got %d: %s", listRec.Code, listRec.Body.String())
	}

	statusReq := httptest.NewRequest(http.MethodPut, "/api/tasks/"+created.ID+"/status", bytes.NewBufferString(`{"status":"accepted"}`))
	statusReq.Header.Set("Content-Type", "application/json")
	statusReq.Header.Set("Authorization", "Bearer "+otherToken)
	statusReq.Host = "localhost:8080"
	statusRec := httptest.NewRecorder()
	server.router.ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusForbidden {
		t.Fatalf("expected cross-account task status update to be forbidden, got %d: %s", statusRec.Code, statusRec.Body.String())
	}

	invalidReq := httptest.NewRequest(http.MethodPut, "/api/tasks/"+created.ID+"/status", bytes.NewBufferString(`{"status":"bogus"}`))
	invalidReq.Header.Set("Content-Type", "application/json")
	invalidReq.Header.Set("Authorization", "Bearer "+token)
	invalidReq.Host = "localhost:8080"
	invalidRec := httptest.NewRecorder()
	server.router.ServeHTTP(invalidRec, invalidReq)
	if invalidRec.Code != http.StatusBadRequest {
		t.Fatalf("expected invalid task status to be rejected, got %d: %s", invalidRec.Code, invalidRec.Body.String())
	}
}

func TestDownloadAttachment_ReturnsFileContents(t *testing.T) {
	server, token, _, deskID := newAuthenticatedTestServer(t)
	tmpDir := t.TempDir()
	os.Setenv("ATTACHMENT_DIR", tmpDir)
	defer os.Unsetenv("ATTACHMENT_DIR")

	uploadReq, err := createAttachmentRequest(testPNGData, "test.png", token, deskID)
	if err != nil {
		t.Fatalf("Failed to create upload request: %v", err)
	}

	uploadRec := httptest.NewRecorder()
	server.router.ServeHTTP(uploadRec, uploadReq)
	if uploadRec.Code != http.StatusOK {
		t.Fatalf("Expected upload to succeed, got %d: %s", uploadRec.Code, uploadRec.Body.String())
	}

	var uploadResponse map[string]interface{}
	if err := json.Unmarshal(uploadRec.Body.Bytes(), &uploadResponse); err != nil {
		t.Fatalf("Failed to parse upload response: %v", err)
	}
	attachmentID := uploadResponse["id"].(string)

	conv := &models.Conversation{Subject: "Attachment test", DeskID: deskID}
	if err := server.storage.CreateConversation(conv); err != nil {
		t.Fatalf("Failed to create conversation: %v", err)
	}

	miv := &models.ConversationMiv{
		ConversationID: conv.ID,
		Owner:          deskID,
		SeqNo:          1,
		From:           deskID,
		To:             deskID,
		ArrowTo:        deskID,
		Type:           models.MivTypeMiv,
		Subject:        conv.Subject,
		Body:           "encrypted-body",
		State:          models.StateIN,
		IsEncrypted:    true,
	}
	if err := server.storage.CreateConversationMiv(miv); err != nil {
		t.Fatalf("Failed to create conversation miv: %v", err)
	}

	if err := server.storage.AssignAttachmentsToConversation(conv.ID, miv.SeqNo, []string{attachmentID}); err != nil {
		t.Fatalf("Failed to assign attachment: %v", err)
	}

	downloadReq := httptest.NewRequest(http.MethodGet, "/api/attachments/"+attachmentID+"?desk_id="+deskID, nil)
	downloadReq.Header.Set("Authorization", "Bearer "+token)
	downloadReq.Host = "localhost:8080"
	downloadRec := httptest.NewRecorder()
	server.router.ServeHTTP(downloadRec, downloadReq)

	if downloadRec.Code != http.StatusOK {
		t.Fatalf("Expected download to succeed, got %d: %s", downloadRec.Code, downloadRec.Body.String())
	}

	if !bytes.Equal(downloadRec.Body.Bytes(), testPNGData) {
		t.Fatalf("Downloaded attachment bytes did not match uploaded bytes")
	}
}

func TestUploadAttachment_UsesDeskIDWhenNoActiveDesk(t *testing.T) {
	server, token, accountID, deskID := newAuthenticatedTestServer(t)

	account, err := server.storage.GetAccountByID(accountID)
	if err != nil {
		t.Fatalf("failed to load account: %v", err)
	}
	account.ActiveDesk = ""
	if err := server.storage.UpdateAccount(account); err != nil {
		t.Fatalf("failed to clear active desk: %v", err)
	}

	tmpDir := t.TempDir()
	os.Setenv("ATTACHMENT_DIR", tmpDir)
	defer os.Unsetenv("ATTACHMENT_DIR")

	req, err := createAttachmentRequest(testPNGData, "desk-scoped.png", token, deskID)
	if err != nil {
		t.Fatalf("Failed to create upload request: %v", err)
	}

	w := httptest.NewRecorder()
	server.router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected upload to succeed with explicit desk_id, got %d: %s", w.Code, w.Body.String())
	}

	var response map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("Failed to parse response: %v", err)
	}
	if response["uploaded_by"] != deskID {
		t.Fatalf("Expected uploaded_by to match provided desk_id, got: %v", response["uploaded_by"])
	}
}

func TestDownloadAttachment_UsesDeskIDWhenNoActiveDesk(t *testing.T) {
	server, token, accountID, deskID := newAuthenticatedTestServer(t)
	tmpDir := t.TempDir()
	os.Setenv("ATTACHMENT_DIR", tmpDir)
	defer os.Unsetenv("ATTACHMENT_DIR")

	uploadReq, err := createAttachmentRequest(testPNGData, "test.png", token, deskID)
	if err != nil {
		t.Fatalf("Failed to create upload request: %v", err)
	}

	uploadRec := httptest.NewRecorder()
	server.router.ServeHTTP(uploadRec, uploadReq)
	if uploadRec.Code != http.StatusOK {
		t.Fatalf("Expected upload to succeed, got %d: %s", uploadRec.Code, uploadRec.Body.String())
	}

	var uploadResponse map[string]interface{}
	if err := json.Unmarshal(uploadRec.Body.Bytes(), &uploadResponse); err != nil {
		t.Fatalf("Failed to parse upload response: %v", err)
	}
	attachmentID := uploadResponse["id"].(string)

	conv := &models.Conversation{Subject: "Attachment test", DeskID: deskID}
	if err := server.storage.CreateConversation(conv); err != nil {
		t.Fatalf("Failed to create conversation: %v", err)
	}

	miv := &models.ConversationMiv{
		ConversationID: conv.ID,
		Owner:          deskID,
		SeqNo:          1,
		From:           deskID,
		To:             deskID,
		ArrowTo:        deskID,
		Type:           models.MivTypeMiv,
		Subject:        conv.Subject,
		Body:           "encrypted-body",
		State:          models.StateIN,
		IsEncrypted:    true,
	}
	if err := server.storage.CreateConversationMiv(miv); err != nil {
		t.Fatalf("Failed to create conversation miv: %v", err)
	}

	if err := server.storage.AssignAttachmentsToConversation(conv.ID, miv.SeqNo, []string{attachmentID}); err != nil {
		t.Fatalf("Failed to assign attachment: %v", err)
	}

	account, err := server.storage.GetAccountByID(accountID)
	if err != nil {
		t.Fatalf("failed to load account: %v", err)
	}
	account.ActiveDesk = ""
	if err := server.storage.UpdateAccount(account); err != nil {
		t.Fatalf("failed to clear active desk: %v", err)
	}

	downloadReq := httptest.NewRequest(http.MethodGet, "/api/attachments/"+attachmentID+"?desk_id="+deskID, nil)
	downloadReq.Header.Set("Authorization", "Bearer "+token)
	downloadReq.Host = "localhost:8080"
	downloadRec := httptest.NewRecorder()
	server.router.ServeHTTP(downloadRec, downloadReq)

	if downloadRec.Code != http.StatusOK {
		t.Fatalf("Expected download to succeed with explicit desk_id, got %d: %s", downloadRec.Code, downloadRec.Body.String())
	}
}
