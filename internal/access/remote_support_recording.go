// Package access — remote-support session recording upload pipeline.
//
// The admin browser uses MediaRecorder to capture the inbound WebRTC video
// stream, then streams chunks (typically every 5 s) to the access service.
// We append each chunk byte-for-byte to a per-session WebM file on local
// disk; each MediaRecorder timeslice yields a standalone WebM segment that
// concatenates into a playable file with no remuxing required.
//
// Storage is local-filesystem in this iteration. The handler talks through
// `recordingStore` so a future S3 / GCS backend can swap in without
// changing the HTTP surface.
package access

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// recordingStore is the storage backend the recording handlers talk to.
// Decoupled so a non-filesystem backend (S3, etc.) drops in later.
type recordingStore interface {
	// Append writes the chunk bytes to the recording for sessionID at the
	// supplied chunk index. Index is monotonically increasing and used
	// only for ordering — Append doesn't have to materialize per-chunk
	// files. Returns the number of bytes written.
	Append(sessionID string, chunkIndex int, body io.Reader) (int64, error)
	// Open returns a reader for the assembled recording.
	Open(sessionID string) (io.ReadCloser, int64, error)
	// Key returns the storage key (relative path) of the recording, used
	// to populate recording_storage_key.
	Key(sessionID string) string
	// Delete removes every byte the store holds for this session. Used
	// by the retention sweeper to purge expired recordings without
	// dropping the audit row in remote_support_sessions. Idempotent — a
	// missing session must succeed.
	Delete(sessionID string) error
}

// filesystemRecordingStore writes per-session WebM files under a root
// directory. Concurrent appends to the same session are serialized via
// OS append-mode opens.
//
// When ring is non-nil the store transparently encrypts each chunk
// with the keyring's active key before write, and decrypts on Open by
// resolving each frame's key id back through the ring. See
// recording_crypto.go for the framing + rotation details.
type filesystemRecordingStore struct {
	root string
	ring *recordingKeyring
}

// newFilesystemRecordingStore constructs the store with optional
// encryption-at-rest. ring may be nil (plaintext on disk) or an
// enabled keyring.
func newFilesystemRecordingStore(root string, ring *recordingKeyring) (*filesystemRecordingStore, error) {
	if root == "" {
		return nil, errors.New("recordings root path required")
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, fmt.Errorf("create recordings root: %w", err)
	}
	return &filesystemRecordingStore{root: root, ring: ring}, nil
}

func (s *filesystemRecordingStore) path(sessionID string) string {
	// session IDs are UUIDs; we still sanitize defensively so a future
	// callsite can't slip a "../" into the filename.
	safe := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9', r == '-', r == '_':
			return r
		}
		return '_'
	}, sessionID)
	return filepath.Join(s.root, safe, "recording.webm")
}

func (s *filesystemRecordingStore) Key(sessionID string) string {
	return filepath.Join(filepath.Base(s.root), sessionID, "recording.webm")
}

func (s *filesystemRecordingStore) Append(sessionID string, _ int, body io.Reader) (n int64, err error) {
	full := s.path(sessionID)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return 0, err
	}
	f, err := os.OpenFile(full, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return 0, err
	}
	// Surface a Close error on the success path: for a writable file, buffered
	// writes may only fail when the handle is closed, and dropping that error
	// would silently truncate the recording.
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()

	if s.ring == nil {
		// Plaintext mode — back-compat for deployments without an
		// encryption key configured. Stream the body through unchanged.
		return io.Copy(f, body)
	}

	// Encrypted mode: buffer the chunk so we can encrypt it as a single
	// frame under the keyring's active key. Cap matches the HTTP-layer
	// 50 MiB chunk limit so a runaway caller can't OOM us here either.
	activeID := s.ring.ActiveID()
	master, err := s.ring.masterFor(activeID)
	if err != nil {
		return 0, err
	}
	aead, err := newRecordingAEAD(master, sessionID)
	if err != nil {
		return 0, err
	}
	limited := io.LimitReader(body, maxRecordingChunkBytes+1)
	plaintext, err := io.ReadAll(limited)
	if err != nil {
		return 0, err
	}
	if int64(len(plaintext)) > maxRecordingChunkBytes {
		return 0, errors.New("chunk exceeds maxRecordingChunkBytes")
	}
	frame, err := aead.encryptChunk(activeID, plaintext)
	if err != nil {
		return 0, err
	}
	written, err := f.Write(frame)
	if err != nil {
		return 0, err
	}
	// The recorded byte count is the plaintext length so the on-the-wire
	// recording_size_bytes column reflects what admins actually
	// downloaded, not the (slightly larger) on-disk encrypted size.
	_ = written
	return int64(len(plaintext)), nil
}

func (s *filesystemRecordingStore) Open(sessionID string) (io.ReadCloser, int64, error) {
	full := s.path(sessionID)
	fi, err := os.Stat(full)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(full)
	if err != nil {
		return nil, 0, err
	}
	if s.ring == nil {
		return f, fi.Size(), nil
	}
	// In encrypted mode the file's on-disk size includes framing overhead
	// and ciphertext expansion. Returning fi.Size() to Content-Length
	// callers would lie about the download. The handler treats a
	// 0 / unknown size as "unset", so return 0 here — chunked transfer
	// encoding kicks in naturally. The decrypting reader resolves each
	// frame's key id through the ring, so a recording written under a
	// since-rotated key still plays as long as that key is retained.
	return &decryptingReadCloser{src: f, reader: newDecryptingReader(f, s.ring, sessionID)}, 0, nil
}

// decryptingReadCloser pairs the decrypting Reader with the underlying
// file's Close so HTTP handlers can defer reader.Close() without
// leaking the descriptor.
type decryptingReadCloser struct {
	src    *os.File
	reader *decryptingReader
}

func (d *decryptingReadCloser) Read(p []byte) (int, error) { return d.reader.Read(p) }
func (d *decryptingReadCloser) Close() error               { return d.src.Close() }

// Delete drops the per-session directory and everything below it.
// Idempotent: a missing session-dir is treated as a successful delete
// because the retention sweeper may retry against rows whose blob was
// already cleaned up by an out-of-band process.
func (s *filesystemRecordingStore) Delete(sessionID string) error {
	dir := filepath.Dir(s.path(sessionID))
	if err := os.RemoveAll(dir); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// s3RecordingStore stores each MediaRecorder chunk as a discrete S3
// object under "<prefix>/<session_id>/<NNNNNN>.webm". On Open the
// store lists the chunks, sorts by their zero-padded numeric prefix,
// and returns a sequential reader that concatenates them. Because
// MediaRecorder timeslice output is a valid WebM segment per chunk,
// the concatenation is byte-for-byte playable without remuxing.
//
// We pick per-chunk objects rather than multipart upload because the
// chunk sizes WebRTC produces (~300 KB – 1.25 MB at typical screen-
// recording bitrates) are below S3's 5 MB minimum part size. Buffering
// to hit that minimum would add server-side memory pressure with no
// downstream benefit — separate objects are cheap on S3.
type s3RecordingStore struct {
	client *minio.Client
	bucket string
	prefix string // optional path prefix inside the bucket
}

func newS3RecordingStore(cfg s3RecordingConfig) (*s3RecordingStore, error) {
	if cfg.Endpoint == "" || cfg.Bucket == "" {
		return nil, errors.New("s3 recording store requires endpoint and bucket")
	}
	if cfg.AccessKeyID == "" || cfg.SecretAccessKey == "" {
		return nil, errors.New("s3 recording store requires access key and secret")
	}
	client, err := minio.New(cfg.Endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(cfg.AccessKeyID, cfg.SecretAccessKey, ""),
		Secure: cfg.UseSSL,
		Region: cfg.Region,
	})
	if err != nil {
		return nil, fmt.Errorf("init minio client: %w", err)
	}
	prefix := strings.Trim(cfg.Prefix, "/")
	return &s3RecordingStore{client: client, bucket: cfg.Bucket, prefix: prefix}, nil
}

// s3RecordingConfig is the parsed configuration for the S3 store, kept
// separate so the public NewS3RecordingStore stays narrow.
type s3RecordingConfig struct {
	Endpoint        string
	Bucket          string
	Region          string
	Prefix          string
	AccessKeyID     string
	SecretAccessKey string
	UseSSL          bool
}

func (s *s3RecordingStore) objectKey(sessionID string, chunkIndex int) string {
	// %06d gives us natural sort order up to a million chunks (~ 57
	// days at one chunk every 5 s — far past any realistic session).
	name := fmt.Sprintf("%06d.webm", chunkIndex)
	return path.Join(s.prefix, sanitizeKeyComponent(sessionID), name)
}

func (s *s3RecordingStore) sessionPrefix(sessionID string) string {
	return path.Join(s.prefix, sanitizeKeyComponent(sessionID)) + "/"
}

func (s *s3RecordingStore) Key(sessionID string) string {
	return path.Join(s.prefix, sessionID) + "/"
}

func (s *s3RecordingStore) Append(sessionID string, chunkIndex int, body io.Reader) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// Stream the chunk directly; -1 size tells minio-go to autodetect
	// via multipart, which is fine even for sub-5MB chunks because we
	// only ever upload a single part per object.
	info, err := s.client.PutObject(
		ctx, s.bucket, s.objectKey(sessionID, chunkIndex), body, -1,
		minio.PutObjectOptions{ContentType: "video/webm"},
	)
	if err != nil {
		return 0, err
	}
	return info.Size, nil
}

func (s *s3RecordingStore) Open(sessionID string) (io.ReadCloser, int64, error) {
	ctx := context.Background()
	objects := s.client.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{
		Prefix:    s.sessionPrefix(sessionID),
		Recursive: false,
	})
	type chunkRef struct {
		key  string
		size int64
	}
	chunks := make([]chunkRef, 0, 16)
	for obj := range objects {
		if obj.Err != nil {
			return nil, 0, obj.Err
		}
		// Filter to chunks belonging to this session (defense in depth
		// against accidental sibling prefixes).
		if !strings.HasSuffix(obj.Key, ".webm") {
			continue
		}
		chunks = append(chunks, chunkRef{key: obj.Key, size: obj.Size})
	}
	if len(chunks) == 0 {
		return nil, 0, fmt.Errorf("no recording chunks for session %s", sessionID)
	}
	// ListObjects already returns lexically-sorted keys; the %06d
	// padding makes lex order match numeric order. Sort defensively
	// in case a future minio-go version changes the iteration guarantee.
	sort.Slice(chunks, func(i, j int) bool { return chunks[i].key < chunks[j].key })

	total := int64(0)
	keys := make([]string, len(chunks))
	for i, c := range chunks {
		total += c.size
		keys[i] = c.key
	}

	return &s3ConcatenatingReader{client: s.client, bucket: s.bucket, keys: keys}, total, nil
}

// Delete removes every chunk object under the session's prefix. Uses
// minio-go's bulk-remove channel so we issue one DELETE per chunk in
// parallel; idempotent on missing objects.
func (s *s3RecordingStore) Delete(sessionID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	objects := s.client.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{
		Prefix:    s.sessionPrefix(sessionID),
		Recursive: false,
	})
	toRemove := make(chan minio.ObjectInfo)
	go func() {
		defer close(toRemove)
		for obj := range objects {
			if obj.Err != nil {
				continue
			}
			toRemove <- obj
		}
	}()
	for rmErr := range s.client.RemoveObjects(ctx, s.bucket, toRemove, minio.RemoveObjectsOptions{}) {
		if rmErr.Err != nil {
			return fmt.Errorf("remove %s: %w", rmErr.ObjectName, rmErr.Err)
		}
	}
	return nil
}

// s3ConcatenatingReader streams the per-chunk S3 objects one after the
// other so the caller sees a single Reader. Closes the underlying GET
// connection between objects to keep socket use bounded.
type s3ConcatenatingReader struct {
	client *minio.Client
	bucket string
	keys   []string
	idx    int
	cur    *minio.Object
}

func (r *s3ConcatenatingReader) Read(p []byte) (int, error) {
	for {
		if r.cur == nil {
			if r.idx >= len(r.keys) {
				return 0, io.EOF
			}
			obj, err := r.client.GetObject(context.Background(), r.bucket, r.keys[r.idx], minio.GetObjectOptions{})
			if err != nil {
				return 0, err
			}
			r.cur = obj
		}
		n, err := r.cur.Read(p)
		if n > 0 {
			return n, nil
		}
		if errors.Is(err, io.EOF) {
			_ = r.cur.Close()
			r.cur = nil
			r.idx++
			continue
		}
		return 0, err
	}
}

func (r *s3ConcatenatingReader) Close() error {
	if r.cur != nil {
		err := r.cur.Close()
		r.cur = nil
		return err
	}
	return nil
}

// sanitizeKeyComponent strips path traversal bait from a string before
// it becomes part of an object key. Session IDs are UUIDs so this is
// defense in depth, not the primary protection.
func sanitizeKeyComponent(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9', r == '-', r == '_':
			return r
		}
		return '_'
	}, s)
}

// SetRecordingStore installs the storage backend used by the upload /
// download / finalize handlers. Optional — when nil the endpoints
// respond 503 so the admin viewer can surface a clear "recording not
// configured" message instead of timing out.
func (h *RemoteSupportHandler) SetRecordingStore(s recordingStore) {
	h.recordingStore = s
}

// recordingPath constants — the chunk size limit is generous (50 MiB)
// because adaptive bitrate can produce big keyframe chunks; the cap is
// purely a safety net against an upload buffer claiming infinite memory.
const maxRecordingChunkBytes int64 = 50 * 1024 * 1024

// maxRecordingBytes bounds one session's recording: over a day of the console's
// video. Without it a session could fill the store in 50 MiB steps.
const maxRecordingBytes int64 = 32 << 30

// startsVideo reports whether head, the first 8 bytes of a recording, opens a
// file of a type the console records: WebM (the EBML header), or MP4 where the
// browser has no WebM recorder.
func startsVideo(head []byte) bool {
	return bytes.HasPrefix(head, []byte{0x1A, 0x45, 0xDF, 0xA3}) ||
		(len(head) >= 8 && string(head[4:8]) == "ftyp")
}

// RecordingChunkRoute is the route that takes those chunks. It is exempt from
// the service's body limit, which is smaller.
const RecordingChunkRoute = "/api/v1/access/remote-support/sessions/:id/recording/chunk"

// HandleUploadRecordingChunk appends one MediaRecorder chunk to the
// session's recording. Called from the admin viewer's MediaRecorder
// ondataavailable handler. Chunks must be uploaded in order; the handler
// trusts the X-Chunk-Index header for ordering metadata but doesn't
// reorder out-of-band uploads.
func (h *RemoteSupportHandler) HandleUploadRecordingChunk(c *gin.Context) {
	if h.recordingStore == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "recording not configured"})
		return
	}
	sessionID := c.Param("id")
	row, err := h.fetchSession(c.Request.Context(), sessionID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "session not found"})
		return
	}
	if !row.RecordingEnabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": "recording not enabled for this session"})
		return
	}
	chunkIndex, _ := strconv.Atoi(c.GetHeader("X-Chunk-Index"))

	// Cap the request body so a runaway browser doesn't fill disk.
	body := http.MaxBytesReader(c.Writer, c.Request.Body, maxRecordingChunkBytes)
	defer body.Close()

	if row.RecordingSizeBytes >= maxRecordingBytes {
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "this session's recording has reached its size limit"})
		return
	}
	chunk := bufio.NewReader(body)
	if row.RecordingSizeBytes == 0 {
		if head, _ := chunk.Peek(8); !startsVideo(head) {
			c.JSON(http.StatusUnsupportedMediaType, gin.H{"error": "a recording must be a WebM or MP4 video"})
			return
		}
	}

	written, err := h.recordingStore.Append(sessionID, chunkIndex, chunk)
	if err != nil {
		h.logger.Warn("HandleUploadRecordingChunk: append failed",
			logsafe.String("session_id", sessionID), zap.Int("chunk", chunkIndex), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "append failed"})
		return
	}

	// Update tallies.
	//
	// The comment that used to sit here said a missed UPDATE only loses
	// accounting "which the finalize step will reconcile from the file size".
	// It does not: HandleFinalizeRecording writes recording_finalized_at and
	// recording_url and nothing else. Nothing ever recomputes these counters,
	// so a lost chunk tally under-reports that recording's size and chunk
	// count on the sessions list for the life of the row.
	//
	// The recording itself is safe either way -- the chunk is already on disk
	// and the storage key is derived from the session id -- so this does not
	// fail the upload. It is now said out loud instead of assumed away.
	if h.db != nil && h.db.Pool != nil {
		// TENANCY (v150): the chunk stream is uploaded by the ADMIN viewer's
		// MediaRecorder, but the request carries no tenant on every
		// deployment. Keyed on the session id, bypassed.
		//orgscope:ignore recording chunk tally — keyed on the session id
		if _, err := h.db.Pool.Exec(orgctx.WithBypassRLS(c.Request.Context()), `
            UPDATE remote_support_sessions
               SET recording_size_bytes = recording_size_bytes + $2,
                   recording_chunk_count = recording_chunk_count + 1,
                   recording_storage_key = COALESCE(recording_storage_key, $3),
                   last_activity_at = NOW()
             WHERE id = $1
        `, sessionID, written, h.recordingStore.Key(sessionID)); err != nil {
			h.logger.Warn("a recording chunk was stored but not counted; this session's reported "+
				"recording size and chunk count are now permanently short by one chunk",
				logsafe.String("session_id", sessionID), zap.Int("chunk", chunkIndex), zap.Error(err))
		}
	}

	c.JSON(http.StatusAccepted, gin.H{
		"status":      "accepted",
		"chunk_index": chunkIndex,
		"size":        written,
	})
}

// HandleFinalizeRecording is called once the admin viewer's MediaRecorder
// emits its final chunk and stops. Stamps recording_finalized_at and
// derives recording_url (relative to the access service's public base).
func (h *RemoteSupportHandler) HandleFinalizeRecording(c *gin.Context) {
	if h.recordingStore == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "recording not configured"})
		return
	}
	sessionID := c.Param("id")
	if h.db == nil || h.db.Pool == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database unavailable"})
		return
	}
	// TENANCY (v150): finalizing starts the retention clock on a recording of
	// someone's screen, so this one is scoped to the caller's organization
	// rather than bypassed.
	org := remoteSupportOrg(c)
	if org == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "organization context required"})
		return
	}
	publicURL := fmt.Sprintf("/api/v1/access/remote-support/sessions/%s/recording", sessionID)
	// A session the broker records is finalized by the broker, when it ends.
	tag, err := h.db.Pool.Exec(c.Request.Context(), `
        UPDATE remote_support_sessions
           SET recording_finalized_at = NOW(),
               recording_url = $2
         WHERE id = $1 AND org_id = $3 AND NOT server_recording
    `, sessionID, publicURL, org)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "finalize failed"})
		return
	}
	if tag.RowsAffected() == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "no session with a browser recording"})
		return
	}
	h.audit(c.Request.Context(), "remote_support.recording_finalized", sessionID, "success", "")
	c.JSON(http.StatusOK, gin.H{
		"status":        "finalized",
		"recording_url": publicURL,
		"finalized_at":  time.Now().UTC().Format(time.RFC3339),
	})
}

// HandleDownloadRecording streams the assembled WebM back. Mounted behind the
// operator tier.
//
// The store is keyed by session id alone and knows nothing of tenants, so the
// session is looked up in the caller's organization first -- fetchSession
// filters on org_id and runs under the request's RLS scope -- and a session of
// any other organization is not found. Before that lookup a recording was
// served to anyone who knew its session id. There is no owner check beyond the
// organization: reviewing another operator's session is what the recording
// list on the Remote Support page is for.
//
// A session over the relay is recorded by the broker as IVF (VP8 frames, as the
// relay carried them); an Android one by the viewer's browser as WebM. The IVF is
// served remuxed to WebM (remote_support_webm.go) so the console can play it;
// ?format=ivf serves the stored original byte for byte, and so does a
// recording the remux cannot index, rather than serving nothing.
func (h *RemoteSupportHandler) HandleDownloadRecording(c *gin.Context) {
	if h.recordingStore == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "recording not configured"})
		return
	}
	sessionID := c.Param("id")
	if _, err := h.fetchSession(c.Request.Context(), sessionID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "recording not found"})
		return
	}
	var format string
	if err := h.db.Pool.QueryRow(c.Request.Context(),
		`SELECT recording_format FROM remote_support_sessions WHERE id = $1 AND org_id = $2`,
		sessionID, remoteSupportOrg(c)).Scan(&format); err != nil {
		format = ""
	}
	if format == "ivf" && c.Query("format") != "ivf" && h.serveIVFAsWebM(c, sessionID) {
		return
	}
	reader, size, err := h.recordingStore.Open(sessionID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "recording not found"})
		return
	}
	defer reader.Close()

	filename, contentType := "openidx-recording-"+sessionID+".webm", "video/webm"
	if format == "ivf" {
		filename, contentType = "openidx-recording-"+sessionID+".ivf", "video/x-ivf"
	}
	c.Header("Content-Type", contentType)
	c.Header("Content-Disposition", `attachment; filename="`+filename+`"`)
	// Encrypted backend doesn't know the plaintext length up front;
	// omit Content-Length so the response falls back to chunked transfer
	// encoding rather than reporting a wrong (encrypted-ciphertext)
	// length.
	if size > 0 {
		c.Header("Content-Length", strconv.FormatInt(size, 10))
	}
	if _, err := io.Copy(c.Writer, reader); err != nil {
		h.logger.Warn("HandleDownloadRecording: copy failed",
			logsafe.String("session_id", sessionID), zap.Error(err))
	}
}

// serveIVFAsWebM answers with the session's IVF recording remuxed to WebM,
// reading the store twice: once for the index, once for the frames. It
// reports false, having written nothing, when the recording cannot be
// indexed, so the caller serves the original instead.
func (h *RemoteSupportHandler) serveIVFAsWebM(c *gin.Context, sessionID string) bool {
	scan, _, err := h.recordingStore.Open(sessionID)
	if err != nil {
		return false
	}
	ix, err := scanIVF(scan)
	_ = scan.Close()
	if err != nil {
		h.logger.Warn("recording: the IVF could not be indexed for WebM; serving the original",
			logsafe.String("session_id", sessionID), zap.Error(err))
		return false
	}
	frames, _, err := h.recordingStore.Open(sessionID)
	if err != nil {
		return false
	}
	defer frames.Close()
	layout := newWebMLayout(ix)
	c.Header("Content-Type", "video/webm")
	c.Header("Content-Disposition", `attachment; filename="openidx-recording-`+sessionID+`.webm"`)
	c.Header("Content-Length", strconv.FormatInt(layout.size, 10))
	if err := layout.writeTo(c.Writer, frames); err != nil {
		h.logger.Warn("recording: the WebM remux failed part way",
			logsafe.String("session_id", sessionID), zap.Error(err))
	}
	return true
}
