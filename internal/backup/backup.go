// Package backup provides database backup and restore functionality for OpenIDX
package backup

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"go.uber.org/zap"
	"golang.org/x/crypto/scrypt"
)

// backupKeyMagic marks the scrypt-derived backup ciphertext format (MAGIC || salt || nonce || sealed).
// Backups written before this marker used a raw sha256(passphrase) key and are still decryptable
// (legacy branch in decrypt). The 8-byte marker makes the two formats unambiguous.
var backupKeyMagic = []byte("OIDXbk2\x00")

// backupKeyMagicV3 marks the same format with the key derived at the cost OWASP
// asks of scrypt (N=2^17). New backups have it; the older ones are still read.
var backupKeyMagicV3 = []byte("OIDXbk3\x00")

const (
	backupSaltLen = 16
	backupKeyCost = 1 << 17
)

// deriveBackupKey derives a 32-byte AES-256 key from the passphrase using scrypt over salt.
func deriveBackupKey(passphrase string, salt []byte, n int) ([]byte, error) {
	return scrypt.Key([]byte(passphrase), salt, n, 8, 1, 32)
}

// Backup represents a database backup with metadata
type Backup struct {
	Name      string    `json:"name"`
	Filename  string    `json:"filename"`
	CreatedAt time.Time `json:"created_at"`
	Size      int64     `json:"size"`
	Checksum  string    `json:"checksum"`
	Encrypted bool      `json:"encrypted"`
	Storage   string    `json:"storage"` // "local" or "s3"
}

// BackupConfig holds configuration for backup operations
type BackupConfig struct {
	// Storage settings
	StorageDir  string // Local directory for backups
	S3Bucket    string // S3 bucket name
	S3Region    string // S3 region
	S3Endpoint  string // Custom S3 endpoint (for MinIO, etc.)
	S3AccessKey string // S3 access key
	S3SecretKey string // S3 secret key

	// Backup settings
	CompressionLevel int    // 0-9, default 6
	RetentionCount   int    // Keep last N backups, 0 = unlimited
	EncryptionKey    string // AES-256 encryption key (optional)

	// Database settings
	DatabaseURL string // PostgreSQL connection string

	// Schedule settings
	ScheduleEnabled bool
	ScheduleCron    string // Cron expression
}

// Manager handles backup operations
type Manager struct {
	config *BackupConfig
	logger *zap.Logger
}

// NewManager creates a new backup manager
func NewManager(config *BackupConfig, logger *zap.Logger) *Manager {
	if config.CompressionLevel == 0 {
		config.CompressionLevel = 6
	}
	return &Manager{
		config: config,
		logger: logger,
	}
}

// Create creates a new database backup
func (m *Manager) Create(ctx context.Context, name string) (*Backup, error) {
	if name == "" {
		name = fmt.Sprintf("backup_%s", time.Now().Format("20060102_150405"))
	}

	m.logger.Info("Creating backup", zap.String("name", name))

	filename := fmt.Sprintf("%s.sql.gz", name)
	if m.config.EncryptionKey != "" {
		filename += ".enc"
	}
	filepath := filepath.Join(m.config.StorageDir, filename)

	// Create temporary file for the dump
	tmpFile := filepath + ".tmp"

	// Execute pg_dump
	defer os.Remove(tmpFile)
	if err := m.runPgDump(ctx, tmpFile); err != nil {
		return nil, fmt.Errorf("pg_dump failed: %w", err)
	}

	// Read and optionally compress/encrypt
	data, err := os.ReadFile(tmpFile)
	if err != nil {
		return nil, fmt.Errorf("read dump file: %w", err)
	}

	// Compress
	compressed, err := m.compress(data)
	if err != nil {
		return nil, fmt.Errorf("compress: %w", err)
	}

	// Encrypt if key provided
	var finalData []byte
	encrypted := false
	if m.config.EncryptionKey != "" {
		finalData, err = m.encrypt(compressed, m.config.EncryptionKey)
		if err != nil {
			return nil, fmt.Errorf("encrypt: %w", err)
		}
		encrypted = true
	} else {
		finalData = compressed
	}

	// Write final file
	if err := os.WriteFile(filepath, finalData, 0600); err != nil {
		return nil, fmt.Errorf("write backup file: %w", err)
	}

	// Calculate checksum
	checksum := fmt.Sprintf("%x", sha256.Sum256(finalData))

	backup := &Backup{
		Name:      name,
		Filename:  filename,
		CreatedAt: time.Now(),
		Size:      int64(len(finalData)),
		Checksum:  checksum,
		Encrypted: encrypted,
		Storage:   "local",
	}

	// Save metadata
	if err := m.saveMetadata(backup); err != nil {
		m.logger.Warn("Failed to save metadata", zap.Error(err))
	}

	// Upload to S3 if configured
	if m.config.S3Bucket != "" {
		if err := m.uploadToS3(ctx, backup, finalData); err != nil {
			m.logger.Warn("Failed to upload to S3", zap.Error(err))
		} else {
			backup.Storage = "s3"
		}
	}

	// Apply retention policy
	if m.config.RetentionCount > 0 {
		m.applyRetention()
	}

	m.logger.Info("Backup created successfully",
		zap.String("name", name),
		zap.Int64("size", backup.Size))

	return backup, nil
}

// Restore restores a database from a backup file
func (m *Manager) Restore(ctx context.Context, filename string) error {
	m.logger.Info("Restoring backup", zap.String("filename", filename))

	filepath := filepath.Join(m.config.StorageDir, filename)

	// Read file locally; if it isn't present and S3 is configured, fetch it
	// from the bucket so an offsite backup can be restored.
	data, err := os.ReadFile(filepath)
	if err != nil {
		if s3 := m.s3Storage(); s3 != nil {
			m.logger.Info("Backup not found locally; fetching from S3",
				zap.String("filename", filename))
			data, err = s3.Load(ctx, filename)
		}
		if err != nil {
			return fmt.Errorf("read backup file: %w", err)
		}
	}

	// Verify checksum
	metadata, err := m.loadMetadata(filename)
	if err == nil && metadata.Checksum != "" {
		actualChecksum := fmt.Sprintf("%x", sha256.Sum256(data))
		if actualChecksum != metadata.Checksum {
			return fmt.Errorf("checksum mismatch: expected %s, got %s", metadata.Checksum, actualChecksum)
		}
	}

	// Decrypt if needed
	var decrypted []byte
	if strings.HasSuffix(filename, ".enc") {
		if m.config.EncryptionKey == "" {
			return fmt.Errorf("backup is encrypted but no decryption key provided")
		}
		decrypted, err = m.decrypt(data, m.config.EncryptionKey)
		if err != nil {
			return fmt.Errorf("decrypt: %w", err)
		}
	} else {
		decrypted = data
	}

	// Decompress
	decompressed, err := m.decompress(decrypted)
	if err != nil {
		return fmt.Errorf("decompress: %w", err)
	}

	// Create temporary file for restore
	tmpFile := filepath + ".restore.tmp"
	if err := os.WriteFile(tmpFile, decompressed, 0600); err != nil {
		return fmt.Errorf("write restore file: %w", err)
	}
	defer os.Remove(tmpFile)

	// Execute pg_restore
	if err := m.runPgRestore(ctx, tmpFile); err != nil {
		return fmt.Errorf("pg_restore failed: %w", err)
	}

	m.logger.Info("Backup restored successfully", zap.String("filename", filename))
	return nil
}

// List returns all available backups
func (m *Manager) List() ([]*Backup, error) {
	entries, err := os.ReadDir(m.config.StorageDir)
	if err != nil {
		return nil, fmt.Errorf("read backup directory: %w", err)
	}

	var backups []*Backup
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()

		// Skip metadata files
		if strings.HasSuffix(name, ".meta.json") {
			continue
		}

		// Only process backup files
		if !strings.HasPrefix(name, "backup_") && !strings.HasSuffix(name, ".sql.gz") && !strings.HasSuffix(name, ".sql.gz.enc") {
			continue
		}

		info, err := entry.Info()
		if err != nil {
			continue
		}

		// Try to load metadata
		metadata, _ := m.loadMetadata(name)

		backup := &Backup{
			Filename:  name,
			CreatedAt: info.ModTime(),
			Size:      info.Size(),
			Storage:   "local",
		}

		if metadata != nil {
			backup.Name = metadata.Name
			backup.Checksum = metadata.Checksum
			backup.Encrypted = metadata.Encrypted
		} else {
			backup.Name = strings.TrimSuffix(name, ".sql.gz")
			backup.Name = strings.TrimSuffix(backup.Name, ".enc")
			backup.Encrypted = strings.HasSuffix(name, ".enc")
		}

		backups = append(backups, backup)
	}

	// Sort by creation time (newest first)
	sort.Slice(backups, func(i, j int) bool {
		return backups[i].CreatedAt.After(backups[j].CreatedAt)
	})

	return backups, nil
}

// Verify verifies the integrity of a backup file
func (m *Manager) Verify(filename string) (*VerifyResult, error) {
	filepath := filepath.Join(m.config.StorageDir, filename)

	result := &VerifyResult{
		Filename: filename,
		Valid:    true,
	}

	// Check file exists
	info, err := os.Stat(filepath)
	if err != nil {
		result.Valid = false
		result.Error = fmt.Sprintf("file not found: %v", err)
		return result, nil
	}
	result.Size = info.Size()

	// Read file
	data, err := os.ReadFile(filepath)
	if err != nil {
		result.Valid = false
		result.Error = fmt.Sprintf("read error: %v", err)
		return result, nil
	}

	// Check checksum
	metadata, err := m.loadMetadata(filename)
	if err == nil && metadata.Checksum != "" {
		actualChecksum := fmt.Sprintf("%x", sha256.Sum256(data))
		if actualChecksum != metadata.Checksum {
			result.Valid = false
			result.Error = fmt.Sprintf("checksum mismatch: expected %s, got %s", metadata.Checksum, actualChecksum)
			return result, nil
		}
		result.ChecksumMatch = true
	}

	// Try to decrypt if encrypted
	if strings.HasSuffix(filename, ".enc") {
		if m.config.EncryptionKey != "" {
			decrypted, err := m.decrypt(data, m.config.EncryptionKey)
			if err != nil {
				result.Valid = false
				result.Error = fmt.Sprintf("decryption failed: %v", err)
				return result, nil
			}
			result.Decryptable = true
			data = decrypted
		} else {
			result.EncryptedNoKey = true
		}
	}

	// Try to decompress
	if !result.EncryptedNoKey {
		_, err := m.decompress(data)
		if err != nil {
			result.Valid = false
			result.Error = fmt.Sprintf("decompression failed: %v", err)
			return result, nil
		}
		result.Decompressible = true
	}

	result.Encrypted = strings.HasSuffix(filename, ".enc")
	result.CreatedAt = info.ModTime()

	return result, nil
}

// VerifyResult represents the result of a backup verification
type VerifyResult struct {
	Filename       string    `json:"filename"`
	Valid          bool      `json:"valid"`
	Size           int64     `json:"size"`
	CreatedAt      time.Time `json:"created_at"`
	ChecksumMatch  bool      `json:"checksum_match"`
	Encrypted      bool      `json:"encrypted"`
	Decryptable    bool      `json:"decryptable"`
	Decompressible bool      `json:"decompressible"`
	EncryptedNoKey bool      `json:"encrypted_no_key"`
	Error          string    `json:"error,omitempty"`
}

// runPgDump executes pg_dump to create a database dump
func (m *Manager) runPgDump(ctx context.Context, outfile string) error {
	conn, err := libpqEnv(m.config.DatabaseURL)
	if err != nil {
		return err
	}

	// The grants stay in the dump: without them a restored database has every
	// row and a service role that may read none of them.
	cmd := exec.CommandContext(ctx, "pg_dump", "--format=plain", "--no-owner")
	cmd.Env = append(os.Environ(), conn...)

	// The dump is not encrypted yet, so nobody else may read it.
	out, err := os.OpenFile(outfile, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	cmd.Stdout = out
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// restorePrologue empties the database. The rows it held are replaced, not
// merged with the backup's. The locks it takes wait for whatever still uses the
// database, so it gives up instead of hanging behind a running service.
const restorePrologue = `SET lock_timeout = '30s';
SET client_min_messages = warning;
DROP SCHEMA IF EXISTS public CASCADE;
CREATE SCHEMA public;
GRANT USAGE ON SCHEMA public TO PUBLIC;
COMMENT ON SCHEMA public IS 'standard public schema';
DO $$
BEGIN
  -- As PostgreSQL 14 and later create it.
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pg_database_owner') THEN
    ALTER SCHEMA public OWNER TO pg_database_owner;
  END IF;
END
$$;
`

// restoreEpilogue gives the services' role the grants migration 53 gives it when
// the backup has none. Backups taken before the grants were kept are like that.
const restoreEpilogue = `
RESET search_path;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openidx_app')
     AND to_regclass('public.users') IS NOT NULL
     AND NOT has_table_privilege('openidx_app', 'public.users', 'SELECT') THEN
    GRANT USAGE ON SCHEMA public TO openidx_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO openidx_app;
    GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO openidx_app;
    ALTER DEFAULT PRIVILEGES IN SCHEMA public
      GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO openidx_app;
    ALTER DEFAULT PRIVILEGES IN SCHEMA public
      GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO openidx_app;
  END IF;
END
$$;
`

var ownersDefaults = regexp.MustCompile(`^ALTER DEFAULT PRIVILEGES FOR ROLE (?:"(?:[^"]|"")+"|[^ "]+) IN SCHEMA public `)

// forAnyOwner copies a dump and leaves the owner's name out of its default
// privileges. pg_dump writes it there even with --no-owner, and a server whose
// database belongs to somebody else refuses the statement. It also leaves out a
// setting that a newer pg_dump writes. Rows are not touched.
func forAnyOwner(w io.Writer, dump io.Reader) error {
	r := bufio.NewReader(dump)
	rows := false
	for {
		line, err := r.ReadString('\n')
		switch {
		case rows:
			rows = strings.TrimRight(line, "\r\n") != `\.`
		case strings.HasPrefix(line, "COPY ") && strings.HasSuffix(strings.TrimRight(line, "\r\n"), " FROM stdin;"):
			rows = true
		case strings.HasPrefix(line, "SET transaction_timeout = 0;"):
			// The default anyway, and a server before version 17 does not know it.
			line = ""
		default:
			line = ownersDefaults.ReplaceAllString(line, "ALTER DEFAULT PRIVILEGES IN SCHEMA public ")
		}
		if _, werr := io.WriteString(w, line); werr != nil {
			return werr
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// runPgRestore replaces the database's contents with the dump in infile, or
// changes nothing: it is one transaction, and the first error ends it.
func (m *Manager) runPgRestore(ctx context.Context, infile string) error {
	conn, err := libpqEnv(m.config.DatabaseURL)
	if err != nil {
		return err
	}

	in, err := os.Open(infile)
	if err != nil {
		return err
	}
	defer in.Close()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	dump, w := io.Pipe()
	defer dump.Close()
	go func() {
		err := forAnyOwner(w, in)
		if err != nil {
			// psql commits at the end of its input, so it must not see an end.
			cancel()
		}
		w.CloseWithError(err)
	}()

	cmd := exec.CommandContext(ctx, "psql",
		"--no-psqlrc", "--quiet", "--single-transaction", "--set=ON_ERROR_STOP=1", "--file=-")
	cmd.Env = append(os.Environ(), conn...)
	cmd.Stdin = io.MultiReader(strings.NewReader(restorePrologue), dump, strings.NewReader(restoreEpilogue))
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("the database was left as it was: %w (stop the services first; on a new server run the migrations first, they create the roles the backup grants to)", err)
	}
	return nil
}

// libpqEnv is the database address as the environment pg_dump and psql read.
// The password stays out of the process list, and what the address says about
// TLS applies to the backup too.
func libpqEnv(databaseURL string) ([]string, error) {
	u, err := url.Parse(databaseURL)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		// The parse error would quote the address, password included.
		return nil, errors.New("DATABASE_URL is not a postgres:// address")
	}
	name := strings.TrimPrefix(u.Path, "/")
	if name == "" {
		return nil, errors.New("DATABASE_URL names no database")
	}
	env := []string{"PGDATABASE=" + name}
	add := func(key, value string) {
		if value != "" {
			env = append(env, key+"="+value)
		}
	}
	add("PGHOST", u.Hostname())
	add("PGPORT", u.Port())
	if u.User != nil {
		add("PGUSER", u.User.Username())
		password, _ := u.User.Password()
		add("PGPASSWORD", password)
	}
	q := u.Query()
	add("PGSSLMODE", q.Get("sslmode"))
	add("PGSSLROOTCERT", q.Get("sslrootcert"))
	add("PGSSLCERT", q.Get("sslcert"))
	add("PGSSLKEY", q.Get("sslkey"))
	return env, nil
}

// compress compresses data using gzip
func (m *Manager) compress(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	writer, err := gzip.NewWriterLevel(&buf, m.config.CompressionLevel)
	if err != nil {
		return nil, err
	}
	if _, err := writer.Write(data); err != nil {
		writer.Close()
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// decompress decompresses gzip data
func (m *Manager) decompress(data []byte) ([]byte, error) {
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}

// encrypt encrypts data using AES-256-GCM with a scrypt-derived key over a random salt.
// Output format: backupKeyMagic || salt || nonce || sealed.
func (m *Manager) encrypt(data []byte, passphrase string) ([]byte, error) {
	salt := make([]byte, backupSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	key, err := deriveBackupKey(passphrase, salt, backupKeyCost)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	// magic || salt || nonce || sealed
	out := append([]byte{}, backupKeyMagicV3...)
	out = append(out, salt...)
	out = append(out, nonce...)
	return gcm.Seal(out, nonce, data, nil), nil
}

// decrypt decrypts AES-256-GCM data. New backups (backupKeyMagic prefix) use a scrypt-derived key
// over the embedded salt; legacy backups (no prefix) fall back to the old raw-sha256(passphrase) key
// so existing encrypted backups remain decryptable.
func (m *Manager) decrypt(data []byte, passphrase string) ([]byte, error) {
	var key []byte

	v3 := bytes.HasPrefix(data, backupKeyMagicV3)
	if v3 || bytes.HasPrefix(data, backupKeyMagic) {
		cost := 1 << 15
		if v3 {
			cost = backupKeyCost
		}
		body := data[len(backupKeyMagic):]
		if len(body) < backupSaltLen {
			return nil, fmt.Errorf("ciphertext too short")
		}
		salt := body[:backupSaltLen]
		data = body[backupSaltLen:] // remaining: nonce || sealed
		k, err := deriveBackupKey(passphrase, salt, cost)
		if err != nil {
			return nil, err
		}
		key = k
	} else {
		// Legacy format (pre-scrypt): raw sha256(passphrase) key, no salt.
		sum := sha256.Sum256([]byte(passphrase))
		key = sum[:]
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}
	return plaintext, nil
}

// saveMetadata saves backup metadata to a sidecar file
func (m *Manager) saveMetadata(backup *Backup) error {
	metaFile := filepath.Join(m.config.StorageDir, backup.Filename+".meta.json")
	data, err := json.MarshalIndent(backup, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(metaFile, data, 0600)
}

// loadMetadata loads backup metadata from sidecar file
func (m *Manager) loadMetadata(filename string) (*Backup, error) {
	metaFile := filepath.Join(m.config.StorageDir, filename+".meta.json")
	data, err := os.ReadFile(metaFile)
	if err != nil {
		return nil, err
	}
	var backup Backup
	if err := json.Unmarshal(data, &backup); err != nil {
		return nil, err
	}
	return &backup, nil
}

// s3Storage builds an S3-compatible storage backend from the manager's
// config, or returns nil when no S3 bucket is configured.
func (m *Manager) s3Storage() *S3Storage {
	if m.config.S3Bucket == "" {
		return nil
	}
	return NewS3Storage(m.config.S3Bucket, m.config.S3Region, m.config.S3Endpoint,
		m.config.S3AccessKey, m.config.S3SecretKey, "backups")
}

// uploadToS3 uploads a backup to the configured S3-compatible bucket using the
// Storage backend.
func (m *Manager) uploadToS3(ctx context.Context, backup *Backup, data []byte) error {
	s3 := m.s3Storage()
	if s3 == nil {
		return fmt.Errorf("S3 bucket not configured")
	}
	location, err := s3.Save(ctx, backup.Filename, data)
	if err != nil {
		return fmt.Errorf("upload backup to S3: %w", err)
	}
	m.logger.Info("Uploaded backup to S3",
		zap.String("bucket", m.config.S3Bucket),
		zap.String("location", location),
		zap.String("filename", backup.Filename))
	return nil
}

// applyRetention removes old backups based on retention policy
func (m *Manager) applyRetention() {
	backups, err := m.List()
	if err != nil {
		m.logger.Warn("Failed to list backups for retention", zap.Error(err))
		return
	}

	if len(backups) <= m.config.RetentionCount {
		return
	}

	// Remove oldest backups beyond retention count
	for i := m.config.RetentionCount; i < len(backups); i++ {
		backup := backups[i]
		filepath := filepath.Join(m.config.StorageDir, backup.Filename)
		if err := os.Remove(filepath); err != nil {
			m.logger.Warn("Failed to remove old backup",
				zap.String("filename", backup.Filename),
				zap.Error(err))
		} else {
			// Also remove metadata file
			metaFile := filepath + ".meta.json"
			os.Remove(metaFile)
			m.logger.Info("Removed old backup", zap.String("filename", backup.Filename))
		}
	}
}

// GetScheduleInfo returns information about automated backup scheduling
type ScheduleInfo struct {
	Enabled bool   `json:"enabled"`
	Cron    string `json:"cron"`
	NextRun string `json:"next_run,omitempty"`
	LastRun string `json:"last_run,omitempty"`
}

// GetSchedule returns the current backup schedule configuration
func (m *Manager) GetSchedule() *ScheduleInfo {
	return &ScheduleInfo{
		Enabled: m.config.ScheduleEnabled,
		Cron:    m.config.ScheduleCron,
	}
}
