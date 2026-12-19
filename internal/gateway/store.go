package gateway

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS apps (
	id TEXT PRIMARY KEY, app_id TEXT NOT NULL UNIQUE, encrypted_secret BLOB NOT NULL,
	credential_version INTEGER NOT NULL DEFAULT 1,
	status TEXT NOT NULL CHECK(status IN ('enabled','disabled','deleted')),
	app_name TEXT NOT NULL DEFAULT '', avatar_url TEXT NOT NULL DEFAULT '', deleted_at TEXT
);
CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY, issuer TEXT NOT NULL, subject TEXT NOT NULL,
	nickname TEXT NOT NULL DEFAULT '', picture TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '',
	UNIQUE(issuer,subject)
);
CREATE TABLE IF NOT EXISTS consumers (
	id TEXT PRIMARY KEY, app_uuid TEXT NOT NULL REFERENCES apps(id), name TEXT NOT NULL,
	status TEXT NOT NULL CHECK(status IN ('enabled','disabled','deleted')),
	secret_hash BLOB NOT NULL UNIQUE, version INTEGER NOT NULL DEFAULT 1,
	allow_response INTEGER NOT NULL CHECK(allow_response IN (0,1)),
	event_types TEXT NOT NULL, scopes TEXT NOT NULL, chat_ids TEXT, deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS consumers_app ON consumers(app_uuid,id);
CREATE UNIQUE INDEX IF NOT EXISTS consumer_response ON consumers(app_uuid) WHERE allow_response = 1 AND status <> 'deleted';
CREATE TABLE IF NOT EXISTS members (
	id TEXT PRIMARY KEY, consumer_id TEXT NOT NULL REFERENCES consumers(id), user_id TEXT NOT NULL REFERENCES users(id),
	role TEXT NOT NULL CHECK(role IN ('maintainer','developer')), deleted_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS current_member ON members(consumer_id,user_id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS members_user ON members(user_id,consumer_id) WHERE deleted_at IS NULL;
CREATE TABLE IF NOT EXISTS tenant_tokens (
	hash BLOB PRIMARY KEY, consumer_id TEXT NOT NULL REFERENCES consumers(id),
	version INTEGER NOT NULL, expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS tokens_consumer ON tenant_tokens(consumer_id);
CREATE INDEX IF NOT EXISTS tokens_expires ON tenant_tokens(expires);
CREATE TABLE IF NOT EXISTS event_audit (
	id TEXT PRIMARY KEY, ts INTEGER NOT NULL, app_uuid TEXT NOT NULL REFERENCES apps(id),
	consumer_id TEXT REFERENCES consumers(id), data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS event_audit_app ON event_audit(app_uuid,ts DESC,id DESC);
CREATE INDEX IF NOT EXISTS event_audit_time ON event_audit(ts DESC,id DESC);
CREATE TABLE IF NOT EXISTS request_audit (
	id TEXT PRIMARY KEY, ts INTEGER NOT NULL, app_uuid TEXT REFERENCES apps(id),
	consumer_id TEXT REFERENCES consumers(id), data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS request_audit_app ON request_audit(app_uuid,ts DESC,id DESC);
CREATE INDEX IF NOT EXISTS request_audit_time ON request_audit(ts DESC,id DESC);
CREATE TABLE IF NOT EXISTS downstream_disconnects (
	consumer_id TEXT PRIMARY KEY REFERENCES consumers(id), disconnected_at TEXT NOT NULL
);
`

type store struct {
	*sql.DB
	cipher.AEAD
	lock *os.File
}

func openStore(path string, key []byte) (*store, error) {
	block, err := aes.NewCipher(key)
	if err != nil || len(key) != 32 {
		return nil, errors.New("encryption key must contain 32 bytes")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("acquire database process lock: %w", err)
	}
	dsn := url.URL{Scheme: "file", Path: path, RawQuery: "_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_txlock=immediate"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		lock.Close()
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &store{db, aead, lock}
	if err := s.init(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *store) init() error {
	tx, err := s.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(schema); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE request_audit SET data=json_set(data,'$.status','unknown') WHERE json_extract(data,'$.status')='pending'`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *store) Close() error {
	return errors.Join(s.DB.Close(), s.lock.Close())
}

func (s *store) seal(id, secret string) []byte {
	nonce := make([]byte, s.NonceSize())
	rand.Read(nonce)
	return s.Seal(nonce, nonce, []byte(secret), []byte(id))
}

func (s *store) secret(a appRow) (string, error) {
	if len(a.Encrypted) < s.NonceSize() {
		return "", errors.New("invalid encrypted credential")
	}
	plain, err := s.Open(nil, a.Encrypted[:s.NonceSize()], a.Encrypted[s.NonceSize():], []byte(a.ID))
	return string(plain), err
}

func newSecret() string {
	var secret [32]byte
	rand.Read(secret[:])
	return base64.RawURLEncoding.EncodeToString(secret[:])
}

func digest(value string) []byte {
	hash := sha256.Sum256([]byte(value))
	return hash[:]
}

func newID() string     { return uuid.NewString() }
func timestamp() string { return time.Now().UTC().Format(time.RFC3339Nano) }

type appRow struct {
	ID            string  `json:"-"`
	AppID         string  `json:"app_id"`
	Status        string  `json:"status"`
	Name          string  `json:"app_name,omitempty"`
	Avatar        string  `json:"avatar_url,omitempty"`
	DeletedAt     *string `json:"deleted_at,omitempty"`
	UpstreamState string  `json:"upstream_state"`
	Version       int     `json:"-"`
	Encrypted     []byte  `json:"-"`
}

type consumerRow struct {
	ID            string    `json:"consumer_id"`
	AppUUID       string    `json:"-"`
	AppID         string    `json:"app_id"`
	AppStatus     string    `json:"-"`
	Name          string    `json:"consumer_name"`
	Status        string    `json:"status"`
	Version       int       `json:"credential_version"`
	AllowResponse bool      `json:"allow_websocket_response"`
	EventTypes    []string  `json:"event_types"`
	Scopes        []string  `json:"scopes"`
	ChatIDs       *[]string `json:"chat_ids,omitempty"`
}

type consumerView struct {
	consumerRow
	DeletedAt *string `json:"deleted_at,omitempty"`
}

type queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type scanner interface{ Scan(...any) error }

const appColumns = `a.id,a.app_id,a.status,a.app_name,a.avatar_url,a.deleted_at,a.credential_version,a.encrypted_secret`

func scanApp(row scanner) (appRow, error) {
	var a appRow
	err := row.Scan(&a.ID, &a.AppID, &a.Status, &a.Name, &a.Avatar, &a.DeletedAt, &a.Version, &a.Encrypted)
	return a, err
}

func lookupApp(ctx context.Context, db queryer, id string) (appRow, error) {
	return scanApp(db.QueryRowContext(ctx, `SELECT `+appColumns+` FROM apps a WHERE a.app_id=?`, id))
}

const consumerColumns = `c.id,c.app_uuid,a.app_id,a.status,c.name,c.status,c.version,c.allow_response,c.event_types,c.scopes,c.chat_ids,c.deleted_at`
const consumerJoin = ` FROM consumers c JOIN apps a ON a.id=c.app_uuid `

func scanConsumer(row scanner) (consumerView, error) {
	var c consumerView
	var events, scopes string
	var chats *string
	err := row.Scan(&c.ID, &c.AppUUID, &c.AppID, &c.AppStatus, &c.Name, &c.Status, &c.Version, &c.AllowResponse, &events, &scopes, &chats, &c.DeletedAt)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal([]byte(events), &c.EventTypes); err != nil {
		return c, err
	}
	if err := json.Unmarshal([]byte(scopes), &c.Scopes); err != nil {
		return c, err
	}
	if chats != nil {
		err = json.Unmarshal([]byte(*chats), &c.ChatIDs)
	}
	return c, err
}

func lookupConsumer(ctx context.Context, db queryer, app, consumer string) (consumerView, error) {
	return scanConsumer(db.QueryRowContext(ctx, `SELECT `+consumerColumns+consumerJoin+`WHERE a.app_id=? AND c.id=?`, app, consumer))
}

func jsonText(value any) string {
	body, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return string(body)
}

func nullableJSON(value *[]string) any {
	if value == nil {
		return nil
	}
	return jsonText(value)
}

func collect[T any](rows *sql.Rows, err error, scan func(scanner) (T, error)) ([]T, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	data := []T{}
	for rows.Next() {
		row, err := scan(rows)
		if err != nil {
			return nil, err
		}
		data = append(data, row)
	}
	return data, rows.Err()
}

func records[T any](ctx context.Context, db queryer, query string, args []any, scan func(scanner) (T, error)) ([]T, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	return collect(rows, err, scan)
}

type pagination struct {
	Page int `json:"page"`
	Size int `json:"page_size"`
}

type page[T any] struct {
	Data  []T `json:"data"`
	Total int `json:"total"`
	pagination
}

func (p pagination) offset(total int) int {
	if total == 0 || p.Page-1 > (total-1)/p.Size {
		return total
	}
	return (p.Page - 1) * p.Size
}

func slicePage[T any](data []T, p pagination) page[T] {
	start := p.offset(len(data))
	return page[T]{data[start:min(start+p.Size, len(data))], len(data), p}
}

func queryPage[T any](ctx context.Context, db *store, columns, from, order string, args []any, p pagination, scan func(scanner) (T, error)) (page[T], error) {
	out := page[T]{Data: []T{}, pagination: p}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) "+from, args...).Scan(&out.Total); err != nil {
		return out, err
	}
	offset := p.offset(out.Total)
	if offset < out.Total {
		out.Data, err = records(ctx, tx, "SELECT "+columns+" "+from+" ORDER BY "+order+" LIMIT ? OFFSET ?", append(args, p.Size, offset), scan)
		if err != nil {
			return out, err
		}
	}
	return out, tx.Commit()
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}
