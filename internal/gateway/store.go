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
	"net/url"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

var errStoreLocked = errors.New("another gateway is using the PostgreSQL schema")

const schema = `
CREATE TABLE IF NOT EXISTS apps (
	id TEXT PRIMARY KEY, app_id TEXT NOT NULL UNIQUE, encrypted_secret BYTEA NOT NULL,
	credential_version INTEGER NOT NULL DEFAULT 1,
	status TEXT NOT NULL CHECK(status IN ('enabled','disabled','deleted')),
	app_name TEXT NOT NULL DEFAULT '', avatar_url TEXT NOT NULL DEFAULT '', deleted_at TEXT
);
CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY, issuer TEXT NOT NULL, subject TEXT NOT NULL,
	nickname TEXT NOT NULL DEFAULT '', picture TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '',
	UNIQUE(issuer,subject)
);
CREATE TABLE IF NOT EXISTS browser_sessions (
	hash BYTEA PRIMARY KEY, encrypted_token BYTEA NOT NULL, expires BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS browser_sessions_expires ON browser_sessions(expires);
CREATE TABLE IF NOT EXISTS consumers (
	id TEXT PRIMARY KEY, app_uuid TEXT NOT NULL REFERENCES apps(id), name TEXT NOT NULL,
	status TEXT NOT NULL CHECK(status IN ('enabled','disabled','deleted')),
	secret_hash BYTEA NOT NULL UNIQUE, version INTEGER NOT NULL DEFAULT 1,
	allow_response BOOLEAN NOT NULL,
	event_types TEXT NOT NULL, scopes TEXT NOT NULL, deleted_at TEXT
);
ALTER TABLE consumers ADD COLUMN IF NOT EXISTS allowed_chat_ids TEXT NOT NULL DEFAULT 'null';
ALTER TABLE consumers ADD COLUMN IF NOT EXISTS allowed_chat_rules TEXT NOT NULL DEFAULT '[]';
ALTER TABLE consumers ADD COLUMN IF NOT EXISTS mock_writes BOOLEAN NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS consumers_app ON consumers(app_uuid,id);
CREATE UNIQUE INDEX IF NOT EXISTS consumer_response ON consumers(app_uuid) WHERE allow_response AND status <> 'deleted';
CREATE TABLE IF NOT EXISTS chat_rule_jobs (
	app_uuid TEXT NOT NULL REFERENCES apps(id), event_key TEXT NOT NULL, chat_id TEXT NOT NULL,
	credential_version INTEGER NOT NULL, consumers TEXT NOT NULL,
	available_at BIGINT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, completed_at BIGINT,
	PRIMARY KEY (app_uuid,event_key)
);
CREATE INDEX IF NOT EXISTS chat_rule_jobs_pending ON chat_rule_jobs(available_at) WHERE completed_at IS NULL;
CREATE TABLE IF NOT EXISTS members (
	id TEXT PRIMARY KEY, consumer_id TEXT NOT NULL REFERENCES consumers(id), user_id TEXT NOT NULL REFERENCES users(id),
	role TEXT NOT NULL CHECK(role IN ('maintainer','developer')), deleted_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS current_member ON members(consumer_id,user_id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS members_user ON members(user_id,consumer_id) WHERE deleted_at IS NULL;
CREATE TABLE IF NOT EXISTS tenant_tokens (
	hash BYTEA PRIMARY KEY, consumer_id TEXT NOT NULL REFERENCES consumers(id),
	version INTEGER NOT NULL, expires BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS tokens_consumer ON tenant_tokens(consumer_id);
CREATE INDEX IF NOT EXISTS tokens_expires ON tenant_tokens(expires);
CREATE TABLE IF NOT EXISTS event_audit (
	id TEXT PRIMARY KEY, ts BIGINT NOT NULL, app_uuid TEXT NOT NULL REFERENCES apps(id),
	consumer_id TEXT REFERENCES consumers(id), data JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS event_audit_app ON event_audit(app_uuid,ts DESC,id DESC);
CREATE INDEX IF NOT EXISTS event_audit_time ON event_audit(ts DESC,id DESC);
CREATE TABLE IF NOT EXISTS event_audit_payloads (
	audit_id TEXT PRIMARY KEY REFERENCES event_audit(id) ON DELETE CASCADE,
	payload TEXT NOT NULL, bot_open_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS request_audit (
	id TEXT PRIMARY KEY, ts BIGINT NOT NULL, app_uuid TEXT REFERENCES apps(id),
	consumer_id TEXT REFERENCES consumers(id), data JSONB NOT NULL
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
}

func postgresConfig(databaseURL string) (*pgx.ConnConfig, error) {
	address, err := url.Parse(databaseURL)
	if err != nil || (address.Scheme != "postgres" && address.Scheme != "postgresql") || address.Hostname() == "" {
		return nil, errors.New("configure LARK_GATEWAY_DATABASE_URL with a PostgreSQL URL")
	}
	config, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		return nil, errors.New("invalid PostgreSQL connection configuration")
	}
	return config, nil
}

func openDatabase(databaseURL string) (*sql.DB, error) {
	config, err := postgresConfig(databaseURL)
	if err != nil {
		return nil, err
	}
	// Each session must hold the gateway lock before it can read or write.
	// Keeping one SQL connection also serializes the store's transactions.
	db := stdlib.OpenDB(*config, stdlib.OptionAfterConnect(func(ctx context.Context, conn *pgx.Conn) error {
		var acquired bool
		err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtext('lark-gateway'), hashtext(current_schema()))`).Scan(&acquired)
		if err != nil {
			return err
		}
		if !acquired {
			return errStoreLocked
		}
		return nil
	}))
	db.SetMaxOpenConns(1)
	return db, nil
}

func openStore(ctx context.Context, databaseURL string, key []byte) (*store, error) {
	block, err := aes.NewCipher(key)
	if err != nil || len(key) != 32 {
		return nil, errors.New("encryption key must contain 32 bytes")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	db, err := openDatabase(databaseURL)
	if err != nil {
		return nil, err
	}
	s := &store{db, aead}
	if err := initStore(ctx, db); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func initStore(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.Is(err, errStoreLocked) || errors.As(err, &pgErr) {
			return err
		}
		return errors.New("cannot connect to PostgreSQL")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, schema); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE request_audit SET data=jsonb_set(data,'{status}','"unknown"') WHERE data->>'status'='pending'`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *store) seal(id, secret string) []byte {
	nonce := make([]byte, s.NonceSize())
	rand.Read(nonce)
	return s.Seal(nonce, nonce, []byte(secret), []byte(id))
}

func (s *store) secret(a appRow) (string, error) {
	return s.openSecret(a.ID, a.Encrypted)
}

func (s *store) openSecret(id string, encrypted []byte) (string, error) {
	if len(encrypted) < s.NonceSize() {
		return "", errors.New("invalid encrypted credential")
	}
	plain, err := s.Open(nil, encrypted[:s.NonceSize()], encrypted[s.NonceSize():], []byte(id))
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
	ID               string           `json:"consumer_id"`
	AppUUID          string           `json:"-"`
	AppID            string           `json:"app_id"`
	AppStatus        string           `json:"-"`
	Name             string           `json:"consumer_name"`
	Status           string           `json:"status"`
	Version          int              `json:"credential_version"`
	AllowResponse    bool             `json:"allow_websocket_response"`
	MockWrites       bool             `json:"mock_writes"`
	EventTypes       []string         `json:"event_types"`
	Scopes           []string         `json:"scopes"`
	AllowedChats     []string         `json:"allowed_chat_ids"`
	AllowedChatRules allowedChatRules `json:"allowed_chat_rules"`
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
	return scanApp(db.QueryRowContext(ctx, `SELECT `+appColumns+` FROM apps a WHERE a.app_id=$1`, id))
}

const consumerColumns = `c.id,c.app_uuid,a.app_id,a.status,c.name,c.status,c.version,c.allow_response,c.mock_writes,c.event_types,c.scopes,c.allowed_chat_ids,c.allowed_chat_rules,c.deleted_at`
const consumerJoin = ` FROM consumers c JOIN apps a ON a.id=c.app_uuid `

func scanConsumer(row scanner) (consumerView, error) {
	var c consumerView
	var events, scopes, chats, rules string
	err := row.Scan(&c.ID, &c.AppUUID, &c.AppID, &c.AppStatus, &c.Name, &c.Status, &c.Version, &c.AllowResponse, &c.MockWrites, &events, &scopes, &chats, &rules, &c.DeletedAt)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal([]byte(events), &c.EventTypes); err != nil {
		return c, err
	}
	if err := json.Unmarshal([]byte(scopes), &c.Scopes); err != nil {
		return c, err
	}
	if err := json.Unmarshal([]byte(chats), &c.AllowedChats); err != nil {
		return c, err
	}
	return c, json.Unmarshal([]byte(rules), &c.AllowedChatRules)
}

func lookupConsumer(ctx context.Context, db queryer, app, consumer string) (consumerView, error) {
	return scanConsumer(db.QueryRowContext(ctx, `SELECT `+consumerColumns+consumerJoin+`WHERE a.app_id=$1 AND c.id=$2`, app, consumer))
}

func jsonText(value any) string {
	body, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return string(body)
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

func bind(position int) string { return "$" + strconv.Itoa(position) }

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
		limit, skip := bind(len(args)+1), bind(len(args)+2)
		out.Data, err = records(ctx, tx, "SELECT "+columns+" "+from+" ORDER BY "+order+" LIMIT "+limit+" OFFSET "+skip, append(args, p.Size, offset), scan)
		if err != nil {
			return out, err
		}
	}
	return out, tx.Commit()
}

func isUnique(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
