package gateway

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
)

type action func(http.ResponseWriter, *http.Request, user) error

func (s *Server) management() {
	s.route("GET "+api+"/me", false, func(w http.ResponseWriter, _ *http.Request, u user) error {
		noCache(w)
		writeJSON(w, 200, u)
		return nil
	})
	admin := api + "/admin"
	s.route("GET "+admin+"/users", true, s.listUsers)
	s.route("GET "+admin+"/users/{userId}", true, s.getUser)
	s.route("POST "+admin+"/apps", true, s.createApp)
	s.route("PATCH "+admin+"/apps/{appId}", true, s.updateApp)
	s.route("DELETE "+admin+"/apps/{appId}", true, s.deleteApp)
	s.route("GET "+admin+"/apps/{appId}/chats", true, s.listAppChats)
	s.route("POST "+admin+"/apps/{appId}/consumers", true, s.createConsumer)
	for _, base := range []string{api, admin} {
		restricted := base == admin
		apps := base + "/apps"
		app := apps + "/{appId}"
		consumers := app + "/consumers"
		consumer := consumers + "/{consumerId}"
		members := consumer + "/members"
		member := members + "/{userId}"
		s.route("GET "+apps, restricted, s.listApps)
		s.route("GET "+app, restricted, s.getApp)
		s.route("GET "+app+"/options", restricted, s.getConsumerOptions)
		s.route("GET "+consumers, restricted, s.listConsumers)
		s.route("GET "+consumer, restricted, s.getConsumer)
		s.route("PATCH "+consumer, true, s.updateConsumer)
		s.route("DELETE "+consumer, true, s.deleteConsumer)
		s.route("GET "+consumer+"/websockets", restricted, s.getWebSocket)
		s.route("POST "+consumer+"/rotate-secret", restricted, s.rotateConsumer)
		s.route("GET "+members, restricted, s.listMembers)
		s.route("POST "+members, restricted, s.addMember)
		s.route("PATCH "+member, restricted, s.updateMember)
		s.route("DELETE "+member, restricted, s.deleteMember)
	}
	consumer := api + "/apps/{appId}/consumers/{consumerId}"
	s.route("GET "+admin+"/events", true, s.eventAuditHandler(true, false))
	s.route("GET "+admin+"/events/{eventId}", true, s.eventAuditHandler(true, true))
	s.route("GET "+admin+"/requests", true, s.requestAudit(true, false))
	s.route("GET "+admin+"/requests/{requestId}", true, s.requestAudit(true, true))
	s.route("GET "+consumer+"/events", false, s.eventAuditHandler(false, false))
	s.route("GET "+consumer+"/events/{eventId}", false, s.eventAuditHandler(false, true))
	s.route("GET "+consumer+"/requests", false, s.requestAudit(false, false))
	s.route("GET "+consumer+"/requests/{requestId}", false, s.requestAudit(false, true))
}

func (s *Server) route(pattern string, admin bool, handler action) {
	s.routes.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			methodNotAllowed(w, r)
			return
		}
		u, err := s.authenticate(r, r.URL.Path == api+"/me")
		// The ordinary console uses the caller's membership permissions even
		// if the same identity can also open the global administration console.
		if r.URL.Path != api+"/me" && r.Header.Get("X-Lark-Gateway-Mode") == "user" {
			u.Admin = false
		}
		if err == nil && admin && !u.Admin {
			err = errForbidden
		}
		if err == nil {
			app, consumer, id := r.PathValue("appId"), r.PathValue("consumerId"), r.PathValue("userId")
			if (app != "" && !appIDPattern.MatchString(app)) || (consumer != "" && !validUUID(consumer)) || (id != "" && !validUUID(id)) {
				err = errInvalid
			} else {
				if consumer != "" {
					r.SetPathValue("consumerId", strings.ToLower(consumer))
				}
				if id != "" {
					r.SetPathValue("userId", strings.ToLower(id))
				}
				err = handler(w, r, u)
			}
		}
		if err != nil {
			writeError(w, r, err)
		}
	})
}

func scanUser(row scanner) (user, error) {
	var u user
	err := row.Scan(&u.ID, &u.Nickname, &u.Picture, &u.Email, &u.Admin)
	return u, err
}

func (s *Server) userProjection(offset int) (string, []any) {
	condition := "FALSE"
	args := []any{}
	for _, admin := range s.config.Admins {
		condition += " OR (issuer=" + bind(offset+len(args)+1) + " AND subject=" + bind(offset+len(args)+2) + ")"
		args = append(args, admin.Issuer, admin.Subject)
	}
	return "id,nickname,picture,email,(" + condition + ")", args
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, _ user) error {
	p, err := pageParams(r)
	if err != nil {
		return err
	}
	term := r.URL.Query().Get("query")
	// The admin projection uses bound values. Its count query uses only the filter.
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	from := "FROM users"
	where := []any{}
	if term != "" {
		from += " WHERE id=$1 OR strpos(lower(nickname),lower($2))>0 OR strpos(lower(email),lower($2))>0"
		where = []any{strings.ToLower(term), term}
	}
	out := page[user]{Data: []user{}, pagination: p}
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) "+from, where...).Scan(&out.Total); err != nil {
		return err
	}
	if offset := p.offset(out.Total); offset < out.Total {
		columns, args := s.userProjection(len(where))
		order := " ORDER BY id LIMIT " + bind(len(where)+len(args)+1) + " OFFSET " + bind(len(where)+len(args)+2)
		out.Data, err = records(ctx, tx, "SELECT "+columns+" "+from+order, append(append(where, args...), p.Size, offset), scanUser)
		if err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	noCache(w)
	writeJSON(w, 200, out)
	return nil
}

func (s *Server) getUser(w http.ResponseWriter, r *http.Request, _ user) error {
	columns, args := s.userProjection(0)
	result, err := scanUser(s.db.QueryRowContext(r.Context(), "SELECT "+columns+" FROM users WHERE id="+bind(len(args)+1), append(args, r.PathValue("userId"))...))
	if err != nil {
		return err
	}
	noCache(w)
	writeJSON(w, 200, result)
	return nil
}

func requireApp(ctx context.Context, db queryer, a appRow, u user, includeDeleted bool) error {
	if u.Admin {
		return nil
	}
	filter := ""
	if !includeDeleted {
		filter = " AND c.status <> 'deleted'"
	}
	var ok bool
	err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM members m JOIN consumers c ON c.id=m.consumer_id
		WHERE m.user_id=$1 AND m.deleted_at IS NULL AND c.app_uuid=$2`+filter+")", u.ID, a.ID).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return errForbidden
	}
	return nil
}

func requireConsumer(ctx context.Context, db queryer, c consumerView, u user, maintainer bool) error {
	if u.Admin {
		return nil
	}
	var role string
	err := db.QueryRowContext(ctx, "SELECT role FROM members WHERE consumer_id=$1 AND user_id=$2 AND deleted_at IS NULL", c.ID, u.ID).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) || err == nil && maintainer && role != "maintainer" {
		return errForbidden
	}
	return err
}

func (s *Server) withAppState(a appRow) appRow {
	a.UpstreamState = "disabled"
	if a.Status == "enabled" {
		a.UpstreamState = s.upstream.state(a.ID)
	}
	return a
}

func (s *Server) listApps(w http.ResponseWriter, r *http.Request, u user) error {
	p, err := pageParams(r)
	if err != nil {
		return err
	}
	from := "FROM apps a WHERE a.status <> 'deleted'"
	args := []any{}
	if !u.Admin {
		from += ` AND EXISTS(SELECT 1 FROM consumers c JOIN members m ON m.consumer_id=c.id
		WHERE c.app_uuid=a.id AND c.status<>'deleted' AND m.user_id=$1 AND m.deleted_at IS NULL)`
		args = append(args, u.ID)
	}
	out, err := queryPage(r.Context(), s.db, appColumns, from, "a.app_id", args, p, scanApp)
	if err != nil {
		return err
	}
	for i, a := range out.Data {
		out.Data[i] = s.withAppState(a)
	}
	writeJSON(w, 200, out)
	return nil
}

func (s *Server) getApp(w http.ResponseWriter, r *http.Request, u user) error {
	ctx := r.Context()
	a, err := lookupApp(ctx, s.db, r.PathValue("appId"))
	if err != nil {
		return err
	}
	if err := requireApp(ctx, s.db, a, u, true); err != nil {
		return err
	}
	writeJSON(w, 200, s.withAppState(a))
	return nil
}

func resourceStatus(s string) bool { return s == "enabled" || s == "disabled" }

func (s *Server) createApp(w http.ResponseWriter, r *http.Request, _ user) error {
	var input struct {
		AppID  string            `json:"app_id"`
		Secret string            `json:"upstream_app_secret"`
		Status optional[*string] `json:"status"`
	}
	if err := decode(w, r, &input); err != nil {
		return err
	}
	status := "enabled"
	if input.Status.Set {
		if input.Status.Value == nil || !resourceStatus(*input.Status.Value) {
			return errInvalid
		}
		status = *input.Status.Value
	}
	if !appIDPattern.MatchString(input.AppID) || input.Secret == "" {
		return errInvalid
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	a := appRow{ID: newID(), AppID: input.AppID, Status: status, Version: 1}
	a.Encrypted = s.db.seal(a.ID, input.Secret)
	_, err := s.db.ExecContext(r.Context(), "INSERT INTO apps(id,app_id,encrypted_secret,status) VALUES($1,$2,$3,$4)", a.ID, a.AppID, a.Encrypted, a.Status)
	if isUnique(err) {
		return problem(409, "app_already_exists", "this Feishu app ID is already registered")
	}
	if err != nil {
		return err
	}
	s.upstream.reconcile(a)
	writeJSON(w, 201, s.withAppState(a))
	return nil
}

func (s *Server) updateApp(w http.ResponseWriter, r *http.Request, _ user) error {
	var input struct {
		Secret optional[*string] `json:"upstream_app_secret"`
		Status optional[*string] `json:"status"`
	}
	if err := decode(w, r, &input); err != nil {
		return err
	}
	if !input.Secret.Set && !input.Status.Set || input.Secret.Set && (input.Secret.Value == nil || *input.Secret.Value == "") ||
		input.Status.Set && (input.Status.Value == nil || !resourceStatus(*input.Status.Value)) {
		return errInvalid
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	a, err := lookupApp(ctx, tx, r.PathValue("appId"))
	if err != nil {
		return err
	}
	if a.Status == "deleted" {
		return errNotFound
	}
	oldStatus := a.Status
	if input.Status.Set {
		a.Status = *input.Status.Value
	}
	if input.Secret.Set {
		a.Encrypted = s.db.seal(a.ID, *input.Secret.Value)
		a.Version++
	}
	if a.Status == "disabled" && oldStatus != "disabled" {
		a.Version++
		if _, err := tx.ExecContext(ctx, "DELETE FROM tenant_tokens WHERE consumer_id IN (SELECT id FROM consumers WHERE app_uuid=$1)", a.ID); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, "UPDATE apps SET status=$1,encrypted_secret=$2,credential_version=$3 WHERE id=$4", a.Status, a.Encrypted, a.Version, a.ID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if input.Secret.Set || oldStatus != a.Status {
		s.upstream.reconcile(a)
	}
	writeJSON(w, 200, s.withAppState(a))
	return nil
}

func (s *Server) deleteApp(w http.ResponseWriter, r *http.Request, _ user) error {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	a, err := lookupApp(ctx, tx, r.PathValue("appId"))
	if err != nil {
		return err
	}
	if a.Status != "deleted" {
		var exists bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM consumers WHERE app_uuid=$1 AND status<>'deleted')", a.ID).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return problem(409, "app_has_undeleted_consumers", "delete all consumers before deleting the app")
		}
		if _, err := tx.ExecContext(ctx, "UPDATE apps SET status='deleted',deleted_at=$1,credential_version=credential_version+1 WHERE id=$2", timestamp(), a.ID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.Status = "deleted"
	s.upstream.reconcile(a)
	writeJSON(w, 204, nil)
	return nil
}
