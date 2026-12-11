package client

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/go-sql-driver/mysql"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"github.com/jmoiron/sqlx"
	"go.uber.org/zap"
)

const procsPrivGrant = "GRANT SELECT (Host, User, Db, Routine_name, Routine_type, Proc_priv) " +
	"ON mysql.procs_priv TO <connector account>, unless the account already holds " +
	"GRANT SELECT ON *.*, which covers the table"

// Named as the MySQL error reference names them, so the numbers can be checked against it.
const (
	erTableAccessDenied  = 1142
	erColumnAccessDenied = 1143
)

type GlobalGrant struct {
	User      string `db:"USER"`
	Host      string `db:"HOST"`
	Priv      string `db:"PRIV"`
	WithGrant string `db:"WITH_GRANT_OPTION"`
}

// ListGlobalGrants returns the set of grants from the mysql.global_grants
// Required MySQL grant for connector:
//
//	GRANT SELECT (USER, HOST, PRIV, WITH_GRANT_OPTION) ON mysql.global_grants TO user@host;
func (c *Client) ListGlobalGrants(ctx context.Context, user string, host string) ([]*GlobalGrant, error) {
	l := ctxzap.Extract(ctx)
	l.Debug("checking global grants")

	q := `SELECT USER, HOST, PRIV, WITH_GRANT_OPTION FROM mysql.global_grants WHERE USER=? AND HOST=?`

	var ret []*GlobalGrant
	err := c.db.SelectContext(ctx, &ret, q, user, host)
	if err != nil {
		return nil, err
	}

	return ret, nil
}

type DatabaseGrant struct {
	Id       string `db:"-"`
	User     string `db:"User"`
	Host     string `db:"Host"`
	Database string `db:"Db"`
	Privs    string `db:"privs"`
}

func (u *DatabaseGrant) GetPrivs(ctx context.Context) map[string]struct{} {
	ret := make(map[string]struct{})

	privs := strings.Split(u.Privs, ",")
	for _, p := range privs {
		priv := strings.TrimSpace(p)
		if priv == "" {
			continue
		}

		ret[priv] = struct{}{}
	}

	return ret
}

// ListDatabaseGrants returns a single user@host row and its perms
// Grants required:
//
//	GRANT SELECT (Host, User, Db, Select_priv, Insert_priv, Update_priv,  Delete_priv, Create_priv, Drop_priv,
//				  Grant_priv, References_priv, Index_priv, Alter_priv, Create_tmp_table_priv, Lock_tables_priv,
//				  Execute_priv, Create_view_priv, Show_view_priv, Create_routine_priv,
//				  Alter_routine_priv, Event_priv, Trigger_priv) ON mysql.db TO user@host;
func (c *Client) ListDatabaseGrants(ctx context.Context, user string, host string) ([]*DatabaseGrant, error) {
	q := `SELECT
    		User,
    		Host,
    		Db,
    		CONCAT(
              CASE WHEN Select_priv = 'Y' THEN 'select,' ELSE '' END,
              CASE WHEN Insert_priv = 'Y' THEN 'insert,' ELSE '' END,
              CASE WHEN Update_priv = 'Y' THEN 'update,' ELSE '' END,
              CASE WHEN Delete_priv = 'Y' THEN 'delete,' ELSE '' END,
              CASE WHEN Create_priv = 'Y' THEN 'create,' ELSE '' END,
              CASE WHEN Drop_priv = 'Y' THEN 'drop,' ELSE '' END,
              CASE WHEN Grant_priv = 'Y' THEN 'grant,' ELSE '' END,
              CASE WHEN References_priv = 'Y' THEN 'references,' ELSE '' END,
              CASE WHEN Index_priv = 'Y' THEN 'index,' ELSE '' END,
              CASE WHEN Alter_priv = 'Y' THEN 'alter,' ELSE '' END,
              CASE WHEN Create_tmp_table_priv = 'Y' THEN 'create_temporary_tables,' ELSE '' END,
              CASE WHEN Lock_tables_priv = 'Y' THEN 'lock_tables,' ELSE '' END,
              CASE WHEN Execute_priv = 'Y' THEN 'execute,' ELSE '' END,
              CASE WHEN Create_view_priv = 'Y' THEN 'create_view,' ELSE '' END,
              CASE WHEN Show_view_priv = 'Y' THEN 'show_view,' ELSE '' END,
              CASE WHEN Create_routine_priv = 'Y' THEN 'create_routine,' ELSE '' END,
              CASE WHEN Alter_routine_priv = 'Y' THEN 'alter_routine,' ELSE '' END,
              CASE WHEN Event_priv = 'Y' THEN 'event,' ELSE '' END,
              CASE WHEN Trigger_priv = 'Y' THEN 'trigger,' ELSE '' END
            ) AS privs
		FROM mysql.db WHERE User = ? AND Host = ?`

	var ret []*DatabaseGrant
	err := c.db.SelectContext(ctx, &ret, q, user, host)
	if err != nil {
		return nil, err
	}

	for i, r := range ret {
		ret[i].Id = dbResourceID{
			ResourceTypeID: DatabaseType,
			DatabaseName:   r.Database,
		}.String()
	}

	return ret, nil
}

type TableGrant struct {
	Id       string `db:"-"`
	User     string `db:"User"`
	Host     string `db:"Host"`
	Database string `db:"Db"`
	Table    string `db:"Table_name"`
	Privs    string `db:"Table_priv"`
}

func (u *TableGrant) GetPrivs(ctx context.Context) map[string]struct{} {
	ret := make(map[string]struct{})

	privs := strings.Split(u.Privs, ",")
	for _, p := range privs {
		priv := strings.ReplaceAll(strings.TrimSpace(p), " ", "_")
		if priv == "" {
			continue
		}

		ret[priv] = struct{}{}
	}

	return ret
}

// ListTableGrants returns a single user@host row and its perms
// Grants required:
//
//	GRANT SELECT (Host, User, Db, Table_priv, Table_name) ON mysql.tables_priv TO user@host;
func (c *Client) ListTableGrants(ctx context.Context, user string, host string) ([]*TableGrant, error) {
	q := `SELECT
    		User,
    		Host,
    		Db,
    		Table_name,
    		Table_priv
		FROM mysql.tables_priv WHERE User = ? AND Host = ?`

	var ret []*TableGrant
	err := c.db.SelectContext(ctx, &ret, q, user, host)
	if err != nil {
		return nil, err
	}

	for i, r := range ret {
		ret[i].Id = dbResourceID{
			ResourceTypeID: TableType,
			DatabaseName:   r.Database,
			ResourceName:   r.Table,
		}.String()
	}

	return ret, nil
}

type ColumnGrant struct {
	Id       string `db:"-"`
	User     string `db:"User"`
	Host     string `db:"Host"`
	Database string `db:"Db"`
	Table    string `db:"Table_name"`
	Column   string `db:"Column_name"`
	Privs    string `db:"Column_priv"`
}

func (u *ColumnGrant) TableID() string {
	return dbResourceID{
		ResourceTypeID: TableType,
		DatabaseName:   u.Database,
		ResourceName:   u.Table,
	}.String()
}

// GetPrivs parses the columns grant data from mysql.
func (u *ColumnGrant) GetPrivs(ctx context.Context) map[string]struct{} {
	ret := make(map[string]struct{})

	privs := strings.Split(u.Privs, ",")
	for _, p := range privs {
		priv := strings.ReplaceAll(strings.TrimSpace(p), " ", "_")
		if priv == "" {
			continue
		}

		ret[priv] = struct{}{}
	}

	return ret
}

// ListColumnGrants returns a single user@host row and its perms
// Grants required:
//
//	GRANT SELECT (Host, User, Db, Column_name, Column_priv, Table_name) ON mysql.columns_priv TO user@host;
func (c *Client) ListColumnGrants(ctx context.Context, user string, host string) ([]*ColumnGrant, error) {
	q := `SELECT
    		User,
    		Host,
    		Db,
    		Table_name,
    		Column_name,
    		Column_priv
		FROM mysql.columns_priv WHERE User = ? AND Host = ?`

	var ret []*ColumnGrant
	err := c.db.SelectContext(ctx, &ret, q, user, host)
	if err != nil {
		return nil, err
	}

	for i, r := range ret {
		ret[i].Id = dbResourceID{
			ResourceTypeID:  ColumnType,
			DatabaseName:    r.Database,
			ResourceName:    r.Table,
			SubResourceName: r.Column,
		}.String()
	}

	return ret, nil
}

type RoutineGrant struct {
	Id       string
	User     string
	Host     string
	Database string
	Routine  string
	Type     string
	Privs    string
}

// GetPrivs parses the routine grant data from mysql.
func (u *RoutineGrant) GetPrivs(ctx context.Context) map[string]struct{} {
	ret := make(map[string]struct{})

	privs := strings.Split(u.Privs, ",")
	for _, priv := range privs {
		priv := strings.ReplaceAll(strings.TrimSpace(priv), " ", "_")
		if priv == "" {
			continue
		}

		ret[priv] = struct{}{}
	}

	return ret
}

// ListRoutineGrants returns the routine privileges held by the given account. The join
// takes the name from information_schema so the grant key matches the resource ID
// ListRoutines builds, and drops rows naming a routine that is not synced.
//
// Grants required:
//
//	GRANT SELECT (Host, User, Db, Routine_name, Routine_type, Proc_priv) ON mysql.procs_priv TO user@host;
func (c *Client) ListRoutineGrants(ctx context.Context, user string, host string) ([]*RoutineGrant, error) {
	q := `SELECT
			p.User,
			p.Host,
			p.Db,
			r.SPECIFIC_NAME AS routine_name,
			p.Routine_type,
			p.Proc_priv
		FROM mysql.procs_priv p
		LEFT JOIN information_schema.ROUTINES r
			ON r.ROUTINE_SCHEMA = p.Db
			AND r.ROUTINE_NAME = p.Routine_name
			AND r.ROUTINE_TYPE = p.Routine_type
		WHERE p.User = ? AND p.Host = ?`

	var rows []*routineGrantRow
	err := c.db.SelectContext(ctx, &rows, q, user, host)
	if err != nil {
		var mysqlErr *mysql.MySQLError
		if errors.As(err, &mysqlErr) && (mysqlErr.Number == erTableAccessDenied || mysqlErr.Number == erColumnAccessDenied) {
			return nil, fmt.Errorf("list routine grants for %s@%s: %w: run %s", user, host, err, procsPrivGrant)
		}
		return nil, fmt.Errorf("list routine grants for %s@%s: %w", user, host, err)
	}

	if len(rows) == 0 {
		return nil, nil
	}

	ambiguous, err := c.ambiguousRoutineNames(ctx, routineGrantSchemas(rows))
	if err != nil {
		return nil, err
	}

	l := ctxzap.Extract(ctx)
	ret := make([]*RoutineGrant, 0, len(rows))
	for _, row := range rows {
		if !row.Routine.Valid {
			l.Debug(
				"routine not found for grant. Ignoring grant",
				zap.String("database", row.Database),
				zap.String("routine_type", row.Type),
			)
			continue
		}

		name := row.Database + "." + row.Routine.String

		// A routine resource ID joins the schema and the routine with a dot and is
		// read back by splitting on every dot, so a schema whose own name holds one
		// resolves to a different routine than this row names. The grant would point
		// at a resource the sync never emits.
		if strings.Contains(row.Database, ".") {
			if n, report := c.skippedDottedSchemas.record(name); report {
				l.Warn(
					"schema name contains a dot, so privileges on its routines cannot be addressed by resource ID and are not synced. Rename the schema to sync them",
					zap.String("routine", name),
					zap.Int64("total_occurrences", n),
				)
			}
			continue
		}

		key := newRoutineKey(row.Database, row.Routine.String)
		if _, ok := ambiguous[key]; ok {
			if n, report := c.skippedAmbiguousRoutines.record(key.database + "." + key.name); report {
				l.Warn(
					"routine name held as both a procedure and a function. Privileges on it are not synced for any account. Rename one of the pair to sync them",
					zap.String("routine", name),
					zap.Int64("total_occurrences", n),
				)
			}
			continue
		}

		g := &RoutineGrant{
			User:     row.User,
			Host:     row.Host,
			Database: row.Database,
			Routine:  row.Routine.String,
			Type:     row.Type,
			Privs:    row.Privs,
		}
		g.Id = dbResourceID{
			ResourceTypeID: RoutineType,
			DatabaseName:   g.Database,
			ResourceName:   g.Routine,
		}.String()
		ret = append(ret, g)
	}

	return ret, nil
}

func routineGrantSchemas(rows []*routineGrantRow) []string {
	seen := make(map[string]struct{}, len(rows))
	schemas := make([]string, 0, len(rows))
	for _, row := range rows {
		if _, ok := seen[row.Database]; ok {
			continue
		}
		seen[row.Database] = struct{}{}
		schemas = append(schemas, row.Database)
	}
	return schemas
}

type routineKey struct {
	database string
	name     string
}

// newRoutineKey lower-cases the name so rows read from different tables for one
// routine land on the same key. The schema is kept as the server returned it.
func newRoutineKey(database string, name string) routineKey {
	return routineKey{database: database, name: strings.ToLower(name)}
}

// ambiguousRoutineNames returns the names the given schemas hold as both a procedure and
// a function. A routine resource ID carries no routine type, so those two routines share
// one ID.
func (c *Client) ambiguousRoutineNames(ctx context.Context, schemas []string) (map[routineKey]struct{}, error) {
	if len(schemas) == 0 {
		return nil, nil
	}

	q, args, err := sqlx.In(`SELECT ROUTINE_SCHEMA, ROUTINE_NAME
		FROM information_schema.ROUTINES
		WHERE ROUTINE_SCHEMA IN (?)
		GROUP BY ROUTINE_SCHEMA, ROUTINE_NAME
		HAVING COUNT(DISTINCT ROUTINE_TYPE) > 1`, schemas)
	if err != nil {
		return nil, fmt.Errorf("build ambiguous routine name query: %w", err)
	}

	var rows []struct {
		Database string `db:"ROUTINE_SCHEMA"`
		Name     string `db:"ROUTINE_NAME"`
	}
	if err := c.db.SelectContext(ctx, &rows, q, args...); err != nil {
		return nil, fmt.Errorf("resolve ambiguous routine names: %w", err)
	}

	ambiguous := make(map[routineKey]struct{}, len(rows))
	for _, r := range rows {
		ambiguous[newRoutineKey(r.Database, r.Name)] = struct{}{}
	}

	return ambiguous, nil
}

type routineGrantRow struct {
	User     string         `db:"User"`
	Host     string         `db:"Host"`
	Database string         `db:"Db"`
	Routine  sql.NullString `db:"routine_name"`
	Type     string         `db:"Routine_type"`
	Privs    string         `db:"Proc_priv"`
}

type ProxyGrant struct {
	Id          string `db:"-"`
	User        string `db:"User"`
	Host        string `db:"Host"`
	ProxiedHost string `db:"Proxied_host"`
	ProxiedUser string `db:"Proxied_user"`
	WithGrant   int    `db:"With_grant"`
}

// ListProxyGrants returns the proxy grants held by the given account.
//
// Grants required:
//
//	GRANT SELECT (Host, User, Proxied_host, Proxied_user, With_grant) ON mysql.proxies_priv TO user@host;
func (c *Client) ListProxyGrants(ctx context.Context, user string, host string) ([]*ProxyGrant, error) {
	q := `SELECT
    		User,
    		Host,
    		Proxied_user,
    		Proxied_host,
    		With_grant
		FROM mysql.proxies_priv WHERE User = ? AND Host = ?`

	var out []*ProxyGrant
	err := c.db.SelectContext(ctx, &out, q, user, host)
	if err != nil {
		return nil, err
	}

	var ret []*ProxyGrant
	for _, r := range out {
		if r.ProxiedUser == r.User {
			continue
		}

		newR := r

		if r.ProxiedUser == "" && r.ProxiedHost == "" {
			s, err := c.GetServerInfo(ctx)
			if err != nil {
				return nil, err
			}
			newR.Id = s.ID
			ret = append(ret, newR)
			continue
		}
		u, err := c.GetUser(ctx, r.ProxiedUser, r.ProxiedHost)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				ctxzap.Extract(ctx).Debug(
					"proxied account not found. Ignoring grant",
					zap.String("proxied_user", r.ProxiedUser),
					zap.String("proxied_host", r.ProxiedHost),
				)
				continue
			}
			return nil, fmt.Errorf("unable to fetch proxied account %s@%s: %w", r.ProxiedUser, r.ProxiedHost, err)
		}
		newR.Id = u.GetID()
		ret = append(ret, newR)
	}

	return ret, nil
}

type RoleGrant struct {
	Id        string         `db:"-"`
	FromHost  string         `db:"FROM_HOST"`
	FromUser  string         `db:"FROM_USER"`
	ToHost    string         `db:"TO_HOST"`
	ToUser    string         `db:"TO_USER"`
	WithGrant string         `db:"WITH_ADMIN_OPTION"`
	RoleType  string         `db:"role_type"`
	FromHosts sql.NullString `db:"from_hosts"`
}

// ListRoleGrants returns the roles held by the given account. collapseUsers
// spells a held account's id the way the user syncer emits it; holderCollapsed
// reports that the account being synced is itself a collapsed user.
//
// Grants required:
//
//	GRANT SELECT (FROM_HOST, FROM_USER, TO_HOST, TO_USER, WITH_ADMIN_OPTION) ON mysql.role_edges TO user@host;
//	GRANT SELECT (User, Host, authentication_string) ON mysql.user TO user@host;
func (c *Client) ListRoleGrants(ctx context.Context, user string, host string, collapseUsers, holderCollapsed bool) ([]*RoleGrant, error) {
	q := `SELECT
			e.FROM_HOST,
			e.FROM_USER,
			e.TO_HOST,
			e.TO_USER,
			e.WITH_ADMIN_OPTION,
			CASE WHEN u.authentication_string = '' THEN 'role' ELSE 'user' END AS role_type,
			h.from_hosts
		FROM mysql.role_edges e
		LEFT JOIN mysql.user u ON u.User = e.FROM_USER AND u.Host = e.FROM_HOST
		LEFT JOIN (
				SELECT User, GROUP_CONCAT(Host ORDER BY Host) AS from_hosts
				FROM mysql.user
				WHERE authentication_string != ''
				GROUP BY User
			) h
			ON h.User = e.FROM_USER
		WHERE e.TO_USER = ? AND e.TO_HOST = ?`

	var edges []*RoleGrant
	if err := c.db.SelectContext(ctx, &edges, q, user, host); err != nil {
		return nil, err
	}

	ret := make([]*RoleGrant, 0, len(edges))
	for _, e := range edges {
		if e.heldBySameAccount(holderCollapsed) {
			continue
		}

		e.Id = e.roleID(collapseUsers)
		ret = append(ret, e)
	}

	return ret, nil
}

// heldBySameAccount reports whether the edge grants an account to itself. What
// counts as one account follows the sync: normally the user and the host
// together, since two accounts can share a user name and differ only in host and
// that membership is real. Only when the holder is itself a collapsed user are
// those hosts one identity, and the membership the identity holding itself.
func (r *RoleGrant) heldBySameAccount(holderCollapsed bool) bool {
	if holderCollapsed && r.RoleType == UserType {
		return r.FromUser == r.ToUser
	}
	return r.FromUser == r.ToUser && r.FromHost == r.ToHost
}

// roleID matches the "<type>:<user>@<host>" shape User.GetID produces, which the
// entitlement and grant IDs are built from. Under collapseUsers a user-typed
// account is one identity across its hosts, so the id carries the same host list
// ListUsers groups it under; roles are never collapsed.
func (r *RoleGrant) roleID(collapseUsers bool) string {
	host := r.FromHost
	if collapseUsers && r.RoleType == UserType && r.FromHosts.Valid {
		host = r.FromHosts.String
	}
	return fmt.Sprintf("%s:%s@%s", r.RoleType, r.FromUser, host)
}
