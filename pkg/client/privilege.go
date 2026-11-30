package client

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	grantPrivilege = "grant"
	proxyPrivilege = "proxy"
)

func privilegeKey(name string) string {
	return strings.NewReplacer(" ", "", "_", "").Replace(strings.ToLower(name))
}

func splitGrantSuffix(slug string) (string, bool) {
	const suffix = "_with_grant"
	lowered := strings.ToLower(slug)
	if strings.HasSuffix(lowered, suffix) {
		return strings.TrimSuffix(lowered, suffix), true
	}
	return lowered, false
}

// privilegeAliases maps a published entitlement slug to the key of the privilege the
// server registers, for a slug whose spelling is wrong. Correcting the slug changes the
// entitlement ID, which is a catalogue change rather than one this lookup can make, so
// the alias is what lets a request against the published entitlement reach the right
// privilege.
var privilegeAliases = map[string]string{
	"nbdstoreduser": "ndbstoreduser",
}

// MatchPrivilege returns the spelling SHOW PRIVILEGES uses for slug. withGrant
// reports the *_with_grant form and is returned on its own because the clause
// is not part of the name; the caller places it in the statement.
func MatchPrivilege(slug string, registered []string) (string, bool, error) {
	base, withGrant := splitGrantSuffix(slug)
	if base == proxyPrivilege {
		return "", false, status.Error(codes.InvalidArgument, "proxy is granted on an account, not on *.*")
	}

	key := privilegeKey(base)
	if key == grantPrivilege {
		key = "grantoption"
	}
	if aliased, ok := privilegeAliases[key]; ok {
		key = aliased
	}
	for _, name := range registered {
		if privilegeKey(name) == key {
			return strings.ToUpper(name), withGrant, nil
		}
	}
	return "", false, status.Errorf(codes.InvalidArgument, "unrecognized privilege %q", slug)
}

func (c *Client) registeredPrivileges(ctx context.Context) ([]string, error) {
	rows, err := c.db.QueryxContext(ctx, "SHOW PRIVILEGES")
	if err != nil {
		return nil, fmt.Errorf("list privileges: %w", err)
	}
	defer rows.Close()

	var names []string
	for rows.Next() {
		var privilege, scope, comment string
		if err := rows.Scan(&privilege, &scope, &comment); err != nil {
			return nil, fmt.Errorf("read privilege: %w", err)
		}
		names = append(names, privilege)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list privileges: %w", err)
	}
	return names, nil
}

// columnPrivilegeNames are the privileges MySQL accepts at column scope, in the
// spelling SHOW PRIVILEGES returns.
var columnPrivilegeNames = []string{"SELECT", "INSERT", "UPDATE", "REFERENCES"}

// ColumnPrivileges resolves an entitlement slug to the privilege names a column
// statement takes. MySQL has no grant option of its own at column scope, so the slug
// "grant" stands for all four privileges held with it.
func (c *Client) ColumnPrivileges(ctx context.Context, slug string) ([]string, error) {
	if strings.ToLower(slug) == grantPrivilege {
		return slices.Clone(columnPrivilegeNames), nil
	}

	name, _, err := c.SQLPrivilege(ctx, slug)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(columnPrivilegeNames, name) {
		return nil, status.Errorf(codes.InvalidArgument, "privilege %q cannot be held on a column", slug)
	}

	return []string{name}, nil
}

func (c *Client) SQLPrivilege(ctx context.Context, slug string) (string, bool, error) {
	names, err := c.registeredPrivileges(ctx)
	if err != nil {
		return "", false, err
	}
	return MatchPrivilege(slug, names)
}

func withGrantOption(query string, withGrant bool) string {
	if !withGrant {
		return query
	}
	return query + " WITH GRANT OPTION"
}
