package connector

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/conductorone/baton-mysql/pkg/client"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
)

func grantsForUserOrRole(
	ctx context.Context,
	c *client.Client,
	resource *v2.Resource,
	skipDbs map[string]struct{},
	expandCols map[string]struct{},
	collapseUsers bool,
	syncRoutineGrants bool,
) ([]*v2.Grant, error) {
	var ret []*v2.Grant
	grantMap := make(map[string]struct{})

	account, err := principalAccount(resource.Id)
	if err != nil {
		return nil, err
	}
	user, host, err := client.SplitUserHost(account)
	if err != nil {
		return nil, fmt.Errorf("baton-mysql: malformed principal ID %s: %w", resource.Id.Resource, err)
	}

	// Roles are never collapsed, so only a user principal carries a multi-host ID.
	holderCollapsed := collapseUsers && resource.Id.ResourceType == resourceTypeUser.Id

	hosts := []string{host}
	// If we are collapsing users, we will want to split the host portion of the ID to inspect each real user's grants
	if holderCollapsed {
		hosts = strings.Split(host, ",")
	}

	for _, host := range hosts {
		err = listGlobalGrants(ctx, resource.ParentResourceId, user, host, grantMap, c)
		if err != nil {
			return nil, err
		}

		err = listDatabaseGrants(ctx, user, host, grantMap, skipDbs, c)
		if err != nil {
			return nil, err
		}

		err = listTableGrants(ctx, user, host, grantMap, skipDbs, c)
		if err != nil {
			return nil, err
		}

		err = listColumnGrants(ctx, user, host, grantMap, skipDbs, expandCols, c)
		if err != nil {
			return nil, err
		}

		if syncRoutineGrants {
			err = listRoutineGrants(ctx, user, host, grantMap, skipDbs, c)
			if err != nil {
				return nil, err
			}
		}

		err = listProxyGrants(ctx, user, host, grantMap, c)
		if err != nil {
			return nil, err
		}

		if c.IsVersion8() {
			err = listRoleGrants(ctx, user, host, grantMap, c, collapseUsers, holderCollapsed)
			if err != nil {
				return nil, err
			}
		}
	}

	for privResource := range grantMap {
		privParts := strings.SplitN(privResource, ":", 2)
		if len(privParts) != 2 {
			return nil, fmt.Errorf("malformed priv resource id")
		}

		resourceParts := strings.SplitN(privParts[1], ":", 2)
		if len(resourceParts) != 2 {
			return nil, fmt.Errorf("malformed resource ID")
		}

		entitlementID := fmt.Sprintf("entitlement:%s", privResource)
		ret = append(ret, &v2.Grant{
			Entitlement: &v2.Entitlement{
				Id: entitlementID,
				Resource: &v2.Resource{
					Id: &v2.ResourceId{
						ResourceType: resourceParts[0],
						Resource:     fmt.Sprintf("%s:%s", resourceParts[0], resourceParts[1]),
					},
				},
			},
			Principal: &v2.Resource{
				Id: resource.Id,
			},
			Id:          fmt.Sprintf("grant:%s:%s", entitlementID, resource.Id.Resource),
			Annotations: nil,
		})
	}

	return ret, nil
}

// listGlobalgrants returns a map keyed by entitlement ID for granted global privileges.
func listGlobalGrants(
	ctx context.Context,
	resourceID *v2.ResourceId,
	user, host string,
	grantMap map[string]struct{},
	c *client.Client,
) error {
	u, err := c.GetUser(ctx, user, host)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			ctxzap.Extract(ctx).Debug(
				"account not found. Ignoring its global grants",
				zap.String("user", user),
				zap.String("host", host),
			)
			return nil
		}
		return fmt.Errorf("baton-mysql: unable to fetch account %s@%s for global grants: %w", user, host, err)
	}

	if c.IsVersion8() {
		globalGrants, err := c.ListGlobalGrants(ctx, u.User, u.Host)
		if err != nil {
			return err
		}

		var entitlementID string
		for _, g := range globalGrants {
			if g.WithGrant == "Y" {
				entitlementID = fmt.Sprintf("%s:%s", strings.ToLower(g.Priv)+"_with_grant", resourceID.Resource)
			} else {
				entitlementID = fmt.Sprintf("%s:%s", strings.ToLower(g.Priv), resourceID.Resource)
			}
			grantMap[entitlementID] = struct{}{}
		}
	}

	userPrivs := u.GetPrivs(ctx)
	for priv := range userPrivs {
		privKey := fmt.Sprintf("%s:%s", priv, resourceID.Resource)
		grantMap[privKey] = struct{}{}
	}

	return nil
}

// listDatabaseGrants returns a map keyed by entitlement ID for granted global privileges.
func listDatabaseGrants(
	ctx context.Context,
	user, host string,
	grantMap map[string]struct{},
	skipDbs map[string]struct{},
	c *client.Client,
) error {
	dbGrants, err := c.ListDatabaseGrants(ctx, user, host)
	if err != nil {
		return err
	}

	var entitlementID string
	for _, g := range dbGrants {
		if _, ok := skipDbs[g.Database]; ok {
			continue
		}
		for priv := range g.GetPrivs(ctx) {
			entitlementID = fmt.Sprintf("%s:%s", strings.ToLower(priv), g.Id)
			grantMap[entitlementID] = struct{}{}
		}
	}

	return nil
}

// listDatabaseGrants returns a map keyed by entitlement ID for granted table privileges.
func listTableGrants(
	ctx context.Context,
	user, host string,
	grantMap map[string]struct{},
	skipDbs map[string]struct{},
	c *client.Client,
) error {
	tableGrants, err := c.ListTableGrants(ctx, user, host)
	if err != nil {
		return err
	}

	var entitlementID string
	for _, g := range tableGrants {
		if _, ok := skipDbs[g.Database]; ok {
			continue
		}
		for priv := range g.GetPrivs(ctx) {
			entitlementID = fmt.Sprintf("%s:%s", strings.ToLower(priv), g.Id)
			grantMap[entitlementID] = struct{}{}
		}
	}

	return nil
}

// listColumnGrants returns a map keyed by entitlement ID for granted column privileges.
func listColumnGrants(
	ctx context.Context,
	user, host string,
	grantMap map[string]struct{},
	skipDbs map[string]struct{},
	expandCols map[string]struct{},
	c *client.Client,
) error {
	columnGrants, err := c.ListColumnGrants(ctx, user, host)
	if err != nil {
		return err
	}

	var entitlementID string
	for _, g := range columnGrants {
		if _, ok := skipDbs[g.Database]; ok {
			continue
		}

		// grantID defaults to the table for columns. If the column's table is expanded, set the grantID to the column
		grantID := g.TableID()
		if _, ok := expandCols[fmt.Sprintf("%s.%s", g.Database, g.Table)]; ok {
			grantID = g.Id
		}

		for priv := range g.GetPrivs(ctx) {
			entitlementID = fmt.Sprintf("%s:%s", strings.ToLower(priv), grantID)
			grantMap[entitlementID] = struct{}{}
		}
	}

	return nil
}

// listRoutineGrants returns a map keyed by entitlement ID for granted routine privileges.
func listRoutineGrants(
	ctx context.Context,
	user, host string,
	grantMap map[string]struct{},
	skipDbs map[string]struct{},
	c *client.Client,
) error {
	routineGrants, err := c.ListRoutineGrants(ctx, user, host)
	if err != nil {
		return fmt.Errorf("baton-mysql: %w", err)
	}

	var entitlementID string
	for _, grant := range routineGrants {
		if _, ok := skipDbs[grant.Database]; ok {
			continue
		}
		for priv := range grant.GetPrivs(ctx) {
			entitlementID = fmt.Sprintf("%s:%s", strings.ToLower(priv), grant.Id)
			grantMap[entitlementID] = struct{}{}
		}
	}

	return nil
}

// listProxyGrants returns a map keyed by entitlement ID for granted proxy privileges.
func listProxyGrants(ctx context.Context, user, host string, grantMap map[string]struct{}, c *client.Client) error {
	proxyGrants, err := c.ListProxyGrants(ctx, user, host)
	if err != nil {
		return fmt.Errorf("baton-mysql: unable to list proxy grants for %s@%s: %w", user, host, err)
	}

	for _, g := range proxyGrants {
		grantMap[fmt.Sprintf("proxy:%s", g.Id)] = struct{}{}
		if g.WithGrant == 1 {
			grantMap[fmt.Sprintf("proxy_with_grant:%s", g.Id)] = struct{}{}
		}
	}

	return nil
}

// listRoleGrants returns a map keyed by entitlement ID for granted role edges.
func listRoleGrants(
	ctx context.Context,
	user, host string,
	grantMap map[string]struct{},
	c *client.Client,
	collapseUsers, holderCollapsed bool,
) error {
	roleGrants, err := c.ListRoleGrants(ctx, user, host, collapseUsers, holderCollapsed)
	if err != nil {
		return err
	}

	for _, g := range roleGrants {
		grantMap[fmt.Sprintf("role_assignment:%s", g.Id)] = struct{}{}
		if g.WithGrant == "Y" {
			grantMap[fmt.Sprintf("role_assignment_with_grant:%s", g.Id)] = struct{}{}
		}
	}

	return nil
}
