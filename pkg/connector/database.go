package connector

import (
	"context"
	"fmt"
	"strings"

	"github.com/conductorone/baton-mysql/pkg/client"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type databaseSyncer struct {
	resourceType *v2.ResourceType
	client       *client.Client
	skipDbs      map[string]struct{}
}

func (s *databaseSyncer) ResourceType(ctx context.Context) *v2.ResourceType {
	return s.resourceType
}

func (s *databaseSyncer) List(
	ctx context.Context,
	parentResourceID *v2.ResourceId,
	pToken *pagination.Token,
) ([]*v2.Resource, string, annotations.Annotations, error) {
	if parentResourceID == nil || parentResourceID.ResourceType != resourceTypeServer.Id {
		return nil, "", nil, nil
	}

	databases, nextPageToken, err := s.client.ListDatabases(ctx, &client.Pager{Token: pToken.Token, Size: pToken.Size})
	if err != nil {
		return nil, "", nil, err
	}

	var annos annotations.Annotations
	annos.Append(&v2.ChildResourceType{ResourceTypeId: resourceTypeTable.Id})
	annos.Append(&v2.ChildResourceType{ResourceTypeId: resourceTypeRoutine.Id})

	var ret []*v2.Resource
	for _, dbModel := range databases {
		if _, ok := s.skipDbs[dbModel.Name]; ok {
			continue
		}
		ret = append(ret, &v2.Resource{
			DisplayName: dbModel.Name,
			Id: &v2.ResourceId{
				ResourceType: s.resourceType.Id,
				Resource:     dbModel.ID,
			},
			ParentResourceId: parentResourceID,
			Annotations:      annos,
		})
	}
	return ret, nextPageToken, nil, nil
}

func (s *databaseSyncer) Entitlements(ctx context.Context, resource *v2.Resource, pToken *pagination.Token) ([]*v2.Entitlement, string, annotations.Annotations, error) {
	entitlements, err := getEntitlementsForResource(resource, s.client)
	if err != nil {
		return nil, "", nil, err
	}

	return entitlements, "", nil, nil
}

func (s *databaseSyncer) Grants(ctx context.Context, resource *v2.Resource, pToken *pagination.Token) ([]*v2.Grant, string, annotations.Annotations, error) {
	return nil, "", nil, nil
}

func newDatabaseSyncer(c *client.Client, skipDbs map[string]struct{}) *databaseSyncer {
	return &databaseSyncer{
		resourceType: resourceTypeDatabase,
		client:       c,
		skipDbs:      skipDbs,
	}
}

func (s *databaseSyncer) Grant(ctx context.Context, principal *v2.Resource, entitlement *v2.Entitlement) (annotations.Annotations, error) {
	privilege, database, err := extractDatabasePrivilegeAndDb(entitlement.Id)
	if err != nil {
		return nil, err
	}

	userStr, err := principalAccount(principal.Id)
	if err != nil {
		return nil, err
	}

	err = s.client.GrantDatabasePrivilege(ctx, database, userStr, privilege)
	if err != nil {
		return nil, fmt.Errorf("grant failed: %w", err)
	}

	return nil, nil
}

func (s *databaseSyncer) Revoke(ctx context.Context, grant *v2.Grant) (annotations.Annotations, error) {
	privilege, database, err := extractDatabasePrivilegeAndDb(grant.Entitlement.Id)
	if err != nil {
		return nil, err
	}

	userStr, err := principalAccount(grant.Principal.Id)
	if err != nil {
		return nil, err
	}

	err = s.client.RevokeDatabasePrivilege(ctx, database, userStr, privilege)
	if err != nil {
		return nil, fmt.Errorf("revoke failed: %w", err)
	}

	return nil, nil
}

// extractDatabasePrivilegeAndDb splits "entitlement:<privilege>:database:<name>" into
// the privilege slug and the database. The name is taken whole rather than as one more
// colon-separated field, because a database name may itself hold the colon the ID is
// joined with, and a truncated name is a different database that exists.
func extractDatabasePrivilegeAndDb(entitlementID string) (string, string, error) {
	parts := strings.SplitN(entitlementID, ":", 4)
	if len(parts) != 4 || parts[1] == "" || parts[3] == "" {
		return "", "", status.Errorf(codes.InvalidArgument, "baton-mysql: invalid entitlement ID: %s", entitlementID)
	}

	return parts[1], parts[3], nil
}
