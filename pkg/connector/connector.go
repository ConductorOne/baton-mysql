package connector

import (
	"context"
	"io"

	"github.com/conductorone/baton-mysql/pkg/client"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/cli"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

func titleCase(s string) string {
	titleCaser := cases.Title(language.English)

	return titleCaser.String(s)
}

// Connector implements the ConnectorServer interface for syncing with a MySQL server.
type Connector struct {
	client            *client.Client
	skipDbs           map[string]struct{}
	expandCols        map[string]struct{}
	collapseUsers     bool
	syncRoutineGrants bool
	syncOpts          *cli.ConnectorOpts
}

// Metadata returns metadata about the connector. This currently includes the hostname for the server.
func (c *Connector) Metadata(ctx context.Context) (*v2.ConnectorMetadata, error) {
	sm, err := c.client.GetServerInfo(ctx)
	if err != nil {
		return nil, err
	}

	return &v2.ConnectorMetadata{
		DisplayName: sm.Name,
		Description: "MySQL Connector",
		AccountCreationSchema: &v2.ConnectorAccountCreationSchema{
			FieldMap: map[string]*v2.ConnectorAccountCreationSchema_Field{
				"username": {
					DisplayName: "Username",
					Required:    true,
					Description: "Username of the user",
					Field: &v2.ConnectorAccountCreationSchema_Field_StringField{
						StringField: &v2.ConnectorAccountCreationSchema_StringField{},
					},
					Placeholder: "John08",
					Order:       1,
				},
			},
		},
	}, nil
}

// Validate the connection to the MySQL service.
func (c *Connector) Validate(ctx context.Context) (annotations.Annotations, error) {
	err := c.client.ValidateConnection(ctx)
	if err != nil {
		return nil, err
	}

	return nil, nil
}

// Asset returns the content-type and a ReadCloser for fetching the asset
// The MySQL connector doesn't emit any assets.
func (c *Connector) Asset(ctx context.Context, asset *v2.AssetRef) (string, io.ReadCloser, error) {
	return "", nil, nil
}

func (c *Connector) ResourceSyncers(ctx context.Context) []connectorbuilder.ResourceSyncer {
	readRoutineGrants := c.syncRoutineGrants && (c.syncOpts == nil || c.syncOpts.WillSyncResourceType(resourceTypeRoutine.Id))

	syncers := []connectorbuilder.ResourceSyncer{
		newServerSyncer(c.client),
		newDatabaseSyncer(c.client, c.skipDbs),
		newTableSyncer(c.client, c.expandCols),
		newRoutineSyncer(c.client, c.syncRoutineGrants),
		newUserSyncer(c.client, c.skipDbs, c.expandCols, c.collapseUsers, readRoutineGrants),
	}

	if c.client != nil && c.client.IsVersion8() {
		syncers = append(syncers, newRoleSyncer(c.client, c.skipDbs, c.expandCols, c.collapseUsers, readRoutineGrants))
	}

	if len(c.expandCols) > 0 {
		syncers = append(syncers, newColumnSyncer(c.client, c.expandCols))
	}

	return syncers
}

// New returns a new MySQL connector.
func New(
	ctx context.Context,
	dsn string,
	skipDbs []string,
	expandColumns []string,
	collapseUsers bool,
	syncRoutineGrants bool,
	syncOpts *cli.ConnectorOpts,
) (*Connector, error) {
	c, err := client.New(ctx, dsn)
	if err != nil {
		return nil, err
	}

	dbs := make(map[string]struct{})
	expandCols := make(map[string]struct{})
	for _, db := range skipDbs {
		dbs[db] = struct{}{}
	}
	for _, table := range expandColumns {
		expandCols[table] = struct{}{}
	}
	if syncOpts == nil {
		syncOpts = &cli.ConnectorOpts{}
	}

	return &Connector{
		client:            c,
		skipDbs:           dbs,
		expandCols:        expandCols,
		collapseUsers:     collapseUsers,
		syncRoutineGrants: syncRoutineGrants,
		syncOpts:          syncOpts,
	}, nil
}
