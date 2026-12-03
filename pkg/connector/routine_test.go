package connector

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseRoutineEntitlement(t *testing.T) {
	tests := []struct {
		name      string
		id        string
		privilege string
		schema    string
		routine   string
	}{
		{name: "execute", id: "entitlement:execute:routine:db1.p1", privilege: "EXECUTE", schema: "db1", routine: "p1"},
		{name: "alter routine", id: "entitlement:alter_routine:routine:db1.p1", privilege: "ALTER ROUTINE", schema: "db1", routine: "p1"},
		{name: "grant option", id: "entitlement:grant:routine:db1.p1", privilege: "GRANT OPTION", schema: "db1", routine: "p1"},
		{name: "routine name contains a dot", id: "entitlement:execute:routine:db1.p.q", privilege: "EXECUTE", schema: "db1", routine: "p.q"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			privilege, schema, routine, err := parseRoutineEntitlement(tt.id)
			require.NoError(t, err)
			require.Equal(t, tt.privilege, privilege)
			require.Equal(t, tt.schema, schema)
			require.Equal(t, tt.routine, routine)
		})
	}
}

func TestParseRoutineEntitlementRejects(t *testing.T) {
	ids := []string{
		"entitlement:execute:routine",
		"entitlement:drop:routine:db1.p1",
		"entitlement:execute:table:db1.t1",
		"entitlement:execute:routine:p1",
	}
	for _, id := range ids {
		t.Run(id, func(t *testing.T) {
			_, _, _, err := parseRoutineEntitlement(id)
			require.Error(t, err)
		})
	}
}
