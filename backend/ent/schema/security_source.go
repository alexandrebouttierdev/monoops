package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"github.com/google/uuid"
)

// SecuritySource is a configured connection to a security tool; secret
// holds its sealed password or API key. Its events and decisions are read
// and written in SQL, like the metrics.
type SecuritySource struct{ ent.Schema }

func (SecuritySource) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Default(uuid.New),
		field.String("name").NotEmpty(),
		field.String("type").NotEmpty(),
		field.Bool("enabled").Default(true),
		field.Text("settings").Default("{}"),
		field.Text("secret").NotEmpty().Sensitive(),
		field.Time("last_success_at").Optional().Nillable(),
		field.Time("failing_since").Optional().Nillable(),
		field.String("last_error").Optional().Nillable(),
		field.Int("last_error_status").Optional().Nillable(),
		field.Bool("decisions_truncated").Default(false),
		field.Time("created_at").Default(timeNow),
		field.Time("updated_at").Default(timeNow),
	}
}
