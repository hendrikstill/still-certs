package governance

import (
	"strings"

	"github.com/hendrikstill/still-certs/internal/identity"
)

// scanner is a *sql.Row or *sql.Rows.
type scanner interface{ Scan(...any) error }

// where collects SQL conditions joined with AND.
type where struct {
	conds []string
	args  []any
}

func (w *where) add(cond string, args ...any) {
	w.conds = append(w.conds, cond)
	w.args = append(w.args, args...)
}

// addIf adds cond with value only when value is set, for optional filters.
func (w *where) addIf(value, cond string) {
	if value != "" {
		w.add(cond, value)
	}
}

func (w where) String() string {
	if len(w.conds) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(w.conds, " AND ")
}

// readableTeams restricts col to the Teams p may read.
func (w *where) readableTeams(p identity.Principal, col string) {
	switch {
	case p.Approver || p.Auditor || p.Admin:
	case len(p.Teams) == 0:
		w.add("1 = 0")
	default:
		args := make([]any, len(p.Teams))
		for i, t := range p.Teams {
			args[i] = t
		}
		w.add(col+" IN (?"+strings.Repeat(", ?", len(p.Teams)-1)+")", args...)
	}
}
